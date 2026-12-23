// failure-pages.mjs: a Playwright reporter that leaves a run record a person or an agent can read without the HTML
// viewer: summary.md, plus failures/<n>-<test>.md for each failed or flaky test with the error, the line to look
// at, the steps, the accessibility tree at failure and the artifact paths. Copy this file and screen-on-failure.mjs into
// the project (e.g. e2e/reporters/) so CI and other machines have them, then in playwright.config:
//
//   reporter: [['list'], ['./e2e/reporters/failure-pages.mjs', { outputFolder: 'e2e-report' }]],
//
// Values of E2E_SECRET_* environment variables are redacted from every page. No dependencies.

import { mkdirSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import path from 'node:path';

const ANSI = /\u001b\[[0-9;]*m/g;

export default class FailurePages {
  constructor(options = {}) {
    this.options = options;
    this.tests = new Map();
    this.secrets = Object.entries(process.env)
      .filter(([name, value]) => name.startsWith('E2E_SECRET_') && value && value.length >= 6)
      .map(([name, value]) => ({ name: name.slice('E2E_SECRET_'.length).toLowerCase(), value }));
  }

  printsToStdio() {
    return false;
  }

  onBegin(config) {
    const base = path.dirname(config.configFile ?? path.join(process.cwd(), 'x'));
    this.rootDir = base;
    this.outDir = path.resolve(base, this.options.outputFolder ?? 'e2e-report');
    // An earlier run's pages must never read as this run's evidence.
    rmSync(path.join(this.outDir, 'failures'), { recursive: true, force: true });
    rmSync(path.join(this.outDir, 'summary.md'), { force: true });
    rmSync(path.join(this.outDir, 'failures.json'), { force: true });
    mkdirSync(path.join(this.outDir, 'failures'), { recursive: true });
    this.startedAt = new Date();
  }

  onTestEnd(test, result) {
    const entry = this.tests.get(test.id) ?? { test, results: [] };
    entry.results.push(result);
    this.tests.set(test.id, entry);
  }

  onEnd(fullResult) {
    const groups = { failed: [], flaky: [], knownBugs: [], fixedBugs: [], passed: [], skipped: [] };
    for (const entry of this.tests.values()) {
      const { test } = entry;
      const outcome = test.outcome();
      const markedFail = test.expectedStatus === 'failed';
      if (outcome === 'skipped') groups.skipped.push(entry);
      else if (outcome === 'flaky') groups.flaky.push(entry);
      else if (outcome === 'expected' && markedFail) groups.knownBugs.push(entry);
      else if (outcome === 'expected') groups.passed.push(entry);
      else if (markedFail) groups.fixedBugs.push(entry);
      else groups.failed.push(entry);
    }

    const pages = new Map();
    const records = [];
    let n = 0;
    for (const [kind, list] of [['failed', groups.failed], ['fixed', groups.fixedBugs], ['flaky', groups.flaky]]) {
      for (const entry of list) {
        const name = `${String(++n).padStart(2, '0')}-${slug(entry.test.title)}.md`;
        writeFileSync(path.join(this.outDir, 'failures', name), this.redact(this.page(entry, kind)));
        pages.set(entry.test.id, `failures/${name}`);
        if (kind !== 'fixed') records.push(this.record(entry, kind, `failures/${name}`));
      }
    }
    // For tools (repair.mjs): the same failures as data.
    writeFileSync(path.join(this.outDir, 'failures.json'), this.redact(JSON.stringify({ generatedAt: new Date().toISOString(), failures: records }, null, 2)));

    const line = (entry) => {
      const where = this.rel(entry.test.location.file) + ':' + entry.test.location.line;
      const link = pages.has(entry.test.id) ? ` · [details](${pages.get(entry.test.id)})` : '';
      return `- ${titlePath(entry.test)} — \`${where}\`${link}`;
    };
    const section = (title, list, note) =>
      list.length ? `\n## ${title} (${list.length})\n${note ? `${note}\n\n` : ''}${list.map(line).join('\n')}\n` : '';

    const status = groups.failed.length || groups.fixedBugs.length ? 'FAILED' : fullResult.status === 'passed' ? 'PASSED' : fullResult.status.toUpperCase();
    const summary = [
      `# E2E run: ${status}`,
      '',
      `Started ${this.startedAt.toISOString()} · ${Math.round(fullResult.duration / 1000)}s · Playwright status \`${fullResult.status}\``,
      '',
      '| failed | known-bug repro fixed | flaky | known bugs | passed | skipped |',
      '| ---: | ---: | ---: | ---: | ---: | ---: |',
      `| ${groups.failed.length} | ${groups.fixedBugs.length} | ${groups.flaky.length} | ${groups.knownBugs.length} | ${groups.passed.length} | ${groups.skipped.length} |`,
      section('Failed', groups.failed),
      section('Known-bug repro now passes', groups.fixedBugs, 'The bug looks fixed: remove `test.fail()` so the test guards it from now on.'),
      section('Flaky (failed, then passed on retry)', groups.flaky, 'Find the race before trusting these.'),
      section('Known bugs (repro tests marked test.fail)', groups.knownBugs),
      section('Passed', groups.passed),
      section('Skipped', groups.skipped),
    ].join('\n');
    writeFileSync(path.join(this.outDir, 'summary.md'), this.redact(summary));
  }

  page(entry, kind) {
    const { test, results } = entry;
    const failedResults = results.filter((r) => r.status !== 'passed' && r.status !== 'skipped');
    const result = kind === 'fixed' ? results.at(-1) : failedResults.at(-1) ?? results.at(-1);
    const error = result.errors?.[0] ?? result.error;
    const out = [`# ✗ ${titlePath(test)}`, ''];
    out.push(`\`${this.rel(test.location.file)}:${test.location.line}\` · ${kind} · attempt ${result.retry + 1} of ${results.length} · ${(result.duration / 1000).toFixed(1)}s`, '');

    if (kind === 'fixed') {
      out.push('**Marked `test.fail()` as a known bug, but it passed.** The bug looks fixed: remove the mark.', '');
    } else if (error) {
      const message = clean(error.message ?? error.value ?? 'unknown error');
      out.push('```text', message.split('\n').slice(0, 30).join('\n'), '```', '');
      if (error.location) out.push(`Look at: \`${this.rel(error.location.file)}:${error.location.line}\``, '');
      if (error.snippet) out.push('```text', clean(error.snippet), '```', '');
    }
    if (kind === 'flaky') out.push(`Passed on attempt ${results.findIndex((r) => r.status === 'passed') + 1}; the failure above is from an earlier attempt.`, '');
    if (failedResults.length > 1) {
      const messages = failedResults.map((r) => clean(r.errors?.[0]?.message ?? '').split('\n')[0]);
      out.push(new Set(messages).size === 1 ? `Failed the same way on all ${failedResults.length} attempts.` : `Attempts failed differently:\n${messages.map((m, i) => `${i + 1}. ${m}`).join('\n')}`, '');
    }

    const steps = flattenSteps(result.steps ?? []);
    if (steps.length) {
      out.push('## Steps');
      steps.forEach((s, i) => {
        const where = s.location ? ` — \`${this.rel(s.location.file)}:${s.location.line}\`` : '';
        out.push(`${i + 1}. ${s.error ? '✗' : '✓'} ${s.title} (${s.duration}ms)${where}`);
      });
      out.push('');
    }

    const screen = this.screenAtFailure(result);
    if (screen) out.push('## Screen at failure', '```text', screen.trim(), '```', '');

    const files = (result.attachments ?? []).filter((a) => a.path && a.name !== 'error-context' && a.name !== 'screen');
    if (files.length) {
      out.push('## Artifacts');
      for (const a of files) out.push(`- ${a.name}: \`${this.rel(a.path)}\`${a.name === 'trace' ? ` (open: \`npx playwright show-trace ${this.rel(a.path)}\`)` : ''}`);
      out.push('');
    }
    return out.join('\n');
  }

  record(entry, kind, page) {
    const { test, results } = entry;
    const result = results.filter((r) => r.status !== 'passed' && r.status !== 'skipped').at(-1) ?? results.at(-1);
    const error = result.errors?.[0] ?? result.error ?? {};
    const screen = this.screenAtFailure(result);
    return {
      title: titlePath(test),
      kind,
      file: this.rel(test.location.file),
      line: test.location.line,
      error: clean(error.message ?? error.value ?? ''),
      errorFile: error.location ? this.rel(error.location.file) : null,
      errorLine: error.location?.line ?? null,
      screen,
      screenScope: !screen ? null : screen.startsWith('(the failing element only') ? 'element' : 'page',
      page,
    };
  }

  // "screen" (from screen-on-failure.mjs) is the whole page's tree. Without it, fall back to Playwright's own
  // "error-context", whose yaml block covers the failing element; with no page open it holds only the test source.
  screenAtFailure(result) {
    const attachments = result.attachments ?? [];
    const read = (a) => (a.body ? a.body.toString('utf8') : a.path && existsSync(a.path) ? readFileSync(a.path, 'utf8') : '');
    let text = null;
    const screen = attachments.find((a) => a.name === 'screen');
    if (screen) text = read(screen);
    else {
      const context = attachments.find((a) => a.name === 'error-context');
      const yaml = context && read(context).match(/```ya?ml\n([\s\S]*?)```/);
      if (yaml) text = `(the failing element only; add screen-on-failure.mjs for the whole page)\n${yaml[1]}`;
    }
    if (!text?.trim()) return null;
    const lines = text.split('\n');
    return lines.length > 200 ? `${lines.slice(0, 200).join('\n')}\n… ${lines.length - 200} more lines` : text;
  }

  rel(file) {
    return path.relative(this.rootDir ?? process.cwd(), file) || file;
  }

  redact(text) {
    let out = text;
    for (const { name, value } of this.secrets) out = out.split(value).join(`<secret:${name}>`);
    return out;
  }
}

function titlePath(test) {
  return test.titlePath().filter(Boolean).slice(1).join(' › ');
}

function slug(title) {
  return title.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60) || 'test';
}

function clean(text) {
  return String(text).replace(ANSI, '');
}

// Test steps and Playwright actions the test itself made; hooks and fixtures add noise.
function flattenSteps(steps, out = []) {
  for (const step of steps) {
    if (step.category === 'test.step' || step.category === 'pw:api' || step.category === 'expect') {
      out.push({ title: step.title, duration: step.duration, error: step.error, location: step.location });
    }
    if (step.category === 'test.step') flattenSteps(step.steps ?? [], out);
  }
  return out.slice(0, 60);
}
