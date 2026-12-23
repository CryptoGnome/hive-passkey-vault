import type { BroadcastOperationsParams } from '@hive-passkey-vault/client'

export interface ActionDescription {
  text: string
  memo?: string
}

/** Token amounts on HiveDEX are whole numbers of the smallest unit. Other tokens are shown in that unit. */
const HIVEDEX_DECIMALS: Record<string, number> = { SCRAP: 8, FLUX: 8 }

/** Writes invisible and text-direction characters as codes, so a memo cannot disguise what it says. */
export function visibleText(text: string): string {
  return text.replace(
    /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu,
    c => `\\u${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`
  )
}

const isAccount = (value: unknown): value is string => typeof value === 'string' && /^[a-z][a-z0-9.-]{2,15}$/.test(value)

/** True when `body` has every required field, no field beyond the optional ones, and only text values. */
function hasFields(body: Record<string, unknown>, required: string[], optional: string[] = []): boolean {
  return (
    required.every(key => key in body) &&
    Object.entries(body).every(([key, value]) => typeof value === 'string' && [...required, ...optional].includes(key))
  )
}

function tokenAmount(raw: string, symbol: string): string | null {
  if (!/^[1-9]\d*$/.test(raw) || !/^[A-Z][A-Z0-9.]*$/.test(symbol)) return null
  const decimals = HIVEDEX_DECIMALS[symbol]
  if (!decimals) return `${raw} smallest units of ${symbol}`
  const digits = raw.padStart(decimals + 1, '0')
  const fraction = digits.slice(-decimals).replace(/0+$/, '')
  return `${digits.slice(0, -decimals)}${fraction && `.${fraction}`} ${symbol}`
}

function describeHivedex(json: string): ActionDescription | null {
  let body: Record<string, unknown>
  try {
    body = JSON.parse(json)
  } catch {
    return null
  }
  // Text that does not survive a round trip (such as a repeated key) may be read differently by HiveDEX.
  if (!body || typeof body !== 'object' || Array.isArray(body) || JSON.stringify(body) !== json) return null

  const { op, symbol, amount, to, memo } = body as Record<string, string>
  const fields: Record<string, [string[], string[]?]> = {
    'token.transfer': [['op', 'symbol', 'amount', 'to'], ['memo']],
    'token.stake': [['op', 'symbol', 'amount'], ['to']],
    'token.unstake': [['op', 'symbol', 'amount']],
    'token.burn': [['op', 'symbol', 'amount'], ['memo']]
  }
  if (typeof op !== 'string' || !Object.hasOwn(fields, op) || !hasFields(body, ...fields[op])) return null
  const tokens = tokenAmount(amount, symbol)
  if (!tokens || (to !== undefined && !isAccount(to))) return null

  switch (op) {
    case 'token.transfer':
      return { text: `Send ${tokens} to @${to}`, memo }
    case 'token.stake':
      return { text: `Stake ${tokens}${to ? ` for @${to}` : ''}` }
    case 'token.unstake':
      return { text: `Unstake ${tokens}` }
    default:
      return { text: `Spend ${tokens} (the tokens are destroyed)`, memo }
  }
}

/** The operation's own name, or the id of a custom_json. */
export function operationName([name, body]: BroadcastOperationsParams['operations'][number]): string {
  const id = (body as { id?: unknown } | null)?.id
  return visibleText(String(name === 'custom_json' && typeof id === 'string' ? id : name)).slice(0, 40)
}

/** Says what an operation signed by `username` does, or null when that cannot be said exactly. */
export function describeOperation(
  operation: BroadcastOperationsParams['operations'][number],
  username: string
): ActionDescription | null {
  const [name, body] = operation as [string, Record<string, unknown>]
  if (!body || typeof body !== 'object') return null

  if (name === 'transfer') {
    if (!hasFields(body, ['from', 'to', 'amount'], ['memo'])) return null
    const { from, to, amount, memo } = body as Record<string, string>
    if (from !== username || !isAccount(to) || !/^\d+\.\d{3} (HIVE|HBD)$/.test(amount)) return null
    return { text: `Send ${amount} to @${to}`, memo }
  }

  if (name === 'custom_json') {
    const { id, json, required_auths: auths, required_posting_auths: postingAuths, ...rest } = body
    const signedByUser = JSON.stringify([auths, postingAuths]) === JSON.stringify([[username], []])
    if (id !== 'hivedex' || typeof json !== 'string' || !signedByUser || Object.keys(rest).length) return null
    return describeHivedex(json)
  }
  return null
}
