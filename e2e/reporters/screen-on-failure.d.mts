// Types for screen-on-failure.mjs, so TypeScript projects can import it under strict settings.
import type { TestType } from '@playwright/test';
export function withScreenOnFailure<T extends TestType<any, any>>(base: T): T;
