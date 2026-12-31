import assert from 'node:assert/strict';
import { existsSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, relative } from 'node:path';

/** Ensure external eudi-dev checkouts live strictly inside an allowed temp root. */
export function assertAllowedEudiCheckout(checkout: string): void {
  const resolved = realpathSync(checkout);
  const candidates = [tmpdir(), '/private/tmp'];
  if (process.env.RUNNER_TEMP) {
    candidates.push(process.env.RUNNER_TEMP);
  }
  const allowed = candidates.some((root) => {
    if (!existsSync(root)) return false;
    const resolvedRoot = realpathSync(root);
    const rel = relative(resolvedRoot, resolved);
    return rel.length > 0 && !rel.startsWith('..') && !isAbsolute(rel);
  });
  assert.ok(allowed, 'eudi-dev checkout must be located inside a temporary directory');
}
