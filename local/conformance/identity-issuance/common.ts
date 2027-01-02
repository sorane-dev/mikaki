import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';

export const root = 'https://issuer.example';
export const issuer = `${root}/identity/issuer`;
export const hash = (value: string | Uint8Array) =>
  createHash('sha256').update(value).digest('base64url');
export const secret = () => randomBytes(32).toString('base64url');

export async function loadIdentityWorkerConfig() {
  const config = JSON.parse(
    await readFile(new URL('../../../crates/worker/wrangler.jsonc', import.meta.url), 'utf8'),
  );
  config.assets.directory = new URL('../../../assets', import.meta.url).pathname;
  config.main = new URL('../../../crates/worker/build/worker/shim.mjs', import.meta.url).pathname;
  config.queues.consumers = [];
  config.d1_databases[0].migrations_dir = new URL(
    '../../../crates/worker/migrations',
    import.meta.url,
  ).pathname;
  return config;
}

export async function bufferConcurrentResponse(
  request: Promise<{
    status: number;
    headers: Iterable<[string, string]>;
    arrayBuffer(): Promise<ArrayBuffer>;
  }>,
) {
  const response = await request;
  const status = response.status;
  const headers = new Headers(Array.from(response.headers));
  const body = await response.arrayBuffer();
  return new Response(body, { status, headers });
}
export async function assertConcurrentIssuanceLosers(
  responses: { status: number; clone(): { text(): Promise<string> } }[],
  label: string,
) {
  for (const response of responses) {
    if ([200, 401, 409].includes(response.status)) continue;
    const body = await response.clone().text();
    let parsed: { error?: unknown } | undefined;
    try {
      parsed = JSON.parse(body);
    } catch {
      parsed = undefined;
    }
    assert.ok(
      response.status === 400 && parsed?.error === 'invalid_nonce',
      `${label}: unexpected concurrent issuance status ${response.status}: ${body}`,
    );
  }
}
