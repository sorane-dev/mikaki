import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { createTestHarness } from 'wrangler';
import { exportJWK, generateKeyPair } from 'jose';
import { identityFixture } from '../support/identity-fixture.ts';
import { issuer, root } from './common.ts';

test('operator card test binds one live key and policy, accepts its synthetic evidence and publishes limited trust', async () => {
  const fixture = identityFixture();
  const original = fixture.trust.find((k) => k.document_type === 'my_number_card')!;
  const modulus = createHash('sha256').update(Buffer.from(original.n!, 'base64url')).digest('hex');
  const trust = [
    { ...original, id: `mnc-operator-test-${modulus.slice(0, 16)}`, subject_key_identifier: null },
  ];
  const raw = JSON.stringify(trust);
  const signing = await generateKeyPair('ES256', { extractable: true });
  const holder = await generateKeyPair('ES256', { extractable: true });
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
  config.vars = {
    MIKAKI_ISSUER: root,
    IDENTITY_ENABLED: 'true',
    IDENTITY_ISSUANCE_CLAIMS: '["age_over_18"]',
    IDENTITY_OPERATOR_CARD_KEY_SHA256: modulus,
    IDENTITY_TRUST_POLICY_SHA256: createHash('sha256').update(raw).digest('hex'),
    IDENTITY_TRUSTED_KEYS: raw,
    IDENTITY_ISSUER_JWK: JSON.stringify({
      ...(await exportJWK(signing.privateKey)),
      kid: 'operator-test',
    }),
  };
  const mutations = [
    { IDENTITY_OPERATOR_CARD_KEY_SHA256: '0'.repeat(64) },
    { IDENTITY_TRUST_POLICY_SHA256: '0'.repeat(64) },
    { IDENTITY_ISSUANCE_CLAIMS: '["birthdate"]' },
    { IDENTITY_TRUSTED_KEYS: JSON.stringify([{ ...trust[0], id: 'not-approved' }]) },
  ];
  const harness = await createTestHarness({
    workers: [
      { config },
      ...mutations.map((vars, i) => ({
        config: { ...config, name: `operator-invalid-${i}`, vars: { ...config.vars, ...vars } },
      })),
    ],
  });
  try {
    await harness.listen();
    const worker = harness.getWorker('mikaki-op-worker');
    await worker.applyD1Migrations('DB');
    const response = await worker.fetch(
      `${root}/.well-known/openid-credential-issuer/identity/issuer`,
    );
    assert.equal(response.status, 200);
    const metadata = (await response.json()) as any;
    assert.equal(metadata.mikaki_trust_profile, 'operator-confirmed-card-test');
    assert.equal(metadata.mikaki_issuer_root_chain_verified, false);
    assert.equal(metadata.mikaki_issuance_enabled, undefined);
    assert.deepEqual(
      metadata.credential_configurations_supported.linked_document.credential_metadata.claims.map(
        (c: any) => c.path,
      ),
      [['age_over_18']],
    );
    const intake = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        evidence: fixture.makeMnc(),
        holder_jwk: await exportJWK(holder.publicKey),
      }),
    };
    assert.equal((await worker.fetch(`${root}/identity/intake`, intake)).status, 200);
    assert.equal((await worker.fetch(`${issuer}/nonce`, { method: 'POST' })).status, 200);
    for (let i = 0; i < mutations.length; i++) {
      const invalid = harness.getWorker(`operator-invalid-${i}`);
      assert.equal(
        (await invalid.fetch(`${root}/.well-known/openid-credential-issuer/identity/issuer`))
          .status,
        503,
      );
      assert.equal((await invalid.fetch(`${root}/identity/intake`, intake)).status, 503);
      assert.equal((await invalid.fetch(`${issuer}/nonce`, { method: 'POST' })).status, 503);
    }
  } finally {
    await harness.close();
  }
});
