import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildCbom } from './build_cbom.ts';
import type { ReleaseProfile } from './release-profile.ts';

// Subset of CycloneDX 1.7 cryptography-defs.schema.json#/definitions/algorithmFamiliesEnum
// used by mikaki (notably excludes "X-Wing", which is recorded via parameterSetIdentifier).
const CYCLONEDX_1_7_ALGORITHM_FAMILIES = new Set([
  'AES',
  'ECDSA',
  'EdDSA',
  'HKDF',
  'ML-KEM',
  'RSASSA-PKCS1',
  'SHA-2',
]);

test('CBOM crypto inventory is source-checked for worker and userinfo-claim-worker', async () => {
  const normal = await buildCbom();
  assert.ok(normal.components.some((item) => item.name === 'ES256 native OIDC signer'));
  assert.ok(normal.components.some((item) => item.name === 'ES256 native OIDC verifier'));
  const xwing = normal.components.find(
    (item) => item.name === 'X-Wing (ML-KEM-768+X25519) Vault recipient encapsulation',
  );
  assert.ok(xwing);
  const xwingAlg = xwing.cryptoProperties.algorithmProperties as
    | Record<string, unknown>
    | undefined;
  assert.equal(xwingAlg?.algorithmFamily, 'ML-KEM');
  assert.equal(xwingAlg?.parameterSetIdentifier, 'X-Wing');
  assert.ok(normal.components.some((item) => item.name === 'HKDF-SHA-384 Vault recipient KDF'));
  const es256 = normal.components.find((item) => item.name === 'ES256 native OIDC signer');
  assert.ok(
    es256?.properties?.some(
      (p) => p.name === 'ca:target-migration-date' && p.value === '2035-12-31',
    ),
  );
  assert.ok(normal.components.every((item) => !item.name.includes('Chat')));
  assert.deepEqual(normal.metadata.properties, [
    { name: 'mikaki:release-profile', value: 'default' },
  ]);
  const claim = await buildCbom('userinfo-claim-worker');
  assert.ok(claim.components.every((item) => !item.name.includes('Chat')));
  assert.notEqual(normal.serialNumber, claim.serialNumber);
  for (const bom of [normal, claim]) {
    for (const component of bom.components) {
      if (component.cryptoProperties.assetType === 'algorithm') {
        const alg = component.cryptoProperties.algorithmProperties as
          | Record<string, unknown>
          | undefined;
        const family = alg?.algorithmFamily;
        if (typeof family === 'string') {
          assert.ok(
            CYCLONEDX_1_7_ALGORITHM_FAMILIES.has(family),
            `Unexpected algorithmFamily "${family}" on ${component.name}`,
          );
        }
      }
    }
  }
  await assert.rejects(
    buildCbom('worker', 'messaging-beta' as unknown as ReleaseProfile),
    /Unknown release profile/,
  );
});
