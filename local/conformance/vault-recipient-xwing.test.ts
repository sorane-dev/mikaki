import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import {
  openUserInfoDataKeyXWing,
  sealUserInfoDataKey,
} from '../../crates/worker/ui/vault-recipient-envelope.ts';
import type { UserInfoRecipient } from '../../crates/worker/ui/recipient-directory.ts';

function b64u(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

test('X-Wing + HKDF-SHA-384 + AES-256-GCM recipient envelope roundtrips and rejects tampering', async () => {
  const kp = ml_kem768_x25519.keygen();
  const keyId = new Uint8Array(await crypto.subtle.digest('SHA-384', kp.publicKey));
  const recipient: UserInfoRecipient = {
    service_id: 'userinfo',
    algorithm: 'X-Wing',
    envelope_suite: 'X-Wing-HKDF-SHA384-AES-256-GCM-v2',
    key_id: b64u(keyId),
    public_key: b64u(kp.publicKey),
    generation: 1,
    revision: 1,
  };
  const dataKey = crypto.getRandomValues(new Uint8Array(32));
  const binding = {
    origin: 'https://mikaki.example',
    accountId: 'acct-123',
    revision: 7,
    ciphertext: new TextEncoder().encode('opaque-vault-ciphertext'),
  };
  const frame = await sealUserInfoDataKey(dataKey, recipient, binding);
  assert.equal(frame.length, 1235);
  assert.equal(frame[4], 2);

  const opened = await openUserInfoDataKeyXWing(frame, kp.secretKey, keyId, 1, binding);
  assert.deepEqual(opened, dataKey);

  // Tampered ciphertext byte must fail AES-GCM auth tag.
  const bad = new Uint8Array(frame);
  bad[bad.length - 1] ^= 0x01;
  await assert.rejects(() => openUserInfoDataKeyXWing(bad, kp.secretKey, keyId, 1, binding));

  // Wrong AAD binding must fail AES-GCM auth tag.
  await assert.rejects(() =>
    openUserInfoDataKeyXWing(frame, kp.secretKey, keyId, 1, { ...binding, revision: 8 }),
  );
});
