import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { decodeBase64Url } from './vault-crypto.js';
import { validateUserInfoRecipient, type UserInfoRecipient } from './recipient-directory.js';

// Legacy v1 HPKE suite: ML-KEM-768, HKDF-SHA256, AES-256-GCM (PQ HPKE draft-04).
// Recommended v2 hybrid HPKE suite: X-Wing (ML-KEM-768+X25519), HKDF-SHA384, AES-256-GCM.
// This module only creates an additional recipient wrap; the owner envelope stays intact.
const VERSION = new Uint8Array([1]);
const SUITE = new Uint8Array([0, 0x41, 0, 1, 0, 2]);
const MAGIC = new TextEncoder().encode('MKVE');
const DOMAIN = new TextEncoder().encode('mikaki-vault-recipient-envelope-v1-draft04');
const SERVICE = new TextEncoder().encode('userinfo');
const PURPOSE = new TextEncoder().encode('oidc.userinfo.name');
const FRAME_BYTES = 1187;

const VERSION_V2 = new Uint8Array([2]);
const SUITE_V2 = new Uint8Array([0x64, 0x7a, 0, 2, 0, 2]);
const DOMAIN_V2 = new TextEncoder().encode('mikaki-vault-recipient-envelope-v2-xwing');
const XWING_CT_BYTES = 1120;
const FRAME_BYTES_V2 = 4 + 1 + 6 + 48 + 8 + XWING_CT_BYTES + 48; // 1235 bytes

type HkdfHash = 'SHA-256' | 'SHA-384';

export type UserInfoWrapContext = {
  origin: string;
  accountId: string;
  revision: number;
  ciphertext: Uint8Array;
};

function bytes(value: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(value);
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const output = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function u64(value: number): Uint8Array<ArrayBuffer> {
  if (!Number.isSafeInteger(value) || value < 1) throw new Error('invalid envelope counter');
  const output = new Uint8Array(8);
  new DataView(output.buffer).setBigUint64(0, BigInt(value));
  return output;
}

function context(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  return concat(
    ...parts.flatMap((part) => {
      if (part.length > 65535) throw new Error('envelope context too long');
      const length = new Uint8Array(2);
      new DataView(length.buffer).setUint16(0, part.length);
      return [length, part];
    }),
  );
}

async function digest(hash: HkdfHash, value: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest(hash, bytes(value)));
}

async function hmac(
  hash: HkdfHash,
  key: Uint8Array,
  value: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const imported = await crypto.subtle.importKey(
    'raw',
    bytes(key),
    { name: 'HMAC', hash },
    false,
    ['sign'],
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', imported, bytes(value)));
}

async function extract(
  hash: HkdfHash,
  salt: Uint8Array,
  ikm: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const hashLen = hash === 'SHA-384' ? 48 : 32;
  return hmac(hash, salt.length === 0 ? new Uint8Array(hashLen) : salt, ikm);
}

async function expand(
  hash: HkdfHash,
  prk: Uint8Array,
  info: Uint8Array,
  size: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const hashLen = hash === 'SHA-384' ? 48 : 32;
  let previous: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  const blocks: Uint8Array<ArrayBuffer>[] = [];
  for (let counter = 1; blocks.length * hashLen < size; counter++) {
    if (counter > 255) throw new Error('HPKE output too long');
    previous = await hmac(hash, prk, concat(previous, info, new Uint8Array([counter])));
    blocks.push(previous);
  }
  return concat(...blocks).slice(0, size);
}

async function schedule(
  hash: HkdfHash,
  suite: Uint8Array,
  sharedSecret: Uint8Array,
  info: Uint8Array,
): Promise<{ key: Uint8Array<ArrayBuffer>; nonce: Uint8Array<ArrayBuffer> }> {
  const suiteId = concat(new TextEncoder().encode('HPKE'), suite);
  const hpkeVersion = new TextEncoder().encode('HPKE-v1');
  const empty = new Uint8Array(0);
  const labeledExtract = (salt: Uint8Array, label: string, ikm: Uint8Array) =>
    extract(hash, salt, concat(hpkeVersion, suiteId, new TextEncoder().encode(label), ikm));
  const labeledExpand = (prk: Uint8Array, label: string, value: Uint8Array, size: number) => {
    const length = new Uint8Array(2);
    new DataView(length.buffer).setUint16(0, size);
    return expand(
      hash,
      prk,
      concat(length, hpkeVersion, suiteId, new TextEncoder().encode(label), value),
      size,
    );
  };
  const scheduleContext = concat(
    new Uint8Array([0]),
    await labeledExtract(empty, 'psk_id_hash', empty),
    await labeledExtract(empty, 'info_hash', info),
  );
  const secret = await labeledExtract(sharedSecret, 'secret', empty);
  try {
    return {
      key: await labeledExpand(secret, 'key', scheduleContext, 32),
      nonce: await labeledExpand(secret, 'base_nonce', scheduleContext, 12),
    };
  } finally {
    secret.fill(0);
  }
}

export async function sealUserInfoDataKey(
  dataKey: Uint8Array,
  directoryEntry: UserInfoRecipient,
  binding: UserInfoWrapContext,
): Promise<Uint8Array<ArrayBuffer>> {
  if (dataKey.length !== 32 || binding.ciphertext.length === 0) {
    throw new Error('invalid Vault data key or ciphertext');
  }
  const url = new URL(binding.origin);
  if (url.origin !== binding.origin || url.protocol !== 'https:' || !binding.accountId) {
    throw new Error('invalid Vault binding');
  }
  const recipient = await validateUserInfoRecipient(directoryEntry);
  const publicKey = decodeBase64Url(recipient.public_key);
  const keyId = decodeBase64Url(recipient.key_id);
  const generation = u64(recipient.generation);
  const revision = u64(binding.revision);
  const isV2 = recipient.algorithm === 'X-Wing';
  const hash: HkdfHash = isV2 ? 'SHA-384' : 'SHA-256';
  const version = isV2 ? VERSION_V2 : VERSION;
  const suite = isV2 ? SUITE_V2 : SUITE;
  const domain = isV2 ? DOMAIN_V2 : DOMAIN;
  const expectedLen = isV2 ? FRAME_BYTES_V2 : FRAME_BYTES;

  const info = context(domain, version, suite, SERVICE, keyId, generation);
  const aad = context(
    new TextEncoder().encode(binding.origin),
    new TextEncoder().encode(binding.accountId),
    new TextEncoder().encode('name'),
    revision,
    SERVICE,
    PURPOSE,
    await digest(hash, binding.ciphertext),
  );
  const encapsulated = isV2
    ? ml_kem768_x25519.encapsulate(publicKey)
    : ml_kem768.encapsulate(publicKey);
  const sharedSecret = encapsulated.sharedSecret;
  let key: Uint8Array<ArrayBuffer>;
  let nonce: Uint8Array<ArrayBuffer>;
  try {
    ({ key, nonce } = await schedule(hash, suite, sharedSecret, info));
  } finally {
    sharedSecret.fill(0);
  }
  try {
    const aeadKey = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad },
        aeadKey,
        bytes(dataKey),
      ),
    );
    const frame = concat(
      MAGIC,
      version,
      suite,
      keyId,
      generation,
      encapsulated.cipherText,
      ciphertext,
    );
    if (frame.length !== expectedLen) throw new Error('invalid recipient envelope length');
    return frame;
  } finally {
    key.fill(0);
    nonce.fill(0);
  }
}

export async function openUserInfoDataKeyXWing(
  frame: Uint8Array,
  recipientSecretKey: Uint8Array,
  expectedKeyId: Uint8Array,
  expectedGeneration: number,
  binding: UserInfoWrapContext,
): Promise<Uint8Array<ArrayBuffer>> {
  if (frame.length !== FRAME_BYTES_V2) throw new Error('invalid v2 recipient envelope length');
  if (
    !frame.subarray(0, 4).every((b, i) => b === MAGIC[i]) ||
    frame[4] !== VERSION_V2[0] ||
    !frame.subarray(5, 11).every((b, i) => b === SUITE_V2[i])
  ) {
    throw new Error('invalid v2 recipient envelope header');
  }
  const keyId = frame.subarray(11, 59);
  if (expectedKeyId.length !== 48 || !keyId.every((b, i) => b === expectedKeyId[i])) {
    throw new Error('v2 recipient key ID mismatch');
  }
  const generation = frame.subarray(59, 67);
  const expectedGenBytes = u64(expectedGeneration);
  if (!generation.every((b, i) => b === expectedGenBytes[i])) {
    throw new Error('v2 recipient generation mismatch');
  }
  const kemCt = frame.subarray(67, 67 + XWING_CT_BYTES);
  const ciphertext = frame.subarray(67 + XWING_CT_BYTES);
  const revision = u64(binding.revision);
  const info = context(DOMAIN_V2, VERSION_V2, SUITE_V2, SERVICE, keyId, generation);
  const aad = context(
    new TextEncoder().encode(binding.origin),
    new TextEncoder().encode(binding.accountId),
    new TextEncoder().encode('name'),
    revision,
    SERVICE,
    PURPOSE,
    await digest('SHA-384', binding.ciphertext),
  );
  const sharedSecret = ml_kem768_x25519.decapsulate(kemCt, recipientSecretKey);
  let key: Uint8Array<ArrayBuffer>;
  let nonce: Uint8Array<ArrayBuffer>;
  try {
    ({ key, nonce } = await schedule('SHA-384', SUITE_V2, sharedSecret, info));
  } finally {
    sharedSecret.fill(0);
  }
  try {
    const aeadKey = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
    return new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad },
        aeadKey,
        bytes(ciphertext),
      ),
    );
  } finally {
    key.fill(0);
    nonce.fill(0);
  }
}
