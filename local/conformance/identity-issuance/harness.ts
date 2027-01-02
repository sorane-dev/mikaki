import { createECDH, createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createTestHarness } from 'wrangler';
import { exportJWK, generateKeyPair } from 'jose';
import { identityFixture } from '../support/identity-fixture.ts';
import { fixtureKey } from '../support/android-attestation-fixture.ts';
import { credentialPki, startDisposableCrlServer } from '../support/credential-pki.ts';
import { hash, root } from './common.ts';

export async function createIdentityIssuanceHarness() {
  const f = identityFixture();
  const ec = createECDH('prime256v1');
  ec.setPrivateKey(Buffer.alloc(32, 4));
  const point = ec.getPublicKey();
  const fixtureJwk = {
    kty: 'EC',
    crv: 'P-256',
    d: Buffer.alloc(32, 4).toString('base64url'),
    x: point.subarray(1, 33).toString('base64url'),
    y: point.subarray(33).toString('base64url'),
  };
  const privateKey = createPrivateKey({ key: fixtureJwk, format: 'jwk' });
  const op = { privateKey, publicKey: createPublicKey(privateKey) };
  const wallet = await generateKeyPair('ES256', { extractable: true });
  const holder = await exportJWK(wallet.publicKey);
  const privateJwk = { ...(await exportJWK(op.privateKey)), kid: 'document-issuer' };
  const config = JSON.parse(
    await readFile(new URL('../../../crates/worker/wrangler.jsonc', import.meta.url), 'utf8'),
  );
  // This identity-only multi-worker fixture does not exercise logout delivery.
  config.queues.consumers = [];
  config.assets.directory = new URL('../../../assets', import.meta.url).pathname;
  config.main = new URL('../../../crates/worker/build/worker/shim.mjs', import.meta.url).pathname;
  config.d1_databases[0].migrations_dir = new URL(
    '../../../crates/worker/migrations',
    import.meta.url,
  ).pathname;
  config.vars = {
    MIKAKI_ISSUER: root,
    IDENTITY_ENABLED: 'true',
    IDENTITY_TRUSTED_KEYS: JSON.stringify(f.trust),
    IDENTITY_ISSUER_JWK: JSON.stringify(privateJwk),
    IDENTITY_MDOC_CERT_DER: (
      await readFile(
        new URL('../../../crates/identity/tests/fixtures/mdoc-ds.der', import.meta.url),
      )
    ).toString('base64url'),
  };
  config.ratelimits = [
    { name: 'IDENTITY_RATE_LIMIT', namespace_id: '1030', simple: { limit: 1000, period: 60 } },
  ];
  const sdOnlyVars = { ...config.vars };
  delete sdOnlyVars.IDENTITY_MDOC_CERT_DER;
  const trustDeadline = Math.floor(Date.now() / 1000) + 90;
  const shortTrust = f.trust.map((k) => ({ ...k, not_after: trustDeadline }));
  const walletClient = {
    client_id: 'independent-wallet',
    name: 'Independent test wallet',
    redirect_uri: 'https://wallet.example/callback',
  };
  const otherWalletClient = {
    client_id: 'registered-other-wallet',
    name: 'Other registered wallet',
    redirect_uri: 'https://other-wallet.example/callback',
  };
  const walletVars = {
    ...config.vars,
    IDENTITY_WALLET_ENABLED: 'true',
    IDENTITY_WALLET_CLIENTS: JSON.stringify([walletClient, otherWalletClient]),
  };
  const attesterIssuer = `${root}/identity/attester`;
  const attesterChain = await Promise.all(
    ['attester', 'intermediate'].map(async (name) =>
      (
        await readFile(
          new URL(`../../../crates/identity/tests/fixtures/trust/${name}.der`, import.meta.url),
        )
      ).toString('base64'),
    ),
  );
  const attesterRoot = (
    await readFile(
      new URL('../../../crates/identity/tests/fixtures/trust/root.der', import.meta.url),
    )
  ).toString('base64');
  const attesterEc = createECDH('prime256v1');
  attesterEc.setPrivateKey(Buffer.alloc(32, 5));
  const attesterPoint = attesterEc.getPublicKey();
  const attesterKey = createPrivateKey({
    format: 'jwk',
    key: {
      kty: 'EC',
      crv: 'P-256',
      d: Buffer.alloc(32, 5).toString('base64url'),
      x: attesterPoint.subarray(1, 33).toString('base64url'),
      y: attesterPoint.subarray(33).toString('base64url'),
    },
  });
  let crlServer: Awaited<ReturnType<typeof startDisposableCrlServer>> | undefined;
  let signingCertificates: Record<
    string,
    { readonly chain: readonly string[]; readonly trust_anchors: readonly string[] }
  >;
  if (process.env.MIKAKI_OIDF_WALLET_SUITE === '1') {
    crlServer = await startDisposableCrlServer();
    const pki = await credentialPki(
      new URL(
        `../../generated/wallet-pki-${Date.now()}-${randomBytes(4).toString('hex')}/`,
        import.meta.url,
      ),
      privateJwk,
      undefined,
      { mdocCrlUri: crlServer.url },
    );
    crlServer.setCrl(pki.mdocCrlDer);
    signingCertificates = pki.certificates;
  } else {
    signingCertificates = Object.fromEntries(
      await Promise.all(
        ['sd_jwt', 'mdoc'].map(async (purpose) => {
          const prefix = purpose === 'mdoc' ? 'mdoc' : 'sd';
          const read = async (part: string) =>
            (
              await readFile(
                new URL(
                  `../../../crates/identity/tests/fixtures/credential/${prefix}-${part}.der`,
                  import.meta.url,
                ),
              )
            ).toString('base64');
          return [
            purpose,
            { chain: [await read('signer')], trust_anchors: [await read('ca')] },
          ] as const;
        }),
      ),
    );
  }
  const certifiedVars = { ...walletVars };
  delete certifiedVars.IDENTITY_MDOC_CERT_DER;
  const issuerEncryption = await generateKeyPair('ECDH-ES', { extractable: true });
  const issuerEncryptionJwk = {
    ...(await exportJWK(issuerEncryption.privateKey)),
    kid: 'fixture-issuer-encryption',
    alg: 'ECDH-ES',
    use: 'enc',
  };
  const haipRedirect = `${walletClient.redirect_uri}?tenant=fixed%20tenant&channel=wallet`;
  const haipVars = {
    ...certifiedVars,
    IDENTITY_CREDENTIAL_CERTIFICATES: JSON.stringify(signingCertificates),
    IDENTITY_HAIP_ENABLED: 'true',
    IDENTITY_CREDENTIAL_ENCRYPTION_JWK: JSON.stringify(issuerEncryptionJwk),
    IDENTITY_KEY_ATTESTATION_TRUST: JSON.stringify({ trust_anchors: [attesterRoot] }),
    MIKAKI_DPOP_NONCE_MODE: 'required',
    IDENTITY_WALLET_CLIENTS: JSON.stringify([
      { ...walletClient, redirect_uri: haipRedirect, attesters: [attesterIssuer] },
    ]),
    IDENTITY_WALLET_ATTESTERS: JSON.stringify([
      { issuer: attesterIssuer, trust_anchors: [attesterRoot] },
    ]),
    IDENTITY_ATTESTER_ENABLED: 'true',
    IDENTITY_ATTESTER_CLIENTS: JSON.stringify([
      { client_id: walletClient.client_id, verifier_policy_hash: hash('fixture-verifier-policy') },
    ]),
    IDENTITY_ATTESTER_SIGNING: JSON.stringify({
      jwk: JSON.stringify({ ...fixtureKey(5), kid: 'attester' }),
      chain: attesterChain,
      trust_anchors: [attesterRoot],
    }),
  };
  const harness = createTestHarness({
    root: new URL('../../..', import.meta.url).pathname,
    workers: [
      { config },
      {
        config: {
          ...config,
          name: 'identity-age-only',
          vars: {
            ...config.vars,
            IDENTITY_ISSUANCE_CLAIMS: JSON.stringify(['age_over_18']),
          },
        },
      },
      ...[false, true].map((changed) => ({
        config: {
          ...config,
          name: changed ? 'identity-age-batch-changed' : 'identity-age-batch',
          vars: {
            ...config.vars,
            IDENTITY_AGE_BATCH_ENABLED: 'true',
            IDENTITY_ISSUANCE_CLAIMS: JSON.stringify([changed ? 'age_over_20' : 'age_over_18']),
            IDENTITY_CREDENTIAL_ENCRYPTION_JWK: JSON.stringify(issuerEncryptionJwk),
          },
        },
      })),
      {
        config: {
          ...config,
          name: 'identity-invalid-claims',
          vars: {
            ...config.vars,
            IDENTITY_ISSUANCE_CLAIMS: JSON.stringify(['unknown']),
          },
        },
      },
      ...[false, true].map((changed) => ({
        config: {
          ...config,
          name: changed ? 'identity-haip-age-pool-changed' : 'identity-haip-age-pool',
          services: [
            { binding: 'IDENTITY_ANDROID_VERIFIER', service: 'identity-fixture-android-verifier' },
          ],
          vars: {
            ...haipVars,
            IDENTITY_HAIP_AGE_POOL_ENABLED: 'true',
            IDENTITY_ISSUANCE_CLAIMS: JSON.stringify([changed ? 'age_over_20' : 'age_over_18']),
          },
        },
      })),
      ...[false, true].map((changed) => ({
        config: {
          ...config,
          name: changed ? 'identity-haip-age-batch-changed' : 'identity-haip-age-batch',
          services: [
            { binding: 'IDENTITY_ANDROID_VERIFIER', service: 'identity-fixture-android-verifier' },
          ],
          vars: {
            ...haipVars,
            IDENTITY_HAIP_AGE_POOL_ENABLED: 'true',
            IDENTITY_HAIP_AGE_BATCH_ENABLED: 'true',
            IDENTITY_ISSUANCE_CLAIMS: JSON.stringify([changed ? 'age_over_20' : 'age_over_18']),
          },
        },
      })),
      {
        config: {
          ...config,
          name: 'identity-haip',
          vars: haipVars,
          services: [
            { binding: 'IDENTITY_ANDROID_VERIFIER', service: 'identity-fixture-android-verifier' },
          ],
        },
      },
      {
        config: {
          name: 'identity-fixture-android-verifier',
          main: new URL('../support/android-verifier-fixture.mjs', import.meta.url).pathname,
          compatibility_date: '2026-10-02',
          compatibility_flags: ['nodejs_compat'],
          vars: {
            FIXTURE_ROOT: attesterRoot,
            FIXTURE_POLICY_HASH: hash('fixture-verifier-policy'),
            FIXTURE_MODE: 'good',
          },
        },
      },
      ...['code=injected', '%73tate=injected', 'tenant=a&tenant=b', ''].map((query, i) => ({
        config: {
          ...config,
          name: `identity-haip-invalid-query-${i}`,
          vars: {
            ...haipVars,
            IDENTITY_WALLET_CLIENTS: JSON.stringify([
              {
                ...walletClient,
                redirect_uri: `${walletClient.redirect_uri}?${query}`,
                attesters: [attesterIssuer],
              },
            ]),
          },
        },
      })),
      {
        config: {
          ...config,
          name: 'identity-haip-key-trust-missing',
          vars: { ...haipVars, IDENTITY_KEY_ATTESTATION_TRUST: '' },
        },
      },
      {
        config: {
          ...config,
          name: 'identity-haip-key-trust-changed',
          vars: {
            ...haipVars,
            IDENTITY_KEY_ATTESTATION_TRUST: JSON.stringify({
              trust_anchors: (signingCertificates.sd_jwt as any).trust_anchors,
            }),
          },
        },
      },
      {
        config: {
          ...config,
          name: 'identity-haip-no-cert',
          vars: { ...haipVars, IDENTITY_CREDENTIAL_CERTIFICATES: '{}' },
        },
      },
      {
        config: {
          ...config,
          name: 'identity-haip-wrong-trust',
          vars: {
            ...haipVars,
            IDENTITY_CREDENTIAL_CERTIFICATES: JSON.stringify({
              ...signingCertificates,
              sd_jwt: {
                ...(signingCertificates.sd_jwt as any),
                trust_anchors: (signingCertificates.mdoc as any).trust_anchors,
              },
            }),
          },
        },
      },

      { config: { ...config, name: 'identity-wallet', vars: walletVars } },
      {
        config: {
          ...config,
          name: 'identity-wallet-nonce',
          vars: { ...walletVars, MIKAKI_DPOP_NONCE_MODE: 'required' },
        },
      },
      {
        config: {
          ...config,
          name: 'identity-wallet-changed',
          vars: {
            ...walletVars,
            IDENTITY_WALLET_CLIENTS: JSON.stringify([
              { ...walletClient, name: 'Changed wallet policy' },
            ]),
          },
        },
      },
      {
        config: {
          ...config,
          name: 'identity-short-trust',
          vars: { ...config.vars, IDENTITY_TRUSTED_KEYS: JSON.stringify(shortTrust) },
        },
      },
      { config: { ...config, name: 'identity-sd-only', vars: sdOnlyVars } },
      {
        config: {
          ...config,
          name: 'identity-disabled',
          vars: { ...config.vars, IDENTITY_ENABLED: 'false' },
        },
      },
    ],
  });

  return {
    f,
    op,
    wallet,
    holder,
    privateJwk,
    trustDeadline,
    walletClient,
    otherWalletClient,
    attesterIssuer,
    attesterChain,
    attesterRoot,
    attesterKey,
    crlServer,
    signingCertificates,
    issuerEncryption,
    issuerEncryptionJwk,
    haipRedirect,
    harness,
  };
}

export type IdentityIssuanceFixture = Awaited<ReturnType<typeof createIdentityIssuanceHarness>>;
