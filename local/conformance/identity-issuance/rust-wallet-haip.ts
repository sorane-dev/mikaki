import assert from 'node:assert/strict';
import {
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
} from 'node:crypto';
import { inflateRawSync } from 'node:zlib';
import {
  CompactEncrypt,
  compactDecrypt,
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
} from 'jose';
import { verifyMdocIssuer, field } from '../support/mdoc-test.ts';
import { receiveWithRustEncryption } from '../support/rust-issuance-wallet.ts';
import { withRustHaipWallet } from '../support/rust-haip-wallet.ts';
import { withOfficialWalletSuite } from '../support/official-wallet-suite.ts';
import { withNativePresentationHttp } from '../support/native-presentation-http.ts';
import { issuedWalletVerifier } from '../support/issued-wallet-presentation.ts';
import { androidAttestationFixture, fixtureKey } from '../support/android-attestation-fixture.ts';
import { agePresentationVectors, verifyAgePresentations } from '../support/age-presentation.ts';
import {
  assertConcurrentIssuanceLosers,
  bufferConcurrentResponse,
  hash,
  issuer,
  root,
  secret,
} from './common.ts';
import type { IdentityIssuanceFixture } from './harness.ts';
import type { HaipAttestedHelpers } from './haip-attested.ts';

export type RustWalletHaipContext = {
  fixture: IdentityIssuanceFixture;
  helpers: HaipAttestedHelpers;
  DB: any;
  externalKey: Awaited<ReturnType<typeof generateKeyPair>>;
  externalHolder: any;
  ownerHeaders: Record<string, string>;
  parDocument: { transaction_id: string; poll_secret: string; approval_url: string };
  dpopKey: Awaited<ReturnType<typeof generateKeyPair>>;
  dpopJwk: Awaited<ReturnType<typeof exportJWK>>;
  verifier: string;
  dpopProof: (endpoint: string, access?: string, key?: any, jwk?: any) => Promise<string>;
};

export async function runRustWalletHaipChecks(ctx: RustWalletHaipContext) {
  const {
    fixture: {
      harness,
      op,
      privateJwk,
      walletClient,
      attesterIssuer,
      attesterRoot,
      signingCertificates,
      issuerEncryption,
      issuerEncryptionJwk,
      haipRedirect,
    },
    helpers: { haip, clientHeaders, haipPush, keyAttestation, otherInstance },
    DB,
    externalKey,
    externalHolder,
    ownerHeaders,
    parDocument,
    dpopKey,
    dpopJwk,
    dpopProof,
    verifier,
  } = ctx;
  // The Rust wallet owns PKCE/state and all three private signing keys throughout.
  // The synthetic fixture attester only receives public keys and a nonce.
  for (const { configuration, poolMode } of ['linked_document', 'linked_document_mdoc'].flatMap(
    (configuration) => [
      { configuration, poolMode: undefined },
      { configuration, poolMode: 'sequential' },
      { configuration, poolMode: 'batch' },
    ],
  )) {
    const haip = harness.getWorker(
      poolMode === 'batch'
        ? 'identity-haip-age-batch'
        : poolMode === 'sequential'
          ? 'identity-haip-age-pool'
          : 'identity-haip',
    );
    const agePool = poolMode
      ? { size: 8, claims_json: '["age_over_18"]', mode: poolMode }
      : undefined;
    const metadata = await (
      await haip.fetch(`${root}/.well-known/openid-credential-issuer/identity/issuer`)
    ).json();
    const format = configuration === 'linked_document' ? 'dc+sd-jwt' : 'mso_mdoc';
    const credentialTrust = Object.fromEntries(
      Object.entries(signingCertificates).map(([purpose, value]) => [
        purpose,
        { trust_anchors: value.trust_anchors },
      ]),
    );
    const issuerPublic = await exportJWK(op.publicKey);
    await withNativePresentationHttp(async (http) => {
      const peer = await issuedWalletVerifier(
        format,
        issuer,
        issuerPublic,
        signingCertificates[configuration === 'linked_document' ? 'sd_jwt' : 'mdoc']
          .trust_anchors[0],
        http.uri('/response'),
        !!agePool,
      );
      const peers = agePool
        ? [
            peer,
            await issuedWalletVerifier(
              format,
              issuer,
              issuerPublic,
              signingCertificates[configuration === 'linked_document' ? 'sd_jwt' : 'mdoc']
                .trust_anchors[0],
              http.uri('/response'),
              true,
            ),
          ]
        : [peer];
      if (agePool) assert.notEqual(peers[0].registry.client_id, peers[1].registry.client_id);
      const walletRun = async (official?: {
        registry: unknown;
        completion: unknown;
        present: (command: (value: unknown) => Promise<any>) => Promise<void>;
      }) => {
        await withRustHaipWallet(
          {
            issuer,
            attester: attesterIssuer,
            client: walletClient.client_id,
            callback: haipRedirect,
            configuration,
            metadata,
            ...(agePool ? { age_pool: agePool } : {}),
            client_trust: [{ issuer: attesterIssuer, trust_anchors: [attesterRoot] }],
            key_trust: { trust_anchors: [attesterRoot] },
            credential_trust: credentialTrust,
            issuer_key: issuerPublic,
            issuer_kid: privateJwk.kid,
            verifiers: [...peers.map((p) => p.registry), ...(official ? [official.registry] : [])],
            completion_uris: official ? [official.completion] : [],
          },
          async (keys, command) => {
            assert.notDeepEqual(keys.instance, keys.dpop);
            assert.notDeepEqual(keys.instance, keys.holder);
            assert.notDeepEqual(keys.dpop, keys.holder);
            const enroll = async (
              purpose: 'client' | 'holder',
              clientAttestation?: string,
              c_nonce?: string,
            ) => {
              const headers = async () =>
                clientAttestation
                  ? command({ command: 'attester_headers', attestation: clientAttestation })
                  : {};
              const start = await haip.fetch(`${attesterIssuer}/challenge`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', ...(await headers()) },
                body: JSON.stringify({
                  client_id: walletClient.client_id,
                  purpose,
                  ...(c_nonce ? { c_nonce } : {}),
                }),
              });
              assert.equal(start.status, 200, await start.clone().text());
              const challenge = ((await start.json()) as any).challenge;
              const proof = await command({ command: 'enroll', purpose, challenge });
              const certificate_chain = androidAttestationFixture(challenge, proof.public_key);
              const response = await haip.fetch(`${attesterIssuer}/attestation`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', ...(await headers()) },
                body: JSON.stringify({
                  ...proof,
                  certificate_chain,
                  ...(c_nonce ? { c_nonce } : {}),
                }),
              });
              assert.equal(response.status, 200, await response.clone().text());
              return ((await response.json()) as any).attestation as string;
            };
            const clientAttestation = await enroll('client');
            const call = async (endpoint: 'par' | 'token', nonce?: string) => {
              const request = await command({
                command: endpoint,
                attestation: clientAttestation,
                nonce,
              });
              return haip.fetch(`${issuer}/${endpoint}`, {
                method: 'POST',
                headers: {
                  'Content-Type': 'application/x-www-form-urlencoded',
                  ...request.headers,
                },
                body: new URLSearchParams(request.body).toString(),
              });
            };
            const parChallenge = await call('par');
            assert.equal(parChallenge.status, 400);
            assert.equal(((await parChallenge.json()) as any).error, 'use_dpop_nonce');
            const pushed = await call('par', parChallenge.headers.get('dpop-nonce')!);
            assert.equal(pushed.status, 201, await pushed.clone().text());
            const browser = await command({ command: 'pushed', response: await pushed.json() });
            const page = await haip.fetch(browser.url, { headers: ownerHeaders });
            assert.equal(page.status, 200);
            const text = await page.text();
            const approved = await haip.fetch(`${issuer}/authorize`, {
              method: 'POST',
              redirect: 'manual',
              headers: {
                ...ownerHeaders,
                Origin: root,
                'Content-Type': 'application/x-www-form-urlencoded',
              },
              body: new URLSearchParams({
                grant: /name=grant value='([^']+)'/.exec(text)![1],
                csrf: /name=csrf value='([^']+)'/.exec(text)![1],
                document: parDocument.transaction_id,
                decision: 'approve',
              }).toString(),
            });
            assert.equal(approved.status, 303, await approved.clone().text());
            assert.equal(
              (await command({ command: 'callback', url: approved.headers.get('location') }))
                .accepted,
              true,
            );
            const tokenChallenge = await call('token');
            assert.equal(tokenChallenge.status, 400);
            assert.equal(((await tokenChallenge.json()) as any).error, 'use_dpop_nonce');
            const token = await call('token', tokenChallenge.headers.get('dpop-nonce')!);
            assert.equal(token.status, 200, await token.clone().text());
            await command({ command: 'token_received', response: await token.json() });
            // Holder attestations last 60 seconds and credential expiry rounds down
            // to a minute. Mint early enough for the positive presentation cases,
            // using the real clock and retaining all production expiry checks.
            let minuteOffset = Date.now() % 60000;
            while (minuteOffset >= 30000) {
              await new Promise((resolve) => setTimeout(resolve, 60000 - minuteOffset));
              minuteOffset = Date.now() % 60000;
            }
            if (agePool) {
              assert.equal(keys.holders.length, agePool.size);
              assert.equal(
                new Set(await Promise.all(keys.holders.map((h: any) => calculateJwkThumbprint(h))))
                  .size,
                agePool.size,
              );
              let rsNonce: string | undefined;
              let issued: any;
              const commonNonce =
                poolMode === 'batch'
                  ? (
                      (await (
                        await haip.fetch(`${issuer}/nonce`, { method: 'POST' })
                      ).json()) as any
                    ).c_nonce
                  : undefined;
              const issuePool = async (credential_nonce?: string, attestation?: string) => {
                const request = await command({
                  command: 'credential',
                  credential_nonce,
                  attestation,
                  nonce: rsNonce,
                });
                return haip.fetch(`${issuer}/credential`, {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/jwt', ...request.headers },
                  body: request.body,
                });
              };
              for (let index = 0; index < agePool.size; index++) {
                const credentialNonce =
                  commonNonce ??
                  ((await (await haip.fetch(`${issuer}/nonce`, { method: 'POST' })).json()) as any)
                    .c_nonce;
                const attestation = await enroll('holder', clientAttestation, credentialNonce);
                if (poolMode === 'batch') {
                  assert.equal(
                    (
                      await command({
                        command: 'stage',
                        credential_nonce: credentialNonce,
                        attestation,
                      })
                    ).staged,
                    index + 1,
                  );
                  continue;
                }
                let response = await issuePool(credentialNonce, attestation);
                if (response.status === 401) {
                  assert.equal(((await response.json()) as any).error, 'use_dpop_nonce');
                  rsNonce = response.headers.get('dpop-nonce')!;
                  response = await issuePool(credentialNonce, attestation);
                }
                assert.equal(response.status, 200, await response.clone().text());
                issued = await command({ command: 'received', response: await response.text() });
                assert.equal(issued.state, index + 1 === agePool.size ? 'received' : 'buffered');
              }
              if (poolMode === 'batch') {
                const challenge = await issuePool();
                assert.equal(challenge.status, 401);
                assert.equal(((await challenge.json()) as any).error, 'use_dpop_nonce');
                rsNonce = challenge.headers.get('dpop-nonce')!;
                const response = await issuePool();
                assert.equal(response.status, 200, await response.clone().text());
                issued = await command({ command: 'received', response: await response.text() });
              }
              assert.equal(issued.credentials.length, agePool.size);
              for (let index = 0; index < agePool.size; index++) {
                const credential = issued.credentials[index].credential;
                if (format === 'dc+sd-jwt') {
                  const { payload } = await jwtVerify(credential.split('~')[0], op.publicKey, {
                    issuer,
                  });
                  assert.deepEqual((payload.cnf as any).jwk, keys.holders[index]);
                } else
                  assert.deepEqual(
                    verifyMdocIssuer(credential, keys.holders[index], issuerPublic).values,
                    { age_over_18: true },
                  );
                const verifier = peers[index % peers.length];
                const signed = await verifier.request();
                const presented = await command({
                  command: 'present',
                  index,
                  request: signed.jwt,
                  consent: true,
                });
                assert.equal(presented.state, 'presented');
                http.onResponse(async (response) => {
                  assert.deepEqual(
                    await verifier.accept(response, signed.claims, keys.holders[index]),
                    { age_over_18: true },
                  );
                });
                assert.deepEqual(
                  await http.command({
                    command: 'deliver',
                    uri: http.uri('/response'),
                    response: presented.response,
                  }),
                  { status: 200 },
                );
                const nextRequest = await peers[(index + 1) % peers.length].request();
                assert.deepEqual(
                  await command({
                    command: 'present',
                    index,
                    request: nextRequest.jwt,
                    consent: true,
                  }),
                  { state: 'rejected' },
                  'volatile host slot is used once; native durable retirement is qualified separately',
                );
              }
              return;
            }
            const credentialNonce = (
              (await (await haip.fetch(`${issuer}/nonce`, { method: 'POST' })).json()) as any
            ).c_nonce;
            const attestation = await enroll('holder', clientAttestation, credentialNonce);
            const issue = async (nonce?: string) => {
              const request = await command({
                command: 'credential',
                credential_nonce: credentialNonce,
                attestation,
                nonce,
              });
              return haip.fetch(`${issuer}/credential`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/jwt', ...request.headers },
                body: request.body,
              });
            };
            const challenge = await issue();
            assert.equal(challenge.status, 401);
            assert.equal(((await challenge.json()) as any).error, 'use_dpop_nonce');
            const response = await issue(challenge.headers.get('dpop-nonce')!);
            assert.equal(response.status, 200, await response.clone().text());
            assert.match(response.headers.get('content-type')!, /application\/jwt/);
            const issued = await command({
              command: 'received',
              response: await response.text(),
            });
            assert.equal(issued.credentials.length, 1);
            const credential = issued.credentials[0].credential;
            let credentialExpiresAt: number;
            if (configuration === 'linked_document') {
              const { payload } = await jwtVerify(credential.split('~')[0], op.publicKey, {
                issuer,
              });
              assert.deepEqual((payload.cnf as any).jwk, keys.holder);
              assert.equal(typeof payload.exp, 'number');
              credentialExpiresAt = payload.exp!;
            } else {
              const { mso } = verifyMdocIssuer(
                credential,
                keys.holder,
                await exportJWK(op.publicKey),
              );
              const until = field(field(mso, 'validityInfo'), 'validUntil') as {
                tag: number;
                value: string;
              };
              assert.equal(until.tag, 0);
              credentialExpiresAt = Math.floor(Date.parse(until.value) / 1000);
            }
            assert.ok(Number.isFinite(credentialExpiresAt));
            for (const authorities of [
              [{ type: 'aki', values: [secret()] }],
              [{ type: 'openid_federation', values: ['https://no-fetch.example'] }],
            ]) {
              const unmatched = await peer.request(authorities);
              assert.deepEqual(
                await command({ command: 'present', request: unmatched.jwt, consent: true }),
                { state: 'rejected' },
                'nonmatching authority cannot produce a presentation',
              );
            }
            const denied = await peer.request();
            assert.deepEqual(
              await command({ command: 'present', request: denied.jwt, consent: false }),
              { state: 'rejected' },
            );
            assert.deepEqual(
              await command({ command: 'present', request: denied.jwt, consent: true }),
              { state: 'rejected' },
              'declined request is consumed',
            );
            const request = await peer.request(undefined, {
              omitState: true,
              omitTimestamps: true,
            });
            const invalid = request.jwt.split('.');
            invalid[2] = `${invalid[2][0] === 'A' ? 'B' : 'A'}${invalid[2].slice(1)}`;
            assert.deepEqual(
              await command({ command: 'present', request: invalid.join('.'), consent: true }),
              { state: 'rejected' },
            );
            const badRetrieval = await command({ command: 'request_uri' });
            assert.equal(badRetrieval.method, 'post');
            const wrongNonce = await peer.requestForWallet(badRetrieval.form, true);
            assert.deepEqual(
              await command({ command: 'present', request: wrongNonce.jwt, consent: true }),
              { state: 'rejected' },
              'validly signed response cannot substitute the wallet retrieval nonce',
            );
            const retrieval = await command({ command: 'request_uri' });
            http.onRequest((form) => peer.requestForWallet(form));
            const fetched = await http.command({
              command: 'retrieve',
              uri: http.uri('/request'),
              form: retrieval.form,
            });
            assert.ok(fetched.jwt, `Native request retrieval: ${JSON.stringify(fetched)}`);
            const retrieved = http.requests.at(-1)!;
            assert.equal(fetched.jwt, retrieved.jwt);

            const presented = await command({
              command: 'present',
              request: retrieved.jwt,
              consent: true,
            });
            assert.equal(presented.state, 'presented');
            let values: any;
            http.onResponse(async (response) => {
              values = await peer.accept(response, retrieved.claims, keys.holder);
            });
            assert.deepEqual(
              await http.command({
                command: 'deliver',
                uri: http.uri('/response'),
                response: presented.response,
              }),
              { status: 200 },
            );

            assert.equal(values.name, '試験 太郎');
            await assert.rejects(peer.accept(presented.response, retrieved.claims, keys.instance));
            const tampered = presented.response.split('.');
            tampered[3] = `${tampered[3][0] === 'A' ? 'B' : 'A'}${tampered[3].slice(1)}`;
            await assert.rejects(peer.accept(tampered.join('.'), retrieved.claims, keys.holder));
            await assert.rejects(
              peer.accept(
                presented.response,
                { ...retrieved.claims, nonce: secret() },
                keys.holder,
              ),
            );
            assert.deepEqual(
              await command({ command: 'present', request: retrieved.jwt, consent: true }),
              { state: 'rejected' },
              'accepted request cannot be presented twice',
            );
            const invalidBatchContext = await command({ command: 'request_uri' });
            const invalidBatch = await peer.requestForWallet(
              invalidBatchContext.form,
              false,
              true,
              true,
            );
            assert.deepEqual(
              await command({ command: 'present', request: invalidBatch.jwt, consent: true }),
              { state: 'rejected' },
              'a mismatched authority on a later query cannot leak a partial presentation',
            );
            const batchContext = await command({ command: 'request_uri' });
            const batch = await peer.requestForWallet(batchContext.form, false, true);
            const batchResponse = await command({
              command: 'present',
              request: batch.jwt,
              consent: true,
            });
            assert.equal(
              batchResponse.state,
              'presented',
              `all required same-credential queries must be presented atomically (${format}, ${credentialExpiresAt - Math.floor(Date.now() / 1000)}s before expiry)`,
            );
            assert.equal(
              (await peer.accept(batchResponse.response, batch.claims, keys.holder)).name,
              '試験 太郎',
            );
            assert.deepEqual(
              await command({ command: 'present', request: batch.jwt, consent: true }),
              { state: 'rejected' },
              'the entire batch is consumed once',
            );
            if (official) {
              await official.present(command);
              // The pre-suite batch already proves recovery after authority/replay rejection.
              // HAIP receipt validity is capped by the short-lived attestation and minute
              // rounding. Suite execution may legitimately outlast it; never relax validation.
              const remaining = credentialExpiresAt - Math.floor(Date.now() / 1000);
              if (remaining > 0 && remaining <= 2)
                await new Promise((resolve) => setTimeout(resolve, remaining * 1000 + 1000));
              const expired = credentialExpiresAt <= Math.floor(Date.now() / 1000);
              const freshContext = await command({ command: 'request_uri' });
              const fresh = await peer.requestForWallet(freshContext.form);
              const recovered = await command({
                command: 'present',
                request: fresh.jwt,
                consent: true,
              });
              if (expired) {
                assert.deepEqual(
                  recovered,
                  { state: 'rejected' },
                  'expired receipt must stay rejected',
                );
              } else {
                assert.equal(recovered.state, 'presented');
                assert.equal(
                  (await peer.accept(recovered.response, fresh.claims, keys.holder)).name,
                  '試験 太郎',
                );
              }
            }
          },
        );
      };
      if (!agePool && process.env.MIKAKI_OIDF_WALLET_SUITE === '1') {
        await withOfficialWalletSuite(
          format,
          issuer,
          signingCertificates[configuration === 'linked_document' ? 'sd_jwt' : 'mdoc']
            .trust_anchors[0],
          walletRun,
        );
      } else await walletRun();
    });
  }
  for (const configuration of ['linked_document', 'linked_document_mdoc']) {
    const parAuth = await clientHeaders();
    const parDpop = (nonce?: string) =>
      new SignJWT({
        htu: `${issuer}/par`,
        htm: 'POST',
        iat: Math.floor(Date.now() / 1000),
        jti: secret(),
        ...(nonce ? { nonce } : {}),
      })
        .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: dpopJwk })
        .sign(dpopKey.privateKey);
    let pushed: Awaited<ReturnType<typeof haipPush>>;
    let replayProof: string | undefined;
    if (configuration === 'linked_document') {
      const challenge = await haipPush({ ...parAuth, DPoP: await parDpop() }, configuration);
      assert.equal(challenge.status, 400);
      assert.equal(((await challenge.json()) as any).error, 'use_dpop_nonce');
      const nonce = challenge.headers.get('dpop-nonce')!;
      assert.equal(
        (
          await haipPush(
            { ...(await clientHeaders()), DPoP: await parDpop(nonce) },
            configuration,
            haip,
            {
              dpop_jkt: await calculateJwkThumbprint(externalHolder),
            },
          )
        ).status,
        400,
        'Conflicting PAR DPoP header and parameter must be rejected',
      );
      const proof = await parDpop(nonce);
      pushed = await haipPush({ ...parAuth, DPoP: proof }, configuration);
      replayProof = proof;
    } else {
      pushed = await haipPush(parAuth, configuration, haip, {
        dpop_jkt: await calculateJwkThumbprint(dpopJwk),
      });
    }
    const pushedBody = await pushed.text();
    assert.equal(pushed.status, 201, pushedBody);
    if (replayProof) {
      assert.equal(
        (await haipPush({ ...(await clientHeaders()), DPoP: replayProof }, configuration)).status,
        400,
        'PAR DPoP replay must fail',
      );
    }
    assert.equal((await haipPush(parAuth, configuration)).status, 400, 'PAR PoP replay');
    const uri = JSON.parse(pushedBody).request_uri;
    const page = await haip.fetch(
      `${issuer}/authorize?${new URLSearchParams({ client_id: walletClient.client_id, request_uri: uri })}`,
      { headers: ownerHeaders },
    );
    assert.equal(page.status, 200);
    const text = await page.text();
    assert.match(text, /120秒以内に最大16件/, 'owner sees issuance budget before approval');
    const approved = await haip.fetch(`${issuer}/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        ...ownerHeaders,
        Origin: root,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant: /name=grant value='([^']+)'/.exec(text)![1],
        csrf: /name=csrf value='([^']+)'/.exec(text)![1],
        document: parDocument.transaction_id,
        decision: 'approve',
      }).toString(),
    });
    assert.equal(approved.status, 303, await approved.clone().text());
    const haipCallback = new URL(approved.headers.get('location')!);
    assert.equal(haipCallback.searchParams.get('tenant'), 'fixed tenant');
    assert.equal(haipCallback.searchParams.get('channel'), 'wallet');
    assert.equal(haipCallback.searchParams.getAll('code').length, 1);
    const code = haipCallback.searchParams.get('code')!;
    const lifetime = await DB.prepare(
      'SELECT expires_at-unixepoch() AS remaining FROM identity_wallet_grant WHERE code_hash=?',
    )
      .bind(hash(code))
      .first('remaining');
    assert.ok(
      typeof lifetime === 'number' && lifetime >= 58 && lifetime <= 60,
      'HAIP codes expire within FAPI’s 60-second maximum',
    );
    const exchange = (
      headers: Record<string, string>,
      exchangeCode = code,
      codeVerifier = verifier,
    ) =>
      haip.fetch(`${issuer}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: exchangeCode,
          ...(configuration === 'linked_document' ? { client_id: walletClient.client_id } : {}),
          redirect_uri: haipRedirect,
          code_verifier: codeVerifier,
          ignored_extension: 'supported',
        }).toString(),
      });
    assert.equal((await exchange({})).status, 400);
    assert.equal((await exchange(await clientHeaders())).status, 400, 'DPoP required');
    const tokenAuth = await clientHeaders();
    const challenge = await exchange({ ...tokenAuth, DPoP: await dpopProof('token') });
    assert.equal(challenge.status, 400);
    assert.equal(((await challenge.json()) as any).error, 'use_dpop_nonce');
    const nonce = challenge.headers.get('dpop-nonce')!;
    const nonceDpop = () =>
      new SignJWT({
        htu: `${issuer}/token`,
        htm: 'POST',
        iat: Math.floor(Date.now() / 1000),
        jti: secret(),
        nonce,
      })
        .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: dpopJwk })
        .sign(dpopKey.privateKey);
    const wrongKeyProof = await new SignJWT({
      htu: `${issuer}/token`,
      htm: 'POST',
      iat: Math.floor(Date.now() / 1000),
      jti: secret(),
      nonce,
    })
      .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: externalHolder })
      .sign(externalKey.privateKey);
    const wrongKey = await exchange({ ...(await clientHeaders()), DPoP: wrongKeyProof });
    assert.equal(wrongKey.status, 400);
    assert.equal(
      ((await wrongKey.json()) as any).error,
      'invalid_grant',
      'Token key must match the key bound at PAR',
    );
    const forgedAuth = await clientHeaders();
    const signedParts = forgedAuth['OAuth-Client-Attestation'].split('.');
    signedParts[2] = Buffer.alloc(64).toString('base64url');
    assert.equal(
      (
        await exchange({
          ...forgedAuth,
          'OAuth-Client-Attestation': signedParts.join('.'),
          DPoP: await nonceDpop(),
        })
      ).status,
      400,
      'Unverified subject cannot authorize a token exchange',
    );
    assert.equal(
      (await exchange({ ...(await clientHeaders(otherInstance)), DPoP: await nonceDpop() })).status,
      400,
      'PAR instance must match token instance',
    );
    assert.equal(
      (await exchange({ ...parAuth, DPoP: await nonceDpop() })).status,
      400,
      'PAR PoP cannot be replayed at token',
    );
    const token = await exchange({ ...tokenAuth, DPoP: await nonceDpop() });
    assert.equal(token.status, 200, await token.clone().text());
    const haipToken = (await token.json()) as any;
    assert.equal(haipToken.token_type, 'DPoP');
    const holderNonce = (
      (await (await haip.fetch(`${issuer}/nonce`, { method: 'POST' })).json()) as any
    ).c_nonce;
    const holderProof = await new SignJWT({
      aud: issuer,
      iss: walletClient.client_id,
      iat: Math.floor(Date.now() / 1000),
      nonce: holderNonce,
    })
      .setProtectedHeader({
        typ: 'openid4vci-proof+jwt',
        key_attestation: await keyAttestation(holderNonce),
        alg: 'ES256',
        jwk: {
          ...externalHolder,
          kid: 'wallet-proof',
          alg: 'ES256',
          use: 'sig',
          key_ops: ['verify'],
        },
      })
      .sign(externalKey.privateKey);
    const externalRecipient = await generateKeyPair('ECDH-ES', { extractable: true });
    const externalRecipientJwk = {
      ...(await exportJWK(externalRecipient.publicKey)),
      kid: 'haip-external-response',
      alg: 'ECDH-ES',
      use: 'enc',
    };
    const decryptExternalReceipt = async (response: { text(): Promise<string> }) =>
      JSON.parse(
        Buffer.from(
          (await compactDecrypt(await response.text(), externalRecipient.privateKey)).plaintext,
        ).toString(),
      ) as any;
    const issue = async (
      nonce?: string,
      proof = holderProof,
      scheme = 'DPoP',
      access = haipToken.access_token,
      proofType: 'jwt' | 'attestation' = 'jwt',
      target = haip,
    ) => {
      const wire = await new CompactEncrypt(
        Buffer.from(
          JSON.stringify({
            credential_configuration_id: configuration,
            proofs: { [proofType]: [proof] },
            credential_response_encryption: { jwk: externalRecipientJwk, enc: 'A256GCM' },
            ignored_extension: true,
          }),
        ),
      )
        .setProtectedHeader({
          alg: 'ECDH-ES',
          enc: 'A256GCM',
          kid: issuerEncryptionJwk.kid,
          cty: 'json',
        })
        .encrypt(issuerEncryption.publicKey);
      return target.fetch(`${issuer}/credential`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/jwt',
          Authorization: `${scheme} ${access}`,
          DPoP: await new SignJWT({
            htu: `${issuer}/credential`,
            htm: 'POST',
            iat: Math.floor(Date.now() / 1000),
            jti: secret(),
            ath: hash(access),
            ...(nonce ? { nonce } : {}),
          })
            .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: dpopJwk })
            .sign(dpopKey.privateKey),
        },
        body: wire,
      });
    };
    const resourceChallenge = await issue();
    assert.equal(resourceChallenge.status, 401);
    const receipt = await issue(resourceChallenge.headers.get('dpop-nonce')!);
    assert.equal(receipt.status, 200, await receipt.clone().text());
    const credential = (await decryptExternalReceipt(receipt)).credentials[0].credential;
    if (configuration === 'linked_document') {
      const { payload } = await jwtVerify(credential.split('~')[0], op.publicKey, { issuer });
      assert.deepEqual((payload.cnf as any).jwk, externalHolder);
    } else {
      verifyMdocIssuer(credential, externalHolder, await exportJWK(op.publicKey));
    }

    const rsNonce = resourceChallenge.headers.get('dpop-nonce')!;
    assert.equal((await issue(rsNonce)).status, 400, 'holder proof nonce remains one use');
    const freshHolderProof = async () => {
      const cNonce = (
        (await (await haip.fetch(`${issuer}/nonce`, { method: 'POST' })).json()) as any
      ).c_nonce;
      return new SignJWT({
        aud: issuer,
        iss: walletClient.client_id,
        iat: Math.floor(Date.now() / 1000),
        nonce: cNonce,
      })
        .setProtectedHeader({
          typ: 'openid4vci-proof+jwt',
          alg: 'ES256',
          jwk: externalHolder,
          key_attestation: await keyAttestation(cNonce),
        })
        .sign(externalKey.privateKey);
    };
    const grantBudget = async () =>
      DB.prepare(
        'SELECT issuance_limit,issuance_count,state,access_hash,token_expires_at FROM identity_wallet_grant WHERE access_hash=?',
      )
        .bind(hash(haipToken.access_token))
        .first() as Promise<any>;
    const changedTrust = await issue(
      rsNonce,
      await freshHolderProof(),
      'DPoP',
      haipToken.access_token,
      'jwt',
      harness.getWorker('identity-haip-key-trust-changed'),
    );
    assert.equal(
      changedTrust.status,
      401,
      'attester-policy change invalidates already approved grants',
    );
    const initialBudget = await grantBudget();
    assert.equal(initialBudget.issuance_limit, 16);
    assert.equal(initialBudget.issuance_count, 1, 'rejected proof must not consume budget');
    assert.equal(
      (await issue(rsNonce, await freshHolderProof(), 'Bearer')).status,
      401,
      'HAIP cannot downgrade',
    );
    const sharedProof = await freshHolderProof();
    const nonceRace = await Promise.all(
      [issue(rsNonce, sharedProof), issue(rsNonce, sharedProof)].map(bufferConcurrentResponse),
    );
    assert.equal(
      nonceRace.filter((r) => r.status === 200).length,
      1,
      'same holder nonce has only one winner even with spare capacity',
    );
    assert.equal((await grantBudget()).issuance_count, 2);
    const attestedNonce = (
      (await (await haip.fetch(`${issuer}/nonce`, { method: 'POST' })).json()) as any
    ).c_nonce;
    const direct = (proof: string) =>
      issue(rsNonce, proof, 'DPoP', haipToken.access_token, 'attestation');
    const badAttestations = [
      await keyAttestation(attestedNonce, [externalHolder], {}, externalKey.privateKey),
      await keyAttestation('wrong-nonce'),
      await keyAttestation(attestedNonce, [externalHolder], {
        exp: Math.floor(Date.now() / 1000) - 1,
      }),
      await keyAttestation(attestedNonce, [externalHolder, dpopJwk]),
    ];
    for (const bad of badAttestations) {
      const rejected = await direct(bad);
      assert.equal(rejected.status, 400);
      assert.equal(
        ((await rejected.json()) as any).error,
        bad === badAttestations[1] ? 'invalid_nonce' : 'invalid_proof',
      );
    }
    const missingAttestation = await new SignJWT({
      aud: issuer,
      iss: walletClient.client_id,
      iat: Math.floor(Date.now() / 1000),
      nonce: attestedNonce,
    })
      .setProtectedHeader({ typ: 'openid4vci-proof+jwt', alg: 'ES256', jwk: externalHolder })
      .sign(externalKey.privateKey);
    assert.equal(
      (await issue(rsNonce, missingAttestation)).status,
      400,
      'HAIP does not silently downgrade to unattested proof',
    );
    assert.equal(
      (await grantBudget()).issuance_count,
      2,
      'invalid attestations do not consume slots',
    );
    const directReceipt = await direct(await keyAttestation(attestedNonce));
    assert.equal(directReceipt.status, 200, await directReceipt.clone().text());
    const directCredential = (await decryptExternalReceipt(directReceipt)).credentials[0]
      .credential;
    if (configuration === 'linked_document') {
      const { payload } = await jwtVerify(directCredential.split('~')[0], op.publicKey, {
        issuer,
      });
      assert.deepEqual((payload.cnf as any).jwk, externalHolder);
    } else {
      verifyMdocIssuer(directCredential, externalHolder, await exportJWK(op.publicKey));
    }
    assert.equal(
      (await direct(await keyAttestation(attestedNonce))).status,
      400,
      'standalone attestation nonce is one use',
    );
    const encryptionMetadata = (await (
      await haip.fetch(`${root}/.well-known/openid-credential-issuer/identity/issuer`)
    ).json()) as any;
    const requestJwk = encryptionMetadata.credential_request_encryption.jwks.keys[0];
    assert.equal(requestJwk.d, undefined, 'discovery never exposes the private recipient key');
    const requestKey = await importJWK(requestJwk, 'ECDH-ES');
    const responseKey = await generateKeyPair('ECDH-ES', { extractable: true });
    const responseJwk = {
      ...(await exportJWK(responseKey.publicKey)),
      kid: 'fixture-wallet-recipient',
      alg: 'ECDH-ES',
      use: 'enc',
    };
    const encryptedIssue = async (
      proof: string,
      enc: string,
      recipient = responseJwk,
      headerPatch = {},
      corrupt = false,
      plain = false,
      zip?: string,
    ) => {
      const body = JSON.stringify({
        credential_configuration_id: configuration,
        proofs: { jwt: [proof] },
        credential_response_encryption: { jwk: recipient, enc, ...(zip ? { zip } : {}) },
      });
      let wire = await new CompactEncrypt(Buffer.from(body))
        .setProtectedHeader({
          alg: 'ECDH-ES',
          enc: 'A256GCM',
          kid: requestJwk.kid,
          cty: 'json',
          ...headerPatch,
        })
        .encrypt(requestKey);
      if (corrupt) {
        const parts = wire.split('.');
        const tag = Buffer.from(parts[4], 'base64url');
        tag[0] ^= 1;
        parts[4] = tag.toString('base64url');
        wire = parts.join('.');
      }
      return haip.fetch(`${issuer}/credential`, {
        method: 'POST',
        headers: {
          'Content-Type': plain ? 'application/json' : 'application/jwt',
          Authorization: `DPoP ${haipToken.access_token}`,
          DPoP: await new SignJWT({
            htu: `${issuer}/credential`,
            htm: 'POST',
            iat: Math.floor(Date.now() / 1000),
            jti: secret(),
            ath: hash(haipToken.access_token),
            nonce: rsNonce,
          })
            .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: dpopJwk })
            .sign(dpopKey.privateKey),
        },
        body: plain ? body : wire,
      });
    };
    const retryProof = await freshHolderProof();
    for (const reject of [
      () => encryptedIssue(retryProof, 'unsupported'),
      () => encryptedIssue(retryProof, 'A256GCM', { ...responseJwk, alg: 'unsupported' }),
      () => encryptedIssue(retryProof, 'A256GCM', responseJwk, { kid: 'wrong-key' }),
      () => encryptedIssue(retryProof, 'A256GCM', responseJwk, {}, true),
      () => encryptedIssue(retryProof, 'A256GCM', responseJwk, {}, false, true),
      () => encryptedIssue(retryProof, 'A256GCM', responseJwk, {}, false, false, 'unsupported'),
    ]) {
      const rejected = await reject();
      assert.equal(rejected.status, 400);
      assert.match(rejected.headers.get('content-type')!, /application\/json/);
      assert.equal(((await rejected.json()) as any).error, 'invalid_encryption_parameters');
    }
    assert.equal(
      (await grantBudget()).issuance_count,
      3,
      'bad encryption never consumes nonce or slots',
    );
    for (let i = 0; i < 12; i++) {
      if (i === 3) {
        const proof = await freshHolderProof();
        const issued = await receiveWithRustEncryption(
          encryptionMetadata,
          {
            credential_configuration_id: configuration,
            proofs: { jwt: [proof] },
          },
          async (wire) => {
            const response = await haip.fetch(`${issuer}/credential`, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/jwt',
                Authorization: `DPoP ${haipToken.access_token}`,
                DPoP: await new SignJWT({
                  htu: `${issuer}/credential`,
                  htm: 'POST',
                  iat: Math.floor(Date.now() / 1000),
                  jti: secret(),
                  ath: hash(haipToken.access_token),
                  nonce: rsNonce,
                })
                  .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: dpopJwk })
                  .sign(dpopKey.privateKey),
              },
              body: wire,
            });
            assert.equal(response.status, 200, await response.clone().text());
            assert.match(response.headers.get('content-type')!, /application\/jwt/);
            return response.text();
          },
        );
        assert.equal(issued.credentials.length, 1);
        const credential = issued.credentials[0].credential;
        if (configuration === 'linked_document') {
          const { payload } = await jwtVerify(credential.split('~')[0], op.publicKey, { issuer });
          assert.deepEqual((payload.cnf as any).jwk, externalHolder);
        } else verifyMdocIssuer(credential, externalHolder, await exportJWK(op.publicKey));
        continue;
      }
      if (i < 3) {
        const enc = i === 0 ? 'A128GCM' : 'A256GCM';
        const result = await encryptedIssue(
          i === 0 ? retryProof : await freshHolderProof(),
          enc,
          responseJwk,
          {},
          false,
          false,
          i === 2 ? 'DEF' : undefined,
        );
        assert.equal(result.status, 200, await result.clone().text());
        assert.match(result.headers.get('content-type')!, /application\/jwt/);
        assert.equal(result.headers.get('cache-control'), 'no-store');
        const wire = await result.text();
        if (i === 2) {
          // Independent Node/OpenSSL ECDH + GCM and zlib, including protected zip as AAD.
          const parts = wire.split('.');
          const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
          assert.equal(header.zip, 'DEF');
          assert.equal(header.alg, 'ECDH-ES');
          assert.equal(header.enc, enc);
          assert.equal(header.kid, responseJwk.kid);
          assert.equal(parts[1], '');
          const shared = diffieHellman({
            privateKey: createPrivateKey({
              key: await exportJWK(responseKey.privateKey),
              format: 'jwk',
            }),
            publicKey: createPublicKey({ key: header.epk, format: 'jwk' }),
          });
          const length = (n: number) => {
            const b = Buffer.alloc(4);
            b.writeUInt32BE(n);
            return b;
          };
          const cek = createHash('sha256')
            .update(
              Buffer.concat([
                length(1),
                shared,
                length(enc.length),
                Buffer.from(enc),
                length(0),
                length(0),
                length(256),
              ]),
            )
            .digest();
          const decrypt = (value: string) => {
            const p = value.split('.');
            const aes = createDecipheriv('aes-256-gcm', cek, Buffer.from(p[2], 'base64url'));
            aes.setAAD(Buffer.from(p[0]));
            aes.setAuthTag(Buffer.from(p[4], 'base64url'));
            return Buffer.concat([aes.update(Buffer.from(p[3], 'base64url')), aes.final()]);
          };
          const credential = JSON.parse(
            inflateRawSync(decrypt(wire), { maxOutputLength: 65536 }).toString(),
          ).credentials[0].credential;
          if (configuration === 'linked_document') {
            const { payload } = await jwtVerify(credential.split('~')[0], op.publicKey, {
              issuer,
            });
            assert.deepEqual((payload.cnf as any).jwk, externalHolder);
          } else verifyMdocIssuer(credential, externalHolder, await exportJWK(op.publicKey));
          const changed = [...parts];
          const tag = Buffer.from(changed[4], 'base64url');
          tag[0] ^= 1;
          changed[4] = tag.toString('base64url');
          assert.throws(() => decrypt(changed.join('.')));
          continue;
        }
        const decrypted = await compactDecrypt(wire, responseKey.privateKey, {
          keyManagementAlgorithms: ['ECDH-ES'],
          contentEncryptionAlgorithms: [enc],
        });
        assert.equal(decrypted.protectedHeader.kid, responseJwk.kid);
        const encryptedCredential = JSON.parse(Buffer.from(decrypted.plaintext).toString())
          .credentials[0].credential;
        if (configuration === 'linked_document') {
          const { payload } = await jwtVerify(encryptedCredential.split('~')[0], op.publicKey, {
            issuer,
          });
          assert.deepEqual((payload.cnf as any).jwk, externalHolder);
        } else {
          verifyMdocIssuer(encryptedCredential, externalHolder, await exportJWK(op.publicKey));
        }
        const changedTag = wire.split('.');
        const tag = Buffer.from(changedTag[4], 'base64url');
        tag[0] ^= 1;
        changedTag[4] = tag.toString('base64url');
        await assert.rejects(compactDecrypt(changedTag.join('.'), responseKey.privateKey));
        await assert.rejects(compactDecrypt(wire, issuerEncryption.privateKey));
        continue;
      }

      const repeated = await issue(rsNonce, await freshHolderProof(), i % 2 ? 'dPoP' : 'dpop');
      assert.equal(repeated.status, 200, await repeated.clone().text());
    }
    const beforeFinal = await grantBudget();
    assert.equal(beforeFinal.issuance_count, 15);
    assert.equal(
      beforeFinal.token_expires_at,
      initialBudget.token_expires_at,
      'issuance must not extend token lifetime',
    );
    const finalProofs = await Promise.all([freshHolderProof(), freshHolderProof()]);
    const raced = await Promise.all(finalProofs.map((proof) => issue(rsNonce, proof)));
    assert.equal(
      raced.filter((r) => r.status === 200).length,
      1,
      'different valid holder nonces cannot overspend the last slot',
    );
    assert.equal(await grantBudget(), null, 'exhausted access token is erased');
    const exhausted = (await DB.prepare(
      'SELECT issuance_count,state FROM identity_wallet_grant WHERE grant_id=?',
    )
      .bind(/name=grant value='([^']+)'/.exec(text)![1])
      .first()) as any;
    assert.equal(exhausted.issuance_count, 16);
    assert.equal(
      (await issue(rsNonce, await freshHolderProof())).status,
      401,
      'cannot exceed approved budget',
    );

    assert.equal(
      (await exchange({ ...(await clientHeaders()), DPoP: await nonceDpop() })).status,
      400,
      'code is one use',
    );
    // A second approval exercises replay while its multi-issuance token is live.
    const replayPar = await haipPush(await clientHeaders(), configuration, haip, {
      dpop_jkt: await calculateJwkThumbprint(dpopJwk),
    });
    assert.equal(replayPar.status, 201);
    const replayUri = ((await replayPar.json()) as any).request_uri;
    const replayPage = await haip.fetch(
      `${issuer}/authorize?${new URLSearchParams({ client_id: walletClient.client_id, request_uri: replayUri })}`,
      { headers: ownerHeaders },
    );
    const replayHtml = await replayPage.text();
    const replayApproval = await haip.fetch(`${issuer}/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        ...ownerHeaders,
        Origin: root,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant: /name=grant value='([^']+)'/.exec(replayHtml)![1],
        csrf: /name=csrf value='([^']+)'/.exec(replayHtml)![1],
        document: parDocument.transaction_id,
        decision: 'approve',
      }).toString(),
    });
    assert.equal(replayApproval.status, 303);
    const replayCode = new URL(replayApproval.headers.get('location')!).searchParams.get('code')!;
    const replayTokenResponse = await exchange(
      { ...(await clientHeaders()), DPoP: await nonceDpop() },
      replayCode,
    );
    assert.equal(replayTokenResponse.status, 200);
    const replayAccess = ((await replayTokenResponse.json()) as any).access_token;
    assert.equal(
      (
        await exchange(
          { ...(await clientHeaders()), DPoP: await nonceDpop() },
          replayCode,
          secret(),
        )
      ).status,
      400,
    );
    const substituteSender = await new SignJWT({
      htu: `${issuer}/token`,
      htm: 'POST',
      iat: Math.floor(Date.now() / 1000),
      jti: secret(),
      nonce,
    })
      .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: externalHolder })
      .sign(externalKey.privateKey);
    assert.equal(
      (await exchange({ ...(await clientHeaders()), DPoP: substituteSender }, replayCode)).status,
      400,
    );
    const stillLive = await issue(rsNonce, await freshHolderProof(), 'DPoP', replayAccess);
    assert.equal(stillLive.status, 200, 'wrong verifier or sender cannot revoke another grant');
    assert.equal(
      (await exchange({ ...(await clientHeaders()), DPoP: await nonceDpop() }, replayCode)).status,
      400,
    );
    assert.equal(
      (await issue(rsNonce, await freshHolderProof(), 'DPoP', replayAccess)).status,
      401,
      'authenticated code replay revokes remaining issuance authority',
    );
  }
}
