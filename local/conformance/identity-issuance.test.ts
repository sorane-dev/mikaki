import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import {
  CompactEncrypt,
  compactDecrypt,
  importJWK,
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  jwtVerify,
  SignJWT,
} from 'jose';
import { verifyMdocIssuer, field } from './support/mdoc-test.ts';
import { receiveWithMultipaz } from './support/multipaz-wallet.ts';
import { agePresentationVectors, verifyAgePresentations } from './support/age-presentation.ts';
import {
  assertConcurrentIssuanceLosers,
  bufferConcurrentResponse,
  hash,
  issuer,
  root,
  secret,
} from './identity-issuance/common.ts';
import './identity-issuance/operator-card.ts';
import './identity-issuance/discovery.ts';
import { createIdentityIssuanceHarness } from './identity-issuance/harness.ts';
import { runHaipAttestedChecks } from './identity-issuance/haip-attested.ts';
import { runRustWalletHaipChecks } from './identity-issuance/rust-wallet-haip.ts';

test(`workerd verifies both cards, issues holder-bound credentials through OID4VCI and independently verifies encrypted SD-JWT/mdoc OID4VP${process.env.MIKAKI_MULTIPAZ_CHECKOUT ? ' + pinned Multipaz SDK (DPoP nonce required)' : ''}`, async () => {
  const fixture = await createIdentityIssuanceHarness();
  const {
    f,
    op,
    wallet,
    holder,
    trustDeadline,
    walletClient,
    otherWalletClient,
    crlServer,
    harness,
  } = fixture;
  try {
    await harness.listen();
    const worker = harness.getWorker('mikaki-op-worker');
    await worker.applyD1Migrations('DB');
    const disabled = harness.getWorker('identity-disabled');
    const sdOnly = harness.getWorker('identity-sd-only');
    const sdMetadata = await sdOnly.fetch(
      `${root}/.well-known/openid-credential-issuer/identity/issuer`,
    );
    assert.equal(sdMetadata.status, 200);
    const supported = ((await sdMetadata.json()) as any).credential_configurations_supported;
    assert.ok(supported.linked_document);
    assert.equal(supported.linked_document_mdoc, undefined);
    const unsupported = await sdOnly.fetch(`${issuer}/credential`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${secret()}` },
      body: JSON.stringify({
        credential_configuration_id: 'linked_document_mdoc',
        proofs: { jwt: ['fixture-proof'] },
      }),
    });
    assert.equal(unsupported.status, 400);
    assert.equal(((await unsupported.json()) as any).error, 'unknown_credential_configuration');

    assert.equal(
      (await disabled.fetch(`${root}/.well-known/openid-credential-issuer/identity/issuer`)).status,
      404,
    );
    assert.equal((await disabled.fetch(`${root}/identity/intake`, { method: 'POST' })).status, 404);
    const { DB } = await worker.getEnv();
    const now = Math.floor(Date.now() / 1000);
    await DB.batch([
      DB.prepare("INSERT INTO account_security VALUES('owner',1,1)"),
      DB.prepare("INSERT INTO credential VALUES('passkey','owner',1)"),
      DB.prepare("INSERT INTO sso_session VALUES('sso','owner','passkey',1,?,0)").bind(now + 3600),
      DB.prepare("INSERT INTO sso_context VALUES('sso',?,?)").bind(hash('owner-cookie'), now),
      DB.prepare("INSERT INTO account_security VALUES('other',1,1)"),
      DB.prepare("INSERT INTO credential VALUES('other-passkey','other',1)"),
      DB.prepare("INSERT INTO sso_session VALUES('other-sso','other','other-passkey',1,?,0)").bind(
        now + 3600,
      ),
      DB.prepare("INSERT INTO sso_context VALUES('other-sso',?,?)").bind(hash('other-cookie'), now),
    ]);
    const post = (
      path: string,
      value: unknown,
      headers: Record<string, string> = {},
      target = worker,
    ) =>
      target.fetch(`${root}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body: JSON.stringify(value),
      });
    const start = async (
      evidence: ReturnType<typeof f.makeLicense> | ReturnType<typeof f.makeMnc>,
      target = worker,
    ) => {
      const response = await post('/identity/intake', { evidence, holder_jwk: holder }, {}, target);
      assert.equal(response.status, 200, await response.clone().text());
      return (await response.json()) as {
        transaction_id: string;
        poll_secret: string;
        approval_url: string;
      };
    };
    const approve = async (
      tx: Awaited<ReturnType<typeof start>>,
      decision = 'approve',
      target = worker,
    ) => {
      assert.equal((await target.fetch(tx.approval_url)).status, 401);
      const page = await target.fetch(tx.approval_url, {
        headers: { Cookie: '__Host-op-sso=owner-cookie' },
      });
      assert.equal(page.status, 200, await page.clone().text());
      assert.equal(page.headers.get('cache-control'), 'no-store');
      const html = await page.text();
      const csrf = /name=csrf value='([^']+)'/.exec(html)![1];
      const request = (cookie: string, origin = root) =>
        target.fetch(`${root}/identity/approve`, {
          method: 'POST',
          headers: {
            Cookie: `__Host-op-sso=${cookie}`,
            Origin: origin,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: new URLSearchParams({ tx: tx.transaction_id, csrf, decision }).toString(),
        });
      assert.equal((await request('owner-cookie', 'https://evil.example')).status, 403);
      assert.equal((await request('other-cookie')).status, 409);
      const response = await request('owner-cookie');
      assert.equal(response.status, 200, await response.clone().text());
      assert.equal((await request('owner-cookie')).status, 409);
    };
    const poll = (tx: Awaited<ReturnType<typeof start>>) => post('/identity/poll', tx);
    const ageOnly = harness.getWorker('identity-age-only');
    const ageMetadata = await ageOnly.fetch(
      `${root}/.well-known/openid-credential-issuer/identity/issuer`,
    );
    assert.equal(ageMetadata.status, 200);
    const ageConfigurations = ((await ageMetadata.json()) as any)
      .credential_configurations_supported;
    assert.deepEqual(
      ageConfigurations.linked_document.credential_metadata.claims.map((c: any) => c.path),
      [['age_over_18']],
    );
    assert.deepEqual(
      ageConfigurations.linked_document_mdoc.credential_metadata.claims.map((c: any) => c.path),
      [['app.tossa.mikaki.linked_document.1', 'age_over_18']],
    );
    const ageType = (await (await ageOnly.fetch(`${issuer}/types/linked-document`)).json()) as any;
    for (const claim of ageType.claims) {
      assert.deepEqual(Object.keys(claim.display[0]).sort(), ['label', 'locale']);
      assert.equal(claim.display[0].locale, 'ja');
      assert.ok(typeof claim.display[0].label === 'string' && claim.display[0].label.length > 0);
    }
    assert.ok(ageType.claims.some((c: any) => c.path[0] === 'age_over_20'));
    assert.equal(
      (
        await harness
          .getWorker('identity-invalid-claims')
          .fetch(`${root}/.well-known/openid-credential-issuer/identity/issuer`)
      ).status,
      503,
    );
    for (const evidence of [f.makeMnc(), f.makeLicense()]) {
      const receipts: Record<string, string> = {};
      for (const configuration of ['linked_document', 'linked_document_mdoc']) {
        const tx = await start(evidence, ageOnly);
        await approve(tx, 'approve', ageOnly);
        const offered = await post(
          '/identity/poll',
          { transaction_id: tx.transaction_id, poll_secret: tx.poll_secret },
          {},
          ageOnly,
        );
        assert.equal(offered.status, 200);
        const offer = ((await offered.json()) as any).credential_offer;
        const token = await ageOnly.fetch(`${issuer}/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code':
              offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code'][
                'pre-authorized_code'
              ],
          }).toString(),
        });
        assert.equal(token.status, 200);
        const access = ((await token.json()) as any).access_token;
        const nonce = (
          (await (await ageOnly.fetch(`${issuer}/nonce`, { method: 'POST' })).json()) as any
        ).c_nonce;
        const proof = await new SignJWT({ aud: issuer, iat: Math.floor(Date.now() / 1000), nonce })
          .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: holder })
          .sign(wallet.privateKey);
        const issued = await post(
          '/identity/issuer/credential',
          { credential_configuration_id: configuration, proofs: { jwt: [proof] } },
          { Authorization: `Bearer ${access}` },
          ageOnly,
        );
        assert.equal(issued.status, 200, await issued.clone().text());
        receipts[configuration] = ((await issued.json()) as any).credentials[0].credential;
      }
      const vectors = agePresentationVectors({
        sd: receipts.linked_document,
        mdoc: receipts.linked_document_mdoc,
        holder_private_jwk: { ...(await exportJWK(wallet.privateKey)), kid: 'fixture-holder' },
        issuer_kid: 'document-issuer',
      });
      await verifyAgePresentations(vectors, ['age_over_18']);
    }
    const batchWorker = harness.getWorker('identity-age-batch');
    const batchMetadata = (await (
      await batchWorker.fetch(`${root}/.well-known/openid-credential-issuer/identity/issuer`)
    ).json()) as any;
    assert.deepEqual(batchMetadata.mikaki_age_batch_intake, { batch_size: 8 });
    assert.equal(
      batchMetadata.batch_credential_issuance,
      undefined,
      'intake extension does not advertise HAIP batch support',
    );
    const batchKeys = await Promise.all(
      Array.from({ length: 8 }, () => generateKeyPair('ES256', { extractable: true })),
    );
    const batchHolders = await Promise.all(batchKeys.map((k) => exportJWK(k.publicKey)));
    for (const target of [worker, ageOnly, harness.getWorker('identity-haip')]) {
      assert.equal(
        (
          await post(
            '/identity/intake',
            {
              evidence: f.makeMnc(),
              holder_jwks: batchHolders.slice(0, 2),
              credential_configuration_id: 'linked_document',
            },
            {},
            target,
          )
        ).status,
        400,
      );
    }
    for (const keys of [
      [],
      batchHolders.slice(0, 1),
      [...batchHolders, batchHolders[0]],
      [batchHolders[0], batchHolders[0]],
    ]) {
      assert.equal(
        (
          await post(
            '/identity/intake',
            {
              evidence: f.makeMnc(),
              holder_jwks: keys,
              credential_configuration_id: 'linked_document',
            },
            {},
            batchWorker,
          )
        ).status,
        400,
      );
    }
    for (const decision of ['deny', 'link']) {
      const response = await post(
        '/identity/intake',
        {
          evidence: f.makeMnc(),
          holder_jwks: batchHolders.slice(0, 2),
          credential_configuration_id: 'linked_document',
        },
        {},
        batchWorker,
      );
      assert.equal(response.status, 200);
      const tx = (await response.json()) as any;
      await approve(tx, decision, batchWorker);
      const polled = await post(
        '/identity/poll',
        { transaction_id: tx.transaction_id, poll_secret: tx.poll_secret },
        {},
        batchWorker,
      );
      assert.equal(
        polled.status,
        decision === 'deny' ? 403 : 404,
        'denial/link-only approval grants no batch issuance',
      );
    }
    for (const configuration of ['linked_document', 'linked_document_mdoc']) {
      for (const size of [2, 8]) {
        const intake = await post(
          '/identity/intake',
          {
            evidence: size === 2 ? f.makeMnc() : f.makeLicense(),
            holder_jwks: batchHolders.slice(0, size),
            credential_configuration_id: configuration,
          },
          {},
          batchWorker,
        );
        assert.equal(intake.status, 200, await intake.clone().text());
        const started = (await intake.json()) as any;
        assert.equal(started.credential_count, size);
        assert.deepEqual(
          started.holder_thumbprints,
          await Promise.all(batchHolders.slice(0, size).map((key) => calculateJwkThumbprint(key))),
        );
        const page = await batchWorker.fetch(started.approval_url, {
          headers: { Cookie: '__Host-op-sso=owner-cookie' },
        });
        assert.equal(page.status, 200);
        const html = await page.text();
        assert.ok(
          html.includes(`証明書を${size}件`) &&
            html.includes(configuration === 'linked_document' ? 'SD-JWT' : 'mdoc') &&
            html.includes('18歳以上である'),
        );
        for (const thumbprint of started.holder_thumbprints) assert.ok(html.includes(thumbprint));
        // Withdrawal or a profile change invalidates the exact batch grant, even before approval.
        assert.equal(
          (
            await harness
              .getWorker('identity-age-batch-changed')
              .fetch(started.approval_url, { headers: { Cookie: '__Host-op-sso=owner-cookie' } })
          ).status,
          403,
        );
        // The failed request replaced the CSRF token; read a fresh review before submitting.
        await approve(started, 'approve', batchWorker);
        const offered = await post(
          '/identity/poll',
          { transaction_id: started.transaction_id, poll_secret: started.poll_secret },
          {},
          batchWorker,
        );
        const offer = ((await offered.json()) as any).credential_offer;
        const token = await batchWorker.fetch(`${issuer}/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code':
              offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code'][
                'pre-authorized_code'
              ],
          }).toString(),
        });
        assert.equal(token.status, 200);
        const access = ((await token.json()) as any).access_token;
        const nonce = (
          (await (await batchWorker.fetch(`${issuer}/nonce`, { method: 'POST' })).json()) as any
        ).c_nonce;
        const proofs = await Promise.all(
          batchKeys.slice(0, size).map((k, i) =>
            new SignJWT({ aud: issuer, iat: Math.floor(Date.now() / 1000), nonce })
              .setProtectedHeader({
                typ: 'openid4vci-proof+jwt',
                alg: 'ES256',
                jwk: batchHolders[i],
              })
              .sign(k.privateKey),
          ),
        );
        const wrongNonce = await new SignJWT({
          aud: issuer,
          iat: Math.floor(Date.now() / 1000),
          nonce: secret(),
        })
          .setProtectedHeader({
            typ: 'openid4vci-proof+jwt',
            alg: 'ES256',
            jwk: batchHolders[size - 1],
          })
          .sign(batchKeys[size - 1].privateKey);
        const request = { credential_configuration_id: configuration, proofs: { jwt: proofs } };
        const issue = (body = request, target = batchWorker) =>
          post('/identity/issuer/credential', body, { Authorization: `Bearer ${access}` }, target);
        for (const bad of [
          { ...request, proofs: { jwt: [...proofs.slice(0, -1), wrongNonce] } },
          { ...request, proofs: { jwt: [...proofs.slice(0, -1), 'invalid'] } },
          { ...request, proofs: { jwt: [...proofs, proofs[0]] } },
          { ...request, proofs: { jwt: proofs.slice(0, -1) } },
          { ...request, proofs: { jwt: [proofs[1], proofs[0], ...proofs.slice(2)] } },
          {
            ...request,
            credential_configuration_id:
              configuration === 'linked_document' ? 'linked_document_mdoc' : 'linked_document',
          },
        ]) {
          assert.equal((await issue(bad)).status, 400);
        }
        assert.equal(
          (await issue(request, ageOnly)).status,
          400,
          'flag withdrawal blocks issuance',
        );
        assert.equal(
          (await issue(request, harness.getWorker('identity-age-batch-changed'))).status,
          400,
          'changed attributes block issuance',
        );
        assert.equal(
          (
            (await DB.prepare('SELECT used FROM identity_nonce WHERE nonce_hash=?')
              .bind(hash(nonce))
              .first()) as any
          ).used,
          0,
          'validation failure consumes no grant or nonce',
        );
        let received: any;
        if (size === 8) {
          const recipient = await generateKeyPair('ECDH-ES', { extractable: true });
          const jwk = {
            ...(await exportJWK(recipient.publicKey)),
            kid: 'batch-response',
            alg: 'ECDH-ES',
            use: 'enc',
          };
          const requestJwk = batchMetadata.credential_request_encryption.jwks.keys[0];
          const wire = await new CompactEncrypt(
            Buffer.from(
              JSON.stringify({
                ...request,
                credential_response_encryption: { jwk, enc: 'A256GCM' },
              }),
            ),
          )
            .setProtectedHeader({
              alg: 'ECDH-ES',
              enc: 'A256GCM',
              kid: requestJwk.kid,
              cty: 'json',
            })
            .encrypt(await importJWK(requestJwk, 'ECDH-ES'));
          const result = await batchWorker.fetch(`${issuer}/credential`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/jwt', Authorization: `Bearer ${access}` },
            body: wire,
          });
          assert.equal(result.status, 200, await result.clone().text());
          received = JSON.parse(
            Buffer.from(
              (await compactDecrypt(await result.text(), recipient.privateKey)).plaintext,
            ).toString(),
          );
        } else {
          const results = await Promise.all([issue(), issue()].map(bufferConcurrentResponse));
          assert.equal(
            results.filter((r) => r.status === 200).length,
            1,
            'one atomic batch wins concurrent issuance',
          );
          await assertConcurrentIssuanceLosers(results, 'batch issuance');
          received = await results.find((r) => r.status === 200)!.json();
        }
        assert.equal(received.credentials.length, size);
        const salts = new Set<string>();
        for (let i = 0; i < size; i++) {
          const credential = received.credentials[i].credential;
          if (configuration === 'linked_document') {
            const { payload } = await jwtVerify(credential.split('~')[0], op.publicKey, { issuer });
            assert.deepEqual((payload.cnf as any).jwk, batchHolders[i]);
            assert.ok((payload.exp as number) <= Math.floor(Date.now() / 1000) + 300);
            assert.equal(
              credential.split('~').slice(1).filter(Boolean).length,
              1,
              'the batch contains only its approved age claim',
            );
            const disclosure = JSON.parse(
              Buffer.from(credential.split('~')[1], 'base64url').toString(),
            );
            assert.equal(disclosure[1], 'age_over_18');
            assert.equal(disclosure[2], true);
            salts.add(disclosure[0]);
          } else {
            const verified = verifyMdocIssuer(
              credential,
              batchHolders[i],
              await exportJWK(op.publicKey),
            );
            assert.deepEqual(verified.values, { age_over_18: true });
          }
        }
        if (configuration === 'linked_document')
          assert.equal(salts.size, size, 'each credential has independent disclosure entropy');
        assert.equal(new Set(received.credentials.map((c: any) => c.credential)).size, size);
        assert.equal(
          (
            (await DB.prepare('SELECT state,access_hash FROM identity_transaction WHERE tx_id=?')
              .bind(started.transaction_id)
              .first()) as any
          ).state,
          'issued',
        );
        assert.equal(
          (
            (await DB.prepare('SELECT used FROM identity_nonce WHERE nonce_hash=?')
              .bind(hash(nonce))
              .first()) as any
          ).used,
          1,
        );
        assert.equal(
          (await issue()).status,
          401,
          'no refill or second batch after successful/unknown delivery',
        );
      }
    }
    // A separate wallet owns its own private key: the original reading app key is never exported.
    const external = harness.getWorker('identity-wallet');
    const changedWallet = harness.getWorker('identity-wallet-changed');
    const externalKey = await generateKeyPair('ES256', { extractable: true });
    const externalHolder = await exportJWK(externalKey.publicKey);
    assert.notDeepEqual(externalHolder, holder);
    const authMetadata = await external.fetch(
      `${root}/.well-known/oauth-authorization-server/identity/issuer`,
    );
    const authSettings = (await authMetadata.json()) as any;
    assert.equal(authSettings.authorization_endpoint, `${issuer}/authorize`);
    assert.deepEqual(authSettings.code_challenge_methods_supported, ['S256']);
    assert.equal(authSettings.pushed_authorization_request_endpoint, `${issuer}/par`);
    assert.deepEqual(authSettings.dpop_signing_alg_values_supported, ['ES256']);
    assert.ok(authSettings.grant_types_supported.includes('authorization_code'));
    const ordinaryMetadata = (await (
      await worker.fetch(`${root}/.well-known/oauth-authorization-server/identity/issuer`)
    ).json()) as any;
    assert.equal(ordinaryMetadata.authorization_endpoint, undefined);
    assert.equal((await worker.fetch(`${issuer}/authorize`)).status, 404);
    const ownerHeaders = { Cookie: '__Host-op-sso=owner-cookie' };
    const beginWallet = async (configuration: string, overrides = {}, target = external) => {
      const verifier = secret();
      const state = 'wallet state / + & 日本語';
      const parameters = {
        response_type: 'code',
        client_id: walletClient.client_id,
        redirect_uri: walletClient.redirect_uri,
        scope: configuration,
        state,
        code_challenge: hash(verifier),
        code_challenge_method: 'S256',
        resource: issuer,
        ...overrides,
      };
      const url = `${issuer}/authorize?${new URLSearchParams(parameters)}`;
      const page = await target.fetch(url, { headers: ownerHeaders });
      return { page, html: await page.text(), url, verifier, state };
    };
    const consent = async (
      flow: Awaited<ReturnType<typeof beginWallet>>,
      document: string,
      decision = 'approve',
    ) => {
      assert.equal(flow.page.status, 200, flow.html);
      const html = flow.html;
      assert.ok(html.includes('Independent test wallet'));
      assert.ok(!html.includes('checked'));
      const grant = /name=grant value='([^']+)'/.exec(html)![1];
      const csrf = /name=csrf value='([^']+)'/.exec(html)![1];
      const submit = (patch = {}, cookie = 'owner-cookie', origin = root, target = external) =>
        target.fetch(`${issuer}/authorize`, {
          redirect: 'manual',
          method: 'POST',
          headers: {
            Cookie: `__Host-op-sso=${cookie}`,
            Origin: origin,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: new URLSearchParams({ grant, csrf, document, decision, ...patch }).toString(),
        });
      assert.equal((await submit({}, 'owner-cookie', 'https://evil.example')).status, 403);
      assert.equal((await submit({}, 'other-cookie')).status, 409);
      assert.equal((await submit({ csrf: secret() })).status, 409);
      if (decision === 'approve') assert.equal((await submit({ document: secret() })).status, 409);
      assert.equal((await submit({}, 'owner-cookie', root, changedWallet)).status, 409);
      const response = await submit();
      assert.equal(response.status, 303, await response.clone().text());
      if (decision === 'approve') {
        const lifetime = await DB.prepare(
          'SELECT expires_at-unixepoch() AS remaining FROM identity_wallet_grant WHERE grant_id=?',
        )
          .bind(grant)
          .first('remaining');
        assert.ok(
          typeof lifetime === 'number' && lifetime >= 88 && lifetime <= 90,
          'public Wallet codes retain their 90-second lifetime',
        );
      }
      assert.equal((await submit()).status, 409);
      const callback = new URL(response.headers.get('location')!);
      assert.equal(callback.origin + callback.pathname, walletClient.redirect_uri);
      assert.equal(callback.searchParams.get('state'), flow.state);
      assert.equal(callback.searchParams.get('iss'), issuer);
      return { grant, flow, callback };
    };
    const walletToken = (
      flow: Awaited<ReturnType<typeof consent>>,
      patch = {},
      target = external,
    ) =>
      target.fetch(`${issuer}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: flow.callback.searchParams.get('code')!,
          client_id: walletClient.client_id,
          redirect_uri: walletClient.redirect_uri,
          code_verifier: flow.flow.verifier,
          ...patch,
        }).toString(),
      });
    const walletProof = (
      nonce: string,
      claims = {},
      key = externalKey.privateKey,
      jwk = externalHolder,
    ) =>
      new SignJWT({ aud: issuer, iat: Math.floor(Date.now() / 1000), nonce, ...claims })
        .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk })
        .sign(key);
    const walletIssue = (access: string, configuration: string, proof: string, target = external) =>
      post(
        '/identity/issuer/credential',
        { credential_configuration_id: configuration, proofs: { jwt: [proof] } },
        { Authorization: `Bearer ${access}` },
        target,
      );
    for (const configuration of ['linked_document', 'linked_document_mdoc']) {
      const linked = await start(f.makeMnc());
      await approve(linked, 'link');
      assert.equal(
        (
          await post('/identity/poll', {
            transaction_id: linked.transaction_id,
            poll_secret: linked.poll_secret,
          })
        ).status,
        404,
      );
      const document = linked.transaction_id;
      const initialCount = await DB.prepare('SELECT count(*) AS n FROM identity_document').first(
        'n',
      );
      assert.equal(
        (await beginWallet(configuration, { redirect_uri: 'https://evil.example/callback' })).page
          .status,
        400,
      );
      assert.equal(
        (await beginWallet(configuration, { code_challenge_method: 'plain' })).page.status,
        400,
      );
      assert.equal(
        (await beginWallet(configuration, { resource: 'https://evil.example' })).page.status,
        400,
      );
      assert.equal(
        (await beginWallet(configuration, { authorization_details: '[]' })).page.status,
        400,
      );
      assert.equal((await beginWallet('linked_document linked_document_mdoc')).page.status, 400);
      const pending = await beginWallet(configuration);
      assert.equal((await external.fetch(pending.url)).status, 401);
      assert.equal(
        (await external.fetch(`${pending.url}&client_id=evil`, { headers: ownerHeaders })).status,
        400,
      );
      const denied = await consent(await beginWallet(configuration), document, 'deny');
      assert.equal(denied.callback.searchParams.get('error'), 'access_denied');
      assert.equal(denied.callback.searchParams.get('code'), null);
      let flow = await consent(pending, document);
      assert.equal((await walletToken(flow, { code_verifier: secret() })).status, 400);
      assert.equal((await walletToken(flow, { client_id: 'another-wallet' })).status, 400);
      assert.equal(
        (await walletToken(flow, { redirect_uri: 'https://wallet.example/other' })).status,
        400,
      );
      assert.equal((await walletToken(flow, {}, changedWallet)).status, 400);
      for (const parameter of ['code', 'grant_type']) {
        const tokenForm = new URLSearchParams({
          grant_type: 'authorization_code',
          code: flow.callback.searchParams.get('code')!,
          client_id: walletClient.client_id,
          redirect_uri: walletClient.redirect_uri,
          code_verifier: flow.flow.verifier,
        });
        tokenForm.append(parameter, tokenForm.get(parameter)!);
        const duplicate = await external.fetch(`${issuer}/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: tokenForm.toString(),
        });
        assert.equal(duplicate.status, 400);
      }
      const missingVerifier = await external.fetch(`${issuer}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: flow.callback.searchParams.get('code')!,
          client_id: walletClient.client_id,
          redirect_uri: walletClient.redirect_uri,
        }).toString(),
      });
      assert.equal(missingVerifier.status, 400);
      assert.equal(((await missingVerifier.json()) as any).error, 'invalid_grant');
      const tokenRace = await Promise.all(
        [walletToken(flow), walletToken(flow)].map(bufferConcurrentResponse),
      );
      assert.deepEqual(tokenRace.map((r) => r.status).sort(), [200, 400]);
      const racedToken = (await tokenRace.find((r) => r.status === 200)!.json()) as any;
      assert.equal(racedToken.scope, configuration);
      assert.equal(
        (await walletIssue(racedToken.access_token, configuration, await walletProof(secret())))
          .status,
        401,
        'authenticated concurrent code reuse revokes even a single-credential grant',
      );
      flow = await consent(await beginWallet(configuration), document);
      const tokenResponse = await walletToken(flow);
      assert.equal(tokenResponse.status, 200);
      const token = (await tokenResponse.json()) as any;
      for (const patch of [
        { code_verifier: secret() },
        { client_id: 'another-wallet' },
        { redirect_uri: 'https://wallet.example/other' },
      ]) {
        assert.equal((await walletToken(flow, patch)).status, 400);
        assert.equal(
          await DB.prepare('SELECT state FROM identity_wallet_grant WHERE grant_id=?')
            .bind(flow.grant)
            .first('state'),
          'token',
        );
      }
      const nonce = (
        (await (await external.fetch(`${issuer}/nonce`, { method: 'POST' })).json()) as any
      ).c_nonce;
      const validProof = await walletProof(
        nonce,
        configuration === 'linked_document' ? { iss: walletClient.client_id } : {},
      );
      const unknownNonceProof = await walletProof('00000000-0000-4000-8000-000000000000');
      const forgedNonceProof = unknownNonceProof.split('.');
      forgedNonceProof[2] = Buffer.alloc(64).toString('base64url');
      for (const [requestBody, expectedError] of [
        [{ credential_configuration_id: configuration }, 'invalid_proof'],
        [{ credential_configuration_id: configuration, proofs: null }, 'invalid_proof'],
        [{ credential_configuration_id: configuration, proofs: 'jwt' }, 'invalid_proof'],
        [{ credential_configuration_id: configuration, proofs: {} }, 'invalid_proof'],
        [{ credential_configuration_id: configuration, proofs: { jwt: [42] } }, 'invalid_proof'],
        [
          {
            credential_configuration_id: configuration,
            proofs: { jwt: [validProof], unsupported: [] },
          },
          'invalid_proof',
        ],
        [{ credential_configuration_id: configuration, proofs: { jwt: [] } }, 'invalid_proof'],
        [
          { credential_configuration_id: configuration, proofs: { jwt: [validProof, validProof] } },
          'invalid_proof',
        ],
        [
          { credential_configuration_id: 'unknown', proofs: { jwt: [validProof] } },
          'unknown_credential_configuration',
        ],
        [
          { credential_identifier: 'unknown', proofs: { jwt: [validProof] } },
          'unknown_credential_identifier',
        ],
        [
          {
            credential_configuration_id: configuration,
            credential_identifier: 'unknown',
            proofs: { jwt: [validProof] },
          },
          'invalid_credential_request',
        ],
        [{ proofs: { jwt: [validProof] } }, 'invalid_credential_request'],
        [
          { credential_configuration_id: configuration, proofs: { jwt: [unknownNonceProof] } },
          'invalid_nonce',
        ],
        [
          {
            credential_configuration_id: configuration,
            proofs: { jwt: [forgedNonceProof.join('.')] },
          },
          'invalid_proof',
        ],
        [
          {
            credential_configuration_id: configuration,
            proofs: { jwt: [await walletProof(nonce, { nonce: undefined })] },
          },
          'invalid_proof',
        ],
      ] as const) {
        const rejection = await post(
          '/identity/issuer/credential',
          requestBody,
          { Authorization: `Bearer ${token.access_token}` },
          external,
        );
        assert.equal(rejection.status, 400);
        assert.equal(((await rejection.json()) as any).error, expectedError);
      }
      const duplicateProof = await external.fetch(`${issuer}/credential`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token.access_token}`,
        },
        body: `{"credential_configuration_id":${JSON.stringify(configuration)},"proofs":{"jwt":[${JSON.stringify(validProof)}],"jwt":[${JSON.stringify(validProof)}]}}`,
      });
      assert.equal(duplicateProof.status, 400);
      assert.equal(((await duplicateProof.json()) as any).error, 'invalid_proof');
      assert.equal(
        await DB.prepare('SELECT used FROM identity_nonce WHERE nonce_hash=?')
          .bind(hash(nonce))
          .first('used'),
        0,
        'Rejected credential requests must preserve the valid holder nonce and token',
      );
      assert.equal(
        (
          await walletIssue(
            token.access_token,
            configuration,
            await walletProof(nonce, { iss: 'wrong-client' }),
          )
        ).status,
        400,
      );
      assert.equal(
        (
          await walletIssue(
            token.access_token,
            configuration,
            await walletProof(nonce, {}, wallet.privateKey, externalHolder),
          )
        ).status,
        400,
      );
      assert.equal(
        (await walletIssue(token.access_token, configuration, await walletProof(secret()))).status,
        400,
      );
      assert.equal(
        (await walletIssue(token.access_token, configuration, validProof, changedWallet)).status,
        401,
      );
      const otherConfiguration =
        configuration === 'linked_document' ? 'linked_document_mdoc' : 'linked_document';
      assert.equal(
        (await walletIssue(token.access_token, otherConfiguration, validProof)).status,
        401,
      );
      const issuanceRace = await Promise.all(
        [
          walletIssue(token.access_token, configuration, validProof),
          walletIssue(token.access_token, configuration, validProof),
        ].map(bufferConcurrentResponse),
      );
      assert.equal(issuanceRace.filter((r) => r.status === 200).length, 1);
      assert.ok(
        issuanceRace
          .filter((r) => r.status !== 200)
          .every((r) => r.status === 409 || r.status === 401),
      );
      const receipt = ((await issuanceRace.find((r) => r.status === 200)!.json()) as any)
        .credentials[0].credential;
      if (configuration === 'linked_document') {
        const jwt = await jwtVerify(receipt.split('~')[0], op.publicKey);
        assert.deepEqual(jwt.payload.cnf, { jwk: externalHolder });
      } else {
        verifyMdocIssuer(receipt, externalHolder, await exportJWK(op.publicKey));
        const publicIssuer = await exportJWK(op.publicKey);
        assert.throws(() => verifyMdocIssuer(receipt, holder, publicIssuer));
      }
      const saved = await DB.prepare(
        'SELECT holder_json,access_hash FROM identity_wallet_grant WHERE grant_id=?',
      )
        .bind(flow.grant)
        .first();
      assert.deepEqual(JSON.parse(saved!.holder_json as string), externalHolder);
      assert.equal(saved!.access_hash, null);
      assert.equal(
        await DB.prepare('SELECT count(*) AS n FROM identity_document').first('n'),
        initialCount,
      );
      assert.equal(
        await DB.prepare('SELECT used FROM identity_nonce WHERE nonce_hash=?')
          .bind(hash(nonce))
          .first('used'),
        1,
      );
      for (const expireStage of ['code', 'token', 'account']) {
        const expired = await consent(await beginWallet(configuration), document);
        if (expireStage === 'code') {
          await DB.prepare(
            'UPDATE identity_wallet_grant SET expires_at=unixepoch()-1 WHERE grant_id=?',
          )
            .bind(expired.grant)
            .run();
          assert.equal((await walletToken(expired)).status, 400);
        } else {
          const access = ((await (await walletToken(expired)).json()) as any).access_token;
          if (expireStage === 'token') {
            await DB.prepare(
              'UPDATE identity_wallet_grant SET token_expires_at=unixepoch()-1 WHERE grant_id=?',
            )
              .bind(expired.grant)
              .run();
          } else {
            await DB.prepare("UPDATE account_security SET active=0 WHERE account_id='owner'").run();
            await DB.prepare("UPDATE account_security SET active=1 WHERE account_id='owner'").run();
            assert.equal(
              await DB.prepare('SELECT count(*) AS n FROM identity_wallet_grant WHERE grant_id=?')
                .bind(expired.grant)
                .first('n'),
              0,
            );
          }
          assert.equal(
            (await walletIssue(access, configuration, await walletProof(nonce))).status,
            401,
          );
        }
      }
      for (const stage of ['offered', 'token']) {
        const fresh = await start(f.makeMnc());
        await approve(fresh);
        const unlinkDocument = fresh.transaction_id;
        const stale = await consent(await beginWallet(configuration), unlinkDocument);
        let access: string | undefined;
        if (stage === 'token')
          access = ((await (await walletToken(stale)).json()) as any).access_token;
        await DB.prepare(
          "UPDATE identity_document SET revoked=1,document_json='{}' WHERE document_id=?",
        )
          .bind(unlinkDocument)
          .run();
        assert.equal(
          await DB.prepare('SELECT count(*) AS n FROM identity_wallet_grant WHERE document_id=?')
            .bind(unlinkDocument)
            .first('n'),
          0,
        );
        if (access)
          assert.equal(
            (await walletIssue(access, configuration, await walletProof(nonce))).status,
            401,
          );
        else assert.equal((await walletToken(stale)).status, 400);
      }
    }
    let usedNonce: string | undefined;
    for (const [evidence, configuration] of [
      [f.makeLicense(), 'linked_document'],
      [f.makeMnc(), 'linked_document'],
      [f.makeLicense(), 'linked_document_mdoc'],
      [f.makeMnc(), 'linked_document_mdoc'],
    ] as const) {
      const tx = await start(evidence);
      assert.equal(
        (await post('/identity/poll', { transaction_id: tx.transaction_id, poll_secret: secret() }))
          .status,
        404,
      );
      assert.equal((await poll(tx)).status, 400); // strict body rejects unrelated approval_url
      const pollBody = { transaction_id: tx.transaction_id, poll_secret: tx.poll_secret };
      const pending = await post('/identity/poll', pollBody);
      assert.equal(pending.status, 200);
      assert.equal(((await pending.json()) as any).state, 'pending');
      await approve(tx);
      // Only poll secrets go to the issuer; approval URL is an app-side navigation value.
      const approved = await post('/identity/poll', pollBody);
      assert.equal(approved.status, 200);
      const offer = ((await approved.json()) as any).credential_offer;
      const code =
        offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'];
      const exchange = () =>
        worker.fetch(`${issuer}/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': code,
          }).toString(),
        });
      const tokens = await Promise.all([exchange(), exchange()].map(bufferConcurrentResponse));
      assert.deepEqual(tokens.map((r) => r.status).sort(), [200, 400]);
      const access = ((await tokens.find((r) => r.status === 200)!.json()) as any).access_token;
      assert.equal(
        (
          await post(
            '/identity/issuer/credential',
            { credential_configuration_id: 'linked_document', proofs: { jwt: [] } },
            { Authorization: `Bearer ${secret()}` },
          )
        ).status,
        400,
      );
      const nonceResponse = await worker.fetch(`${issuer}/nonce`, { method: 'POST' });
      assert.equal(nonceResponse.status, 200, await nonceResponse.clone().text());
      const nonce = ((await nonceResponse.json()) as any).c_nonce;
      const proof = (aud = issuer, key = wallet.privateKey, jwk = holder, cNonce = nonce) =>
        new SignJWT({ aud, iat: now, exp: now + 90, nonce: cNonce, jti: secret() })
          .setProtectedHeader({ typ: 'openid4vci-proof+jwt', alg: 'ES256', jwk })
          .sign(key);
      const issue = (proof: string) =>
        post(
          '/identity/issuer/credential',
          { credential_configuration_id: configuration, proofs: { jwt: [proof] } },
          { Authorization: `Bearer ${access}` },
        );
      assert.equal((await issue(await proof('https://evil.example'))).status, 400);
      const other = await generateKeyPair('ES256', { extractable: true });
      assert.equal(
        (await issue(await proof(issuer, other.privateKey, await exportJWK(other.publicKey))))
          .status,
        400,
      );
      if (usedNonce)
        assert.equal(
          (await issue(await proof(issuer, wallet.privateKey, holder, usedNonce))).status,
          400,
        );
      usedNonce = nonce;
      const validProof = await proof();
      const responses = await Promise.all(
        [issue(validProof), issue(validProof)].map(bufferConcurrentResponse),
      );
      assert.equal(
        responses.filter((r) => r.status === 200).length,
        1,
        JSON.stringify(await Promise.all(responses.map((r) => r.clone().text()))),
      );
      const credential = ((await responses.find((r) => r.status === 200)!.json()) as any)
        .credentials[0].credential as string;
      if (configuration === 'linked_document_mdoc') {
        const verified = verifyMdocIssuer(credential, holder, await exportJWK(op.publicKey));
        assert.ok(verified.values.name);
        assert.ok(verified.values.address);
      } else {
        const [jwt, ...disclosures] = credential.split('~');
        const { payload } = await jwtVerify(jwt, op.publicKey, { issuer });
        assert.deepEqual(payload.cnf, { jwk: holder });
        assert.equal((payload.evidence as any).government_credential, false);
        assert.equal((payload.evidence as any).live_possession_verified, false);
        assert.equal(payload.exp! - payload.iat!, 300);
        assert.equal(payload.name, undefined);
        for (const d of disclosures.filter(Boolean)) {
          assert.ok((payload._sd as string[]).includes(hash(d)));
        }
      }
      const row = (await DB.prepare(
        'SELECT document_json FROM identity_document WHERE document_id=?',
      )
        .bind(tx.transaction_id)
        .first('document_json')) as string;
      assert.equal(row.includes('domicile'), false);
      assert.equal(row.includes('photo'), false);
      assert.equal(row.includes('signature'), false);
      assert.equal(row.includes('attributes'), true);
      assert.equal(
        (
          await post(
            '/identity/issuer/credential',
            { credential_configuration_id: 'linked_document', proofs: { jwt: [validProof] } },
            { Authorization: `Bearer ${secret()}` },
          )
        ).status,
        401,
      );
      const otherDelete = await worker.fetch(`${root}/identity/documents/${tx.transaction_id}`, {
        method: 'DELETE',
        headers: { Origin: root, Cookie: '__Host-op-sso=other-cookie' },
      });
      assert.equal(otherDelete.status, 404);
      const management = await worker.fetch(`${root}/identity`, {
        headers: { Cookie: '__Host-op-sso=owner-cookie' },
      });
      assert.equal(management.status, 200);
      const manageHtml = await management.text();
      assert.match(manageHtml, /紐付けを解除し属性を削除/);
      const deleteCsrf = new RegExp(
        `name=document value='${tx.transaction_id}'><input type=hidden name=csrf value='([^']+)'`,
      ).exec(manageHtml)![1];
      assert.equal(
        (
          await worker.fetch(`${root}/identity/erase`, {
            method: 'POST',
            headers: {
              Origin: root,
              Cookie: '__Host-op-sso=owner-cookie',
              'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({ document: tx.transaction_id, csrf: secret() }).toString(),
          })
        ).status,
        403,
      );
      const deleted =
        evidence.document_type === 'my_number_card'
          ? await worker.fetch(`${root}/identity/erase`, {
              method: 'POST',
              headers: {
                Origin: root,
                Cookie: '__Host-op-sso=owner-cookie',
                'Content-Type': 'application/x-www-form-urlencoded',
              },
              body: new URLSearchParams({
                document: tx.transaction_id,
                csrf: deleteCsrf,
              }).toString(),
              redirect: 'manual',
            })
          : await worker.fetch(`${root}/identity/documents/${tx.transaction_id}`, {
              method: 'DELETE',
              headers: { Origin: root, Cookie: '__Host-op-sso=owner-cookie' },
            });
      assert.equal(deleted.status, evidence.document_type === 'my_number_card' ? 303 : 200);
      assert.equal(
        await DB.prepare('SELECT document_json FROM identity_transaction WHERE tx_id=?')
          .bind(tx.transaction_id)
          .first('document_json'),
        '{}',
      );
      assert.equal(
        await DB.prepare('SELECT document_json FROM identity_document WHERE document_id=?')
          .bind(tx.transaction_id)
          .first('document_json'),
        '{}',
      );
    }
    // Erasure must invalidate grants before issuance, not merely scrub an issued row.
    for (const configuration of ['linked_document', 'linked_document_mdoc']) {
      for (const stage of ['approved', 'offered', 'token']) {
        const tx = await start(f.makeMnc());
        await approve(tx);
        const pollBody = { transaction_id: tx.transaction_id, poll_secret: tx.poll_secret };
        let code: string | undefined;
        let access: string | undefined;
        const exchange = () =>
          worker.fetch(`${issuer}/token`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
              grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
              'pre-authorized_code': code!,
            }).toString(),
          });
        if (stage !== 'approved') {
          const offerResponse = await post('/identity/poll', pollBody);
          assert.equal(offerResponse.status, 200);
          const offer = ((await offerResponse.json()) as any).credential_offer;
          code =
            offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code'][
              'pre-authorized_code'
            ];
        }
        if (stage === 'token') {
          const token = await exchange();
          assert.equal(token.status, 200);
          access = ((await token.json()) as any).access_token;
        }
        const nonceResponse = await worker.fetch(`${issuer}/nonce`, { method: 'POST' });
        const nonce = ((await nonceResponse.json()) as any).c_nonce;
        const proof = await new SignJWT({
          aud: issuer,
          iat: now,
          exp: now + 90,
          nonce,
          jti: secret(),
        })
          .setProtectedHeader({ typ: 'openid4vci-proof+jwt', alg: 'ES256', jwk: holder })
          .sign(wallet.privateKey);
        const erased = await worker.fetch(`${root}/identity/documents/${tx.transaction_id}`, {
          method: 'DELETE',
          headers: { Origin: root, Cookie: '__Host-op-sso=owner-cookie' },
        });
        assert.equal(erased.status, 200);
        assert.equal((await post('/identity/poll', pollBody)).status, 404);
        if (code) assert.equal((await exchange()).status, 400);
        if (access)
          assert.equal(
            (
              await post(
                '/identity/issuer/credential',
                {
                  credential_configuration_id: configuration,
                  proofs: { jwt: [proof] },
                },
                { Authorization: `Bearer ${access}` },
              )
            ).status,
            401,
          );
        const transaction = await DB.prepare(
          'SELECT document_json,offer_hash,access_hash,csrf_hash FROM identity_transaction WHERE tx_id=?',
        )
          .bind(tx.transaction_id)
          .first();
        assert.deepEqual(transaction, {
          document_json: '{}',
          offer_hash: null,
          access_hash: null,
          csrf_hash: null,
        });
        const document = await DB.prepare(
          'SELECT document_json,revoked FROM identity_document WHERE document_id=?',
        )
          .bind(tx.transaction_id)
          .first();
        assert.deepEqual(document, { document_json: '{}', revoked: 1 });
        assert.equal(
          await DB.prepare('SELECT used FROM identity_nonce WHERE nonce_hash=?')
            .bind(hash(nonce))
            .first('used'),
          0,
        );
      }
    }
    for (const configuration of ['linked_document', 'linked_document_mdoc']) {
      for (const bound of ['linkage', 'trusted-key']) {
        const target = bound === 'trusted-key' ? harness.getWorker('identity-short-trust') : worker;
        const tx = await start(f.makeMnc(), target);
        await approve(tx, 'approve', target);
        const deadline =
          bound === 'trusted-key' ? trustDeadline : Math.floor(Date.now() / 1000) + 30;
        if (bound === 'linkage')
          await DB.prepare('UPDATE identity_document SET valid_until=? WHERE document_id=?')
            .bind(deadline, tx.transaction_id)
            .run();
        const approved = await post(
          '/identity/poll',
          { transaction_id: tx.transaction_id, poll_secret: tx.poll_secret },
          {},
          target,
        );
        assert.equal(approved.status, 200);
        const code = ((await approved.json()) as any).credential_offer.grants[
          'urn:ietf:params:oauth:grant-type:pre-authorized_code'
        ]['pre-authorized_code'];
        const token = await target.fetch(`${issuer}/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': code,
          }).toString(),
        });
        assert.equal(token.status, 200);
        const access = ((await token.json()) as any).access_token;
        const nonceResponse = await target.fetch(`${issuer}/nonce`, { method: 'POST' });
        const nonce = ((await nonceResponse.json()) as any).c_nonce;
        const issuedAt = Math.floor(Date.now() / 1000);
        const proof = await new SignJWT({
          aud: issuer,
          iat: issuedAt,
          exp: issuedAt + 90,
          nonce,
          jti: secret(),
        })
          .setProtectedHeader({ typ: 'openid4vci-proof+jwt', alg: 'ES256', jwk: holder })
          .sign(wallet.privateKey);
        const issued = await post(
          '/identity/issuer/credential',
          { credential_configuration_id: configuration, proofs: { jwt: [proof] } },
          { Authorization: `Bearer ${access}` },
          target,
        );
        assert.equal(issued.status, 200, await issued.clone().text());
        const credential = ((await issued.json()) as any).credentials[0].credential;
        if (configuration === 'linked_document') {
          const { payload } = await jwtVerify(credential.split('~')[0], op.publicKey, { issuer });
          assert.equal(payload.exp, deadline);
          assert.ok(payload.exp! - payload.iat! < 300);
        } else {
          const result = verifyMdocIssuer(credential, holder, await exportJWK(op.publicKey));
          assert.ok(result.mso instanceof Map);
          const validity = result.mso.get('validityInfo') as Map<
            string,
            { tag: number; value: string }
          >;
          assert.equal(Math.floor(Date.parse(validity.get('validUntil')!.value) / 1000), deadline);
        }
      }
    }
    const corrupt = f.makeLicense();
    corrupt.photo[10] ^= 1;
    assert.equal(
      (await post('/identity/intake', { evidence: corrupt, holder_jwk: holder })).status,
      422,
    );
    const pin1Only = f.makeLicense();
    pin1Only.domicile = [];
    pin1Only.photo = [];
    assert.equal(
      (await post('/identity/intake', { evidence: pin1Only, holder_jwk: holder })).status,
      422,
    );
    const denied = await start(f.makeMnc());
    await approve(denied, 'deny');
    assert.equal(
      (
        await post('/identity/poll', {
          transaction_id: denied.transaction_id,
          poll_secret: denied.poll_secret,
        })
      ).status,
      403,
    );
    const stale = await start(f.makeMnc());
    await approve(stale);
    const approved = await post('/identity/poll', {
      transaction_id: stale.transaction_id,
      poll_secret: stale.poll_secret,
    });
    const offer = ((await approved.json()) as any).credential_offer;
    await DB.prepare("UPDATE account_security SET epoch=2 WHERE account_id='owner'").run();
    const staleToken = await worker.fetch(`${issuer}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
        'pre-authorized_code':
          offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code'][
            'pre-authorized_code'
          ],
      }).toString(),
    });
    assert.equal(staleToken.status, 400);
    const discovery = await worker.fetch(
      `${root}/.well-known/openid-credential-issuer/identity/issuer`,
    );
    assert.equal(discovery.status, 200);
    const keyset = await worker.fetch(`${issuer}/jwks`);
    assert.equal(keyset.status, 200);
    assert.equal(((await keyset.json()) as any).keys[0].d, undefined);
    await DB.prepare("UPDATE account_security SET epoch=1 WHERE account_id='owner'").run();
    // Exercise link_only intake (ADR 0020): no holder_jwk, no poll_secret, link-only approval.
    assert.equal(
      (
        await post('/identity/intake', {
          evidence: f.makeMnc(),
          mode: 'link_only',
          holder_jwk: holder,
        })
      ).status,
      400,
    );
    assert.equal(
      (await post('/identity/intake', { evidence: f.makeMnc(), mode: 'unsupported' })).status,
      400,
    );
    const linkOnlyRes = await post('/identity/intake', {
      evidence: f.makeMnc(),
      mode: 'link_only',
    });
    assert.equal(linkOnlyRes.status, 200);
    const linkOnly = (await linkOnlyRes.json()) as {
      transaction_id: string;
      mode: string;
      approval_url: string;
      expires_in: number;
      poll_secret?: string;
      holder_thumbprint?: string;
    };
    assert.equal(linkOnly.mode, 'link_only');
    assert.equal(linkOnly.poll_secret, undefined);
    assert.equal(linkOnly.holder_thumbprint, undefined);
    assert.equal(linkOnly.expires_in, 600);
    const linkOnlyPageRes = await worker.fetch(linkOnly.approval_url, {
      headers: { Cookie: '__Host-op-sso=owner-cookie' },
    });
    assert.equal(linkOnlyPageRes.status, 200);
    const linkOnlyHtml = await linkOnlyPageRes.text();
    assert.ok(!linkOnlyHtml.includes('value=approve'));
    assert.ok(!linkOnlyHtml.includes('端末鍵'));
    const linkOnlyCsrf = linkOnlyHtml.match(/name=csrf value='([^']+)'/)![1];
    assert.equal(
      (
        await worker.fetch(`${root}/identity/approve`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Origin: root,
            Cookie: '__Host-op-sso=owner-cookie',
          },
          body: new URLSearchParams({
            tx: linkOnly.transaction_id,
            csrf: linkOnlyCsrf,
            decision: 'approve',
          }).toString(),
        })
      ).status,
      400,
    );
    assert.equal(
      (
        await worker.fetch(`${root}/identity/approve`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Origin: root,
            Cookie: '__Host-op-sso=owner-cookie',
          },
          body: new URLSearchParams({
            tx: linkOnly.transaction_id,
            csrf: linkOnlyCsrf,
            decision: 'link',
          }).toString(),
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await post('/identity/poll', {
          transaction_id: linkOnly.transaction_id,
          poll_secret: secret(),
        })
      ).status,
      404,
    );
    const docsRes = await worker.fetch(`${root}/identity/documents`, {
      headers: { Cookie: '__Host-op-sso=owner-cookie' },
    });
    assert.equal(docsRes.status, 200);
    assert.ok(
      ((await docsRes.json()) as { documents: Array<{ document_id: string }> }).documents.some(
        (d) => d.document_id === linkOnly.transaction_id,
      ),
    );
    // Exercise PAR and DPoP independently of the opt-in upstream SDK test.
    const parDocument = await start(f.makeMnc());
    await approve(parDocument, 'link');
    const verifier = secret();
    const state = secret();
    const parParameters = {
      response_type: 'code',
      client_id: walletClient.client_id,
      redirect_uri: walletClient.redirect_uri,
      scope: 'linked_document',
      state,
      code_challenge: hash(verifier),
      code_challenge_method: 'S256',
    };
    const push = (parameters = parParameters) =>
      external.fetch(`${issuer}/par`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(parameters).toString(),
      });
    assert.equal(
      (await push({ ...parParameters, redirect_uri: 'https://evil.example/callback' })).status,
      400,
    );
    const duplicatePar = new URLSearchParams(parParameters);
    duplicatePar.append('scope', 'linked_document_mdoc');
    assert.equal(
      (
        await external.fetch(`${issuer}/par`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: duplicatePar.toString(),
        })
      ).status,
      400,
    );
    const stalePar = await push();
    assert.equal(stalePar.status, 201);
    const staleUri = ((await stalePar.json()) as any).request_uri;
    await DB.prepare('UPDATE identity_wallet_par SET expires_at=unixepoch()-1 WHERE request_hash=?')
      .bind(hash(staleUri.split(':').at(-1)!))
      .run();
    const expiredReference = await external.fetch(
      `${issuer}/authorize?${new URLSearchParams({ client_id: walletClient.client_id, request_uri: staleUri, redirect_uri: 'https://evil.example/callback', state: 'substituted' })}`,
      { headers: ownerHeaders, redirect: 'manual' },
    );
    assert.equal(expiredReference.status, 303);
    const expiryCallback = new URL(expiredReference.headers.get('location')!);
    assert.equal(expiryCallback.origin + expiryCallback.pathname, walletClient.redirect_uri);
    assert.equal(expiryCallback.searchParams.get('error'), 'invalid_request_uri');
    assert.equal(expiryCallback.searchParams.get('state'), state);
    assert.equal(expiryCallback.searchParams.has('code'), false);
    const expiredWrongClient = await external.fetch(
      `${issuer}/authorize?${new URLSearchParams({ client_id: 'unknown', request_uri: staleUri })}`,
      { redirect: 'manual' },
    );
    assert.equal(expiredWrongClient.status, 400);
    assert.equal(expiredWrongClient.headers.get('location'), null);
    for (const scenario of ['expires-before-consent', 'denied'] as const) {
      const pushed = await push();
      assert.equal(pushed.status, 201);
      const uri = ((await pushed.json()) as any).request_uri;
      const requestHash = hash(uri.split(':').at(-1)!);
      const url = `${issuer}/authorize?${new URLSearchParams({ client_id: walletClient.client_id, request_uri: uri })}`;
      const page = await external.fetch(url, { headers: ownerHeaders });
      assert.equal(page.status, 200);
      const html = await page.text();
      if (scenario === 'expires-before-consent') {
        await DB.prepare(
          'UPDATE identity_wallet_par SET expires_at=unixepoch()-1 WHERE request_hash=?',
        )
          .bind(requestHash)
          .run();
      }
      const decision = await external.fetch(`${issuer}/authorize`, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          ...ownerHeaders,
          Origin: root,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({
          grant: /name=grant value='([^']+)'/.exec(html)![1],
          csrf: /name=csrf value='([^']+)'/.exec(html)![1],
          document: parDocument.transaction_id,
          decision: scenario === 'denied' ? 'deny' : 'approve',
        }).toString(),
      });
      assert.equal(decision.status, scenario === 'denied' ? 303 : 409);
      assert.equal(
        await DB.prepare('SELECT used FROM identity_wallet_par WHERE request_hash=?')
          .bind(requestHash)
          .first('used'),
        scenario === 'denied' ? 1 : 0,
      );
      const retry = await external.fetch(url, { redirect: 'manual' });
      assert.equal(retry.status, 303);
      assert.equal(
        new URL(retry.headers.get('location')!).searchParams.get('error'),
        'invalid_request_uri',
      );
    }
    const pushed = await external.fetch(`${issuer}/par`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(parParameters).toString(),
    });
    assert.equal(pushed.status, 201, await pushed.clone().text());
    const pushedBody = (await pushed.json()) as any;
    const parUrl = `${issuer}/authorize?${new URLSearchParams({ client_id: walletClient.client_id, request_uri: pushedBody.request_uri })}`;
    assert.equal((await external.fetch(parUrl)).status, 401);
    const requestHash = hash(pushedBody.request_uri.split(':').at(-1)!);
    const parSnapshot = await DB.prepare('SELECT * FROM identity_wallet_par WHERE request_hash=?')
      .bind(requestHash)
      .first();
    const grantCount = await DB.prepare('SELECT count(*) AS n FROM identity_wallet_grant').first(
      'n',
    );
    const assertInvalidParReference = async (
      target: typeof external,
      clientId: string,
      label: string,
    ) => {
      const url = `${issuer}/authorize?${new URLSearchParams({ client_id: clientId, request_uri: pushedBody.request_uri })}`;
      const response = await target.fetch(url, {
        headers: { ...ownerHeaders, 'Accept-Language': 'en' },
        redirect: 'manual',
      });
      assert.equal(response.status, 400, label);
      assert.match(response.headers.get('content-type') ?? '', /^text\/html/i);
      assert.equal(response.headers.get('cache-control'), 'no-store');
      assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
      assert.match(response.headers.get('content-security-policy') ?? '', /default-src 'none'/);
      assert.equal(response.headers.get('location'), null, 'invalid PAR references never redirect');
      const html = await response.text();
      assert.match(html, /Invalid authorization request/);
      assert.match(html, /This authorization request link is invalid, expired, or already used/);
      assert.deepEqual(
        await DB.prepare('SELECT * FROM identity_wallet_par WHERE request_hash=?')
          .bind(requestHash)
          .first(),
        parSnapshot,
        'a wrong client must not consume or alter the stored PAR',
      );
      assert.equal(
        await DB.prepare('SELECT count(*) AS n FROM identity_wallet_grant').first('n'),
        grantCount,
        'a wrong client must not create an authorization grant',
      );
    };
    await assertInvalidParReference(
      external,
      otherWalletClient.client_id,
      'registered wrong client',
    );
    await assertInvalidParReference(external, 'unknown-wallet-client', 'unknown client');
    await assertInvalidParReference(changedWallet, walletClient.client_id, 'changed client policy');
    const parPage = await external.fetch(
      `${parUrl}&${new URLSearchParams({ scope: 'linked_document_mdoc', redirect_uri: 'https://evil.example/callback', state: 'substituted', code_challenge: secret() })}`,
      { headers: ownerHeaders },
    );
    assert.equal(parPage.status, 200);
    const parFlow = { page: parPage, html: await parPage.text(), url: parUrl, verifier, state };
    const secondPage = await external.fetch(parUrl, { headers: ownerHeaders });
    assert.equal(secondPage.status, 200, 'Opening PAR twice before approval must succeed');
    const secondHtml = await secondPage.text();
    const parHash = hash(pushedBody.request_uri.split(':').at(-1)!);
    assert.equal(
      await DB.prepare('SELECT used FROM identity_wallet_par WHERE request_hash=?')
        .bind(parHash)
        .first('used'),
      0,
    );
    const decisions = await Promise.all(
      [parFlow.html, secondHtml].map((html) =>
        external.fetch(`${issuer}/authorize`, {
          method: 'POST',
          redirect: 'manual',
          headers: {
            ...ownerHeaders,
            Origin: root,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: new URLSearchParams({
            grant: /name=grant value='([^']+)'/.exec(html)![1],
            csrf: /name=csrf value='([^']+)'/.exec(html)![1],
            document: parDocument.transaction_id,
            decision: 'approve',
          }).toString(),
        }),
      ),
    );
    assert.deepEqual(
      decisions.map((r) => r.status).sort(),
      [303, 409],
      'Only one approval may consume a shared PAR',
    );
    const parConsent = {
      callback: new URL(decisions.find((r) => r.status === 303)!.headers.get('location')!),
    };
    assert.deepEqual(
      await DB.prepare('SELECT used,request_json FROM identity_wallet_par WHERE request_hash=?')
        .bind(parHash)
        .first(),
      { used: 1, request_json: '{}' },
    );
    const reused = await external.fetch(parUrl, { redirect: 'manual' });
    assert.equal(reused.status, 303);
    const reusedCallback = new URL(reused.headers.get('location')!);
    assert.equal(reusedCallback.searchParams.get('error'), 'invalid_request_uri');
    assert.equal(reusedCallback.searchParams.has('code'), false);
    assert.equal(
      parConsent.callback.origin + parConsent.callback.pathname,
      walletClient.redirect_uri,
    );
    assert.equal(parConsent.callback.searchParams.get('state'), state);
    const dpopKey = await generateKeyPair('ES256', { extractable: true });
    const dpopJwk = await exportJWK(dpopKey.publicKey);
    const dpopProof = (
      endpoint: string,
      access?: string,
      key = dpopKey.privateKey,
      jwk = dpopJwk,
    ) =>
      new SignJWT({
        htu: `${issuer}/${endpoint}`,
        htm: 'POST',
        iat: Math.floor(Date.now() / 1000),
        jti: secret(),
        ...(access ? { ath: hash(access) } : {}),
      })
        .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk })
        .sign(key);
    const tokenRequest = (proof: string) =>
      external.fetch(`${issuer}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', DPoP: proof },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: parConsent.callback.searchParams.get('code')!,
          client_id: walletClient.client_id,
          redirect_uri: walletClient.redirect_uri,
          code_verifier: verifier,
        }).toString(),
      });
    assert.equal((await tokenRequest(await dpopProof('credential'))).status, 400);
    const dpopTokenProof = await dpopProof('token');
    const dpopTokenResponse = await tokenRequest(dpopTokenProof);
    assert.equal(dpopTokenResponse.status, 200, await dpopTokenResponse.clone().text());
    const dpopToken = (await dpopTokenResponse.json()) as any;
    assert.equal(dpopToken.token_type, 'DPoP');
    assert.equal((await tokenRequest(dpopTokenProof)).status, 400);
    const parNonce = (
      (await (await external.fetch(`${issuer}/nonce`, { method: 'POST' })).json()) as any
    ).c_nonce;
    const parHolderProof = await walletProof(parNonce);
    assert.equal(
      (await walletIssue(dpopToken.access_token, 'linked_document', parHolderProof)).status,
      401,
    );
    const protectedIssue = (proof?: string, format = 'dc+sd-jwt') =>
      post(
        '/identity/issuer/credential',
        {
          credential_configuration_id: 'linked_document',
          format,
          vct: `${issuer}/types/linked-document`,
          proofs: { jwt: [parHolderProof] },
          ignored_extension: 'supported',
        },
        { Authorization: `DPoP ${dpopToken.access_token}`, ...(proof ? { DPoP: proof } : {}) },
        external,
      );
    assert.equal((await protectedIssue()).status, 401);
    assert.equal(
      (
        await protectedIssue(
          await dpopProof(
            'credential',
            dpopToken.access_token,
            externalKey.privateKey,
            externalHolder,
          ),
        )
      ).status,
      401,
    );
    assert.equal((await protectedIssue(await dpopProof('credential', secret()))).status, 401);
    const resourceProof = await dpopProof('credential', dpopToken.access_token);
    assert.equal((await protectedIssue(resourceProof, 'mso_mdoc')).status, 400);
    assert.equal((await protectedIssue(resourceProof)).status, 401);
    const protectedReceipt = await protectedIssue(
      await dpopProof('credential', dpopToken.access_token),
    );
    assert.equal(protectedReceipt.status, 200, await protectedReceipt.clone().text());
    const parReceipt = (await protectedReceipt.json()) as any;
    const { payload: parPayload } = await jwtVerify(
      parReceipt.credentials[0].credential.split('~')[0],
      op.publicKey,
      { issuer },
    );
    assert.deepEqual((parPayload.cnf as any).jwk, externalHolder);
    const haipHelpers = await runHaipAttestedChecks({
      fixture,
      DB,
      external,
      externalHolder,
      ownerHeaders,
      parDocument,
      parParameters,
      verifier,
      dpopKey,
      dpopJwk,
      post,
    });
    await runRustWalletHaipChecks({
      fixture,
      helpers: haipHelpers,
      DB,
      externalKey,
      externalHolder,
      ownerHeaders,
      parDocument,
      dpopKey,
      dpopJwk,
      dpopProof,
      verifier,
    });
    if (process.env.MIKAKI_MULTIPAZ_CHECKOUT) {
      await DB.prepare("UPDATE account_security SET epoch=1 WHERE account_id='owner'").run();
      const linked = await start(f.makeMnc());
      await approve(linked, 'link');
      await receiveWithMultipaz(
        harness.getWorker('identity-wallet-nonce'),
        linked.transaction_id,
        await exportJWK(op.publicKey),
      );
    }
  } finally {
    if (crlServer) await crlServer.close();
    await harness.close();
  }
});
