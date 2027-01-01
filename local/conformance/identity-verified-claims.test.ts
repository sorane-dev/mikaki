import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { calculateJwkThumbprint, exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose';
import { createTestHarness } from 'wrangler';
import { activateWorkerPolicy } from '../../scripts/worker-policy-store.ts';
import { passportPolicyFingerprint } from '../../scripts/check-identity-haip-production.ts';

const issuer = 'https://mikaki.test';
const redirect = 'https://rp.example/cb';
const TRUST_FRAMEWORK = 'https://mikaki.org/trust-framework/ic-document-pa/v1';
const now = () => Math.floor(Date.now() / 1000);
const hash = (value: string) => createHash('sha256').update(value).digest('base64url');
const codeHash = (value: string) =>
  createHash('sha256').update(Buffer.from(value, 'base64url')).digest('base64url');
const secret = () => randomBytes(32).toString('base64url');

const vcClaims = (
  claimMap: Record<string, null | { essential?: boolean; value?: boolean }>,
  trustFramework: string | null = TRUST_FRAMEWORK,
) =>
  JSON.stringify({
    userinfo: {
      verified_claims: {
        verification: {
          trust_framework: trustFramework === null ? null : { value: trustFramework },
        },
        claims: claimMap,
      },
    },
  });

for (const algorithm of ['ES256', 'RS256'] as const)
  test(`${algorithm}: default-disabled OID4IDA verified_claims PAR, JSON/JWT UserInfo, consent isolation, and atomic audit`, async () => {
    const opKey = await generateKeyPair(algorithm, { extractable: true });
    const client = await generateKeyPair('ES256', { extractable: true });
    const sender = await generateKeyPair('ES256', { extractable: true });
    const clientJwk = await exportJWK(client.publicKey);
    const senderJwk = await exportJWK(sender.publicKey);
    const jkt = await calculateJwkThumbprint(senderJwk);
    const publicJwk = { ...(await exportJWK(opKey.publicKey)), kid: 'op', alg: algorithm };
    const privateJwk = { ...(await exportJWK(opKey.privateKey)), kid: 'op', alg: algorithm };
    const makePolicy = (id = 'fixture') =>
      JSON.stringify([
        {
          id,
          document_type: 'my_number_card',
          n: Buffer.alloc(256, 7).toString('base64url'),
          e: 'AQAB',
          subject_key_identifier: null,
          not_before: now() - 60,
          not_after: now() + 3600,
        },
      ]);
    const policy = makePolicy();
    const config = JSON.parse(
      await readFile(new URL('../../crates/worker/wrangler.jsonc', import.meta.url), 'utf8'),
    );
    config.assets.directory = new URL('../../assets', import.meta.url).pathname;
    config.main = new URL('../../crates/worker/build/worker/shim.mjs', import.meta.url).pathname;
    config.d1_databases[0].migrations_dir = new URL(
      '../../crates/worker/migrations',
      import.meta.url,
    ).pathname;
    config.queues.consumers = [];
    config.vars = {
      MIKAKI_ISSUER: issuer,
      OP_PRIVATE_JWK: JSON.stringify(privateJwk),
      MIKAKI_PAR_MODE: 'required',
      IDENTITY_ENABLED: 'true',
      IDENTITY_USERINFO_ENABLED: 'true',
      IDENTITY_VERIFIED_CLAIMS_ENABLED: 'true',
      IDENTITY_TRUSTED_KEYS: policy,
    };
    const harness = createTestHarness({
      root: new URL('../..', import.meta.url).pathname,
      workers: [
        { config },
        {
          config: {
            ...config,
            name: 'vc-disabled',
            vars: { ...config.vars, IDENTITY_VERIFIED_CLAIMS_ENABLED: 'false' },
          },
        },
      ],
    });
    try {
      await harness.listen();
      const worker = harness.getWorker('mikaki-op-worker');
      const disabled = harness.getWorker('vc-disabled');
      await worker.applyD1Migrations('DB');
      const { DB } = await worker.getEnv();
      await activateWorkerPolicy(
        DB,
        JSON.parse(
          await readFile(new URL('../generated/worker-policy.json', import.meta.url), 'utf8'),
        ),
        {
          actor: 'identity-verified-claims-test',
          reason: 'OID4IDA verified_claims qualification',
        },
      );

      // Discovery must NOT advertise verified_claims or claims_parameter_supported.
      const discovery = (await (
        await worker.fetch(`${issuer}/.well-known/openid-configuration`)
      ).json()) as Record<string, unknown>;
      assert.equal(discovery.claims_parameter_supported, false);
      assert.equal(discovery.verified_claims_supported, undefined);
      assert.equal(discovery.trust_frameworks_supported, undefined);

      await DB.batch([
        DB.prepare("INSERT INTO account_security VALUES('owner',1,1)"),
        DB.prepare("INSERT INTO credential VALUES('passkey','owner',1)"),
        DB.prepare(
          "INSERT INTO client(client_id,revision,active,sector_identifier) VALUES('rp',1,1,'https://rp.example')",
        ),
        DB.prepare("INSERT INTO client_redirect_uri(client_id,redirect_uri) VALUES('rp',?)").bind(
          redirect,
        ),
        DB.prepare("INSERT INTO client_key VALUES('rp','client',1,1,'ES256',?)").bind(
          Buffer.concat([
            Buffer.from([4]),
            Buffer.from(clientJwk.x!, 'base64url'),
            Buffer.from(clientJwk.y!, 'base64url'),
          ]),
        ),
        DB.prepare("INSERT INTO signing_key VALUES('op',1,1,?,?)").bind(
          algorithm,
          JSON.stringify(publicJwk),
        ),
        DB.prepare(
          "INSERT INTO app_connection(account_id,client_id,grant_version,active) VALUES('owner','rp',1,1)",
        ),
        DB.prepare("INSERT INTO sso_session VALUES('sso','owner','passkey',1,?,0)").bind(
          now() + 7200,
        ),
        DB.prepare("INSERT INTO sso_context VALUES('sso',?,?)").bind(hash('cookie'), now()),
      ]);
      await DB.prepare(
        "UPDATE app_connection SET reviewed_redirect_uri=?,reviewed_scope='openid profile',reviewed_client_revision=1,reviewed_grant_version=1",
      )
        .bind(redirect)
        .run();

      const document = secret();
      const verified = {
        attributes: {
          name: 'TARO MIKAKI',
          address: '1-2-3 Chiyoda, Tokyo',
          birth_date: '2008-01-01',
          gender: '1',
          verification: 'issuer_signed_static_data',
          document_type: 'my_number_card',
          expiry_date: '2030-12-31',
          backend_verifiable: true,
        },
        trusted_key_id: 'fixture',
        verified_at: now() - 10,
        assurance: 'issuer_signed_static_data',
        attributes_source: 'input_support_ef',
      };
      await DB.prepare(
        "INSERT INTO identity_transaction(tx_id,poll_hash,holder_json,document_json,policy_hash,created_at,expires_at,state,account_id,epoch,session_hash) VALUES(?,?,'{}',?,?,?,?,'pending','owner',1,?)",
      )
        .bind(
          document,
          secret(),
          JSON.stringify(verified),
          hash(policy),
          now(),
          now() + 600,
          hash('cookie'),
        )
        .run();
      await DB.prepare("UPDATE identity_transaction SET state='approved' WHERE tx_id=?")
        .bind(document)
        .run();

      const html = await (
        await worker.fetch(`${issuer}/identity`, { headers: { Cookie: '__Host-op-sso=cookie' } })
      ).text();
      const releaseForm = /<form method=post action=\/identity\/release>(.*?)<\/form>/s.exec(
        html,
      )![1];
      const csrf = /name=csrf value='([^']+)'/.exec(releaseForm)![1];
      const grant = async (version: number, fields: string[]) => {
        const response = await worker.fetch(`${issuer}/identity/release`, {
          method: 'POST',
          headers: {
            Cookie: '__Host-op-sso=cookie',
            Origin: issuer,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: new URLSearchParams({
            csrf,
            document,
            recipient: JSON.stringify(['rp', 1, 1, version]),
            action: 'grant',
            ...Object.fromEntries(fields.map((field) => [field, 'on'])),
          }).toString(),
          redirect: 'manual',
        });
        assert.equal(response.status, 303, await response.clone().text());
      };
      const revokeRelease = async (version: number) => {
        const response = await worker.fetch(`${issuer}/identity/release`, {
          method: 'POST',
          headers: {
            Cookie: '__Host-op-sso=cookie',
            Origin: issuer,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: new URLSearchParams({
            csrf,
            document,
            recipient: JSON.stringify(['rp', 0, 0, version]),
            action: 'revoke',
          }).toString(),
          redirect: 'manual',
        });
        assert.equal(response.status, 303, await response.clone().text());
      };

      const assertion = (endpoint: string) =>
        new SignJWT({ jti: randomUUID() })
          .setProtectedHeader({ alg: 'ES256', kid: 'client' })
          .setIssuer('rp')
          .setSubject('rp')
          .setAudience(endpoint)
          .setIssuedAt(now())
          .setExpirationTime(now() + 60)
          .sign(client.privateKey);
      const push = async (raw: string, target = worker, scope = 'openid profile', pop = true) => {
        const verifier = secret();
        const response = await target.fetch(`${issuer}/par`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            client_id: 'rp',
            response_type: 'code',
            redirect_uri: redirect,
            scope,
            state: secret(),
            nonce: secret(),
            code_challenge: hash(verifier),
            code_challenge_method: 'S256',
            prompt: 'none',
            claims: raw,
            ...(pop ? { dpop_jkt: jkt } : {}),
            client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            client_assertion: await assertion(`${issuer}/par`),
          }).toString(),
        });
        return { response, verifier };
      };
      const authorize = (uri: string, extra = '') =>
        worker.fetch(
          `${issuer}/authorize?${new URLSearchParams({ client_id: 'rp', request_uri: uri })}${extra}`,
          { headers: { Cookie: '__Host-op-sso=cookie' }, redirect: 'manual' },
        );
      const proof = async (method: string, endpoint: string, access?: string) =>
        new SignJWT({
          jti: randomUUID(),
          iat: now(),
          htm: method,
          htu: endpoint,
          ...(access ? { ath: hash(access) } : {}),
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: senderJwk })
          .sign(sender.privateKey);

      const issue = async (raw: string, pop = true) => {
        const { response, verifier } = await push(raw, worker, 'openid profile', pop);
        assert.equal(response.status, 201, await response.clone().text());
        const { request_uri: uri } = (await response.json()) as { request_uri: string };
        const authorized = await authorize(uri);
        assert.equal(authorized.status, 302, await authorized.clone().text());
        const location = new URL(authorized.headers.get('location')!);
        const code = location.searchParams.get('code');
        assert.ok(code, location.toString());
        const bound = await DB.prepare('SELECT * FROM identity_age_request WHERE code_hash=?')
          .bind(codeHash(code))
          .first();
        assert.equal(bound!.request_json, raw);
        assert.equal(bound!.request_hash, hash(raw));
        const tokenResponse = await worker.fetch(`${issuer}/token`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            ...(pop ? { DPoP: await proof('POST', `${issuer}/token`) } : {}),
          },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: 'rp',
            redirect_uri: redirect,
            code,
            code_verifier: verifier,
            client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            client_assertion: await assertion(`${issuer}/token`),
          }).toString(),
        });
        assert.equal(tokenResponse.status, 200, await tokenResponse.clone().text());
        const token = (await tokenResponse.json()) as { access_token: string };
        return { access: token.access_token, code };
      };
      const userinfo = async (access: string, target = worker, accept = 'application/json') =>
        target.fetch(`${issuer}/userinfo`, {
          headers: {
            Authorization: `DPoP ${access}`,
            DPoP: await proof('GET', `${issuer}/userinfo`, access),
            Accept: accept,
          },
        });

      // 1. Default-disabled gate rejects /par and refuses bound requests without fallback.
      assert.equal((await push(vcClaims({ age_over_18: null }), disabled)).response.status, 400);

      // 2. Non-PAR /authorize with claims rejected.
      const nonPar = await worker.fetch(
        `${issuer}/authorize?${new URLSearchParams({
          client_id: 'rp',
          response_type: 'code',
          redirect_uri: redirect,
          scope: 'openid profile',
          state: secret(),
          code_challenge: hash(secret()),
          code_challenge_method: 'S256',
          claims: vcClaims({ age_over_18: null }),
        })}`,
        { headers: { Cookie: '__Host-op-sso=cookie' }, redirect: 'manual' },
      );
      assert.equal(nonPar.status, 400);

      // 3. Invalid requests rejected at /par (unknown TF, unknown claim, >2 claims, id_token target).
      for (const bad of [
        vcClaims({ age_over_18: null }, 'https://evil.example/tf'),
        vcClaims({ unknown_claim: null }),
        vcClaims({ name: null, address: null, gender: null }),
        JSON.stringify({
          id_token: {
            verified_claims: {
              verification: { trust_framework: { value: TRUST_FRAMEWORK } },
              claims: { name: null },
            },
          },
        }),
      ]) {
        assert.equal((await push(bad)).response.status, 400, `expected 400 for ${bad}`);
      }

      // 4. Happy path JSON default: name + address formatted.
      await grant(0, ['name', 'address']);
      const nameAddr = await issue(vcClaims({ name: null, address: null }));
      const jsonRes = await userinfo(nameAddr.access);
      assert.equal(jsonRes.status, 200, await jsonRes.clone().text());
      assert.match(jsonRes.headers.get('content-type')!, /^application\/json/);
      const jsonBodyText = await jsonRes.text();
      const jsonBody = JSON.parse(jsonBodyText) as Record<string, any>;
      assert.equal(jsonBody.verified_claims.verification.trust_framework, TRUST_FRAMEWORK);
      assert.equal(jsonBody.verified_claims.claims.name, 'TARO MIKAKI');
      assert.deepEqual(jsonBody.verified_claims.claims.address, {
        formatted: '1-2-3 Chiyoda, Tokyo',
      });
      assert.equal(jsonBody.mikaki_linked_document, undefined);
      assert.equal(
        jsonBody.verified_claims.verification.evidence[0].mikaki_assurance.live_possession_verified,
        false,
      );
      const audit1 = (await DB.prepare(
        'SELECT response_digest FROM identity_age_audit WHERE code_hash=?',
      )
        .bind(codeHash(nameAddr.code))
        .first()) as { response_digest: string } | null;
      assert.equal(audit1?.response_digest, hash(jsonBodyText));

      // 5. Feature-disabled worker refuses already-bound token with 403 (no fallback).
      const disabledCall = await userinfo(nameAddr.access, disabled);
      assert.equal(disabledCall.status, 403);

      // 6. Consent isolation: birthdate consent must NOT satisfy age_over_18.
      await grant(1, ['birthdate']);
      const { response: agePar } = await push(vcClaims({ age_over_18: null }));
      assert.equal(agePar.status, 201);
      const ageUri = ((await agePar.json()) as { request_uri: string }).request_uri;
      const ageAuth = await authorize(ageUri);
      assert.equal(ageAuth.status, 302);
      assert.equal(
        new URL(ageAuth.headers.get('location')!).searchParams.get('error'),
        'consent_required',
      );

      // 7. Signed JWT UserInfo (Accept: application/jwt) for age_over_18 + age_over_20.
      await grant(2, ['age_over_18', 'age_over_20']);
      const ageIssued = await issue(vcClaims({ age_over_18: null, age_over_20: null }));
      const jwtRes = await userinfo(ageIssued.access, worker, 'application/jwt');
      assert.equal(jwtRes.status, 200, await jwtRes.clone().text());
      assert.match(jwtRes.headers.get('content-type')!, /^application\/jwt$/);
      const compact = await jwtRes.text();
      const verifiedJwt = await jwtVerify(compact, opKey.publicKey, {
        issuer,
        audience: 'rp',
        algorithms: [algorithm],
      });
      const vcPayload = verifiedJwt.payload.verified_claims as Record<string, any>;
      assert.equal(vcPayload.verification.trust_framework, TRUST_FRAMEWORK);
      assert.equal(vcPayload.claims.age_over_18, true);
      assert.equal(vcPayload.claims.age_over_20, false);
      assert.equal(verifiedJwt.payload.mikaki_linked_document, undefined);

      // 8. Consent revocation denies new UserInfo calls with 403 (no fallback).
      await revokeRelease(3);
      assert.equal((await userinfo(ageIssued.access)).status, 403);

      // 9. Policy hash rotation fails closed (restoring valid hash re-admits access).
      await grant(4, ['age_over_18']);
      const revIssued = await issue(vcClaims({ age_over_18: null }));
      await DB.prepare('UPDATE identity_document SET policy_hash=? WHERE document_id=?')
        .bind(hash(makePolicy('rotated')), document)
        .run();
      assert.equal((await userinfo(revIssued.access)).status, 403);
      await DB.prepare('UPDATE identity_document SET policy_hash=? WHERE document_id=?')
        .bind(hash(policy), document)
        .run();
      assert.equal((await userinfo(revIssued.access)).status, 200);

      // 10. Irreversible document revocation triggers release erasure (stays 403 even if flipped back).
      await DB.prepare('UPDATE identity_document SET revoked=1 WHERE document_id=?')
        .bind(document)
        .run();
      assert.equal((await userinfo(revIssued.access)).status, 403);
      await DB.prepare('UPDATE identity_document SET revoked=0 WHERE document_id=?')
        .bind(document)
        .run();
      assert.equal((await userinfo(revIssued.access)).status, 403);

      // 11. Owner epoch bump invalidates session immediately (401) and permanently revokes release.
      await DB.prepare("UPDATE account_security SET epoch=2 WHERE account_id='owner'").run();
      assert.equal((await userinfo(revIssued.access)).status, 401);
    } finally {
      await harness.close();
    }
  });

test('Passport-only link_only -> /identity & /identity/release -> OID4IDA verified_claims E2E (DG1-only and DG1+DG11)', async () => {
  const opKey = await generateKeyPair('ES256', { extractable: true });
  const client = await generateKeyPair('ES256', { extractable: true });
  const sender = await generateKeyPair('ES256', { extractable: true });
  const clientJwk = await exportJWK(client.publicKey);
  const senderJwk = await exportJWK(sender.publicKey);
  const jkt = await calculateJwkThumbprint(senderJwk);
  const publicJwk = { ...(await exportJWK(opKey.publicKey)), kid: 'op', alg: 'ES256' };
  const privateJwk = { ...(await exportJWK(opKey.privateKey)), kid: 'op', alg: 'ES256' };
  const passportFingerprint = passportPolicyFingerprint();
  const expectedPassportPolicyHash = hash(`passport:${passportFingerprint}`);
  const issuerJwk = await generateKeyPair('ES256', { extractable: true });
  const issuerPrivateJwk = {
    ...(await exportJWK(issuerJwk.privateKey)),
    kid: 'passport-issuer',
    alg: 'ES256',
  };

  const config = JSON.parse(
    await readFile(new URL('../../crates/worker/wrangler.jsonc', import.meta.url), 'utf8'),
  );
  config.assets.directory = new URL('../../assets', import.meta.url).pathname;
  config.main = new URL('../../crates/worker/build/worker/shim.mjs', import.meta.url).pathname;
  config.d1_databases[0].migrations_dir = new URL(
    '../../crates/worker/migrations',
    import.meta.url,
  ).pathname;
  config.queues.consumers = [];
  // Intentionally omit IDENTITY_TRUSTED_KEYS to verify passport-only deployments work.
  config.vars = {
    MIKAKI_ISSUER: issuer,
    OP_PRIVATE_JWK: JSON.stringify(privateJwk),
    MIKAKI_PAR_MODE: 'required',
    IDENTITY_ENABLED: 'true',
    IDENTITY_PASSPORT_ENABLED: 'true',
    IDENTITY_ISSUER_JWK: JSON.stringify(issuerPrivateJwk),
    IDENTITY_USERINFO_ENABLED: 'true',
    IDENTITY_VERIFIED_CLAIMS_ENABLED: 'true',
    IDENTITY_AGE_REQUESTS_ENABLED: 'true',
  };

  const harness = createTestHarness({
    root: new URL('../..', import.meta.url).pathname,
    workers: [
      { config },
      {
        config: {
          ...config,
          name: 'passport-completion-ok',
          vars: {
            ...config.vars,
            IDENTITY_LINK_COMPLETION_URL: 'https://send.sorane.dev/identity/complete',
          },
        },
      },
      {
        config: {
          ...config,
          name: 'passport-completion-bad',
          vars: {
            ...config.vars,
            IDENTITY_LINK_COMPLETION_URL: 'https://mikaki.test/identity/complete?secret=1',
          },
        },
      },
    ],
  });
  try {
    await harness.listen();
    const worker = harness.getWorker('mikaki-op-worker');
    const completionOkWorker = harness.getWorker('passport-completion-ok');
    const completionBadWorker = harness.getWorker('passport-completion-bad');
    await worker.applyD1Migrations('DB');
    const { DB } = await worker.getEnv();
    await activateWorkerPolicy(
      DB,
      JSON.parse(
        await readFile(new URL('../generated/worker-policy.json', import.meta.url), 'utf8'),
      ),
      {
        actor: 'identity-verified-claims-test',
        reason: 'Passport link_only OID4IDA verified_claims qualification',
      },
    );

    await DB.batch([
      DB.prepare("INSERT INTO account_security VALUES('owner',1,1)"),
      DB.prepare("INSERT INTO credential VALUES('passkey','owner',1)"),
      DB.prepare(
        "INSERT INTO client(client_id,revision,active,sector_identifier) VALUES('rp',1,1,'https://rp.example')",
      ),
      DB.prepare("INSERT INTO client_redirect_uri(client_id,redirect_uri) VALUES('rp',?)").bind(
        redirect,
      ),
      DB.prepare("INSERT INTO client_key VALUES('rp','client',1,1,'ES256',?)").bind(
        Buffer.concat([
          Buffer.from([4]),
          Buffer.from(clientJwk.x!, 'base64url'),
          Buffer.from(clientJwk.y!, 'base64url'),
        ]),
      ),
      DB.prepare("INSERT INTO signing_key VALUES('op',1,1,'ES256',?)").bind(
        JSON.stringify(publicJwk),
      ),
      DB.prepare(
        "INSERT INTO app_connection(account_id,client_id,grant_version,active) VALUES('owner','rp',1,1)",
      ),
      DB.prepare("INSERT INTO sso_session VALUES('sso','owner','passkey',1,?,0)").bind(
        now() + 7200,
      ),
      DB.prepare("INSERT INTO sso_context VALUES('sso',?,?)").bind(hash('cookie'), now()),
    ]);
    await DB.prepare(
      "UPDATE app_connection SET reviewed_redirect_uri=?,reviewed_scope='openid profile',reviewed_client_revision=1,reviewed_grant_version=1",
    )
      .bind(redirect)
      .run();

    const approveLinkOnlyPassport = async (projection: Record<string, unknown>) => {
      const tx = secret();
      await DB.prepare(
        "INSERT INTO identity_passport_transaction(tx_id,poll_hash,holder_json,projection_json,evidence_hash,policy_hash,created_at,expires_at,evidence_until,state,haip) VALUES(?1,?1,?2,?3,?4,?5,unixepoch(),unixepoch()+600,unixepoch()+3600,'pending',0)",
      )
        .bind(
          tx,
          JSON.stringify({ mode: 'link_only' }),
          JSON.stringify(projection),
          hash(`evidence:${tx}`),
          passportFingerprint,
        )
        .run();
      const view = await worker.fetch(`${issuer}/identity/passport/approve?tx=${tx}`, {
        headers: { Cookie: '__Host-op-sso=cookie' },
      });
      assert.equal(view.status, 200, await view.clone().text());
      const viewHtml = await view.text();
      const csrf = /name=csrf value='([^']+)'/.exec(viewHtml)![1];
      const approveRes = await worker.fetch(`${issuer}/identity/passport/approve`, {
        method: 'POST',
        headers: {
          Cookie: '__Host-op-sso=cookie',
          Origin: issuer,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ tx, csrf, decision: 'approve' }).toString(),
      });
      assert.equal(approveRes.status, 200, await approveRes.clone().text());
      const scrubbed = (await DB.prepare(
        'SELECT state,projection_json,evidence_hash FROM identity_passport_transaction WHERE tx_id=?',
      )
        .bind(tx)
        .first()) as { state: string; projection_json: string; evidence_hash: string } | null;
      assert.equal(scrubbed?.state, 'approved');
      assert.equal(scrubbed?.projection_json, '{}');
      assert.equal(scrubbed?.evidence_hash, '');
      const linked = (await DB.prepare(
        'SELECT policy_hash,revoked FROM identity_document WHERE document_id=?',
      )
        .bind(tx)
        .first()) as { policy_hash: string; revoked: number } | null;
      assert.equal(linked?.policy_hash, expectedPassportPolicyHash);
      assert.equal(linked?.revoked, 0);
      return tx;
    };

    const getIdentityForm = async (documentId: string) => {
      const html = await (
        await worker.fetch(`${issuer}/identity`, { headers: { Cookie: '__Host-op-sso=cookie' } })
      ).text();
      const releaseMatch = new RegExp(
        `<form method=post action=/identity/release><input type=hidden name=document value='${documentId}'><input type=hidden name=csrf value='([^']+)'`,
      ).exec(html);
      assert.ok(releaseMatch, `missing release form for ${documentId}`);
      const eraseMatch = new RegExp(
        `<form method=post action=/identity/erase><input type=hidden name=document value='${documentId}'><input type=hidden name=csrf value='([^']+)'`,
      ).exec(html);
      assert.ok(eraseMatch, `missing erase form for ${documentId}`);
      return { html, releaseCsrf: releaseMatch[1], eraseCsrf: eraseMatch[1] };
    };

    const grant = async (documentId: string, csrf: string, version: number, fields: string[]) => {
      const response = await worker.fetch(`${issuer}/identity/release`, {
        method: 'POST',
        headers: {
          Cookie: '__Host-op-sso=cookie',
          Origin: issuer,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({
          csrf,
          document: documentId,
          recipient: JSON.stringify(['rp', 1, 1, version]),
          action: 'grant',
          ...Object.fromEntries(fields.map((field) => [field, 'on'])),
        }).toString(),
        redirect: 'manual',
      });
      assert.equal(response.status, 303, await response.clone().text());
    };

    const assertion = (endpoint: string) =>
      new SignJWT({ jti: randomUUID() })
        .setProtectedHeader({ alg: 'ES256', kid: 'client' })
        .setIssuer('rp')
        .setSubject('rp')
        .setAudience(endpoint)
        .setIssuedAt(now())
        .setExpirationTime(now() + 60)
        .sign(client.privateKey);
    const push = async (raw?: string, scope = 'openid profile') => {
      const verifier = secret();
      const response = await worker.fetch(`${issuer}/par`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: 'rp',
          response_type: 'code',
          redirect_uri: redirect,
          scope,
          state: secret(),
          nonce: secret(),
          code_challenge: hash(verifier),
          code_challenge_method: 'S256',
          prompt: 'none',
          ...(raw ? { claims: raw } : {}),
          dpop_jkt: jkt,
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: await assertion(`${issuer}/par`),
        }).toString(),
      });
      return { response, verifier };
    };
    const authorize = (uri: string) =>
      worker.fetch(
        `${issuer}/authorize?${new URLSearchParams({ client_id: 'rp', request_uri: uri })}`,
        { headers: { Cookie: '__Host-op-sso=cookie' }, redirect: 'manual' },
      );
    const proof = async (method: string, endpoint: string, access?: string) =>
      new SignJWT({
        jti: randomUUID(),
        iat: now(),
        htm: method,
        htu: endpoint,
        ...(access ? { ath: hash(access) } : {}),
      })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: senderJwk })
        .sign(sender.privateKey);
    const issue = async (raw?: string, scope = 'openid profile') => {
      const { response, verifier } = await push(raw, scope);
      assert.equal(response.status, 201, await response.clone().text());
      const { request_uri: uri } = (await response.json()) as { request_uri: string };
      const authorized = await authorize(uri);
      assert.equal(authorized.status, 302, await authorized.clone().text());
      const location = new URL(authorized.headers.get('location')!);
      const code = location.searchParams.get('code');
      assert.ok(code, location.toString());
      const tokenResponse = await worker.fetch(`${issuer}/token`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          DPoP: await proof('POST', `${issuer}/token`),
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: 'rp',
          redirect_uri: redirect,
          code,
          code_verifier: verifier,
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: await assertion(`${issuer}/token`),
        }).toString(),
      });
      assert.equal(tokenResponse.status, 200, await tokenResponse.clone().text());
      const token = (await tokenResponse.json()) as { access_token: string };
      return { access: token.access_token, code };
    };
    const userinfo = async (access: string, accept = 'application/json') =>
      worker.fetch(`${issuer}/userinfo`, {
        headers: {
          Authorization: `DPoP ${access}`,
          DPoP: await proof('GET', `${issuer}/userinfo`, access),
          Accept: accept,
        },
      });

    // --- DG1-only Passport ---
    const dg1Doc = await approveLinkOnlyPassport({
      name_mrz: 'MIKAKI TARO',
      issuing_state: 'JPN',
      nationality: 'JPN',
      birth_date_mrz: '080101',
      expiry_date_mrz: '350101',
      sex_mrz: 'M',
    });
    const dg1Form = await getIdentityForm(dg1Doc);
    assert.ok(dg1Form.html.includes('<dt>国籍</dt><dd>JPN</dd>'));
    assert.ok(dg1Form.html.includes('name=nationality value=on'));

    await grant(dg1Doc, dg1Form.releaseCsrf, 0, [
      'name',
      'nationality',
      'age_over_18',
      'address',
      'document_expiry_date',
    ]);
    const dg1Issued = await issue(vcClaims({ name: null, nationality: null }));
    const dg1Res = await userinfo(dg1Issued.access);
    assert.equal(dg1Res.status, 200, await dg1Res.clone().text());
    const dg1Text = await dg1Res.text();
    const dg1Body = JSON.parse(dg1Text) as Record<string, any>;
    assert.equal(dg1Body.verified_claims.verification.trust_framework, TRUST_FRAMEWORK);
    assert.equal(
      dg1Body.verified_claims.verification.evidence[0].document_details.type,
      'passport',
    );
    assert.equal(
      dg1Body.verified_claims.verification.evidence[0].document_details.date_of_expiry,
      undefined,
    );
    assert.deepEqual(
      dg1Body.verified_claims.verification.evidence[0].mikaki_assurance.checked_data_groups,
      [1],
    );
    assert.equal(
      dg1Body.verified_claims.verification.evidence[0].mikaki_assurance.live_possession_verified,
      false,
    );
    assert.deepEqual(dg1Body.verified_claims.claims, {
      name: 'MIKAKI TARO',
      nationality: 'JPN',
    });
    assert.equal(dg1Body.mikaki_linked_document, undefined);
    const dg1Audit = (await DB.prepare(
      'SELECT response_digest FROM identity_age_audit WHERE code_hash=?',
    )
      .bind(codeHash(dg1Issued.code))
      .first()) as { response_digest: string } | null;
    assert.equal(dg1Audit?.response_digest, hash(dg1Text));

    // DG1-only refuses age_over_18, address, and document_expiry_date even when consented.
    for (const unavailableClaim of ['age_over_18', 'address', 'document_expiry_date']) {
      const { response: parRes } = await push(vcClaims({ [unavailableClaim]: null }));
      assert.equal(parRes.status, 201);
      const uri = ((await parRes.json()) as { request_uri: string }).request_uri;
      const authRes = await authorize(uri);
      assert.equal(authRes.status, 302);
      const err = new URL(authRes.headers.get('location')!).searchParams.get('error');
      assert.equal(err, 'access_denied', `expected access_denied for ${unavailableClaim}`);
    }

    // Ordinary openid token must succeed (no 500/503) and never leak mikaki_linked_document.
    await DB.prepare(
      "UPDATE app_connection SET reviewed_scope='openid' WHERE account_id='owner' AND client_id='rp'",
    ).run();
    const plainIssued = await issue(undefined, 'openid');
    await DB.prepare(
      "UPDATE app_connection SET reviewed_scope='openid profile' WHERE account_id='owner' AND client_id='rp'",
    ).run();
    const plainRes = await userinfo(plainIssued.access);
    assert.equal(plainRes.status, 200, await plainRes.clone().text());
    const plainBody = (await plainRes.json()) as Record<string, any>;
    assert.ok(plainBody.sub);
    assert.equal(plainBody.mikaki_linked_document, undefined);

    // Legacy IDENTITY_AGE_REQUESTS_ENABLED (LinkedAge) cannot use the linked Passport.
    const legacyAgeClaims = JSON.stringify({
      userinfo: {
        mikaki_linked_document: {
          attributes: { ':age_over_18': null },
        },
      },
      _asc: {
        transformed_claims: {
          age_over_18: { claim: 'birthdate', fn: ['years_ago', ['gte', 18]] },
        },
      },
    });
    const { response: legacyPar } = await push(legacyAgeClaims);
    assert.equal(legacyPar.status, 201);
    const legacyUri = ((await legacyPar.json()) as { request_uri: string }).request_uri;
    const legacyAuth = await authorize(legacyUri);
    assert.equal(legacyAuth.status, 302);
    assert.equal(
      new URL(legacyAuth.headers.get('location')!).searchParams.get('error'),
      'consent_required',
    );

    // --- DG1+DG11 Passport ---
    const dg11Doc = await approveLinkOnlyPassport({
      name_mrz: 'MIKAKI TARO',
      issuing_state: 'JPN',
      nationality: 'JPN',
      birth_date_mrz: '080101',
      expiry_date_mrz: '350101',
      sex_mrz: 'M',
      birth_date_full: '2008-01-01',
      full_name_dg11: 'MIKAKI TARO DG11',
    });
    const dg11Form = await getIdentityForm(dg11Doc);
    // Changing app_connection.reviewed_scope fires identity_release_connection_change (version 1 -> 2).
    const releaseBeforeDg11 = (await DB.prepare(
      "SELECT version FROM identity_claim_release WHERE account_id='owner' AND client_id='rp'",
    ).first()) as { version: number } | null;
    assert.equal(releaseBeforeDg11?.version, 2);
    await grant(dg11Doc, dg11Form.releaseCsrf, releaseBeforeDg11.version, [
      'name',
      'nationality',
      'age_over_18',
      'age_over_20',
    ]);

    const dg11Age = await issue(vcClaims({ age_over_18: null, age_over_20: null }));
    const dg11JwtRes = await userinfo(dg11Age.access, 'application/jwt');
    assert.equal(dg11JwtRes.status, 200, await dg11JwtRes.clone().text());
    assert.match(dg11JwtRes.headers.get('content-type')!, /^application\/jwt$/);
    const dg11Jwt = await jwtVerify(await dg11JwtRes.text(), opKey.publicKey, {
      issuer,
      audience: 'rp',
      algorithms: ['ES256'],
    });
    const dg11Vc = dg11Jwt.payload.verified_claims as Record<string, any>;
    assert.equal(dg11Vc.verification.trust_framework, TRUST_FRAMEWORK);
    assert.deepEqual(dg11Vc.verification.evidence[0].mikaki_assurance.checked_data_groups, [1, 11]);
    assert.deepEqual(dg11Vc.claims, { age_over_18: true, age_over_20: false });

    const dg11Name = await issue(vcClaims({ name: null, nationality: null }));
    const dg11NameRes = await userinfo(dg11Name.access);
    assert.equal(dg11NameRes.status, 200, await dg11NameRes.clone().text());
    const dg11NameBody = (await dg11NameRes.json()) as Record<string, any>;
    assert.deepEqual(dg11NameBody.verified_claims.claims, {
      name: 'MIKAKI TARO DG11',
      nationality: 'JPN',
    });

    // CRL policy hash rotation immediately fails closed (403); restoring re-admits access.
    await DB.prepare('UPDATE identity_document SET policy_hash=? WHERE document_id=?')
      .bind(hash('passport:rotated'), dg11Doc)
      .run();
    assert.equal((await userinfo(dg11Age.access)).status, 403);
    await DB.prepare('UPDATE identity_document SET policy_hash=? WHERE document_id=?')
      .bind(expectedPassportPolicyHash, dg11Doc)
      .run();
    assert.equal((await userinfo(dg11Age.access)).status, 200);

    // /identity/erase revokes linked Passport release and scrubs stored document_json.
    const eraseRes = await worker.fetch(`${issuer}/identity/erase`, {
      method: 'POST',
      headers: {
        Cookie: '__Host-op-sso=cookie',
        Origin: issuer,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        document: dg11Doc,
        csrf: dg11Form.eraseCsrf,
      }).toString(),
      redirect: 'manual',
    });
    assert.equal(eraseRes.status, 303, await eraseRes.clone().text());
    assert.equal((await userinfo(dg11Age.access)).status, 403);
    const erased = (await DB.prepare(
      'SELECT revoked,document_json FROM identity_document WHERE document_id=?',
    )
      .bind(dg11Doc)
      .first()) as { revoked: number; document_json: string } | null;
    assert.equal(erased?.revoked, 1);
    assert.equal(erased?.document_json, '{}');

    // Optional IDENTITY_LINK_COMPLETION_URL: valid cross-domain URL renders return link; invalid fails closed before mutation.
    const seedLinkOnly = async (target: typeof worker, name: string) => {
      const tx = secret();
      await DB.prepare(
        "INSERT INTO identity_passport_transaction(tx_id,poll_hash,holder_json,projection_json,evidence_hash,policy_hash,created_at,expires_at,evidence_until,state,haip) VALUES(?1,?1,?2,?3,?4,?5,unixepoch(),unixepoch()+600,unixepoch()+3600,'pending',0)",
      )
        .bind(
          tx,
          JSON.stringify({ mode: 'link_only' }),
          JSON.stringify({
            name_mrz: name,
            issuing_state: 'JPN',
            nationality: 'JPN',
            birth_date_mrz: '080101',
            expiry_date_mrz: '350101',
            sex_mrz: 'M',
          }),
          hash(`evidence:${tx}`),
          passportFingerprint,
        )
        .run();
      const view = await target.fetch(`${issuer}/identity/passport/approve?tx=${tx}`, {
        headers: { Cookie: '__Host-op-sso=cookie' },
      });
      assert.equal(view.status, 200, await view.clone().text());
      const csrf = /name=csrf value='([^']+)'/.exec(await view.text())![1];
      const approveRes = await target.fetch(`${issuer}/identity/passport/approve`, {
        method: 'POST',
        headers: {
          Cookie: '__Host-op-sso=cookie',
          Origin: issuer,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ tx, csrf, decision: 'approve' }).toString(),
      });
      return { tx, approveRes };
    };

    const defaultLink = await seedLinkOnly(worker, 'DEFAULT LINK');
    assert.equal(defaultLink.approveRes.status, 200);
    assert.ok(!(await defaultLink.approveRes.text()).includes('アプリに戻る'));

    const okLink = await seedLinkOnly(completionOkWorker, 'RETURN OK');
    assert.equal(okLink.approveRes.status, 200);
    assert.equal(okLink.approveRes.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(okLink.approveRes.headers.get('x-content-type-options'), 'nosniff');
    const okHtml = await okLink.approveRes.text();
    assert.ok(
      okHtml.includes(
        "<a href='https://send.sorane.dev/identity/complete' rel='noopener noreferrer'>アプリに戻る</a>",
      ),
      okHtml,
    );

    const badLink = await seedLinkOnly(completionBadWorker, 'RETURN BAD');
    assert.equal(badLink.approveRes.status, 503);
    const badRow = (await DB.prepare(
      'SELECT state FROM identity_passport_transaction WHERE tx_id=?',
    )
      .bind(badLink.tx)
      .first()) as { state: string } | null;
    assert.equal(badRow?.state, 'pending');
    const badDoc = await DB.prepare('SELECT document_id FROM identity_document WHERE document_id=?')
      .bind(badLink.tx)
      .first();
    assert.equal(badDoc, null);
  } finally {
    await harness.close();
  }
});
