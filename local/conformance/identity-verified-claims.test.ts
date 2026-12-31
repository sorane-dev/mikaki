import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { calculateJwkThumbprint, exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose';
import { createTestHarness } from 'wrangler';
import { activateWorkerPolicy } from '../../scripts/worker-policy-store.ts';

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
