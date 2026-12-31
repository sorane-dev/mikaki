import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const nativeBin =
  process.env.FIDO_NATIVE_SERVER_BIN ??
  join(repoRoot, 'target', 'debug', 'examples', 'conformance_server');
const wasmBundlePath = join(
  repoRoot,
  'crates',
  'browser-wasm',
  'pkg',
  'mikaki_browser_wasm_bg.wasm',
);
const expectedAlgorithms = [-7, -8, -257, -65535, -37, -38, -39, -258, -259, -35, -36, -47];

interface MdsFixtureCase {
  name: string;
  ok: boolean;
  input: Record<string, unknown>;
}

const mdsCases: MdsFixtureCase[] = JSON.parse(
  readFileSync(join(repoRoot, 'crates', 'webauthn', 'testdata', 'mds-operations.json'), 'utf8'),
);

function getMdsFixture(name: string): Record<string, unknown> {
  const found = mdsCases.find((c) => c.name === name);
  assert.ok(found, `Missing MDS fixture case: ${name}`);
  return structuredClone(found.input);
}

function sha256(input: string | Buffer): Buffer {
  return createHash('sha256').update(input).digest();
}

// Minimal deterministic CBOR encoder sufficient for none-attestation and ES256 COSE keys.
function encodeCborHead(major: number, value: number): Buffer {
  if (value < 24) return Buffer.from([(major << 5) | value]);
  if (value <= 0xff) return Buffer.from([(major << 5) | 24, value]);
  const buf = Buffer.alloc(3);
  buf[0] = (major << 5) | 25;
  buf.writeUInt16BE(value, 1);
  return buf;
}

function encodeCbor(value: unknown): Buffer {
  if (typeof value === 'number' && Number.isInteger(value)) {
    return value >= 0 ? encodeCborHead(0, value) : encodeCborHead(1, -1 - value);
  }
  if (Buffer.isBuffer(value)) {
    return Buffer.concat([encodeCborHead(2, value.length), value]);
  }
  if (typeof value === 'string') {
    const utf8 = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeCborHead(3, utf8.length), utf8]);
  }
  if (value instanceof Map) {
    const parts: Buffer[] = [encodeCborHead(5, value.size)];
    for (const [k, v] of value.entries()) {
      parts.push(encodeCbor(k), encodeCbor(v));
    }
    return Buffer.concat(parts);
  }
  throw new Error(`Unsupported CBOR value type: ${typeof value}`);
}

function createPasskeyFixture() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('Generated P-256 JWK is missing x or y coordinate');
  }
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  const credId = randomBytes(16);
  const coseKey = encodeCbor(
    new Map<number, number | Buffer>([
      [1, 2], // kty: EC2
      [3, -7], // alg: ES256
      [-1, 1], // crv: P-256
      [-2, x],
      [-3, y],
    ]),
  );

  const buildRegistration = (challenge: string, origin: string) => {
    const rpIdHash = sha256('localhost');
    const flags = Buffer.from([0x45]); // UP | UV | AT
    const signCount = Buffer.alloc(4);
    const aaguid = Buffer.alloc(16);
    const credIdLen = Buffer.alloc(2);
    credIdLen.writeUInt16BE(credId.length, 0);
    const authData = Buffer.concat([
      rpIdHash,
      flags,
      signCount,
      aaguid,
      credIdLen,
      credId,
      coseKey,
    ]);
    const attestationObject = encodeCbor(
      new Map<string, unknown>([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', authData],
      ]),
    );
    const clientDataJSON = Buffer.from(
      JSON.stringify({ type: 'webauthn.create', challenge, origin }),
    );
    return {
      id: credId.toString('base64url'),
      rawId: credId.toString('base64url'),
      type: 'public-key',
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        attestationObject: attestationObject.toString('base64url'),
      },
    };
  };

  const buildAssertion = (
    challenge: string,
    origin: string,
    counter: number,
    options?: { flags?: number; userHandle?: string; tamperSignature?: boolean },
  ) => {
    const rpIdHash = sha256('localhost');
    const flags = Buffer.from([options?.flags ?? 0x05]); // default UP | UV
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(counter, 0);
    const authData = Buffer.concat([rpIdHash, flags, signCount]);
    const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin }));
    const signed = Buffer.concat([authData, sha256(clientDataJSON)]);
    const sig = Buffer.from(sign('sha256', signed, privateKey));
    if (options?.tamperSignature) {
      sig[sig.length - 1] ^= 0xff;
    }
    return {
      id: credId.toString('base64url'),
      rawId: credId.toString('base64url'),
      type: 'public-key',
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        authenticatorData: authData.toString('base64url'),
        signature: sig.toString('base64url'),
        ...(options?.userHandle !== undefined ? { userHandle: options.userHandle } : {}),
      },
    };
  };

  return {
    credId: credId.toString('base64url'),
    buildRegistration,
    buildAssertion,
  };
}

async function reserveLoopbackPort(): Promise<number> {
  const server = createNetServer();
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen({ port: 0, host: '::1' }, () => resolve());
  });
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const port = address.port;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

interface HttpResult {
  status: number;
  cookie?: string;
  json: Record<string, unknown>;
}

function postJson(
  port: number,
  path: string,
  body: unknown,
  options?: { cookie?: string; host?: string },
): Promise<HttpResult> {
  const payload = JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        hostname: '::1',
        port,
        path,
        method: 'POST',
        timeout: 5000,
        headers: {
          Host: options?.host ?? `localhost:${port}`,
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
          ...(options?.cookie ? { Cookie: options.cookie } : {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const setCookie = res.headers['set-cookie']?.[0];
          const cookie = setCookie ? setCookie.split(';', 1)[0] : undefined;
          resolve({
            status: res.statusCode ?? 500,
            cookie,
            json: JSON.parse(text) as Record<string, unknown>,
          });
        });
      },
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error(`HTTP timeout for ${path}`)));
    req.end(payload);
  });
}

type AdapterKind = 'native' | 'wasm';

function spawnAdapter(
  kind: AdapterKind,
  env: Record<string, string>,
): { child: ChildProcess; getOutput: () => string } {
  const cmd = kind === 'native' ? nativeBin : process.execPath;
  const args = kind === 'native' ? [] : [join(repoRoot, 'local', 'conformance', 'server.ts')];
  const child = spawn(cmd, args, {
    cwd: repoRoot,
    env: {
      ...process.env,
      ...env,
      ...(kind === 'native' ? { FIDO_DB: 'memory' } : { FIDO_TARGET: 'wasm' }),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  const append = (chunk: Buffer) => {
    output = (output + chunk.toString('utf8')).slice(-8192);
  };
  child.stdout?.on('data', append);
  child.stderr?.on('data', append);
  return { child, getOutput: () => output };
}

async function stopChild(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const closed = once(child, 'exit');
  child.kill('SIGTERM');
  const timer = setTimeout(() => {
    if (child.exitCode === null) child.kill('SIGKILL');
  }, 3000);
  try {
    await closed;
  } finally {
    clearTimeout(timer);
  }
}

async function waitForReady(
  child: ChildProcess,
  port: number,
  getOutput: () => string,
): Promise<void> {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Adapter exited prematurely (${child.exitCode}): ${getOutput()}`);
    }
    try {
      const res = await postJson(port, '/attestation/options', { username: 'probe-ready' });
      if (res.status === 200) return;
    } catch {
      // Wait for listener startup.
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Adapter did not become ready on [::1]:${port}: ${getOutput()}`);
}

async function withFixtureDirs(
  mdsFixture: Record<string, unknown>,
  run: (dirs: { metadataDir: string; mdsDir: string }) => Promise<void>,
): Promise<void> {
  const base = await mkdtemp(join(tmpdir(), 'mikaki-fido2-adapter-'));
  const metadataDir = join(base, 'metadata');
  const mdsDir = join(base, 'mds');
  const { mkdir } = await import('node:fs/promises');
  await mkdir(metadataDir, { recursive: true });
  await mkdir(mdsDir, { recursive: true });
  await writeFile(join(mdsDir, 'blob.json'), JSON.stringify(mdsFixture));
  try {
    await run({ metadataDir, mdsDir });
  } finally {
    await rm(base, { recursive: true, force: true });
  }
}

for (const kind of ['native', 'wasm'] as const) {
  test(`FIDO2 Server ${kind} adapter enforces MDS profiles and 4-route WebAuthn contracts`, async (t) => {
    if (kind === 'native' && !existsSync(nativeBin)) {
      throw new Error(
        `Native conformance_server binary not found at ${nativeBin}; build it with cargo build --locked -p mikaki-browser-wasm --example conformance_server`,
      );
    }
    if (kind === 'wasm' && !existsSync(wasmBundlePath)) {
      if (process.env.FIDO_SKIP_MISSING_WASM === '1') {
        t.skip('crates/browser-wasm/pkg bundle not built in this local environment');
        return;
      }
      throw new Error(
        `Wasm bundle not found at ${wasmBundlePath}; build it with npm run build:wasm`,
      );
    }

    // 1. Strict mds3.1.1 rejects legacy (missing iat) and invalid-algorithm BLOBs at startup.
    for (const badFixture of ['RS256 legacy', 'ES256 algorithm mismatch']) {
      await withFixtureDirs(getMdsFixture(badFixture), async ({ metadataDir, mdsDir }) => {
        const port = await reserveLoopbackPort();
        const { child } = spawnAdapter(kind, {
          FIDO_PORT: String(port),
          FIDO_MDS_PROFILE: 'mds3.1.1',
          FIDO_METADATA_DIR: metadataDir,
          FIDO_MDS_DIR: mdsDir,
        });
        try {
          const [code] = await Promise.race([
            once(child, 'exit'),
            new Promise<[number]>((_, reject) =>
              setTimeout(
                () => reject(new Error(`${kind} server did not reject ${badFixture}`)),
                8000,
              ),
            ),
          ]);
          assert.notEqual(code, 0, `${kind} must exit non-zero for ${badFixture} under mds3.1.1`);
        } finally {
          await stopChild(child);
        }
      });
    }

    // 2. Explicit mds3.0 accepts the legacy fixture BLOB.
    await withFixtureDirs(getMdsFixture('RS256 legacy'), async ({ metadataDir, mdsDir }) => {
      const port = await reserveLoopbackPort();
      const { child, getOutput } = spawnAdapter(kind, {
        FIDO_PORT: String(port),
        FIDO_MDS_PROFILE: 'mds3.0',
        FIDO_METADATA_DIR: metadataDir,
        FIDO_MDS_DIR: mdsDir,
      });
      try {
        await waitForReady(child, port, getOutput);
        const res = await postJson(port, '/attestation/options', { username: 'legacy-check' });
        assert.equal(res.status, 200);
        assert.equal(res.json.status, 'ok');
      } finally {
        await stopChild(child);
      }
    });

    // 3. Full 4-route FIDO2 ceremony and negative checks under strict mds3.1.1.
    await withFixtureDirs(getMdsFixture('RS256 number 1'), async ({ metadataDir, mdsDir }) => {
      const port = await reserveLoopbackPort();
      const origin = `http://localhost:${port}`;
      const { child, getOutput } = spawnAdapter(kind, {
        FIDO_PORT: String(port),
        FIDO_MDS_PROFILE: 'mds3.1.1',
        FIDO_METADATA_DIR: metadataDir,
        FIDO_MDS_DIR: mdsDir,
      });
      const passkey = createPasskeyFixture();
      try {
        await waitForReady(child, port, getOutput);

        // Wrong Host header rejected.
        const badHost = await postJson(
          port,
          '/attestation/options',
          { username: 'alice' },
          { host: 'evil.example' },
        );
        assert.equal(badHost.status, 400);
        assert.equal(badHost.json.status, 'failed');

        // Registration options advertise all 12 supported algorithms.
        const regOpts = await postJson(port, '/attestation/options', {
          username: 'alice',
          displayName: 'Alice Test',
          attestation: 'none',
          authenticatorSelection: { userVerification: 'required', residentKey: 'required' },
        });
        assert.equal(regOpts.status, 200);
        assert.equal(regOpts.json.status, 'ok');
        assert.ok(regOpts.cookie?.startsWith('fido2_reg_session='));
        assert.equal((regOpts.json.rp as Record<string, unknown>).id, 'localhost');
        const userId = (regOpts.json.user as Record<string, unknown>).id as string;
        const pubKeyCredParams = regOpts.json.pubKeyCredParams as Array<{ alg: number }>;
        assert.deepEqual(
          pubKeyCredParams.map((p) => p.alg),
          expectedAlgorithms,
        );

        // Missing cookie rejected.
        const regPayload = passkey.buildRegistration(regOpts.json.challenge as string, origin);
        const noCookie = await postJson(port, '/attestation/result', regPayload);
        assert.equal(noCookie.status, 400);
        assert.equal(noCookie.json.status, 'failed');

        // Valid registration succeeds.
        const regRes = await postJson(port, '/attestation/result', regPayload, {
          cookie: regOpts.cookie,
        });
        assert.equal(regRes.status, 200);
        assert.equal(regRes.json.status, 'ok');

        // Replaying the same registration ceremony cookie fails.
        const regReplay = await postJson(port, '/attestation/result', regPayload, {
          cookie: regOpts.cookie,
        });
        assert.equal(regReplay.status, 400);
        assert.equal(regReplay.json.status, 'failed');

        // Duplicate credential ID for another user fails.
        const bobOpts = await postJson(port, '/attestation/options', {
          username: 'bob',
          attestation: 'none',
        });
        assert.equal(bobOpts.status, 200);
        const bobDup = await postJson(
          port,
          '/attestation/result',
          passkey.buildRegistration(bobOpts.json.challenge as string, origin),
          { cookie: bobOpts.cookie },
        );
        assert.equal(bobDup.status, 400);
        assert.equal(bobDup.json.status, 'failed');

        // Identified assertion succeeds with signCount=1.
        const authOpts1 = await postJson(port, '/assertion/options', {
          username: 'alice',
          userVerification: 'required',
        });
        assert.equal(authOpts1.status, 200);
        assert.ok(authOpts1.cookie?.startsWith('fido2_auth_session='));
        const allowList = authOpts1.json.allowCredentials as Array<{ id: string }>;
        assert.deepEqual(
          allowList.map((entry) => entry.id),
          [passkey.credId],
        );
        const auth1 = await postJson(
          port,
          '/assertion/result',
          passkey.buildAssertion(authOpts1.json.challenge as string, origin, 1, {
            userHandle: userId,
          }),
          { cookie: authOpts1.cookie },
        );
        assert.equal(auth1.status, 200);
        assert.equal(auth1.json.status, 'ok');

        // Non-increasing signCount=1 fails.
        const authOptsReplay = await postJson(port, '/assertion/options', {
          username: 'alice',
          userVerification: 'required',
        });
        assert.equal(authOptsReplay.status, 200);
        const authReplay = await postJson(
          port,
          '/assertion/result',
          passkey.buildAssertion(authOptsReplay.json.challenge as string, origin, 1, {
            userHandle: userId,
          }),
          { cookie: authOptsReplay.cookie },
        );
        assert.equal(authReplay.status, 400);
        assert.equal(authReplay.json.status, 'failed');

        // Strictly increasing signCount=2 succeeds.
        const authOpts2 = await postJson(port, '/assertion/options', {
          username: 'alice',
          userVerification: 'required',
        });
        const auth2 = await postJson(
          port,
          '/assertion/result',
          passkey.buildAssertion(authOpts2.json.challenge as string, origin, 2, {
            userHandle: userId,
          }),
          { cookie: authOpts2.cookie },
        );
        assert.equal(auth2.status, 200);
        assert.equal(auth2.json.status, 'ok');

        // Discoverable assertion with userHandle and signCount=3 succeeds.
        const discOpts = await postJson(port, '/assertion/options', {
          userVerification: 'required',
        });
        assert.equal(discOpts.status, 200);
        const discRes = await postJson(
          port,
          '/assertion/result',
          passkey.buildAssertion(discOpts.json.challenge as string, origin, 3, {
            userHandle: userId,
          }),
          { cookie: discOpts.cookie },
        );
        assert.equal(discRes.status, 200);
        assert.equal(discRes.json.status, 'ok');

        // Negative controls: wrong challenge, tampered signature, UV required with UP-only flag.
        const negChallengeOpts = await postJson(port, '/assertion/options', {
          username: 'alice',
          userVerification: 'required',
        });
        const negChallenge = await postJson(
          port,
          '/assertion/result',
          passkey.buildAssertion(randomBytes(32).toString('base64url'), origin, 4, {
            userHandle: userId,
          }),
          { cookie: negChallengeOpts.cookie },
        );
        assert.equal(negChallenge.status, 400);

        const negSigOpts = await postJson(port, '/assertion/options', {
          username: 'alice',
          userVerification: 'required',
        });
        const negSig = await postJson(
          port,
          '/assertion/result',
          passkey.buildAssertion(negSigOpts.json.challenge as string, origin, 4, {
            userHandle: userId,
            tamperSignature: true,
          }),
          { cookie: negSigOpts.cookie },
        );
        assert.equal(negSig.status, 400);

        const negUvOpts = await postJson(port, '/assertion/options', {
          username: 'alice',
          userVerification: 'required',
        });
        const negUv = await postJson(
          port,
          '/assertion/result',
          passkey.buildAssertion(negUvOpts.json.challenge as string, origin, 4, {
            userHandle: userId,
            flags: 0x01, // UP only, UV unset
          }),
          { cookie: negUvOpts.cookie },
        );
        assert.equal(negUv.status, 400);
      } finally {
        await stopChild(child);
      }
    });
  });
}
