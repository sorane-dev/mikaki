import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { request as httpsRequest } from 'node:https';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  evaluateOidcConformanceRun,
  formatOidcConformanceSummaryMarkdown,
  loadOidcBaseline,
  resolveOidcCliArgs,
  type OidcConformanceEvidence,
  type OidcModuleRun,
  type OidcSuiteServerInfo,
} from './oidc-conformance-policy.ts';

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const generatedDir = resolve(repoRoot, 'local/generated');
const certKeyPath = resolve(generatedDir, 'oidf-local.key');
const certPath = resolve(generatedDir, 'oidf-local.crt');

const FINGERPRINT_FILES = [
  'crates/worker/build/worker/shim.mjs',
  'crates/worker/build/index.js',
  'crates/worker/build/index_bg.wasm',
  'local/generated/worker-policy.json',
  'Cargo.lock',
  'package-lock.json',
];

function extractSuiteInfo(raw: unknown): OidcSuiteServerInfo {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { version: null, revision: null, tag: null, build_time: null };
  }
  const obj = raw as Record<string, unknown>;
  return {
    version: typeof obj.version === 'string' ? obj.version : null,
    revision: typeof obj.revision === 'string' ? obj.revision : null,
    tag: typeof obj.tag === 'string' ? obj.tag : null,
    build_time: typeof obj.build_time === 'string' ? obj.build_time : null,
  };
}

// Self-signed TLS exception is scoped strictly to this loopback readiness probe.
function fetchSuiteServerInfo(suiteUrl: string): Promise<OidcSuiteServerInfo> {
  const target = new URL('/api/server', suiteUrl);
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpsRequest(
      {
        hostname: target.hostname,
        port: target.port || 443,
        path: target.pathname,
        method: 'GET',
        rejectUnauthorized: false,
        timeout: 5_000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
            try {
              const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
              resolvePromise(extractSuiteInfo(parsed));
            } catch (error) {
              rejectPromise(error);
            }
          } else {
            rejectPromise(
              new Error(`Suite readiness returned HTTP ${res.statusCode ?? 'unknown'}`),
            );
          }
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('Suite readiness request timed out')));
    req.on('error', rejectPromise);
    req.end();
  });
}

async function waitForSuite(suiteUrl: string, timeoutMs = 120_000): Promise<OidcSuiteServerInfo> {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      const info = await fetchSuiteServerInfo(suiteUrl);
      console.log(
        `OIDF suite ready at ${suiteUrl} (version=${info.version ?? 'unknown'}, revision=${info.revision ?? 'unknown'})`,
      );
      return info;
    } catch (error) {
      lastError = error;
      await new Promise((r) => setTimeout(r, 2_000));
    }
  }
  throw new Error(
    `OIDF suite did not become ready within ${timeoutMs}ms: ${lastError instanceof Error ? lastError.message : String(lastError)}`,
  );
}

async function generateDisposableTlsCert(): Promise<void> {
  await mkdir(generatedDir, { recursive: true, mode: 0o700 });
  await execFileAsync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-days',
    '1',
    '-keyout',
    certKeyPath,
    '-out',
    certPath,
    '-subj',
    '/CN=host.docker.internal',
    '-addext',
    'subjectAltName=DNS:host.docker.internal,DNS:localhost',
  ]);
}

async function startFixtureWorker(options: {
  fixtureProfile: 'conformance' | 'fapi2';
  requiresBackchannelTlsException: boolean;
}): Promise<ChildProcess> {
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (options.fixtureProfile === 'fapi2') {
    env.MIKAKI_OIDF_PROFILE = 'fapi2';
  } else {
    delete env.MIKAKI_OIDF_PROFILE;
  }
  // Only enable the test-process TLS exception for the Back-Channel plan, where
  // the suite's self-signed certificate is issued to localhost instead of suite-frontend.
  if (options.requiresBackchannelTlsException) {
    env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  } else {
    delete env.NODE_TLS_REJECT_UNAUTHORIZED;
  }

  const child = spawn(process.execPath, ['local/conformance/oidf-local-worker.ts'], {
    cwd: repoRoot,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  await new Promise<void>((resolvePromise, rejectPromise) => {
    let settled = false;
    const timeout = setTimeout(() => {
      if (!settled) {
        settled = true;
        rejectPromise(new Error('Timed out waiting for oidf-local-worker.ts to listen'));
      }
    }, 60_000);

    let buffer = '';
    child.stdout?.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      process.stdout.write(text);
      buffer += text;
      if (!settled && buffer.includes('mikaki local conformance worker listening at')) {
        settled = true;
        clearTimeout(timeout);
        resolvePromise();
      }
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      process.stderr.write(chunk.toString('utf8'));
    });
    child.once('error', (error) => {
      if (!settled) {
        settled = true;
        clearTimeout(timeout);
        rejectPromise(error);
      }
    });
    child.once('exit', (code, signal) => {
      if (!settled) {
        settled = true;
        clearTimeout(timeout);
        rejectPromise(
          new Error(
            `oidf-local-worker.ts exited before listening (code=${code ?? 'null'}, signal=${signal ?? 'null'})`,
          ),
        );
      }
    });
  });

  return child;
}

async function stopChild(child: ChildProcess | undefined): Promise<void> {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  await new Promise<void>((resolvePromise) => {
    const forceKill = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
      }
    }, 5_000);
    child.once('exit', () => {
      clearTimeout(forceKill);
      resolvePromise();
    });
    child.kill('SIGTERM');
  });
}

async function runDriver(options: {
  modulesArg: string;
  planName: string;
  suiteUrl: string;
  summaryPath: string;
}): Promise<number> {
  await mkdir(dirname(options.summaryPath), { recursive: true });
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(
      process.execPath,
      ['local/conformance/run-passkey-oidf.ts', options.modulesArg, '1', options.planName],
      {
        cwd: repoRoot,
        env: {
          ...process.env,
          MIKAKI_OIDF_SUITE_URL: options.suiteUrl,
          MIKAKI_OIDF_SUMMARY_PATH: options.summaryPath,
        },
        stdio: 'inherit',
      },
    );
    child.once('error', rejectPromise);
    child.once('exit', (code) => resolvePromise(code ?? 1));
  });
}

async function collectFingerprints(): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const relPath of FINGERPRINT_FILES) {
    try {
      const content = await readFile(resolve(repoRoot, relPath));
      out[relPath] = createHash('sha256').update(content).digest('hex');
    } catch {
      // Omit optional absent files rather than failing fingerprint collection.
    }
  }
  return out;
}

async function getSourceCommit(): Promise<string> {
  try {
    const { stdout } = await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot });
    return stdout.trim();
  } catch {
    return 'unknown';
  }
}

async function main(): Promise<void> {
  const baseline = await loadOidcBaseline();
  const args = resolveOidcCliArgs(process.argv.slice(2), baseline);
  const planSpec = baseline.plans[args.planKey];
  const outputDir = resolve(repoRoot, args.outputDir);
  const driverSummaryPath = resolve(generatedDir, `oidf-ci-summary-${args.planKey}.json`);
  await mkdir(outputDir, { recursive: true });
  await rm(driverSummaryPath, { force: true });

  const suiteInfoFromProbe = await waitForSuite(args.suiteUrl);
  await generateDisposableTlsCert();

  const modulesArg = args.mode === 'full' ? 'all' : planSpec.smokeModules.join(',');
  let fixture: ChildProcess | undefined;
  let driverExitCode = 1;
  try {
    fixture = await startFixtureWorker({
      fixtureProfile: planSpec.fixtureProfile,
      requiresBackchannelTlsException: planSpec.requiresBackchannelTlsException,
    });
    driverExitCode = await runDriver({
      modulesArg,
      planName: planSpec.planName,
      suiteUrl: args.suiteUrl,
      summaryPath: driverSummaryPath,
    });
  } finally {
    await stopChild(fixture);
  }

  const rawDriverSummary = JSON.parse(await readFile(driverSummaryPath, 'utf8')) as {
    planId?: string;
    suite?: unknown;
    results?: OidcModuleRun[];
  };
  const results = rawDriverSummary.results ?? [];
  const suiteInfo =
    rawDriverSummary.suite !== undefined
      ? extractSuiteInfo(rawDriverSummary.suite)
      : suiteInfoFromProbe;

  const evaluation = evaluateOidcConformanceRun(args.planKey, planSpec, results, args.mode);
  const evidence: OidcConformanceEvidence = {
    generatedAt: new Date().toISOString(),
    sourceCommit: await getSourceCommit(),
    suite: suiteInfo,
    expectedSuiteVersion: baseline.suite.expectedVersion,
    fingerprints: await collectFingerprints(),
    evaluation,
  };
  const markdown = formatOidcConformanceSummaryMarkdown(evidence);
  await writeFile(resolve(outputDir, 'result.json'), `${JSON.stringify(evidence, null, 2)}\n`);
  await writeFile(resolve(outputDir, 'summary.md'), markdown);
  process.stdout.write(`\n${markdown}`);

  if (driverExitCode !== 0 || !evaluation.ok) {
    process.exitCode = 1;
  }
}

await main();
