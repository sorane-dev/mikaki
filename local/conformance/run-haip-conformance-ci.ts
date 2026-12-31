import { execFile, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { request as httpsRequest } from 'node:https';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  evaluateHaipIssuerRun,
  evaluateHaipWalletRun,
  formatHaipConformanceSummaryMarkdown,
  loadHaipBaseline,
  resolveHaipCliArgs,
  type HaipConformanceEvidence,
  type HaipIssuerRunEntry,
  type HaipSuiteServerInfo,
  type HaipWalletFormatSummary,
} from './haip-conformance-policy.ts';

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const generatedDir = resolve(repoRoot, 'local/generated');

const BASE_FINGERPRINT_FILES = [
  'crates/worker/build/worker/shim.mjs',
  'crates/worker/build/index.js',
  'crates/worker/build/index_bg.wasm',
  'local/generated/worker-policy.json',
  'Cargo.lock',
  'package-lock.json',
];

function extractSuiteInfo(raw: unknown): HaipSuiteServerInfo {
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
function fetchSuiteServerInfo(suiteUrl: string): Promise<HaipSuiteServerInfo> {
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

async function waitForSuite(suiteUrl: string, timeoutMs = 120_000): Promise<HaipSuiteServerInfo> {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      const info = await fetchSuiteServerInfo(suiteUrl);
      console.log(
        `HAIP OIDF suite ready at ${suiteUrl} (tag=${info.tag ?? 'unknown'}, revision=${info.revision ?? 'unknown'})`,
      );
      return info;
    } catch (error) {
      lastError = error;
      await new Promise((r) => setTimeout(r, 2_000));
    }
  }
  throw new Error(
    `HAIP OIDF suite did not become ready within ${timeoutMs}ms: ${lastError instanceof Error ? lastError.message : String(lastError)}`,
  );
}

function runChild(args: string[], extraEnv: NodeJS.ProcessEnv): Promise<number> {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, args, {
      cwd: repoRoot,
      env: { ...process.env, ...extraEnv },
      stdio: 'inherit',
    });
    child.once('error', rejectPromise);
    child.once('exit', (code) => resolvePromise(code ?? 1));
  });
}

async function collectFingerprints(includeWalletBinary: boolean): Promise<Record<string, string>> {
  const files = includeWalletBinary
    ? [
        ...BASE_FINGERPRINT_FILES,
        'target/debug/examples/haip_wallet',
        'target/debug/examples/age_presentation_fixture',
        'target/debug/examples/issuance_wallet',
        'design/probes/native-identity-http/target/debug/oid4vp_transport',
      ]
    : BASE_FINGERPRINT_FILES;
  const out: Record<string, string> = {};
  for (const relPath of files) {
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
  const baseline = await loadHaipBaseline();
  const args = resolveHaipCliArgs(process.argv.slice(2), baseline);
  const spec = baseline.targets[args.targetKey];
  const outputDir = resolve(repoRoot, args.outputDir);
  await mkdir(outputDir, { recursive: true });
  await mkdir(generatedDir, { recursive: true, mode: 0o700 });

  const probedSuite = await waitForSuite(args.suiteUrl);
  let childExitCode = 1;
  let suiteInfo = probedSuite;
  let evaluation;

  if (spec.role === 'issuer') {
    const summaryPath = resolve(generatedDir, `haip-ci-summary-${args.targetKey}.json`);
    await rm(summaryPath, { force: true });
    const issuerArgs =
      args.mode === 'full'
        ? [spec.fullFlag, `--format=${spec.format}`]
        : [`--format=${spec.format}`, ...spec.smokeModules.map((m) => `--module=${m}`)];
    childExitCode = await runChild(['local/conformance/haip-issuer.ts', ...issuerArgs], {
      MIKAKI_HAIP_SUMMARY_PATH: summaryPath,
    });
    const rawReport = JSON.parse(await readFile(summaryPath, 'utf8')) as {
      suite?: unknown;
      runs?: HaipIssuerRunEntry[];
    };
    if (rawReport.suite !== undefined) {
      suiteInfo = extractSuiteInfo(rawReport.suite);
    }
    evaluation = evaluateHaipIssuerRun(
      args.targetKey,
      spec,
      suiteInfo,
      baseline.suite,
      rawReport.runs ?? [],
      args.mode,
    );
  } else {
    const walletSummaryDir = resolve(generatedDir, `haip-wallet-ci-${Date.now()}`);
    await mkdir(walletSummaryDir, { recursive: true, mode: 0o700 });
    const walletEnv: NodeJS.ProcessEnv = {
      MIKAKI_OIDF_WALLET_SUITE: '1',
      MIKAKI_HAIP_WALLET_SUMMARY_DIR: walletSummaryDir,
    };
    if (process.env.MIKAKI_HAIP_WALLET_PREBUILT === '1') {
      walletEnv.MIKAKI_HAIP_WALLET_PREBUILT = '1';
    }
    childExitCode = await runChild(
      ['--test', '--test-concurrency=1', 'local/conformance/identity-issuance.test.ts'],
      walletEnv,
    );
    const summaries: HaipWalletFormatSummary[] = [];
    for (const file of ['sd_jwt_vc.json', 'iso_mdl.json']) {
      try {
        const raw = JSON.parse(
          await readFile(resolve(walletSummaryDir, file), 'utf8'),
        ) as HaipWalletFormatSummary;
        summaries.push(raw);
      } catch {
        // Missing format summary will be flagged as drift by evaluateHaipWalletRun.
      }
    }
    if (summaries[0]?.server) {
      suiteInfo = extractSuiteInfo(summaries[0].server);
    }
    evaluation = evaluateHaipWalletRun(args.targetKey, spec, baseline.suite, summaries, args.mode);
  }

  const evidence: HaipConformanceEvidence = {
    generatedAt: new Date().toISOString(),
    sourceCommit: await getSourceCommit(),
    suite: suiteInfo,
    expectedSuite: baseline.suite,
    fingerprints: await collectFingerprints(spec.role === 'wallet'),
    evaluation,
  };
  const markdown = formatHaipConformanceSummaryMarkdown(evidence);
  await writeFile(resolve(outputDir, 'result.json'), `${JSON.stringify(evidence, null, 2)}\n`);
  await writeFile(resolve(outputDir, 'summary.md'), markdown);
  process.stdout.write(`\n${markdown}`);

  if (childExitCode !== 0 || !evaluation.ok) {
    process.exitCode = 1;
  }
}

await main();
