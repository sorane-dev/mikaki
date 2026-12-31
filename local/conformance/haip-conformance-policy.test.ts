import assert from 'node:assert/strict';
import test from 'node:test';
import {
  evaluateHaipIssuerRun,
  evaluateHaipWalletRun,
  formatHaipConformanceSummaryMarkdown,
  loadHaipBaseline,
  resolveHaipCliArgs,
  validateHaipBaseline,
  type HaipIssuerRunEntry,
  type HaipIssuerTargetSpec,
  type HaipSuiteServerInfo,
  type HaipWalletFormatSummary,
  type HaipWalletTargetSpec,
} from './haip-conformance-policy.ts';

const suiteInfo: HaipSuiteServerInfo = {
  version: '5.3.1',
  tag: 'release-v5.3.1',
  revision: '440eec8',
  build_time: null,
};

function makeIssuerRuns(spec: HaipIssuerTargetSpec, mode: 'full' | 'smoke'): HaipIssuerRunEntry[] {
  const modules = mode === 'smoke' ? spec.smokeModules : spec.expectedFullModules;
  return modules.map((module, i) => ({
    format: spec.format,
    module,
    id: `run-${i}`,
    status: 'FINISHED',
    result: 'PASSED',
    halted: null,
    failures: [],
  }));
}

function makeWalletSummaries(spec: HaipWalletTargetSpec): HaipWalletFormatSummary[] {
  return spec.formats.map((format) => ({
    server: suiteInfo,
    format,
    planName: spec.planName,
    failures: [],
    officialPasses: spec.expectedOfficialPassModules.length,
    hostRejections: spec.expectedHostRejectionModules.length,
    evidencePending: [...spec.expectedHostRejectionModules],
    results: [
      ...spec.expectedOfficialPassModules.map((module, i) => ({
        format,
        module,
        testId: `pass-${i}`,
        status: 'FINISHED',
        result: 'PASSED',
        presented: true,
        responseEndpointCalled: true,
        rejectionObserved: false,
        counts: { FAILURE: 0, ERROR: 0, WARNING: 0 },
      })),
      ...spec.expectedHostRejectionModules.map((module, i) => ({
        format,
        module,
        testId: `rej-${i}`,
        status: 'WAITING',
        result: null,
        hostProbe: 'REJECTED',
        officialEvidence: 'PENDING_REAL_WALLET_ERROR_SCREEN',
        presented: false,
        responseEndpointCalled: false,
        rejectionObserved: true,
        counts: { FAILURE: 0, ERROR: 0, WARNING: 0 },
      })),
    ],
  }));
}

test('HAIP baseline file validates cleanly for all 3 targets', async () => {
  const baseline = await loadHaipBaseline();
  assert.equal(baseline.schemaVersion, 1);
  assert.deepEqual(Object.keys(baseline.targets).sort(), [
    'issuer-mdoc',
    'issuer-sd-jwt',
    'wallet',
  ]);
  const sdJwt = baseline.targets['issuer-sd-jwt'] as HaipIssuerTargetSpec;
  const mdoc = baseline.targets['issuer-mdoc'] as HaipIssuerTargetSpec;
  const wallet = baseline.targets.wallet as HaipWalletTargetSpec;
  assert.equal(sdJwt.fullFlag, '--authorization-lifecycle');
  assert.equal(mdoc.fullFlag, '--authorization-lifecycle');
  assert.equal(sdJwt.expectedFullModules.length, 47);
  assert.equal(mdoc.expectedFullModules.length, 47);
  assert.equal(wallet.expectedOfficialPassModules.length, 11);
  assert.equal(wallet.expectedHostRejectionModules.length, 2);
});

test('issuer full and smoke evaluations pass on matching baseline and reject regressions/drift', async () => {
  const baseline = await loadHaipBaseline();
  const sdJwt = baseline.targets['issuer-sd-jwt'] as HaipIssuerTargetSpec;

  const fullOk = evaluateHaipIssuerRun(
    'issuer-sd-jwt',
    sdJwt,
    suiteInfo,
    baseline.suite,
    makeIssuerRuns(sdJwt, 'full'),
    'full',
  );
  assert.equal(fullOk.ok, true);
  assert.deepEqual(fullOk.counts, { PASSED: 47, FAILED: 0, UNFINISHED: 0 });

  const smokeOk = evaluateHaipIssuerRun(
    'issuer-sd-jwt',
    sdJwt,
    suiteInfo,
    baseline.suite,
    makeIssuerRuns(sdJwt, 'smoke'),
    'smoke',
  );
  assert.equal(smokeOk.ok, true);
  assert.deepEqual(smokeOk.counts, { PASSED: 6, FAILED: 0, UNFINISHED: 0 });

  const timeoutRuns = makeIssuerRuns(sdJwt, 'smoke').map((r, i) =>
    i === 0 ? { ...r, status: 'INTERRUPTED', result: 'FAILED', halted: 'Timeout' } : r,
  );
  const timeoutEval = evaluateHaipIssuerRun(
    'issuer-sd-jwt',
    sdJwt,
    suiteInfo,
    baseline.suite,
    timeoutRuns,
    'smoke',
  );
  assert.equal(timeoutEval.ok, false);
  assert.equal(timeoutEval.counts.UNFINISHED, 1);

  const driftEval = evaluateHaipIssuerRun(
    'issuer-sd-jwt',
    sdJwt,
    { ...suiteInfo, revision: '0000000' },
    baseline.suite,
    makeIssuerRuns(sdJwt, 'smoke').slice(1),
    'smoke',
  );
  assert.equal(driftEval.ok, false);
  assert.ok(driftEval.baselineDrift.some((msg) => msg.includes('suite revision mismatch')));
  assert.ok(driftEval.baselineDrift.some((msg) => msg.includes('missing expected smoke module')));
});

test('wallet evaluation separates official passes and host rejections and detects drift/failure', async () => {
  const baseline = await loadHaipBaseline();
  const wallet = baseline.targets.wallet as HaipWalletTargetSpec;

  const ok = evaluateHaipWalletRun(
    'wallet',
    wallet,
    baseline.suite,
    makeWalletSummaries(wallet),
    'full',
  );
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.counts, {
    OFFICIAL_PASSED: 22,
    HOST_REJECTED_PENDING_SCREEN: 4,
    FAILED: 0,
    UNFINISHED: 0,
  });

  const md = formatHaipConformanceSummaryMarkdown({
    generatedAt: '2026-12-31T00:00:00Z',
    sourceCommit: '0123456789abcdef',
    suite: suiteInfo,
    expectedSuite: baseline.suite,
    fingerprints: { 'target/debug/examples/haip_wallet': 'abc123' },
    evaluation: ok,
  });
  assert.match(
    md,
    /OFFICIAL_PASSED: 22, HOST_REJECTED_PENDING_SCREEN: 4, FAILED: 0, UNFINISHED: 0/,
  );
  assert.match(md, /not full HAIP certification/);

  const leaked = makeWalletSummaries(wallet);
  leaked[0].results[0].counts = { FAILURE: 1, ERROR: 0, WARNING: 0 };
  const failEval = evaluateHaipWalletRun('wallet', wallet, baseline.suite, leaked, 'full');
  assert.equal(failEval.ok, false);
  assert.equal(failEval.counts.FAILED, 1);

  const missingFormat = evaluateHaipWalletRun(
    'wallet',
    wallet,
    baseline.suite,
    makeWalletSummaries(wallet).slice(0, 1),
    'full',
  );
  assert.equal(missingFormat.ok, false);
  assert.ok(missingFormat.baselineDrift.some((msg) => msg.includes('missing expected format')));
});

test('baseline validation and CLI parser reject invalid inputs', async () => {
  const baseline = await loadHaipBaseline();
  const badSmoke = structuredClone(baseline);
  (badSmoke.targets['issuer-sd-jwt'] as HaipIssuerTargetSpec).smokeModules.push('unknown-module');
  assert.throws(() => validateHaipBaseline(badSmoke), /outside expectedFullModules/);

  const parsed = resolveHaipCliArgs(
    ['--target', 'wallet', '--mode', 'smoke', '--suite-url', 'https://127.0.0.1:9443/'],
    baseline,
  );
  assert.deepEqual(parsed, {
    targetKey: 'wallet',
    mode: 'smoke',
    suiteUrl: 'https://127.0.0.1:9443',
    outputDir: 'artifacts/haip-conformance/wallet',
  });
  assert.throws(() => resolveHaipCliArgs(['--target', 'bogus'], baseline), /Unknown target/);
  assert.throws(
    () =>
      resolveHaipCliArgs(['--target', 'wallet', '--suite-url', 'http://localhost:9443'], baseline),
    /must use https/,
  );
});
