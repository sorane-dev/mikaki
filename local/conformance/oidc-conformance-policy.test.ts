import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  evaluateOidcConformanceRun,
  formatOidcConformanceSummaryMarkdown,
  loadOidcBaseline,
  resolveOidcCliArgs,
  validateOidcBaseline,
  type OidcBaseline,
  type OidcModuleRun,
} from './oidc-conformance-policy.ts';

function buildExpectedFullRun(planSpec: OidcBaseline['plans'][string]): OidcModuleRun[] {
  const names =
    planSpec.expectedModules ??
    Array.from({ length: planSpec.expectedTotalModules }, (_, i) => {
      const nonPassNames = Object.keys(planSpec.expectedNonPassModules);
      if (i < nonPassNames.length) return nonPassNames[i];
      if (i - nonPassNames.length < planSpec.smokeModules.length) {
        return planSpec.smokeModules[i - nonPassNames.length];
      }
      return `synthetic-module-${i}`;
    });
  return names.map((name, index) => ({
    name,
    id: `run-${index}`,
    status: 'FINISHED',
    result: planSpec.expectedNonPassModules[name]?.result ?? planSpec.defaultExpectedResult,
  }));
}

test('repository baseline file validates cleanly for all 5 OIDC plans', async () => {
  const baseline = await loadOidcBaseline();
  assert.equal(baseline.schemaVersion, 1);
  assert.equal(baseline.suite.expectedVersion, '5.3.7');
  assert.deepEqual(Object.keys(baseline.plans).sort(), [
    'backchannel-logout',
    'basic',
    'config',
    'fapi2',
    'rp-initiated-logout',
  ]);
  assert.equal(baseline.plans['backchannel-logout'].requiresBackchannelTlsException, true);
  assert.equal(baseline.plans.basic.requiresBackchannelTlsException, false);
  assert.equal(baseline.plans.fapi2.fixtureProfile, 'fapi2');
});

test('recorded 2026-09-29 results match basic and config baselines exactly', async () => {
  const baseline = await loadOidcBaseline();
  const recorded = JSON.parse(
    await readFile(
      new URL('../../design/probes/oidf/results-2026-09-29.json', import.meta.url),
      'utf8',
    ),
  ) as {
    oidc: {
      basic: { runs: Array<{ results: OidcModuleRun[] }> };
      config: { results: OidcModuleRun[] };
    };
  };

  const historicalEval = evaluateOidcConformanceRun(
    'basic',
    baseline.plans.basic,
    recorded.oidc.basic.runs[0].results,
    'full',
  );
  assert.equal(historicalEval.ok, false);
  assert.deepEqual(historicalEval.baselineDrift, []);
  assert.deepEqual(historicalEval.regressions, [
    'oidcc-scope-profile: regressed from expected WARNING to SKIPPED',
  ]);

  const updatedResults = recorded.oidc.basic.runs[0].results.map((entry) =>
    entry.name === 'oidcc-scope-profile' ? { ...entry, result: 'WARNING' } : entry,
  );
  const basicEval = evaluateOidcConformanceRun(
    'basic',
    baseline.plans.basic,
    updatedResults,
    'full',
  );
  assert.equal(
    basicEval.ok,
    true,
    JSON.stringify({ regressions: basicEval.regressions, drift: basicEval.baselineDrift }),
  );
  assert.deepEqual(basicEval.counts, {
    PASSED: 22,
    REVIEW: 4,
    WARNING: 2,
    SKIPPED: 7,
    FAILED: 0,
    UNFINISHED: 0,
  });

  const configEval = evaluateOidcConformanceRun(
    'config',
    baseline.plans.config,
    recorded.oidc.config.results,
    'full',
  );
  assert.equal(configEval.ok, true);
  assert.deepEqual(configEval.counts, {
    PASSED: 1,
    REVIEW: 0,
    WARNING: 0,
    SKIPPED: 0,
    FAILED: 0,
    UNFINISHED: 0,
  });
});

test('synthetic full and smoke runs match baselines for all 5 plans', async () => {
  const baseline = await loadOidcBaseline();
  for (const [planKey, spec] of Object.entries(baseline.plans)) {
    const fullEval = evaluateOidcConformanceRun(planKey, spec, buildExpectedFullRun(spec), 'full');
    assert.equal(
      fullEval.ok,
      true,
      `${planKey} full: ${JSON.stringify({ r: fullEval.regressions, d: fullEval.baselineDrift })}`,
    );

    const smokeModules: OidcModuleRun[] = spec.smokeModules.map((name, i) => ({
      name,
      id: `smoke-${i}`,
      status: 'FINISHED',
      result: 'PASSED',
    }));
    const smokeEval = evaluateOidcConformanceRun(planKey, spec, smokeModules, 'smoke');
    assert.equal(
      smokeEval.ok,
      true,
      `${planKey} smoke: ${JSON.stringify({ r: smokeEval.regressions, d: smokeEval.baselineDrift })}`,
    );
  }
});

test('evaluator detects failures, unfinished runs, regressions, and drift', async () => {
  const baseline = await loadOidcBaseline();
  const basic = baseline.plans.basic;
  const full = buildExpectedFullRun(basic);

  const failedRun = full.map((m) => (m.name === 'oidcc-server' ? { ...m, result: 'FAILED' } : m));
  const failedEval = evaluateOidcConformanceRun('basic', basic, failedRun, 'full');
  assert.equal(failedEval.ok, false);
  assert.equal(failedEval.counts.FAILED, 1);
  assert.equal(failedEval.regressions.length, 1);

  const unfinishedRun = full.map((m) =>
    m.name === 'oidcc-server' ? { ...m, status: 'WAITING', result: 'UNKNOWN' } : m,
  );
  const unfinishedEval = evaluateOidcConformanceRun('basic', basic, unfinishedRun, 'full');
  assert.equal(unfinishedEval.ok, false);
  assert.equal(unfinishedEval.counts.UNFINISHED, 1);
  assert.equal(unfinishedEval.regressions.length, 1);

  for (const degraded of ['REVIEW', 'WARNING', 'SKIPPED']) {
    const downgradedRun = full.map((m) =>
      m.name === 'oidcc-server' ? { ...m, result: degraded } : m,
    );
    const downgradedEval = evaluateOidcConformanceRun('basic', basic, downgradedRun, 'full');
    assert.equal(downgradedEval.ok, false, `expected ${degraded} downgrade to fail`);
    assert.equal(downgradedEval.regressions.length, 1);
  }

  const improvedRun = full.map((m) =>
    m.name === 'oidcc-claims-essential' ? { ...m, result: 'PASSED' } : m,
  );
  const driftEval = evaluateOidcConformanceRun('basic', basic, improvedRun, 'full');
  assert.equal(driftEval.ok, false);
  assert.equal(driftEval.regressions.length, 0);
  assert.equal(driftEval.baselineDrift.length, 1);

  const missingEval = evaluateOidcConformanceRun('basic', basic, full.slice(1), 'full');
  assert.equal(missingEval.ok, false);
  assert.ok(missingEval.baselineDrift.some((msg) => msg.includes('missing expected module')));
  assert.ok(missingEval.baselineDrift.some((msg) => msg.includes('module count mismatch')));

  const extraEval = evaluateOidcConformanceRun(
    'basic',
    basic,
    [...full, { name: 'oidcc-extra', status: 'FINISHED', result: 'PASSED' }],
    'full',
  );
  assert.equal(extraEval.ok, false);
  assert.ok(extraEval.baselineDrift.some((msg) => msg.includes('unexpected extra module')));

  assert.throws(
    () => evaluateOidcConformanceRun('basic', basic, [full[0], full[0]], 'smoke'),
    /Duplicate module result/,
  );

  const wrongSmokeEval = evaluateOidcConformanceRun('basic', basic, [full[0]], 'smoke');
  assert.equal(wrongSmokeEval.ok, false);
  assert.ok(wrongSmokeEval.baselineDrift.some((msg) => msg.includes('missing expected smoke')));
});

test('baseline schema rejects invalid smoke modules and non-pass entries', async () => {
  const baseline = await loadOidcBaseline();
  const withNonPassSmoke = structuredClone(baseline);
  withNonPassSmoke.plans.basic.smokeModules.push('oidcc-prompt-login');
  assert.throws(() => validateOidcBaseline(withNonPassSmoke), /includes non-PASSED module/);

  const withUnknownNonPass = structuredClone(baseline);
  withUnknownNonPass.plans.config.expectedNonPassModules['missing-module'] = {
    result: 'SKIPPED',
    reason: 'test',
  };
  assert.throws(() => validateOidcBaseline(withUnknownNonPass), /unknown module/);
});

test('CLI parser accepts valid options and rejects unsafe or unknown arguments', async () => {
  const baseline = await loadOidcBaseline();
  const parsed = resolveOidcCliArgs(
    [
      '--plan',
      'fapi2',
      '--mode',
      'smoke',
      '--suite-url',
      'https://127.0.0.1:9443/',
      '--output-dir',
      'artifacts/custom',
    ],
    baseline,
  );
  assert.deepEqual(parsed, {
    planKey: 'fapi2',
    mode: 'smoke',
    suiteUrl: 'https://127.0.0.1:9443',
    outputDir: 'artifacts/custom',
  });

  assert.throws(() => resolveOidcCliArgs(['--plan', 'unknown'], baseline), /Unknown plan/);
  assert.throws(
    () => resolveOidcCliArgs(['--plan', 'config', '--mode', 'fast'], baseline),
    /Invalid --mode/,
  );
  assert.throws(
    () =>
      resolveOidcCliArgs(['--plan', 'config', '--suite-url', 'http://localhost:8443'], baseline),
    /must use https/,
  );
  assert.throws(
    () =>
      resolveOidcCliArgs(['--plan', 'config', '--suite-url', 'https://example.com:8443'], baseline),
    /not an allowed local suite host/,
  );
  assert.throws(() => resolveOidcCliArgs(['--plan', 'config', '--bogus'], baseline), /Unknown CLI/);
});

test('markdown summary separates verdicts cleanly and omits secret fields', async () => {
  const baseline = await loadOidcBaseline();
  const evalResult = evaluateOidcConformanceRun(
    'basic',
    baseline.plans.basic,
    buildExpectedFullRun(baseline.plans.basic),
    'full',
  );
  const md = formatOidcConformanceSummaryMarkdown({
    generatedAt: '2026-12-31T00:00:00Z',
    sourceCommit: '0123456789abcdef',
    suite: { version: '5.3.7', revision: '5390a91', tag: 'release-v5.3.7', build_time: null },
    expectedSuiteVersion: '5.3.7',
    fingerprints: { 'crates/worker/build/index_bg.wasm': 'abc123' },
    evaluation: evalResult,
  });
  assert.match(md, /PASS \(matches baseline\)/);
  assert.match(md, /PASSED: 22, REVIEW: 4, WARNING: 2, SKIPPED: 7, FAILED: 0, UNFINISHED: 0/);
  assert.match(md, /not formal certification/);
  assert.doesNotMatch(md, /client_secret|privateKey|OP_PRIVATE_JWK/i);
});
