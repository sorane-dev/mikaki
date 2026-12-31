import { readFile } from 'node:fs/promises';

export type OidcNonPassResult = 'REVIEW' | 'WARNING' | 'SKIPPED';
export type OidcExpectedResult = 'PASSED' | OidcNonPassResult;
export type OidcRunMode = 'full' | 'smoke';
export type OidcFixtureProfile = 'conformance' | 'fapi2';

export interface OidcExpectedNonPassEntry {
  result: OidcNonPassResult;
  reason: string;
}

export interface OidcPlanSpec {
  planName: string;
  displayName: string;
  fixtureProfile: OidcFixtureProfile;
  requiresBackchannelTlsException: boolean;
  variant: Record<string, string>;
  expectedTotalModules: number;
  defaultExpectedResult: 'PASSED';
  expectedModules: string[] | null;
  expectedNonPassModules: Record<string, OidcExpectedNonPassEntry>;
  smokeModules: string[];
}

export interface OidcBaseline {
  schemaVersion: 1;
  suite: {
    expectedVersion: string;
    image: string;
  };
  plans: Record<string, OidcPlanSpec>;
}

export interface OidcModuleRun {
  name: string;
  id?: string;
  status: string;
  result: string;
}

export interface OidcCliArgs {
  planKey: string;
  mode: OidcRunMode;
  suiteUrl: string;
  outputDir: string;
}

export interface OidcVerdictCounts {
  PASSED: number;
  REVIEW: number;
  WARNING: number;
  SKIPPED: number;
  FAILED: number;
  UNFINISHED: number;
}

export interface OidcEvaluatedModule {
  name: string;
  id: string | null;
  status: string;
  result: string;
  expectedResult: OidcExpectedResult;
  classification: 'match' | 'regression' | 'drift';
  detail?: string;
}

export interface OidcConformanceEvaluation {
  ok: boolean;
  planKey: string;
  planName: string;
  mode: OidcRunMode;
  totalModules: number;
  counts: OidcVerdictCounts;
  regressions: string[];
  baselineDrift: string[];
  modules: OidcEvaluatedModule[];
}

export interface OidcSuiteServerInfo {
  version: string | null;
  revision: string | null;
  tag: string | null;
  build_time: string | null;
}

export interface OidcConformanceEvidence {
  generatedAt: string;
  sourceCommit: string;
  suite: OidcSuiteServerInfo;
  expectedSuiteVersion: string;
  fingerprints: Record<string, string>;
  evaluation: OidcConformanceEvaluation;
}

const NON_PASS_RESULTS = new Set<string>(['REVIEW', 'WARNING', 'SKIPPED']);
const VERDICT_RANK: Record<OidcExpectedResult, number> = {
  PASSED: 3,
  REVIEW: 2,
  WARNING: 1,
  SKIPPED: 0,
};
const ALLOWED_LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', 'suite-frontend']);
const DEFAULT_BASELINE_URL = new URL('./oidc-conformance-baseline.json', import.meta.url);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertNonEmptyString(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Invalid baseline: ${label} must be a non-empty string`);
  }
  return value;
}

function assertUniqueStrings(value: unknown, label: string): string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error(`Invalid baseline: ${label} must be a non-empty string array`);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    const entry = assertNonEmptyString(item, `${label} entry`);
    if (seen.has(entry)) {
      throw new Error(`Invalid baseline: duplicate module "${entry}" in ${label}`);
    }
    seen.add(entry);
    out.push(entry);
  }
  return out;
}

function validatePlanSpec(planKey: string, raw: unknown): OidcPlanSpec {
  if (!isRecord(raw)) {
    throw new Error(`Invalid baseline: plan "${planKey}" must be an object`);
  }
  const planName = assertNonEmptyString(raw.planName, `plans.${planKey}.planName`);
  const displayName = assertNonEmptyString(raw.displayName, `plans.${planKey}.displayName`);
  if (raw.fixtureProfile !== 'conformance' && raw.fixtureProfile !== 'fapi2') {
    throw new Error(
      `Invalid baseline: plans.${planKey}.fixtureProfile must be "conformance" or "fapi2"`,
    );
  }
  if (typeof raw.requiresBackchannelTlsException !== 'boolean') {
    throw new Error(
      `Invalid baseline: plans.${planKey}.requiresBackchannelTlsException must be a boolean`,
    );
  }
  if (!isRecord(raw.variant)) {
    throw new Error(`Invalid baseline: plans.${planKey}.variant must be an object`);
  }
  const variant: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw.variant)) {
    variant[k] = assertNonEmptyString(v, `plans.${planKey}.variant.${k}`);
  }
  if (
    typeof raw.expectedTotalModules !== 'number' ||
    !Number.isInteger(raw.expectedTotalModules) ||
    raw.expectedTotalModules < 1
  ) {
    throw new Error(
      `Invalid baseline: plans.${planKey}.expectedTotalModules must be a positive integer`,
    );
  }
  if (raw.defaultExpectedResult !== 'PASSED') {
    throw new Error(`Invalid baseline: plans.${planKey}.defaultExpectedResult must be "PASSED"`);
  }

  let expectedModules: string[] | null = null;
  if (raw.expectedModules !== null && raw.expectedModules !== undefined) {
    expectedModules = assertUniqueStrings(
      raw.expectedModules,
      `plans.${planKey}.expectedModules`,
    );
    if (expectedModules.length !== raw.expectedTotalModules) {
      throw new Error(
        `Invalid baseline: plans.${planKey}.expectedModules length (${expectedModules.length}) does not match expectedTotalModules (${raw.expectedTotalModules})`,
      );
    }
  }
  const expectedSet = expectedModules ? new Set(expectedModules) : null;

  if (!isRecord(raw.expectedNonPassModules)) {
    throw new Error(`Invalid baseline: plans.${planKey}.expectedNonPassModules must be an object`);
  }
  const expectedNonPassModules: Record<string, OidcExpectedNonPassEntry> = {};
  for (const [name, entry] of Object.entries(raw.expectedNonPassModules)) {
    assertNonEmptyString(name, `plans.${planKey}.expectedNonPassModules key`);
    if (expectedSet && !expectedSet.has(name)) {
      throw new Error(
        `Invalid baseline: plans.${planKey}.expectedNonPassModules references unknown module "${name}"`,
      );
    }
    if (!isRecord(entry)) {
      throw new Error(
        `Invalid baseline: plans.${planKey}.expectedNonPassModules.${name} must be an object`,
      );
    }
    if (typeof entry.result !== 'string' || !NON_PASS_RESULTS.has(entry.result)) {
      throw new Error(
        `Invalid baseline: plans.${planKey}.expectedNonPassModules.${name}.result must be REVIEW, WARNING, or SKIPPED`,
      );
    }
    const reason = assertNonEmptyString(
      entry.reason,
      `plans.${planKey}.expectedNonPassModules.${name}.reason`,
    );
    expectedNonPassModules[name] = { result: entry.result as OidcNonPassResult, reason };
  }

  const smokeModules = assertUniqueStrings(raw.smokeModules, `plans.${planKey}.smokeModules`);
  for (const name of smokeModules) {
    if (expectedSet && !expectedSet.has(name)) {
      throw new Error(
        `Invalid baseline: plans.${planKey}.smokeModules references unknown module "${name}"`,
      );
    }
    if (name in expectedNonPassModules) {
      throw new Error(
        `Invalid baseline: plans.${planKey}.smokeModules includes non-PASSED module "${name}"`,
      );
    }
  }

  return {
    planName,
    displayName,
    fixtureProfile: raw.fixtureProfile,
    requiresBackchannelTlsException: raw.requiresBackchannelTlsException,
    variant,
    expectedTotalModules: raw.expectedTotalModules,
    defaultExpectedResult: raw.defaultExpectedResult,
    expectedModules,
    expectedNonPassModules,
    smokeModules,
  };
}

export function validateOidcBaseline(raw: unknown): OidcBaseline {
  if (!isRecord(raw)) {
    throw new Error('Invalid baseline: root must be an object');
  }
  if (raw.schemaVersion !== 1) {
    throw new Error('Invalid baseline: schemaVersion must be 1');
  }
  if (!isRecord(raw.suite)) {
    throw new Error('Invalid baseline: suite must be an object');
  }
  const suite = {
    expectedVersion: assertNonEmptyString(raw.suite.expectedVersion, 'suite.expectedVersion'),
    image: assertNonEmptyString(raw.suite.image, 'suite.image'),
  };
  if (!isRecord(raw.plans) || Object.keys(raw.plans).length === 0) {
    throw new Error('Invalid baseline: plans must be a non-empty object');
  }
  const plans: Record<string, OidcPlanSpec> = {};
  for (const [planKey, spec] of Object.entries(raw.plans)) {
    plans[planKey] = validatePlanSpec(planKey, spec);
  }
  return { schemaVersion: 1, suite, plans };
}

export async function loadOidcBaseline(
  path: URL | string = DEFAULT_BASELINE_URL,
): Promise<OidcBaseline> {
  const raw = JSON.parse(await readFile(path, 'utf8')) as unknown;
  return validateOidcBaseline(raw);
}

export function validateSuiteUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid --suite-url: "${rawUrl}"`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`Invalid --suite-url: must use https:// (got "${parsed.protocol}")`);
  }
  if (!ALLOWED_LOOPBACK_HOSTS.has(parsed.hostname)) {
    throw new Error(
      `Invalid --suite-url: hostname "${parsed.hostname}" is not an allowed local suite host`,
    );
  }
  if (parsed.pathname !== '/' || parsed.search || parsed.hash) {
    throw new Error(`Invalid --suite-url: must be an origin without path/query/hash`);
  }
  return parsed.origin;
}

export function resolveOidcCliArgs(argv: string[], baseline: OidcBaseline): OidcCliArgs {
  let planKey: string | undefined;
  let mode: string = 'full';
  let suiteUrl = 'https://localhost:8443';
  let outputDir: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === '--plan') {
      if (!next) throw new Error('Missing value for --plan');
      planKey = next;
      i++;
    } else if (arg === '--mode') {
      if (!next) throw new Error('Missing value for --mode');
      mode = next;
      i++;
    } else if (arg === '--suite-url') {
      if (!next) throw new Error('Missing value for --suite-url');
      suiteUrl = next;
      i++;
    } else if (arg === '--output-dir') {
      if (!next) throw new Error('Missing value for --output-dir');
      outputDir = next;
      i++;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }

  if (!planKey) {
    throw new Error('Missing required argument: --plan');
  }
  if (!Object.hasOwn(baseline.plans, planKey)) {
    throw new Error(
      `Unknown plan "${planKey}". Expected one of: ${Object.keys(baseline.plans).join(', ')}`,
    );
  }
  if (mode !== 'full' && mode !== 'smoke') {
    throw new Error(`Invalid --mode "${mode}". Expected "full" or "smoke"`);
  }
  const normalizedSuiteUrl = validateSuiteUrl(suiteUrl);
  return {
    planKey,
    mode,
    suiteUrl: normalizedSuiteUrl,
    outputDir: outputDir ?? `artifacts/oidc-conformance/${planKey}`,
  };
}

function isExpectedResult(value: string): value is OidcExpectedResult {
  return value === 'PASSED' || NON_PASS_RESULTS.has(value);
}

export function evaluateOidcConformanceRun(
  planKey: string,
  planSpec: OidcPlanSpec,
  modules: OidcModuleRun[],
  mode: OidcRunMode,
): OidcConformanceEvaluation {
  if (!Array.isArray(modules) || modules.length === 0) {
    throw new Error(`No conformance module results recorded for plan "${planKey}"`);
  }

  const seen = new Set<string>();
  const counts: OidcVerdictCounts = {
    PASSED: 0,
    REVIEW: 0,
    WARNING: 0,
    SKIPPED: 0,
    FAILED: 0,
    UNFINISHED: 0,
  };
  const regressions: string[] = [];
  const baselineDrift: string[] = [];
  const evaluated: OidcEvaluatedModule[] = [];

  for (const run of modules) {
    if (seen.has(run.name)) {
      throw new Error(`Duplicate module result "${run.name}" in plan "${planKey}"`);
    }
    seen.add(run.name);

    const expectedResult: OidcExpectedResult =
      planSpec.expectedNonPassModules[run.name]?.result ?? planSpec.defaultExpectedResult;

    if (run.status !== 'FINISHED') {
      counts.UNFINISHED++;
      const detail = `unfinished status=${run.status} result=${run.result}`;
      regressions.push(`${run.name}: ${detail}`);
      evaluated.push({
        name: run.name,
        id: run.id ?? null,
        status: run.status,
        result: run.result,
        expectedResult,
        classification: 'regression',
        detail,
      });
      continue;
    }

    if (!isExpectedResult(run.result)) {
      counts.FAILED++;
      const detail = `result=${run.result} (expected ${expectedResult})`;
      regressions.push(`${run.name}: ${detail}`);
      evaluated.push({
        name: run.name,
        id: run.id ?? null,
        status: run.status,
        result: run.result,
        expectedResult,
        classification: 'regression',
        detail,
      });
      continue;
    }

    counts[run.result]++;
    if (run.result === expectedResult) {
      evaluated.push({
        name: run.name,
        id: run.id ?? null,
        status: run.status,
        result: run.result,
        expectedResult,
        classification: 'match',
      });
    } else if (VERDICT_RANK[run.result] < VERDICT_RANK[expectedResult]) {
      const detail = `regressed from expected ${expectedResult} to ${run.result}`;
      regressions.push(`${run.name}: ${detail}`);
      evaluated.push({
        name: run.name,
        id: run.id ?? null,
        status: run.status,
        result: run.result,
        expectedResult,
        classification: 'regression',
        detail,
      });
    } else {
      const detail = `changed from expected ${expectedResult} to ${run.result}`;
      baselineDrift.push(`${run.name}: ${detail}`);
      evaluated.push({
        name: run.name,
        id: run.id ?? null,
        status: run.status,
        result: run.result,
        expectedResult,
        classification: 'drift',
        detail,
      });
    }
  }

  if (mode === 'smoke') {
    const expectedSmoke = new Set(planSpec.smokeModules);
    for (const name of expectedSmoke) {
      if (!seen.has(name)) {
        baselineDrift.push(`missing expected smoke module: ${name}`);
      }
    }
    for (const name of seen) {
      if (!expectedSmoke.has(name)) {
        baselineDrift.push(`unexpected extra smoke module: ${name}`);
      }
    }
  } else {
    if (modules.length !== planSpec.expectedTotalModules) {
      baselineDrift.push(
        `module count mismatch: got ${modules.length}, expected ${planSpec.expectedTotalModules}`,
      );
    }
    if (planSpec.expectedModules) {
      const expectedSet = new Set(planSpec.expectedModules);
      for (const name of expectedSet) {
        if (!seen.has(name)) {
          baselineDrift.push(`missing expected module: ${name}`);
        }
      }
      for (const name of seen) {
        if (!expectedSet.has(name)) {
          baselineDrift.push(`unexpected extra module: ${name}`);
        }
      }
    }
    for (const name of Object.keys(planSpec.expectedNonPassModules)) {
      if (!seen.has(name)) {
        baselineDrift.push(`expected non-pass module not executed: ${name}`);
      }
    }
  }

  return {
    ok: regressions.length === 0 && baselineDrift.length === 0,
    planKey,
    planName: planSpec.planName,
    mode,
    totalModules: modules.length,
    counts,
    regressions,
    baselineDrift,
    modules: evaluated,
  };
}

export function formatOidcConformanceSummaryMarkdown(evidence: OidcConformanceEvidence): string {
  const { evaluation, suite, expectedSuiteVersion, sourceCommit, generatedAt, fingerprints } =
    evidence;
  const { counts } = evaluation;
  const statusLabel = evaluation.ok ? 'PASS (matches baseline)' : 'FAIL';
  const lines: string[] = [
    `### OIDC Conformance: \`${evaluation.planKey}\` (\`${evaluation.mode}\`) — ${statusLabel}`,
    '',
    'Isolated local OIDF Conformance Suite regression check (not formal certification or production-edge TLS evidence).',
    '',
    '| Field | Value |',
    '| --- | --- |',
    `| Plan | \`${evaluation.planName}\` |`,
    `| Source commit | \`${sourceCommit}\` |`,
    `| Generated at | \`${generatedAt}\` |`,
    `| Suite version / revision | \`${suite.version ?? 'unknown'}\` (expected \`${expectedSuiteVersion}\`) / \`${suite.revision ?? 'unknown'}\` |`,
    `| Total modules | ${evaluation.totalModules} |`,
    `| Verdict counts | PASSED: ${counts.PASSED}, REVIEW: ${counts.REVIEW}, WARNING: ${counts.WARNING}, SKIPPED: ${counts.SKIPPED}, FAILED: ${counts.FAILED}, UNFINISHED: ${counts.UNFINISHED} |`,
    '',
  ];

  const fingerprintEntries = Object.entries(fingerprints);
  if (fingerprintEntries.length > 0) {
    lines.push('#### Build fingerprints', '', '| Artifact | SHA-256 |', '| --- | --- |');
    for (const [artifact, digest] of fingerprintEntries) {
      lines.push(`| \`${artifact}\` | \`${digest}\` |`);
    }
    lines.push('');
  }

  if (evaluation.regressions.length > 0) {
    lines.push('#### Regressions', '');
    for (const item of evaluation.regressions) {
      lines.push(`- ${item}`);
    }
    lines.push('');
  }

  if (evaluation.baselineDrift.length > 0) {
    lines.push('#### Baseline drift', '');
    for (const item of evaluation.baselineDrift) {
      lines.push(`- ${item}`);
    }
    lines.push('');
  }

  return `${lines.join('\n')}\n`;
}
