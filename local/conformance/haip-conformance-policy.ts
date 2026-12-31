import { readFile } from 'node:fs/promises';

export type HaipRunMode = 'full' | 'smoke';
export type HaipIssuerNonPassResult = 'REVIEW' | 'WARNING' | 'SKIPPED';
export type HaipIssuerExpectedResult = 'PASSED' | HaipIssuerNonPassResult;

export interface HaipIssuerExpectedNonPassEntry {
  result: HaipIssuerNonPassResult;
  reason: string;
}

export interface HaipSuiteExpectation {
  expectedTag: string;
  expectedRevision: string;
  image: string;
}

export interface HaipIssuerTargetSpec {
  role: 'issuer';
  format: 'sd_jwt_vc' | 'mdoc';
  planName: string;
  displayName: string;
  fullFlag: string;
  expectedFullModules: string[];
  expectedNonPassModules?: Record<string, HaipIssuerExpectedNonPassEntry>;
  smokeModules: string[];
}

export interface HaipWalletTargetSpec {
  role: 'wallet';
  planName: string;
  displayName: string;
  formats: Array<'dc+sd-jwt' | 'mso_mdoc'>;
  expectedOfficialPassModules: string[];
  expectedHostRejectionModules: string[];
}

export type HaipTargetSpec = HaipIssuerTargetSpec | HaipWalletTargetSpec;

export interface HaipBaseline {
  schemaVersion: 1;
  suite: HaipSuiteExpectation;
  targets: Record<string, HaipTargetSpec>;
}

export interface HaipCliArgs {
  targetKey: string;
  mode: HaipRunMode;
  suiteUrl: string;
  outputDir: string;
}

export interface HaipSuiteServerInfo {
  version: string | null;
  revision: string | null;
  tag: string | null;
  build_time: string | null;
}

export interface HaipIssuerRunEntry {
  format: string;
  module: string;
  id?: string;
  status: string;
  result: string | null;
  halted: string | null;
  failures?: Array<{ condition: string; message: string; severity?: string }>;
}

export interface HaipWalletModuleEntry {
  format: string;
  module: string;
  testId?: string;
  status: string;
  result: string | null;
  hostProbe?: string;
  officialEvidence?: string;
  presented?: boolean;
  responseEndpointCalled?: boolean;
  rejectionObserved?: boolean;
  adapterError?: string;
  counts?: Record<string, number>;
}

export interface HaipWalletFormatSummary {
  server: HaipSuiteServerInfo;
  format: string;
  planName: string;
  results: HaipWalletModuleEntry[];
  failures: string[];
  officialPasses: number;
  hostRejections: number;
  evidencePending: string[];
}

export interface HaipIssuerCounts {
  PASSED: number;
  REVIEW: number;
  WARNING: number;
  SKIPPED: number;
  FAILED: number;
  UNFINISHED: number;
}

export interface HaipWalletCounts {
  OFFICIAL_PASSED: number;
  HOST_REJECTED_PENDING_SCREEN: number;
  FAILED: number;
  UNFINISHED: number;
}

export interface HaipIssuerEvaluation {
  ok: boolean;
  role: 'issuer';
  targetKey: string;
  planName: string;
  mode: HaipRunMode;
  format: string;
  totalModules: number;
  counts: HaipIssuerCounts;
  regressions: string[];
  baselineDrift: string[];
}

export interface HaipWalletEvaluation {
  ok: boolean;
  role: 'wallet';
  targetKey: string;
  planName: string;
  mode: HaipRunMode;
  formats: string[];
  totalModules: number;
  counts: HaipWalletCounts;
  regressions: string[];
  baselineDrift: string[];
}

export type HaipConformanceEvaluation = HaipIssuerEvaluation | HaipWalletEvaluation;

export interface HaipConformanceEvidence {
  generatedAt: string;
  sourceCommit: string;
  suite: HaipSuiteServerInfo;
  expectedSuite: HaipSuiteExpectation;
  fingerprints: Record<string, string>;
  evaluation: HaipConformanceEvaluation;
}

const ALLOWED_LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', 'suite-frontend']);
const DEFAULT_BASELINE_URL = new URL('./haip-conformance-baseline.json', import.meta.url);
const NON_PASS_RESULTS = new Set<string>(['REVIEW', 'WARNING', 'SKIPPED']);
const VERDICT_RANK: Record<HaipIssuerExpectedResult, number> = {
  PASSED: 3,
  REVIEW: 2,
  WARNING: 1,
  SKIPPED: 0,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertNonEmptyString(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Invalid HAIP baseline: ${label} must be a non-empty string`);
  }
  return value;
}

function assertUniqueStrings(value: unknown, label: string): string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error(`Invalid HAIP baseline: ${label} must be a non-empty string array`);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    const entry = assertNonEmptyString(item, `${label} entry`);
    if (seen.has(entry)) {
      throw new Error(`Invalid HAIP baseline: duplicate entry "${entry}" in ${label}`);
    }
    seen.add(entry);
    out.push(entry);
  }
  return out;
}

function validateTargetSpec(targetKey: string, raw: unknown): HaipTargetSpec {
  if (!isRecord(raw)) {
    throw new Error(`Invalid HAIP baseline: targets.${targetKey} must be an object`);
  }
  const planName = assertNonEmptyString(raw.planName, `targets.${targetKey}.planName`);
  const displayName = assertNonEmptyString(raw.displayName, `targets.${targetKey}.displayName`);

  if (raw.role === 'issuer') {
    if (raw.format !== 'sd_jwt_vc' && raw.format !== 'mdoc') {
      throw new Error(
        `Invalid HAIP baseline: targets.${targetKey}.format must be "sd_jwt_vc" or "mdoc"`,
      );
    }
    const fullFlag = assertNonEmptyString(raw.fullFlag, `targets.${targetKey}.fullFlag`);
    if (!fullFlag.startsWith('--')) {
      throw new Error(`Invalid HAIP baseline: targets.${targetKey}.fullFlag must start with "--"`);
    }
    const expectedFullModules = assertUniqueStrings(
      raw.expectedFullModules,
      `targets.${targetKey}.expectedFullModules`,
    );
    const fullSet = new Set(expectedFullModules);
    const expectedNonPassModules: Record<string, HaipIssuerExpectedNonPassEntry> = {};
    if (raw.expectedNonPassModules !== undefined) {
      if (!isRecord(raw.expectedNonPassModules)) {
        throw new Error(
          `Invalid HAIP baseline: targets.${targetKey}.expectedNonPassModules must be an object`,
        );
      }
      for (const [name, entry] of Object.entries(raw.expectedNonPassModules)) {
        assertNonEmptyString(name, `targets.${targetKey}.expectedNonPassModules key`);
        if (!fullSet.has(name)) {
          throw new Error(
            `Invalid HAIP baseline: targets.${targetKey}.expectedNonPassModules references unknown module "${name}"`,
          );
        }
        if (!isRecord(entry)) {
          throw new Error(
            `Invalid HAIP baseline: targets.${targetKey}.expectedNonPassModules.${name} must be an object`,
          );
        }
        if (typeof entry.result !== 'string' || !NON_PASS_RESULTS.has(entry.result)) {
          throw new Error(
            `Invalid HAIP baseline: targets.${targetKey}.expectedNonPassModules.${name}.result must be REVIEW, WARNING, or SKIPPED`,
          );
        }
        const reason = assertNonEmptyString(
          entry.reason,
          `targets.${targetKey}.expectedNonPassModules.${name}.reason`,
        );
        expectedNonPassModules[name] = { result: entry.result as HaipIssuerNonPassResult, reason };
      }
    }
    const smokeModules = assertUniqueStrings(raw.smokeModules, `targets.${targetKey}.smokeModules`);
    for (const name of smokeModules) {
      if (!fullSet.has(name)) {
        throw new Error(
          `Invalid HAIP baseline: targets.${targetKey}.smokeModules includes "${name}" outside expectedFullModules`,
        );
      }
      if (name in expectedNonPassModules) {
        throw new Error(
          `Invalid HAIP baseline: targets.${targetKey}.smokeModules includes non-PASSED module "${name}"`,
        );
      }
    }
    return {
      role: 'issuer',
      format: raw.format,
      planName,
      displayName,
      fullFlag,
      expectedFullModules,
      expectedNonPassModules,
      smokeModules,
    };
  }

  if (raw.role === 'wallet') {
    const formatsRaw = assertUniqueStrings(raw.formats, `targets.${targetKey}.formats`);
    const formats: Array<'dc+sd-jwt' | 'mso_mdoc'> = [];
    for (const format of formatsRaw) {
      if (format !== 'dc+sd-jwt' && format !== 'mso_mdoc') {
        throw new Error(
          `Invalid HAIP baseline: targets.${targetKey}.formats contains unsupported format "${format}"`,
        );
      }
      formats.push(format);
    }
    const expectedOfficialPassModules = assertUniqueStrings(
      raw.expectedOfficialPassModules,
      `targets.${targetKey}.expectedOfficialPassModules`,
    );
    const expectedHostRejectionModules = assertUniqueStrings(
      raw.expectedHostRejectionModules,
      `targets.${targetKey}.expectedHostRejectionModules`,
    );
    const passSet = new Set(expectedOfficialPassModules);
    for (const name of expectedHostRejectionModules) {
      if (passSet.has(name)) {
        throw new Error(
          `Invalid HAIP baseline: module "${name}" appears in both official pass and host rejection lists`,
        );
      }
    }
    return {
      role: 'wallet',
      planName,
      displayName,
      formats,
      expectedOfficialPassModules,
      expectedHostRejectionModules,
    };
  }

  throw new Error(`Invalid HAIP baseline: targets.${targetKey}.role must be "issuer" or "wallet"`);
}

export function validateHaipBaseline(raw: unknown): HaipBaseline {
  if (!isRecord(raw)) {
    throw new Error('Invalid HAIP baseline: root must be an object');
  }
  if (raw.schemaVersion !== 1) {
    throw new Error('Invalid HAIP baseline: schemaVersion must be 1');
  }
  if (!isRecord(raw.suite)) {
    throw new Error('Invalid HAIP baseline: suite must be an object');
  }
  const suite: HaipSuiteExpectation = {
    expectedTag: assertNonEmptyString(raw.suite.expectedTag, 'suite.expectedTag'),
    expectedRevision: assertNonEmptyString(raw.suite.expectedRevision, 'suite.expectedRevision'),
    image: assertNonEmptyString(raw.suite.image, 'suite.image'),
  };
  if (!isRecord(raw.targets) || Object.keys(raw.targets).length === 0) {
    throw new Error('Invalid HAIP baseline: targets must be a non-empty object');
  }
  const targets: Record<string, HaipTargetSpec> = {};
  for (const [key, spec] of Object.entries(raw.targets)) {
    targets[key] = validateTargetSpec(key, spec);
  }
  return { schemaVersion: 1, suite, targets };
}

export async function loadHaipBaseline(
  path: URL | string = DEFAULT_BASELINE_URL,
): Promise<HaipBaseline> {
  const raw = JSON.parse(await readFile(path, 'utf8')) as unknown;
  return validateHaipBaseline(raw);
}

export function validateHaipSuiteUrl(rawUrl: string): string {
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
    throw new Error('Invalid --suite-url: must be an origin without path/query/hash');
  }
  return parsed.origin;
}

export function resolveHaipCliArgs(argv: string[], baseline: HaipBaseline): HaipCliArgs {
  let targetKey: string | undefined;
  let mode: string = 'full';
  let suiteUrl = 'https://localhost:9443';
  let outputDir: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === '--target') {
      if (!next) throw new Error('Missing value for --target');
      targetKey = next;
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

  if (!targetKey) {
    throw new Error('Missing required argument: --target');
  }
  if (!Object.hasOwn(baseline.targets, targetKey)) {
    throw new Error(
      `Unknown target "${targetKey}". Expected one of: ${Object.keys(baseline.targets).join(', ')}`,
    );
  }
  if (mode !== 'full' && mode !== 'smoke') {
    throw new Error(`Invalid --mode "${mode}". Expected "full" or "smoke"`);
  }
  return {
    targetKey,
    mode,
    suiteUrl: validateHaipSuiteUrl(suiteUrl),
    outputDir: outputDir ?? `artifacts/haip-conformance/${targetKey}`,
  };
}

function checkSuiteMatch(
  suiteInfo: HaipSuiteServerInfo,
  expected: HaipSuiteExpectation,
  drift: string[],
  label: string,
): void {
  if (suiteInfo.tag !== expected.expectedTag) {
    drift.push(
      `${label}: suite tag mismatch (got ${suiteInfo.tag ?? 'null'}, expected ${expected.expectedTag})`,
    );
  }
  if (suiteInfo.revision !== expected.expectedRevision) {
    drift.push(
      `${label}: suite revision mismatch (got ${suiteInfo.revision ?? 'null'}, expected ${expected.expectedRevision})`,
    );
  }
}

export function evaluateHaipIssuerRun(
  targetKey: string,
  spec: HaipIssuerTargetSpec,
  suiteInfo: HaipSuiteServerInfo,
  expectedSuite: HaipSuiteExpectation,
  runs: HaipIssuerRunEntry[],
  mode: HaipRunMode,
): HaipIssuerEvaluation {
  if (!Array.isArray(runs) || runs.length === 0) {
    throw new Error(`No HAIP issuer module results recorded for target "${targetKey}"`);
  }

  const counts: HaipIssuerCounts = {
    PASSED: 0,
    REVIEW: 0,
    WARNING: 0,
    SKIPPED: 0,
    FAILED: 0,
    UNFINISHED: 0,
  };
  const regressions: string[] = [];
  const baselineDrift: string[] = [];
  const seen = new Set<string>();
  const nonPassMap = spec.expectedNonPassModules ?? {};

  checkSuiteMatch(suiteInfo, expectedSuite, baselineDrift, targetKey);

  for (const run of runs) {
    if (seen.has(run.module)) {
      throw new Error(`Duplicate module result "${run.module}" for target "${targetKey}"`);
    }
    seen.add(run.module);

    if (run.format !== spec.format) {
      baselineDrift.push(
        `${run.module}: unexpected format "${run.format}" (expected "${spec.format}")`,
      );
    }

    if (run.status !== 'FINISHED' || run.halted !== null) {
      counts.UNFINISHED++;
      regressions.push(
        `${run.module}: unfinished status=${run.status} result=${run.result ?? 'null'}${run.halted ? ` halted=${run.halted}` : ''}`,
      );
      continue;
    }

    const expectedResult: HaipIssuerExpectedResult =
      mode === 'smoke' ? 'PASSED' : (nonPassMap[run.module]?.result ?? 'PASSED');
    const actualResult = run.result;
    const hasHardFailure = (run.failures ?? []).some((entry) =>
      entry.severity ? entry.severity === 'FAILURE' : expectedResult === 'PASSED',
    );
    const hasAnyFailureEntry = (run.failures ?? []).length > 0;

    if (
      !actualResult ||
      !(actualResult in VERDICT_RANK) ||
      hasHardFailure ||
      (expectedResult === 'PASSED' && hasAnyFailureEntry)
    ) {
      counts.FAILED++;
      regressions.push(
        `${run.module}: result=${actualResult ?? 'null'} failures=${run.failures?.length ?? 0}`,
      );
      continue;
    }

    const typedActual = actualResult as HaipIssuerExpectedResult;
    counts[typedActual]++;

    if (typedActual !== expectedResult) {
      if (VERDICT_RANK[typedActual] < VERDICT_RANK[expectedResult]) {
        regressions.push(
          `${run.module}: regressed from expected ${expectedResult} to ${typedActual}`,
        );
      } else {
        baselineDrift.push(
          `${run.module}: changed from expected ${expectedResult} to ${typedActual} (update baseline intentionally)`,
        );
      }
    }
  }

  const expectedList = mode === 'smoke' ? spec.smokeModules : spec.expectedFullModules;
  const expectedSet = new Set(expectedList);
  for (const name of expectedSet) {
    if (!seen.has(name)) {
      baselineDrift.push(`missing expected ${mode} module: ${name}`);
    }
  }
  for (const name of seen) {
    if (!expectedSet.has(name)) {
      baselineDrift.push(`unexpected extra ${mode} module: ${name}`);
    }
  }

  return {
    ok: regressions.length === 0 && baselineDrift.length === 0,
    role: 'issuer',
    targetKey,
    planName: spec.planName,
    mode,
    format: spec.format,
    totalModules: runs.length,
    counts,
    regressions,
    baselineDrift,
  };
}

export function evaluateHaipWalletRun(
  targetKey: string,
  spec: HaipWalletTargetSpec,
  expectedSuite: HaipSuiteExpectation,
  formatSummaries: HaipWalletFormatSummary[],
  mode: HaipRunMode,
): HaipWalletEvaluation {
  if (!Array.isArray(formatSummaries) || formatSummaries.length === 0) {
    throw new Error(`No HAIP wallet summaries recorded for target "${targetKey}"`);
  }

  const counts: HaipWalletCounts = {
    OFFICIAL_PASSED: 0,
    HOST_REJECTED_PENDING_SCREEN: 0,
    FAILED: 0,
    UNFINISHED: 0,
  };
  const regressions: string[] = [];
  const baselineDrift: string[] = [];
  const seenFormats = new Set<string>();
  const expectedPassSet = new Set(spec.expectedOfficialPassModules);
  const expectedRejectSet = new Set(spec.expectedHostRejectionModules);
  const expectedAllSet = new Set([...expectedPassSet, ...expectedRejectSet]);
  let totalModules = 0;

  for (const summary of formatSummaries) {
    if (seenFormats.has(summary.format)) {
      throw new Error(`Duplicate wallet format summary "${summary.format}"`);
    }
    seenFormats.add(summary.format);
    checkSuiteMatch(summary.server, expectedSuite, baselineDrift, `wallet/${summary.format}`);

    if (summary.planName !== spec.planName) {
      baselineDrift.push(
        `wallet/${summary.format}: plan mismatch (got ${summary.planName}, expected ${spec.planName})`,
      );
    }
    if (summary.failures.length > 0) {
      regressions.push(
        `wallet/${summary.format}: harness reported failures: ${summary.failures.join(', ')}`,
      );
    }

    const seenModules = new Set<string>();
    for (const entry of summary.results) {
      totalModules++;
      if (seenModules.has(entry.module)) {
        throw new Error(`Duplicate wallet module "${entry.module}" in format "${summary.format}"`);
      }
      seenModules.add(entry.module);

      const nonZeroCounts = Object.entries(entry.counts ?? {}).filter(([, value]) => value > 0);
      if (entry.adapterError || nonZeroCounts.length > 0) {
        counts.FAILED++;
        regressions.push(
          `wallet/${summary.format}/${entry.module}: adapterError=${entry.adapterError ?? 'none'} counts=${JSON.stringify(entry.counts ?? {})}`,
        );
        continue;
      }

      if (expectedRejectSet.has(entry.module)) {
        if (
          entry.hostProbe === 'REJECTED' &&
          entry.rejectionObserved === true &&
          !entry.presented &&
          !entry.responseEndpointCalled &&
          entry.status === 'WAITING' &&
          entry.result === null
        ) {
          counts.HOST_REJECTED_PENDING_SCREEN++;
        } else if (entry.status === 'FINISHED' && entry.result === 'PASSED') {
          baselineDrift.push(
            `wallet/${summary.format}/${entry.module}: expected host-only silent rejection changed to FINISHED/PASSED`,
          );
          counts.OFFICIAL_PASSED++;
        } else if (entry.status !== 'WAITING' && entry.status !== 'FINISHED') {
          counts.UNFINISHED++;
          regressions.push(
            `wallet/${summary.format}/${entry.module}: unfinished status=${entry.status} result=${entry.result ?? 'null'}`,
          );
        } else {
          counts.FAILED++;
          regressions.push(
            `wallet/${summary.format}/${entry.module}: silent rejection contract failed (hostProbe=${entry.hostProbe ?? 'none'}, status=${entry.status}, result=${entry.result ?? 'null'})`,
          );
        }
        continue;
      }

      if (expectedPassSet.has(entry.module)) {
        if (entry.status === 'FINISHED' && entry.result === 'PASSED') {
          counts.OFFICIAL_PASSED++;
        } else if (entry.status !== 'FINISHED') {
          counts.UNFINISHED++;
          regressions.push(
            `wallet/${summary.format}/${entry.module}: unfinished status=${entry.status} result=${entry.result ?? 'null'}`,
          );
        } else {
          counts.FAILED++;
          regressions.push(
            `wallet/${summary.format}/${entry.module}: result=${entry.result ?? 'null'} (expected PASSED)`,
          );
        }
        continue;
      }

      baselineDrift.push(`wallet/${summary.format}: unexpected extra module ${entry.module}`);
    }

    for (const moduleName of expectedAllSet) {
      if (!seenModules.has(moduleName)) {
        baselineDrift.push(`wallet/${summary.format}: missing expected module ${moduleName}`);
      }
    }
  }

  for (const format of spec.formats) {
    if (!seenFormats.has(format)) {
      baselineDrift.push(`wallet: missing expected format summary ${format}`);
    }
  }
  for (const format of seenFormats) {
    if (!spec.formats.includes(format as 'dc+sd-jwt' | 'mso_mdoc')) {
      baselineDrift.push(`wallet: unexpected extra format summary ${format}`);
    }
  }

  return {
    ok: regressions.length === 0 && baselineDrift.length === 0,
    role: 'wallet',
    targetKey,
    planName: spec.planName,
    mode,
    formats: [...seenFormats].sort(),
    totalModules,
    counts,
    regressions,
    baselineDrift,
  };
}

export function formatHaipConformanceSummaryMarkdown(evidence: HaipConformanceEvidence): string {
  const { evaluation, suite, expectedSuite, sourceCommit, generatedAt, fingerprints } = evidence;
  const statusLabel = evaluation.ok ? 'PASS (matches baseline)' : 'FAIL';
  const countText =
    evaluation.role === 'issuer'
      ? `PASSED: ${evaluation.counts.PASSED}, REVIEW: ${evaluation.counts.REVIEW}, WARNING: ${evaluation.counts.WARNING}, SKIPPED: ${evaluation.counts.SKIPPED}, FAILED: ${evaluation.counts.FAILED}, UNFINISHED: ${evaluation.counts.UNFINISHED}`
      : `OFFICIAL_PASSED: ${evaluation.counts.OFFICIAL_PASSED}, HOST_REJECTED_PENDING_SCREEN: ${evaluation.counts.HOST_REJECTED_PENDING_SCREEN}, FAILED: ${evaluation.counts.FAILED}, UNFINISHED: ${evaluation.counts.UNFINISHED}`;

  const lines: string[] = [
    `### HAIP Conformance: \`${evaluation.targetKey}\` (\`${evaluation.mode}\`) — ${statusLabel}`,
    '',
    'Isolated local OIDF Conformance Suite regression check (not full HAIP certification, physical Wallet verification, or production trust qualification).',
    '',
    '| Field | Value |',
    '| --- | --- |',
    `| Plan | \`${evaluation.planName}\` |`,
    `| Source commit | \`${sourceCommit}\` |`,
    `| Generated at | \`${generatedAt}\` |`,
    `| Suite tag / revision | \`${suite.tag ?? 'unknown'}\` (expected \`${expectedSuite.expectedTag}\`) / \`${suite.revision ?? 'unknown'}\` (expected \`${expectedSuite.expectedRevision}\`) |`,
    `| Total modules | ${evaluation.totalModules} |`,
    `| Verdict counts | ${countText} |`,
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
