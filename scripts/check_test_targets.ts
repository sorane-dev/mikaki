/** Guard against missing Node --test targets and stale workflow npm run references. */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { frontendCoverageTests } from './frontend-coverage.ts';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

function stripQuotes(token: string): string {
  if (
    (token.startsWith("'") && token.endsWith("'")) ||
    (token.startsWith('"') && token.endsWith('"'))
  ) {
    return token.slice(1, -1);
  }
  return token;
}

/** Extract explicit file arguments passed to `node ... --test ...` segments. */
export function extractNodeTestTargets(command: string): string[] {
  const targets: string[] = [];
  for (const segment of command.split(/&&|\|\||;|\|/)) {
    const tokens = segment.trim().split(/\s+/).map(stripQuotes).filter(Boolean);
    const nodeIndex = tokens.findIndex((token) => token === 'node' || token.endsWith('/node'));
    if (nodeIndex < 0) continue;
    const testIndex = tokens.indexOf('--test', nodeIndex + 1);
    if (testIndex < 0) continue;
    for (let index = testIndex + 1; index < tokens.length; index += 1) {
      const token = tokens[index];
      if (token.startsWith('-')) continue;
      if (token.includes('*') || token.includes('?') || token.includes('{')) continue;
      if (token.includes('$')) continue;
      if (/\.(?:ts|mts|cts|js|mjs|cjs)$/.test(token)) {
        targets.push(token);
      }
    }
  }
  return targets;
}

type WorkflowNpmCall = {
  workflow: string;
  script: string;
  prefix: string | null;
};

/** Extract static `npm run <script>` invocations from workflow YAML text. */
export function extractWorkflowNpmRuns(workflow: string, content: string): WorkflowNpmCall[] {
  const calls: WorkflowNpmCall[] = [];
  for (const rawLine of content.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /\bnpm\s+run\s+(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_:-]+))(.*)$/.exec(line);
    if (!match) continue;
    const script = match[1] ?? match[2] ?? match[3];
    if (!script || script.includes('$') || script.includes('{')) continue;
    const rest = match[4] ?? '';
    const prefixMatch = /--prefix(?:=|\s+)(?:"([^"]+)"|'([^']+)'|([^\s]+))/.exec(rest);
    const prefix = prefixMatch?.[1] ?? prefixMatch?.[2] ?? prefixMatch?.[3] ?? null;
    calls.push({ workflow, script, prefix });
  }
  return calls;
}

export const normativeOperationalDocs = [
  'README.md',
  'AGENTS.md',
  'docs/contributing.md',
  'docs/security-ci.md',
  'docs/test-quality.md',
  'docs/security-verification-inventory.md',
] as const;

type DocNpmCall = {
  doc: string;
  line: number;
  script: string;
  prefix: string | null;
};

/** Extract static `npm run <script>` invocations from shell code blocks and command table cells. */
export function extractDocNpmRuns(doc: string, content: string): DocNpmCall[] {
  const calls: DocNpmCall[] = [];
  const lines = content.split('\n');
  let inFence = false;
  let inShellFence = false;
  for (let index = 0; index < lines.length; index += 1) {
    const rawLine = lines[index];
    const trimmed = rawLine.trim();
    const fence = /^```([a-zA-Z0-9_-]*)/.exec(trimmed);
    if (fence) {
      if (inFence) {
        inFence = false;
        inShellFence = false;
      } else {
        inFence = true;
        const lang = fence[1].toLowerCase();
        inShellFence = lang === '' || lang === 'sh' || lang === 'bash' || lang === 'shell';
      }
      continue;
    }
    const targets: string[] = [];
    if (inShellFence) {
      if (trimmed && !trimmed.startsWith('#')) {
        targets.push(trimmed);
      }
    } else if (!inFence && trimmed.startsWith('|')) {
      const firstCell = trimmed.split('|')[1] ?? '';
      for (const code of firstCell.matchAll(/`([^`]+)`/g)) {
        targets.push(code[1]);
      }
    }
    for (const target of targets) {
      for (const match of target.matchAll(
        /\bnpm\s+run\s+(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_:-]+))([^&|;`]*)/g,
      )) {
        const script = match[1] ?? match[2] ?? match[3];
        if (!script || script.includes('$') || script.includes('{') || script.includes('<')) {
          continue;
        }
        const rest = match[4] ?? '';
        const prefixMatch = /--prefix(?:=|\s+)(?:"([^"]+)"|'([^']+)'|([^\s]+))/.exec(rest);
        const prefix = prefixMatch?.[1] ?? prefixMatch?.[2] ?? prefixMatch?.[3] ?? null;
        calls.push({ doc, line: index + 1, script, prefix });
      }
    }
  }
  return calls;
}

export function checkTestTargets(
  root: string = ROOT,
  coverageTests: readonly string[] = frontendCoverageTests,
  normativeDocs: readonly string[] = normativeOperationalDocs,
): { checkedTargets: number; checkedWorkflowCalls: number; checkedDocCalls: number } {
  const errors: string[] = [];
  const rootPackage = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as {
    scripts?: Record<string, string>;
  };
  const rootScripts = rootPackage.scripts ?? {};

  let checkedTargets = 0;
  for (const [name, command] of Object.entries(rootScripts)) {
    for (const target of extractNodeTestTargets(command)) {
      checkedTargets += 1;
      if (!existsSync(join(root, target))) {
        errors.push(`package.json scripts["${name}"]: missing test target ${target}`);
      }
    }
  }

  for (const name of coverageTests) {
    const target = `local/conformance/${name}.test.ts`;
    checkedTargets += 1;
    if (!existsSync(join(root, target))) {
      errors.push(`scripts/frontend-coverage.ts: missing test target ${target}`);
    }
  }

  const workflowsDir = join(root, '.github/workflows');
  const scriptCache = new Map<string, Record<string, string>>([['', rootScripts]]);
  const scriptsForPrefix = (prefix: string | null): Record<string, string> | null => {
    const key = prefix ?? '';
    const cached = scriptCache.get(key);
    if (cached) return cached;
    const packagePath = join(root, key, 'package.json');
    if (!existsSync(packagePath)) return null;
    const parsed = JSON.parse(readFileSync(packagePath, 'utf8')) as {
      scripts?: Record<string, string>;
    };
    const scripts = parsed.scripts ?? {};
    scriptCache.set(key, scripts);
    return scripts;
  };

  let checkedWorkflowCalls = 0;
  if (existsSync(workflowsDir)) {
    for (const entry of readdirSync(workflowsDir).sort()) {
      if (!entry.endsWith('.yml') && !entry.endsWith('.yaml')) continue;
      const workflowPath = join(workflowsDir, entry);
      const content = readFileSync(workflowPath, 'utf8');
      for (const call of extractWorkflowNpmRuns(`.github/workflows/${entry}`, content)) {
        checkedWorkflowCalls += 1;
        const scripts = scriptsForPrefix(call.prefix);
        if (!scripts || !(call.script in scripts)) {
          const scope = call.prefix ? `${call.prefix}/package.json` : 'package.json';
          errors.push(`${call.workflow}: missing npm script "${call.script}" in ${scope}`);
        }
      }
    }
  }

  let checkedDocCalls = 0;
  for (const doc of normativeDocs) {
    const docPath = join(root, doc);
    if (!existsSync(docPath)) continue;
    const content = readFileSync(docPath, 'utf8');
    for (const call of extractDocNpmRuns(doc, content)) {
      checkedDocCalls += 1;
      const scripts = scriptsForPrefix(call.prefix);
      if (!scripts || !(call.script in scripts)) {
        const scope = call.prefix ? `${call.prefix}/package.json` : 'package.json';
        errors.push(`${call.doc}:${call.line}: missing npm script "${call.script}" in ${scope}`);
      }
    }
  }

  if (errors.length > 0) {
    throw new Error(`Invalid test, workflow, or doc targets:\n${errors.join('\n')}`);
  }
  return { checkedTargets, checkedWorkflowCalls, checkedDocCalls };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { checkedTargets, checkedWorkflowCalls, checkedDocCalls } = checkTestTargets();
  console.log(
    `test-targets: ${checkedTargets} explicit Node test targets, ${checkedWorkflowCalls} workflow npm script calls, and ${checkedDocCalls} normative doc npm script calls exist`,
  );
}
