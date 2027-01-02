import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import {
  checkTestTargets,
  extractDocNpmRuns,
  extractNodeTestTargets,
  extractWorkflowNpmRuns,
} from './check_test_targets.ts';

test('repository package.json, frontend-coverage, workflows, and normative docs all resolve', () => {
  const result = checkTestTargets();
  assert.ok(result.checkedTargets > 50, 'Expected repository explicit test targets to be checked');
  assert.ok(result.checkedWorkflowCalls > 10, 'Expected workflow npm run calls to be checked');
  assert.ok(result.checkedDocCalls > 10, 'Expected normative doc npm run calls to be checked');
});

test('extractNodeTestTargets parses multi-command scripts and ignores globs and flags', () => {
  const targets = extractNodeTestTargets(
    'MIKAKI_FLAG=1 node --expose-gc --test --test-concurrency=1 local/conformance/a.test.ts scripts/*.test.ts && node --test scripts/b.test.ts',
  );
  assert.deepEqual(targets, ['local/conformance/a.test.ts', 'scripts/b.test.ts']);
});

test('extractWorkflowNpmRuns handles root scripts, --prefix scripts, and skips dynamic names', () => {
  const calls = extractWorkflowNpmRuns(
    '.github/workflows/sample.yml',
    [
      'run: |',
      '  npm run check:docs',
      '  npm run test:oid4vp --prefix design/probes',
      '  npm run "test:work-$WORK_SUITE"',
      '  # npm run commented-out',
    ].join('\n'),
  );
  assert.deepEqual(calls, [
    { workflow: '.github/workflows/sample.yml', script: 'check:docs', prefix: null },
    { workflow: '.github/workflows/sample.yml', script: 'test:oid4vp', prefix: 'design/probes' },
  ]);
});

test('extractDocNpmRuns extracts shell fences and command table cells while skipping non-shell fences', () => {
  const calls = extractDocNpmRuns(
    'docs/sample.md',
    [
      '```sh',
      'npm run test:ok',
      '# npm run ignored:comment',
      '```',
      '```text',
      'npm run ignored:text',
      '```',
      '| `npm run test:table` | Active check |',
      'Prose mentioning retired `npm run test:old` is not enforced.',
    ].join('\n'),
  );
  assert.deepEqual(calls, [
    { doc: 'docs/sample.md', line: 2, script: 'test:ok', prefix: null },
    { doc: 'docs/sample.md', line: 8, script: 'test:table', prefix: null },
  ]);
});

test('checkTestTargets rejects missing package.json test files, coverage targets, workflow scripts, and doc commands', async () => {
  const root = await mkdtemp(join(tmpdir(), 'mikaki-test-targets-'));
  try {
    const write = async (relativePath: string, content: string) => {
      const fullPath = join(root, relativePath);
      await mkdir(dirname(fullPath), { recursive: true });
      await writeFile(fullPath, content);
    };

    await write('local/conformance/present.test.ts', 'export {};\n');
    await write(
      'package.json',
      JSON.stringify({
        scripts: {
          'test:ok': 'node --test local/conformance/present.test.ts',
        },
      }),
    );
    await write(
      '.github/workflows/ci.yml',
      'jobs:\n  test:\n    steps:\n      - run: npm run test:ok\n',
    );
    await write('docs/guide.md', '```sh\nnpm run test:ok\n```\n');
    checkTestTargets(root, ['present'], ['docs/guide.md']);

    await write(
      'package.json',
      JSON.stringify({
        scripts: {
          'test:ok':
            'node --test local/conformance/present.test.ts local/conformance/missing.test.ts',
        },
      }),
    );
    assert.throws(
      () => checkTestTargets(root, ['present'], ['docs/guide.md']),
      /missing\.test\.ts/,
    );

    await write(
      'package.json',
      JSON.stringify({
        scripts: {
          'test:ok': 'node --test local/conformance/present.test.ts',
        },
      }),
    );
    assert.throws(
      () => checkTestTargets(root, ['present', 'gone'], ['docs/guide.md']),
      /gone\.test\.ts/,
    );

    await write(
      '.github/workflows/ci.yml',
      'jobs:\n  test:\n    steps:\n      - run: npm run test:retired\n',
    );
    assert.throws(
      () => checkTestTargets(root, ['present'], ['docs/guide.md']),
      /missing npm script "test:retired"/,
    );

    await write(
      '.github/workflows/ci.yml',
      'jobs:\n  test:\n    steps:\n      - run: npm run test:ok\n',
    );
    await write('docs/guide.md', '| `npm run test:deleted` | Retired |\n');
    assert.throws(
      () => checkTestTargets(root, ['present'], ['docs/guide.md']),
      /docs\/guide\.md:1: missing npm script "test:deleted"/,
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
