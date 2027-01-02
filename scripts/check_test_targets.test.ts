import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import {
  checkTestTargets,
  extractNodeTestTargets,
  extractWorkflowNpmRuns,
} from './check_test_targets.ts';

test('repository package.json, frontend-coverage, and workflow npm scripts all resolve', () => {
  const result = checkTestTargets();
  assert.ok(result.checkedTargets > 50, 'Expected repository explicit test targets to be checked');
  assert.ok(result.checkedWorkflowCalls > 10, 'Expected workflow npm run calls to be checked');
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

test('checkTestTargets rejects missing package.json test files, coverage targets, and workflow scripts', async () => {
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
    checkTestTargets(root, ['present']);

    await write(
      'package.json',
      JSON.stringify({
        scripts: {
          'test:ok':
            'node --test local/conformance/present.test.ts local/conformance/missing.test.ts',
        },
      }),
    );
    assert.throws(() => checkTestTargets(root, ['present']), /missing\.test\.ts/);

    await write(
      'package.json',
      JSON.stringify({
        scripts: {
          'test:ok': 'node --test local/conformance/present.test.ts',
        },
      }),
    );
    assert.throws(() => checkTestTargets(root, ['present', 'gone']), /gone\.test\.ts/);

    await write(
      '.github/workflows/ci.yml',
      'jobs:\n  test:\n    steps:\n      - run: npm run test:retired\n',
    );
    assert.throws(() => checkTestTargets(root, ['present']), /missing npm script "test:retired"/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
