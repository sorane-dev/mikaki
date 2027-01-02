import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, mkdir, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import {
  bundleDocsWorker,
  docsReleaseSourcePaths,
  extractDocsReleaseArchive,
  recordDocsReleaseManifest,
  stageDocsBundle,
  verifyDocsRelease,
  verifyDocsReleaseArchive,
} from './prepare-docs-release.ts';

test('Docs release manifest binds source, worker bundle, migrations and every public asset', async () => {
  const root = await mkdtemp(join(tmpdir(), 'mikaki-docs-release-test-'));
  const source = { commit: 'a'.repeat(40), clean: true };
  try {
    const members = [
      ...docsReleaseSourcePaths,
      'artifacts/docs-promotion/bundle/worker.js',
      'apps/mikaki-docs/dist/index.html',
      'apps/mikaki-docs/dist/en/index.html',
    ];
    for (const [index, path] of members.entries()) {
      await mkdir(dirname(join(root, path)), { recursive: true });
      await writeFile(join(root, path), `fixture-${index}`);
    }
    await recordDocsReleaseManifest(root, source);
    await verifyDocsRelease(root, source);

    await writeFile(join(root, 'apps/mikaki-docs/dist/en/index.html'), 'changed-after-attestation');
    await assert.rejects(verifyDocsRelease(root, source));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('production Docs Wrangler config is strict JSON with release worker and binding names', async () => {
  const path = new URL('../apps/mikaki-docs/wrangler.production.jsonc', import.meta.url);
  const config = JSON.parse(await readFile(path, 'utf8')) as {
    name: string;
    main: string;
    assets: { binding: string };
    d1_databases: Array<{ binding: string; database_name: string }>;
    version_metadata: { binding: string };
    ratelimits: Array<{ name: string }>;
    secrets: { required: string[] };
  };

  assert.equal(config.name, 'mikaki-docs-rp');
  assert.equal(config.main, 'worker.ts');
  assert.equal(config.assets.binding, 'DOCS_ASSETS');
  assert.deepEqual(config.d1_databases, [
    {
      binding: 'DB',
      database_name: 'mikaki-docs-rp',
      database_id: '8527823b-5417-425d-8028-0532464e39e7',
      migrations_dir: 'migrations',
    },
  ]);
  assert.equal(config.version_metadata.binding, 'CF_VERSION_METADATA');
  assert.deepEqual(
    config.ratelimits.map(({ name }) => name),
    ['AUTH_LIMITER'],
  );
  assert.deepEqual(config.secrets.required, ['RP_PRIVATE_JWK']);
});

function ustarHeader(name: string, size: number, typeflag = 48): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 100, 'utf8');
  header.write('0000644\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(`${size.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
  header.write('00000000000\0', 136, 12, 'ascii');
  header.fill(0x20, 148, 156);
  header[156] = typeflag;
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  const sum = header.reduce((acc, byte) => acc + byte, 0);
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return header;
}

function buildUstarArchive(entries: { path: string; body?: Buffer; typeflag?: number }[]): Buffer {
  const chunks: Buffer[] = [];
  for (const entry of entries) {
    const body = entry.body ?? Buffer.alloc(0);
    chunks.push(ustarHeader(entry.path, body.length, entry.typeflag ?? 48));
    if (body.length > 0) {
      chunks.push(body);
      const rem = body.length % 512;
      if (rem !== 0) chunks.push(Buffer.alloc(512 - rem, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0));
  return gzipSync(Buffer.concat(chunks));
}

test('Docs archive verifier and extractor accept valid USTAR archives and reject traversal, symlinks, and out-of-scope files', async () => {
  const root = await mkdtemp(join(tmpdir(), 'mikaki-docs-archive-test-'));
  const source = { commit: 'b'.repeat(40), clean: true };
  try {
    const members = [
      ...docsReleaseSourcePaths,
      'artifacts/docs-promotion/bundle/worker.js',
      'apps/mikaki-docs/dist/index.html',
      'apps/mikaki-docs/dist/en/index.html',
    ];
    for (const [index, path] of members.entries()) {
      await mkdir(dirname(join(root, path)), { recursive: true });
      await writeFile(join(root, path), `fixture-${index}`);
    }
    await recordDocsReleaseManifest(root, source);

    const archive = join(root, 'valid.tar.gz');
    execFileSync(
      'tar',
      [
        '--format=ustar',
        '-C',
        root,
        '-czf',
        archive,
        'artifacts/docs-promotion',
        'apps/mikaki-docs/dist',
      ],
      { env: { ...process.env, COPYFILE_DISABLE: '1' }, stdio: 'pipe' },
    );
    await verifyDocsReleaseArchive(root, archive, source);

    await rm(join(root, 'artifacts/docs-promotion'), { recursive: true, force: true });
    await rm(join(root, 'apps/mikaki-docs/dist'), { recursive: true, force: true });
    await extractDocsReleaseArchive(root, archive, source);
    await verifyDocsRelease(root, source);

    const manifestBytes = await readFile(join(root, 'artifacts/docs-promotion/manifest.json'));
    const bundleBytes = await readFile(join(root, 'artifacts/docs-promotion/bundle/worker.js'));
    const indexBytes = await readFile(join(root, 'apps/mikaki-docs/dist/index.html'));
    const enIndexBytes = await readFile(join(root, 'apps/mikaki-docs/dist/en/index.html'));
    const baseEntries = [
      { path: 'artifacts/docs-promotion/manifest.json', body: manifestBytes },
      { path: 'artifacts/docs-promotion/bundle/worker.js', body: bundleBytes },
      { path: 'apps/mikaki-docs/dist/index.html', body: indexBytes },
      { path: 'apps/mikaki-docs/dist/en/index.html', body: enIndexBytes },
    ];

    for (const [label, extra] of [
      ['out-of-scope file', { path: 'node_modules/.bin/wrangler', body: Buffer.from('#!/bin/sh') }],
      ['path traversal', { path: '../escape.txt', body: Buffer.from('escape') }],
      ['symlink member', { path: 'apps/mikaki-docs/dist/link', typeflag: 50 }],
      [
        'extra unattested asset',
        { path: 'apps/mikaki-docs/dist/extra.html', body: Buffer.from('x') },
      ],
    ] as const) {
      const bad = join(root, `bad-${label.replace(/\s+/g, '-')}.tar.gz`);
      await writeFile(bad, buildUstarArchive([...baseEntries, extra]));
      await assert.rejects(
        verifyDocsReleaseArchive(root, bad, source),
        `Expected archive rejection for ${label}`,
      );
      await assert.rejects(
        extractDocsReleaseArchive(root, bad, source),
        `Expected extraction rejection for ${label}`,
      );
    }

    // Refuse extraction when destination directory is redirected by a symlink.
    const redirectedRoot = await mkdtemp(join(tmpdir(), 'mikaki-docs-symlink-root-'));
    try {
      for (const path of docsReleaseSourcePaths) {
        await mkdir(dirname(join(redirectedRoot, path)), { recursive: true });
        await writeFile(join(redirectedRoot, path), await readFile(join(root, path)));
      }
      await symlink(tmpdir(), join(redirectedRoot, 'artifacts'));
      await assert.rejects(extractDocsReleaseArchive(redirectedRoot, archive, source), /Symlink/);
    } finally {
      await rm(redirectedRoot, { recursive: true, force: true });
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Docs bundle staging excludes Wrangler README.md and worker.js.map and rejects unexpected bundle members', async () => {
  const root = await mkdtemp(join(tmpdir(), 'mikaki-docs-stage-test-'));
  const source = { commit: 'c'.repeat(40), clean: true };
  try {
    for (const [index, path] of [
      ...docsReleaseSourcePaths,
      'apps/mikaki-docs/dist/index.html',
    ].entries()) {
      await mkdir(dirname(join(root, path)), { recursive: true });
      await writeFile(join(root, path), `fixture-${index}`);
    }

    const dryRunDir = join(root, 'dry-run-ok');
    await mkdir(dryRunDir, { recursive: true });
    await writeFile(join(dryRunDir, 'worker.js'), 'export default {};\n');
    await writeFile(join(dryRunDir, 'README.md'), 'Wrangler dry-run notes\n');
    await writeFile(join(dryRunDir, 'worker.js.map'), '{"version":3}\n');

    await stageDocsBundle(dryRunDir, join(root, 'artifacts/docs-promotion/bundle'));
    await recordDocsReleaseManifest(root, source);
    await verifyDocsRelease(root, source);

    const archive = join(root, 'staged.tar.gz');
    execFileSync(
      'tar',
      [
        '--format=ustar',
        '-C',
        root,
        '-czf',
        archive,
        'artifacts/docs-promotion',
        'apps/mikaki-docs/dist',
      ],
      { env: { ...process.env, COPYFILE_DISABLE: '1' }, stdio: 'pipe' },
    );
    await verifyDocsReleaseArchive(root, archive, source);

    // Unfiltered extra files in bundle/ must fail verifyDocsRelease immediately.
    await writeFile(join(root, 'artifacts/docs-promotion/bundle/README.md'), 'stray');
    await assert.rejects(verifyDocsRelease(root, source), /contain only worker\.js/);

    // Unexpected JS chunks or symlinks in Wrangler output must fail closed.
    const unexpectedDir = join(root, 'dry-run-extra');
    await mkdir(unexpectedDir, { recursive: true });
    await writeFile(join(unexpectedDir, 'worker.js'), 'export default {};\n');
    await writeFile(join(unexpectedDir, 'chunk.js'), 'export const x = 1;\n');
    await assert.rejects(
      stageDocsBundle(unexpectedDir, join(root, 'out-extra')),
      /Unexpected Docs bundle output: chunk\.js/,
    );

    const symlinkDir = join(root, 'dry-run-symlink');
    await mkdir(symlinkDir, { recursive: true });
    await symlink(join(dryRunDir, 'worker.js'), join(symlinkDir, 'worker.js'));
    await assert.rejects(stageDocsBundle(symlinkDir, join(root, 'out-symlink')), /Symlink/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Wrangler Docs dry-run bundle stages cleanly with only worker.js', async (t) => {
  const repoRoot = fileURLToPath(new URL('../', import.meta.url));
  const wranglerBin = join(repoRoot, 'node_modules/.bin/wrangler');
  const docsIndex = join(repoRoot, 'apps/mikaki-docs/dist/index.html');
  if (!existsSync(wranglerBin) || !existsSync(docsIndex)) {
    return t.skip('Requires installed Wrangler and built apps/mikaki-docs/dist');
  }
  const outRoot = await mkdtemp(join(tmpdir(), 'mikaki-docs-wrangler-stage-'));
  try {
    const bundleDir = join(outRoot, 'bundle');
    await bundleDocsWorker(repoRoot, bundleDir);
    assert.deepEqual(await readdir(bundleDir), ['worker.js']);
  } finally {
    await rm(outRoot, { recursive: true, force: true });
  }
});
