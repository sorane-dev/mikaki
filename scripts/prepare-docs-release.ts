import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { constants } from 'node:fs';
import {
  lstat,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  realpath,
  rm,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { releaseSource, type ReleaseSource } from './release-inventory.ts';

const configPath = 'apps/mikaki-docs/wrangler.production.jsonc';
const sourcePaths = [
  'apps/mikaki-docs/worker.ts',
  'apps/mikaki-docs/migrations/0001_initial.sql',
  configPath,
  'crates/helpdesk-rp/oidc.ts',
  'crates/helpdesk-rp/i18n.ts',
] as const;
const releaseDirectory = 'artifacts/docs-promotion';
const manifestPath = `${releaseDirectory}/manifest.json`;
const bundleDirectory = `${releaseDirectory}/bundle`;
const bundlePath = `${bundleDirectory}/worker.js`;
const ignoredWranglerBundleFiles = new Set(['README.md', 'worker.js.map']);
const assetsDirectory = 'apps/mikaki-docs/dist';
const defaultArchivePath = 'artifacts/mikaki-docs-rp.tar.gz';
const maximumFileBytes = 32 * 1024 * 1024;
const maximumArchiveBytes = 64 * 1024 * 1024;
const maximumArchiveEntries = 4096;
const maximumArchiveDepth = 16;
export const docsReleaseSourcePaths = sourcePaths;

type FileDigest = { path: string; bytes: number; sha256: string };
type DocsReleaseManifest = {
  schema_version: 1;
  source: ReleaseSource;
  worker: 'mikaki-docs-rp';
  bundle: FileDigest;
  source_files: FileDigest[];
  assets: FileDigest[];
};

async function digestFile(root: string, path: string): Promise<FileDigest> {
  const fullPath = join(root, path);
  const file = await open(
    fullPath,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const stat = await file.stat();
    assert.ok(stat.isFile() && stat.size <= maximumFileBytes, `Expected bounded file: ${path}`);
    const bytes = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < bytes.length) {
      const result = await file.read(bytes, length, bytes.length - length, null);
      if (!result.bytesRead) break;
      length += result.bytesRead;
    }
    assert.ok(length <= stat.size, `File changed while reading: ${path}`);
    return {
      path,
      bytes: length,
      sha256: createHash('sha256').update(bytes.subarray(0, length)).digest('hex'),
    };
  } finally {
    await file.close();
  }
}

async function filesUnder(root: string, directory: string): Promise<string[]> {
  const result: string[] = [];
  async function visit(path: string): Promise<void> {
    for (const entry of await readdir(join(root, path), { withFileTypes: true })) {
      const child = `${path}/${entry.name}`;
      assert.ok(!entry.isSymbolicLink(), `Symlink is not a Docs release member: ${child}`);
      if (entry.isDirectory()) await visit(child);
      else {
        assert.ok(entry.isFile(), `Non-regular Docs release member: ${child}`);
        result.push(child);
      }
    }
  }
  await visit(directory);
  return result.sort();
}

async function manifestFor(root: string, source: ReleaseSource): Promise<DocsReleaseManifest> {
  assert.match(source.commit, /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/);
  assert.equal(source.clean, true, 'Docs release preparation requires a clean source checkout');
  const sourceFiles = await Promise.all(sourcePaths.map((path) => digestFile(root, path)));
  const assets = await Promise.all(
    (await filesUnder(root, assetsDirectory)).map((path) => digestFile(root, path)),
  );
  assert.ok(assets.length > 0, 'Docs static asset build is required before release preparation');
  return {
    schema_version: 1,
    source,
    worker: 'mikaki-docs-rp',
    bundle: await digestFile(root, bundlePath),
    source_files: sourceFiles,
    assets,
  };
}

export async function verifyDocsRelease(root: string, source: ReleaseSource): Promise<void> {
  assert.equal(source.clean, true, 'Docs promotion requires a clean source checkout');
  assert.deepEqual(
    await filesUnder(root, bundleDirectory),
    [bundlePath],
    'Docs release bundle directory must contain only worker.js',
  );
  const manifest = JSON.parse(
    await readFile(join(root, manifestPath), 'utf8'),
  ) as DocsReleaseManifest;
  assert.equal(manifest.schema_version, 1);
  assert.equal(manifest.worker, 'mikaki-docs-rp');
  assert.deepEqual(
    manifest,
    await manifestFor(root, source),
    'Docs bundle/source/assets differ from attested inventory',
  );
}

const allowedArchiveDirectories = new Set([
  'artifacts',
  releaseDirectory,
  `${releaseDirectory}/bundle`,
  'apps',
  'apps/mikaki-docs',
  assetsDirectory,
]);

function allowedDocsArchiveFile(path: string): boolean {
  return (
    path === manifestPath ||
    path === bundlePath ||
    (path.startsWith(`${assetsDirectory}/`) && path.length > assetsDirectory.length + 1)
  );
}

function allowedDocsArchiveDirectory(path: string): boolean {
  return (
    allowedArchiveDirectories.has(path) ||
    (path.startsWith(`${assetsDirectory}/`) && path.length > assetsDirectory.length + 1)
  );
}

function parseDocsReleaseArchive(archiveBytes: Buffer): Map<string, Buffer> {
  const tar = gunzipSync(archiveBytes, { maxOutputLength: maximumArchiveBytes });
  const files = new Map<string, Buffer>();
  let entries = 0;
  const octal = (field: Buffer) => {
    const end = field.indexOf(0);
    const value = field
      .subarray(0, end < 0 ? field.length : end)
      .toString('ascii')
      .trim();
    assert.match(value, /^[0-7]+$/, 'docs_release_header_denied');
    const number = Number.parseInt(value, 8);
    assert.ok(Number.isSafeInteger(number), 'docs_release_header_denied');
    return number;
  };
  const field = (bytes: Buffer) => {
    const end = bytes.indexOf(0);
    if (end >= 0)
      assert.ok(
        bytes.subarray(end).every((byte) => byte === 0),
        'docs_release_header_denied',
      );
    return new TextDecoder('utf-8', { fatal: true }).decode(
      end < 0 ? bytes : bytes.subarray(0, end),
    );
  };
  let offset = 0;
  for (;;) {
    assert.ok(offset + 512 <= tar.length, 'docs_release_truncated');
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) {
      assert.ok(
        tar.length - offset >= 1024 && tar.subarray(offset).every((byte) => byte === 0),
        'docs_release_trailing_data',
      );
      break;
    }
    assert.equal(
      header.subarray(257, 265).toString('hex'),
      '7573746172003030',
      'docs_release_header_denied',
    );
    const typeflag = header[156];
    const isFile = typeflag === 48 || typeflag === 0;
    const isDirectory = typeflag === 53;
    assert.ok(isFile || isDirectory, 'docs_release_member_type_denied');
    assert.equal(
      octal(header.subarray(148, 156)),
      header.reduce((sum, byte, index) => sum + (index >= 148 && index < 156 ? 32 : byte), 0),
      'docs_release_checksum_denied',
    );
    const prefix = field(header.subarray(345, 500));
    const name = field(header.subarray(0, 100));
    const rawPath = prefix ? `${prefix}/${name}` : name;
    const path = isDirectory && rawPath.endsWith('/') ? rawPath.slice(0, -1) : rawPath;
    assert.ok(
      /^[A-Za-z0-9_@.\/-]+$/.test(path) &&
        !path.startsWith('/') &&
        !path.endsWith('/') &&
        path.split('/').every((part) => part && part !== '.' && part !== '..') &&
        path.split('/').length <= maximumArchiveDepth,
      `docs_release_path_denied: ${rawPath}`,
    );
    entries += 1;
    assert.ok(entries <= maximumArchiveEntries, 'docs_release_entry_limit');
    const size = octal(header.subarray(124, 136));
    assert.ok(size <= maximumFileBytes, 'docs_release_file_limit');
    const next = offset + 512 + Math.ceil(size / 512) * 512;
    assert.ok(next <= tar.length, 'docs_release_truncated');
    if (isDirectory) {
      assert.equal(size, 0, 'docs_release_directory_size_denied');
      assert.ok(allowedDocsArchiveDirectory(path), `docs_release_path_denied: ${path}`);
    } else {
      assert.ok(allowedDocsArchiveFile(path), `docs_release_path_denied: ${path}`);
      assert.ok(!files.has(path), `docs_release_duplicate_member: ${path}`);
      files.set(path, Buffer.from(tar.subarray(offset + 512, offset + 512 + size)));
    }
    offset = next;
  }
  assert.ok(files.size > 0, 'docs_release_empty_archive');
  return files;
}

async function readBoundedArchive(archivePath: string): Promise<Buffer> {
  const file = await open(
    archivePath,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const stat = await file.stat();
    assert.ok(
      stat.isFile() && stat.size > 0 && stat.size <= maximumArchiveBytes,
      'Expected bounded Docs release archive',
    );
    const bytes = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < bytes.length) {
      const result = await file.read(bytes, length, bytes.length - length, null);
      if (!result.bytesRead) break;
      length += result.bytesRead;
    }
    assert.equal(length, stat.size, 'Docs release archive changed while reading');
    return bytes.subarray(0, length);
  } finally {
    await file.close();
  }
}

export async function verifyDocsReleaseArchive(
  root: string,
  archivePath: string,
  source: ReleaseSource,
): Promise<Map<string, Buffer>> {
  assert.match(source.commit, /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/);
  assert.equal(source.clean, true, 'Docs release verification requires a clean source checkout');
  const files = parseDocsReleaseArchive(await readBoundedArchive(archivePath));
  const manifestBytes = files.get(manifestPath);
  const bundleBytes = files.get(bundlePath);
  assert.ok(manifestBytes, 'Docs release archive is missing manifest.json');
  assert.ok(bundleBytes, 'Docs release archive is missing bundle/worker.js');
  assert.ok(
    files.has(`${assetsDirectory}/index.html`),
    'Docs release archive is missing index.html',
  );
  const manifest = JSON.parse(
    new TextDecoder('utf-8', { fatal: true }).decode(manifestBytes),
  ) as DocsReleaseManifest;
  assert.equal(manifest.schema_version, 1);
  assert.equal(manifest.worker, 'mikaki-docs-rp');
  const digestBytes = (path: string, bytes: Buffer): FileDigest => ({
    path,
    bytes: bytes.length,
    sha256: createHash('sha256').update(bytes).digest('hex'),
  });
  const sourceFiles = await Promise.all(sourcePaths.map((path) => digestFile(root, path)));
  const assetPaths = [...files.keys()]
    .filter((path) => path.startsWith(`${assetsDirectory}/`))
    .sort();
  assert.equal(
    files.size,
    assetPaths.length + 2,
    'Docs release archive contains unattested extra members',
  );
  const expected: DocsReleaseManifest = {
    schema_version: 1,
    source,
    worker: 'mikaki-docs-rp',
    bundle: digestBytes(bundlePath, bundleBytes),
    source_files: sourceFiles,
    assets: assetPaths.map((path) => digestBytes(path, files.get(path)!)),
  };
  assert.deepEqual(
    manifest,
    expected,
    'Docs archive bundle/source/assets differ from attested inventory',
  );
  return files;
}

async function assertNoSymlinkPath(root: string, relativePath: string): Promise<void> {
  const realRoot = await realpath(root);
  let current = realRoot;
  for (const part of relativePath.split('/')) {
    current = join(current, part);
    const info = await lstat(current).catch((error: NodeJS.ErrnoException) => {
      if (error.code === 'ENOENT') return null;
      throw error;
    });
    if (info) {
      assert.ok(!info.isSymbolicLink() && info.isDirectory(), `Symlink denied: ${relativePath}`);
    }
  }
}

export async function extractDocsReleaseArchive(
  root: string,
  archivePath: string,
  source: ReleaseSource,
): Promise<void> {
  const files = await verifyDocsReleaseArchive(root, archivePath, source);
  await assertNoSymlinkPath(root, 'artifacts');
  await assertNoSymlinkPath(root, 'apps/mikaki-docs');
  await rm(join(root, releaseDirectory), { recursive: true, force: true });
  await rm(join(root, assetsDirectory), { recursive: true, force: true });
  for (const [path, bytes] of [...files.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const fullPath = join(root, path);
    await mkdir(dirname(fullPath), { recursive: true });
    await writeFile(fullPath, bytes, {
      flag: 'wx',
      mode: path === manifestPath ? 0o600 : 0o644,
    });
  }
  await verifyDocsRelease(root, source);
}

export async function recordDocsReleaseManifest(
  root: string,
  source: ReleaseSource,
): Promise<void> {
  const manifest = await manifestFor(root, source);
  await mkdir(join(root, releaseDirectory), { recursive: true });
  await writeFile(join(root, manifestPath), `${JSON.stringify(manifest, null, 2)}\n`, {
    mode: 0o600,
  });
}

export async function stageDocsBundle(
  sourceDirectory: string,
  destinationDirectory: string,
): Promise<void> {
  const entries = await readdir(sourceDirectory, { withFileTypes: true });
  let foundWorker = false;
  const unexpected: string[] = [];
  for (const entry of entries) {
    assert.ok(!entry.isSymbolicLink(), `Symlink is not a Docs bundle member: ${entry.name}`);
    assert.ok(entry.isFile(), `Unexpected Docs bundle directory: ${entry.name}`);
    if (entry.name === 'worker.js') {
      foundWorker = true;
    } else if (!ignoredWranglerBundleFiles.has(entry.name)) {
      unexpected.push(entry.name);
    }
  }
  assert.equal(
    unexpected.length,
    0,
    `Unexpected Docs bundle output: ${unexpected.sort().join(', ')}`,
  );
  assert.ok(foundWorker, 'Wrangler Docs bundle did not emit worker.js');
  const file = await open(
    join(sourceDirectory, 'worker.js'),
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  let bytes: Buffer;
  try {
    const stat = await file.stat();
    assert.ok(
      stat.isFile() && stat.size > 0 && stat.size <= maximumFileBytes,
      'Expected bounded Docs worker bundle',
    );
    const buffer = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const result = await file.read(buffer, length, buffer.length - length, null);
      if (!result.bytesRead) break;
      length += result.bytesRead;
    }
    assert.equal(length, stat.size, 'Docs worker bundle changed while reading');
    bytes = buffer.subarray(0, length);
  } finally {
    await file.close();
  }
  await mkdir(destinationDirectory, { recursive: true });
  await writeFile(join(destinationDirectory, 'worker.js'), bytes, {
    flag: 'wx',
    mode: 0o644,
  });
}

export async function bundleDocsWorker(root: string, destinationDirectory: string): Promise<void> {
  const staging = await mkdtemp(join(tmpdir(), 'mikaki-docs-bundle-'));
  try {
    await new Promise<void>((resolvePromise, reject) => {
      const child = spawn(
        'node_modules/.bin/wrangler',
        ['deploy', '--dry-run', '--outdir', staging, '--config', configPath],
        {
          cwd: root,
          env: { ...process.env, WRANGLER_SEND_METRICS: 'false' },
          stdio: 'inherit',
        },
      );
      child.once('error', reject);
      child.once('exit', (code) =>
        code === 0
          ? resolvePromise()
          : reject(new Error(`Wrangler bundle failed (${code ?? 'signal'})`)),
      );
    });
    await stageDocsBundle(staging, destinationDirectory);
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
}

export async function createDocsRelease(root: string, source: ReleaseSource): Promise<void> {
  await rm(join(root, releaseDirectory), { recursive: true, force: true });
  await bundleDocsWorker(root, join(root, bundleDirectory));
  await recordDocsReleaseManifest(root, source);
  await verifyDocsRelease(root, source);
}

async function main(): Promise<void> {
  const root = fileURLToPath(new URL('../', import.meta.url));
  const source = releaseSource(root);
  assert.equal(
    source.commit,
    process.env.GITHUB_SHA,
    'prepared Docs source must match the workflow commit',
  );
  assert.match(
    source.commit,
    /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/,
    'GITHUB_SHA must identify the checked-out source',
  );
  const action = process.argv[2];
  const archive = resolve(root, process.argv[3] ?? defaultArchivePath);
  if (action === 'create') await createDocsRelease(root, source);
  else if (action === 'verify') await verifyDocsRelease(root, source);
  else if (action === 'verify-archive') await verifyDocsReleaseArchive(root, archive, source);
  else if (action === 'extract-archive') await extractDocsReleaseArchive(root, archive, source);
  else
    throw new Error(
      'Usage: node scripts/prepare-docs-release.ts create|verify|verify-archive|extract-archive [ARCHIVE]',
    );
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
