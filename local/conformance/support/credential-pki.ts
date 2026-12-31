// Disposable P-256 credential PKI, separate from wallet attestation trust.
import { createPrivateKey, randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { promisify } from 'node:util';
import { exportJWK, generateKeyPair, type JWK } from 'jose';

export async function startDisposableCrlServer(): Promise<{
  url: string;
  setCrl: (der: Buffer) => void;
  close: () => Promise<void>;
}> {
  let crlDer: Buffer | null = null;
  const server = createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/iaca.crl' && crlDer !== null) {
      res.writeHead(200, {
        'Content-Type': 'application/pkix-crl',
        'Cache-Control': 'no-store',
        'Content-Length': String(crlDer.byteLength),
      });
      res.end(crlDer);
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '0.0.0.0', resolve);
  });
  const address = server.address();
  if (!address || typeof address === 'string') {
    server.close();
    throw new Error('Disposable CRL server failed to bind a TCP port');
  }
  return {
    url: `http://host.docker.internal:${address.port}/iaca.crl`,
    setCrl(der: Buffer) {
      crlDer = der;
    },
    close() {
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

export async function credentialPki(
  directory: URL,
  signer: JWK,
  fixtureCa?: JWK,
  options: { criticalLeafBasicConstraints?: boolean; mdocCrlUri?: string } = {},
) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const run = promisify(execFile);
  const path = (name: string) => new URL(name, directory).pathname;
  await writeFile(
    path('signer.key'),
    createPrivateKey({ key: signer, format: 'jwk' }).export({ format: 'pem', type: 'pkcs8' }),
    { mode: 0o600 },
  );
  const certificates: Record<string, { chain: string[]; trust_anchors: string[] }> = {};
  const anchors: Record<string, string> = {};
  let mdocCrlDer: Buffer = Buffer.alloc(0);
  const mdocCrlUri = options.mdocCrlUri ?? 'https://disposable-credential.example/iaca.crl';
  for (const [format, prefix] of [
    ['sd_jwt', 'sd'],
    ['mdoc', 'mdoc'],
  ] as const) {
    const ca =
      fixtureCa ??
      (await exportJWK((await generateKeyPair('ES256', { extractable: true })).privateKey));
    await writeFile(
      path(`${prefix}-ca.key`),
      createPrivateKey({ key: ca, format: 'jwk' }).export({ format: 'pem', type: 'pkcs8' }),
      { mode: 0o600 },
    );
    await run('openssl', [
      'req',
      '-new',
      '-x509',
      '-sha256',
      '-key',
      path(`${prefix}-ca.key`),
      '-days',
      '3650',
      '-set_serial',
      `0x${randomBytes(16).toString('hex')}`,
      '-subj',
      `/C=JP/CN=Disposable ${prefix} credential CA`,
      '-addext',
      'basicConstraints=critical,CA:TRUE,pathlen:0',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
      '-addext',
      'subjectKeyIdentifier=hash',
      '-addext',
      'issuerAltName=URI:https://disposable-credential.example/contact',
      '-out',
      path(`${prefix}-ca.pem`),
    ]);
    await run('openssl', [
      'req',
      '-new',
      '-sha256',
      '-key',
      path('signer.key'),
      '-subj',
      `/C=JP/CN=Disposable ${prefix} credential signer`,
      '-out',
      path(`${prefix}.csr`),
    ]);
    await writeFile(
      path(`${prefix}.ext`),
      [
        options.criticalLeafBasicConstraints
          ? 'basicConstraints=critical,CA:FALSE'
          : 'basicConstraints=CA:FALSE',
        'keyUsage=critical,digitalSignature',
        'subjectKeyIdentifier=hash',
        'authorityKeyIdentifier=keyid:always',
        'issuerAltName=URI:https://disposable-credential.example/contact',
        ...(format === 'mdoc'
          ? ['extendedKeyUsage=critical,1.0.18013.5.1.2', `crlDistributionPoints=URI:${mdocCrlUri}`]
          : []),
      ].join('\n') + '\n',
      { mode: 0o600 },
    );
    await run('openssl', [
      'x509',
      '-req',
      '-sha256',
      '-in',
      path(`${prefix}.csr`),
      '-CA',
      path(`${prefix}-ca.pem`),
      '-CAkey',
      path(`${prefix}-ca.key`),
      '-set_serial',
      `0x${randomBytes(16).toString('hex')}`,
      '-days',
      '365',
      '-extfile',
      path(`${prefix}.ext`),
      '-outform',
      'DER',
      '-out',
      path(`${prefix}-signer.der`),
    ]);
    await run('openssl', [
      'x509',
      '-in',
      path(`${prefix}-ca.pem`),
      '-outform',
      'DER',
      '-out',
      path(`${prefix}-ca.der`),
    ]);
    if (format === 'mdoc') {
      await writeFile(path('mdoc-crl-index.txt'), '', { mode: 0o600 });
      await writeFile(path('mdoc-crl-number'), '01\n', { mode: 0o600 });
      await writeFile(
        path('mdoc-crl.cnf'),
        [
          '[ca]',
          'default_ca = ca_default',
          '',
          '[ca_default]',
          `database = ${path('mdoc-crl-index.txt')}`,
          `crlnumber = ${path('mdoc-crl-number')}`,
          'default_md = sha256',
          'default_crl_days = 7',
          'crl_extensions = crl_ext',
          '',
          '[crl_ext]',
          'authorityKeyIdentifier = keyid:always',
          '',
        ].join('\n'),
        { mode: 0o600 },
      );
      await run('openssl', [
        'ca',
        '-batch',
        '-config',
        path('mdoc-crl.cnf'),
        '-gencrl',
        '-keyfile',
        path(`${prefix}-ca.key`),
        '-cert',
        path(`${prefix}-ca.pem`),
        '-out',
        path('mdoc-iaca.crl.pem'),
      ]);
      await run('openssl', [
        'crl',
        '-in',
        path('mdoc-iaca.crl.pem'),
        '-outform',
        'DER',
        '-out',
        path('mdoc-iaca.crl'),
      ]);
      mdocCrlDer = await readFile(path('mdoc-iaca.crl'));
    }
    anchors[format] = await readFile(path(`${prefix}-ca.pem`), 'utf8');
    certificates[format] = {
      chain: [(await readFile(path(`${prefix}-signer.der`))).toString('base64')],
      trust_anchors: [(await readFile(path(`${prefix}-ca.der`))).toString('base64')],
    };
  }
  return { certificates, anchors, mdocCrlDer };
}
