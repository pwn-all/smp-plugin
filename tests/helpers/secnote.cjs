'use strict';
// A real SecNote server (github.com/pwn-all/secure-notes) for the tests, plus the recipient side:
// open a share link the way the official frontend does (view PoW, v2 signature, AES-GCM decrypt).
// Certificates and signing keys are throwaway test material.
const { spawn, execFileSync } = require('node:child_process');
const { mkdtempSync, rmSync, readFileSync, existsSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve, dirname } = require('node:path');
const net = require('node:net');
const https = require('node:https');
const { once } = require('node:events');
const { createHash, randomBytes, webcrypto, createPublicKey, verify } = require('node:crypto');

const ROOT = resolve(__dirname, '../..');
const b64 = bytes => Buffer.from(bytes).toString('base64url');
const sha256 = bytes => createHash('sha256').update(bytes).digest();

// Same file the extension ships; evaluated in this global context (a vm sandbox is ~15x slower).
(0, eval)(readFileSync(join(ROOT, 'source/vendor/argon2.js'), 'utf8'));

function serverBinary() {
  const bin = resolve(process.env.SECNOTE_BIN || join(ROOT, '../secure-notes/target/release/secure_notes'));
  return existsSync(bin) ? bin : null;
}

async function unusedPort() {
  const listener = net.createServer().listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const { port } = listener.address();
  await new Promise(r => listener.close(r));
  return port;
}

function leadingZeroBits(tag, bits) {
  const full = bits >> 3, rem = bits & 7;
  for (let i = 0; i < full; i++) if (tag[i] !== 0) return false;
  return rem === 0 || (tag[full] & (0xff << (8 - rem))) === 0;
}

function solve(pow, payloadHash) {
  if (pow.alg !== 'argon2id-leading-zero-bits') throw new Error(`unexpected PoW ${pow.alg}`);
  const salt = sha256(Buffer.concat([Buffer.from('secnote-pow-argon2id-v1'), Buffer.from(pow.challenge, 'base64url'), payloadHash]));
  const opts = { m: pow.params.m_kib, t: pow.params.t, p: pow.params.p, tagLength: 32 };
  const solutions = [];
  for (let counter = 0n; solutions.length < pow.rounds; counter++) {
    const nonce = Buffer.alloc(8);
    nonce.writeBigUInt64LE(counter);
    if (leadingZeroBits(globalThis.SecNoteArgon2.argon2id(new Uint8Array(nonce), new Uint8Array(salt), opts), pow.bits)) solutions.push(nonce);
  }
  return b64(Buffer.concat(solutions));
}

/**
 * Starts the server on 127.0.0.1 with HTTPS. `env` overrides the PoW defaults
 * (the server's own defaults are used when nothing is passed).
 */
async function startSecNote(env = {}) {
  const binary = serverBinary();
  if (!binary) throw new Error('SecNote binary not found; build github.com/pwn-all/secure-notes or set SECNOTE_BIN');
  const dir = mkdtempSync(join(tmpdir(), 'smp-secnote-'));
  const cert = join(dir, 'cert.pem'), key = join(dir, 'key.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert,
    '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: 'ignore' });
  const httpsPort = await unusedPort(), httpPort = await unusedPort();
  const seed = randomBytes(32);
  let logs = '';
  const child = spawn(binary, [], {
    cwd: dirname(dirname(dirname(binary))),
    env: {
      ...process.env, HTTP_BIND_ADDR: `127.0.0.1:${httpPort}`, HTTPS_BIND_ADDR: `127.0.0.1:${httpsPort}`,
      PUBLIC_HOST: 'localhost', TLS_CERT_PATH: cert, TLS_KEY_PATH: key, SIGNING_KEY: b64(seed),
      RATE_INIT_PER_MIN: '1000', RATE_CREATE_PER_MIN: '1000', RATE_VIEW_PER_MIN: '1000', RUST_LOG: 'secure_notes=warn',
      ...env,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', c => { logs += c; });
  child.stderr.on('data', c => { logs += c; });
  const endpoint = `https://127.0.0.1:${httpsPort}`;
  const ca = readFileSync(cert);

  function request(path, method = 'GET', payload) {
    const body = payload === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(payload));
    const requestId = b64(randomBytes(16));
    return new Promise((res, rej) => {
      const req = https.request({ hostname: '127.0.0.1', port: httpsPort, path, method, ca, agent: false, timeout: 10000,
        headers: { 'x-secnote-request-id': requestId, ...(body.length ? { 'content-type': 'application/json', 'content-length': body.length } : {}) } },
      response => {
        const chunks = [];
        response.on('data', c => chunks.push(c));
        response.on('end', () => res({ status: response.statusCode, headers: response.headers, bytes: Buffer.concat(chunks), requestId, body }));
      });
      req.on('error', rej);
      req.on('timeout', () => req.destroy(new Error('request timeout')));
      req.end(body);
    });
  }

  let pubkey = null;
  for (let i = 0; i < 100 && !pubkey; i++) {
    try { pubkey = JSON.parse((await request('/info')).bytes).pubkey; }
    catch { await new Promise(r => setTimeout(r, 100)); }
    if (child.exitCode !== null) break;
  }
  if (!pubkey) {
    child.kill('SIGKILL');
    rmSync(dir, { recursive: true, force: true });
    throw new Error(`SecNote did not start:\n${logs}`);
  }
  const publicKey = createPublicKey({ format: 'der', type: 'spki',
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(pubkey, 'base64url')]) });

  // Signed API call as the official frontend makes it (v2 signature over the request context).
  async function api(path, method, payload) {
    const r = await request(path, method, payload);
    const prefix = `secnote-response-v2\n${method}\n${path}\n${r.requestId}\n${b64(sha256(r.body))}\n${r.status}\n`;
    const sig = r.headers['x-secnote-sig-v2'];
    if (!sig || !verify(null, Buffer.concat([Buffer.from(prefix), r.bytes]), publicKey, Buffer.from(sig, 'base64url'))) {
      throw new Error(`bad v2 signature on ${method} ${path}`);
    }
    return { status: r.status, json: JSON.parse(r.bytes) };
  }

  /** Opens a share link like a recipient: returns the decrypted note text. The note is consumed. */
  async function viewNote(link) {
    const url = new URL(link);
    if (url.origin !== endpoint) throw new Error(`link points at ${url.origin}, not ${endpoint}`);
    const nid = url.searchParams.get('p');
    if (url.searchParams.get('pin') && url.searchParams.get('pin') !== pubkey) throw new Error('pinned key mismatch');
    const keyBytes = Buffer.from(url.hash.slice(1), 'base64url');
    if (!/^[A-Za-z0-9_-]{22}$/.test(nid || '') || keyBytes.length !== 32) throw new Error(`malformed link ${link}`);
    const init = await api('/api/v1/init?scope=view', 'GET');
    const nonce = solve(init.json.pow, sha256(Buffer.from(`view:${nid}`)));
    const view = await api(`/api/v1/notes/${nid}/view`, 'POST', {
      challenge: init.json.pow.challenge, nonce, view_token: b64(sha256(keyBytes)),
    });
    if (view.status !== 200 || !view.json.ok) throw new Error(`view failed: ${JSON.stringify(view.json)}`);
    const blob = Buffer.from(view.json.blob, 'base64url');
    const aes = await webcrypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
    const plain = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.subarray(0, 12) }, aes, blob.subarray(12));
    return Buffer.from(plain).toString('utf8');
  }

  async function stop() {
    if (child.exitCode === null) {
      child.kill('SIGTERM');
      await Promise.race([once(child, 'exit'), new Promise(r => setTimeout(r, 3000))]);
      if (child.exitCode === null) child.kill('SIGKILL');
    }
    rmSync(dir, { recursive: true, force: true });
  }

  return { endpoint, pubkey, ca, api, viewNote, stop, logs: () => logs };
}

module.exports = { startSecNote, serverBinary, solve, ROOT };
