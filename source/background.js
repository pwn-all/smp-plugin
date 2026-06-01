'use strict';

const te = new TextEncoder();
const td = new TextDecoder();

const TTL_OPTIONS = [43200, 86400];
const DEFAULT_TTL = 86400;
const HARD_MAX_PLAINTEXT_BYTES = 1024 * 1024;
const DEFAULT_MAX_PLAINTEXT_BYTES = 32 * 1024;
const MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_POW_BITS = 28;
const AES_KEY_BYTES = 32;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const NID_RE = /^[A-Za-z0-9_-]{22}$/;
const KEY_RE = /^[A-Za-z0-9_-]{43}$/;
const PUBKEY_RE = KEY_RE;
const B64U_RE = /^[A-Za-z0-9_-]*$/;
const CHALLENGE_RE = /^[A-Za-z0-9_-]{32}$/;
const TRUSTED_API_KEYS_KEY = 'trustedApiKeys';
const CUSTOM_CONTENT_SCRIPT_ID_PREFIX = 'secnote-custom-';
const CUSTOM_INTERCEPTOR_SCRIPT_ID = `${CUSTOM_CONTENT_SCRIPT_ID_PREFIX}interceptor`;
const CUSTOM_BRIDGE_SCRIPT_ID = `${CUSTOM_CONTENT_SCRIPT_ID_PREFIX}bridge`;
const BUILTIN_CONTENT_SCRIPT_MATCHES = [
  'https://app.slack.com/*',
  'https://discord.com/*',
  'https://web.telegram.org/*',
  'https://teams.live.com/*',
  'https://web.whatsapp.com/*',
  'https://*/*/owa/*',
];

const ALL_PATTERN_IDS = [
  'private_key',
  'gcp_service_account',
  'totp_uri',
  'azure_conn_string',
  'azure_sas',
  'slack_webhook',
  'aws_key',
  'jwt',
  'openai_key',
  'anthropic_key',
  'google_api_key',
  'stripe_key',
  'stripe_webhook',
  'gitlab_token',
  'github_token',
  'npm_token',
  'docker_token',
  'mailchimp_key',
  'totp_secret',
  'telegram_token',
  'discord_token',
  'bearer',
  'magic_link',
  'aws_secret',
  'aws_session_token',
  'connection_string',
  'git_clone_cred',
  'ssh_inline_cred',
  'slack_token',
  'cli_password_flag',
  'license_key',
  'license_key_pattern',
  'password',
  'api_key',
  'token',
  'secret_generic',
  'credential_pair',
  'generic_kv',
  'language_agnostic_credential',
  'high_entropy_token',
];

const AUTO_ENABLE_NEW_PATTERN_IDS = ['language_agnostic_credential', 'high_entropy_token'];
const LEGACY_DEFAULT_PATTERN_IDS = ALL_PATTERN_IDS.filter(id => !AUTO_ENABLE_NEW_PATTERN_IDS.includes(id));

const DEFAULTS = {
  apiEndpoint: '',
  ttl: DEFAULT_TTL,
  enabledPatterns: ALL_PATTERN_IDS,
  customRules: [],
  pinPubkey: true,
  autoReplace: false,
  statEnabled: true,
  statSensitivity: 'medium',
};

// SHA-256 (synchronous pure JS; needed for the PoW inner loop).
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
  0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
  0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Sync(bytes) {
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const msg = new Uint8Array(paddedLen);
  msg.set(bytes);
  msg[bytes.length] = 0x80;
  const dv = new DataView(msg.buffer);
  dv.setUint32(paddedLen - 8, Math.floor((bytes.length * 8) / 2 ** 32) >>> 0, false);
  dv.setUint32(paddedLen - 4, (bytes.length * 8) >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const W = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  for (let blk = 0; blk < paddedLen; blk += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(blk + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + W[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const hash = new Uint8Array(32);
  const hv = new DataView(hash.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => hv.setUint32(i * 4, v, false));
  return hash;
}

function concat(...arrays) {
  const len = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function b64urlEncodedLen(rawBytes) {
  return Math.floor((rawBytes * 4 + 2) / 3);
}

function toB64u(bytes) {
  let raw = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    raw += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64u(s, expectedBytes = null, label = 'base64url value') {
  if (typeof s !== 'string' || !B64U_RE.test(s) || s.length % 4 === 1) {
    throw new Error(`invalid ${label}`);
  }
  if (expectedBytes !== null && s.length !== b64urlEncodedLen(expectedBytes)) {
    throw new Error(`invalid ${label} length`);
  }
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
  const out = Uint8Array.from(bin, c => c.charCodeAt(0));
  if (expectedBytes !== null && out.length !== expectedBytes) {
    throw new Error(`invalid ${label} length`);
  }
  return out;
}

function normalizePubkeyB64(value) {
  return typeof value === 'string' && PUBKEY_RE.test(value) ? value : null;
}

function isLoopbackHostname(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  return host === 'localhost' || host === '127.0.0.1';
}

function normalizeApiEndpoint(raw) {
  let value = String(raw || '').trim();
  if (!value) throw new Error('API endpoint is required');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = `https://${value}`;

  const url = new URL(value);
  if (url.username || url.password) throw new Error('API endpoint must not include credentials');
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackHostname(url.hostname))) {
    throw new Error('API endpoint must be HTTPS, or HTTP on localhost/127.0.0.1');
  }

  url.pathname = '/';
  url.search = '';
  url.hash = '';
  return url.origin.replace(/\/+$/, '');
}

function normalizeRuleMatchHost(rawHost) {
  let host = String(rawHost || '').trim().toLowerCase();
  if (!host || host.includes('@') || host.startsWith('[')) return null;
  host = host.replace(/:\d+$/, '');
  if (!host || host === '*') return null;

  if (host.startsWith('*.')) {
    const suffix = host.slice(2);
    if (!suffix || suffix.startsWith('.') || suffix.endsWith('.') || suffix.includes('..') || !/^[a-z0-9.-]+$/.test(suffix)) return null;
    return `*.${suffix}`;
  }

  if (host.includes('*') || host.startsWith('.') || host.endsWith('.') || host.includes('..') || !/^[a-z0-9.-]+$/.test(host)) return null;
  return host;
}

function isLoopbackRuleHost(host) {
  return host === 'localhost' || host === '127.0.0.1';
}

function customRuleInjectionMatches(ruleOrPattern) {
  const pattern = typeof ruleOrPattern === 'string'
    ? ruleOrPattern
    : ruleOrPattern?.pattern;
  const value = String(pattern || '').trim();
  const match = value.match(/^(\*|https?):\/\/([^/]+)(?:\/.*)?$/i);
  if (!match) return [];

  const scheme = match[1].toLowerCase();
  const host = normalizeRuleMatchHost(match[2]);
  if (!host) return [];

  if (scheme === 'https') return [`https://${host}/*`];
  if (scheme === 'http') return isLoopbackRuleHost(host) ? [`http://${host}/*`] : [];

  const matches = [`https://${host}/*`];
  if (isLoopbackRuleHost(host)) matches.push(`http://${host}/*`);
  return matches;
}

function collectCustomContentScriptMatches(customRules) {
  const matches = new Set();
  for (const rule of Array.isArray(customRules) ? customRules : []) {
    if (rule?.enabled === false) continue;
    for (const match of customRuleInjectionMatches(rule)) matches.add(match);
  }
  return [...matches].sort();
}

function apiUrl(base, path) {
  return new URL(path, `${base}/`).toString();
}

async function readLimitedText(response, maxBytes = MAX_RESPONSE_BYTES) {
  const contentLength = response.headers.get('content-length');
  if (contentLength && Number.parseInt(contentLength, 10) > maxBytes) {
    throw new Error('response too large');
  }

  if (!response.body || typeof response.body.getReader !== 'function') {
    const text = await response.text();
    if (te.encode(text).length > maxBytes) throw new Error('response too large');
    return text;
  }

  const reader = response.body.getReader();
  const chunks = [];
  let received = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    received += value.byteLength;
    if (received > maxBytes) {
      try { await reader.cancel(); } catch {}
      throw new Error('response too large');
    }
    chunks.push(value);
  }

  const bytes = new Uint8Array(received);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return td.decode(bytes);
}

async function importEd25519VerifyKey(pubkeyB64) {
  return crypto.subtle.importKey(
    'raw',
    fromB64u(pubkeyB64, 32, 'Ed25519 public key'),
    { name: 'Ed25519' },
    false,
    ['verify'],
  );
}

async function verifyResponseSignature(response, text, pubkeyB64) {
  const sigB64 = response.headers.get('x-secnote-sig');
  if (!sigB64) throw new Error('response signature missing');
  const sigBytes = fromB64u(sigB64, 64, 'response signature');
  const verifyKey = await importEd25519VerifyKey(pubkeyB64);
  const valid = await crypto.subtle.verify({ name: 'Ed25519' }, verifyKey, sigBytes, te.encode(text));
  if (!valid) throw new Error('response signature invalid');
}

async function fetchJson(url, fetchOptions = {}, options = {}) {
  const {
    verificationPubkeyB64 = null,
    allowUnsigned = false,
    timeoutMs = 7000,
  } = options;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      ...fetchOptions,
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      redirect: 'error',
      signal: controller.signal,
    });
    const text = await readLimitedText(response);

    if (verificationPubkeyB64) {
      await verifyResponseSignature(response, text, verificationPubkeyB64);
    } else if (!allowUnsigned) {
      throw new Error('server signing key not configured');
    }

    let body = null;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
    }
    return { response, body };
  } catch (err) {
    if (err?.name === 'AbortError') throw new Error('request timed out');
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function responseError(response, body, fallback) {
  return new Error(body?.error?.message || body?.message || fallback || `server error ${response.status}`);
}

function normalizeTtl(value) {
  const ttl = Number(value);
  return TTL_OPTIONS.includes(ttl) ? ttl : DEFAULT_TTL;
}

function selectEffectiveTtl(requested, limits) {
  const requestedTtl = normalizeTtl(requested);
  const serverTtls = Array.isArray(limits?.ttls)
    ? [...new Set(limits.ttls)]
        .filter(v => Number.isInteger(v) && v > 0 && v <= 2592000)
        .sort((a, b) => a - b)
    : [];

  if (serverTtls.length > 0) {
    if (serverTtls.includes(requestedTtl)) return requestedTtl;
    const notLonger = serverTtls.filter(v => v <= requestedTtl);
    return notLonger.length ? notLonger[notLonger.length - 1] : serverTtls[0];
  }

  const maxTtl = limits?.max_ttl_secs;
  if (Number.isInteger(maxTtl) && maxTtl > 0) return Math.min(requestedTtl, maxTtl);
  return requestedTtl;
}

function validateInit(body) {
  if (!body?.ok || !body?.pow?.challenge) throw new Error('Unexpected server response during init');

  const bits = body.pow.bits;
  if (!Number.isInteger(bits) || bits < 1 || bits > MAX_POW_BITS) {
    throw new Error('invalid PoW difficulty');
  }

  const challenge = body.pow.challenge;
  if (typeof challenge !== 'string' || !CHALLENGE_RE.test(challenge)) {
    throw new Error('invalid challenge format');
  }

  const expiresAt = body.pow.expires_at;
  const nowSec = Date.now() / 1000;
  if (!Number.isInteger(expiresAt) || expiresAt <= nowSec || expiresAt > nowSec + 86400) {
    throw new Error('invalid PoW expiry');
  }

  return { challenge, bits, expiresAt, limits: body.limits || {} };
}

async function solvePoW(challenge, bits, expiresAt, ttl, blobB64) {
  const challengeBytes = fromB64u(challenge, 24, 'PoW challenge');
  const ttlBuf = new Uint8Array(8);
  const ttlDv = new DataView(ttlBuf.buffer);
  ttlDv.setUint32(0, Math.floor(ttl / 0x100000000) >>> 0, false);
  ttlDv.setUint32(4, ttl >>> 0, false);
  const payloadHash = sha256Sync(concat(ttlBuf, te.encode(blobB64)));

  const CHUNK = 500;
  let counter = 0;

  while (true) {
    for (let i = 0; i < CHUNK; i++) {
      const nonce = new Uint8Array(8);
      const nv = new DataView(nonce.buffer);
      nv.setUint32(0, counter >>> 0, true);
      nv.setUint32(4, Math.floor(counter / 0x100000000) >>> 0, true);
      counter++;
      if (hasLeadingZeroBits(sha256Sync(concat(challengeBytes, nonce, payloadHash)), bits)) {
        return toB64u(nonce);
      }
    }
    if (Date.now() >= expiresAt * 1000) throw new Error('PoW challenge expired');
    await new Promise(r => setTimeout(r, 0));
  }
}

function hasLeadingZeroBits(bytes, bits) {
  const full = bits >> 3;
  const rem = bits & 7;
  for (let i = 0; i < full; i++) if (bytes[i] !== 0) return false;
  if (rem === 0) return true;
  return (bytes[full] & (0xff << (8 - rem))) === 0;
}

async function encryptNote(plaintext) {
  const keyBytes = crypto.getRandomValues(new Uint8Array(AES_KEY_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(AES_GCM_IV_BYTES));
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext);
  const blob = concat(iv, new Uint8Array(ct));
  const vtHash = await crypto.subtle.digest('SHA-256', keyBytes);

  return {
    keyBytes,
    blobB64: toB64u(blob),
    blobBytes: blob.length,
    viewTokenB64: toB64u(new Uint8Array(vtHash)),
  };
}

function storageGet(keys) {
  return new Promise(resolve => chrome.storage.sync.get(keys, resolve));
}

function storageSet(values) {
  return new Promise(resolve => chrome.storage.sync.set(values, resolve));
}

function sanitizeSettings(raw) {
  let apiEndpoint = '';
  try {
    apiEndpoint = raw.apiEndpoint ? normalizeApiEndpoint(raw.apiEndpoint) : '';
  } catch {
    apiEndpoint = '';
  }

  const allowedIds = new Set(ALL_PATTERN_IDS);
  const enabledPatterns = Array.isArray(raw.enabledPatterns)
    ? raw.enabledPatterns.filter(id => allowedIds.has(id))
    : [...DEFAULTS.enabledPatterns];
  const hadAllLegacyDefaults = LEGACY_DEFAULT_PATTERN_IDS.every(id => enabledPatterns.includes(id));
  if (hadAllLegacyDefaults) {
    for (const id of AUTO_ENABLE_NEW_PATTERN_IDS) {
      if (!enabledPatterns.includes(id)) enabledPatterns.push(id);
    }
  }

  const customRules = Array.isArray(raw.customRules)
    ? raw.customRules.slice(0, 50).map(rule => ({
        id: typeof rule?.id === 'string' ? rule.id.slice(0, 80) : '',
        pattern: typeof rule?.pattern === 'string' ? rule.pattern.slice(0, 512) : '',
        label: typeof rule?.label === 'string' ? rule.label.slice(0, 120) : '',
        enabled: rule?.enabled !== false,
        inputType: ['div', 'textarea', 'input'].includes(rule?.inputType) ? rule.inputType : 'div',
        inputSelector: typeof rule?.inputSelector === 'string' ? rule.inputSelector.slice(0, 256) : '',
      })).filter(rule => rule.id && rule.pattern && customRuleInjectionMatches(rule).length > 0)
    : [];

  const VALID_SENSITIVITIES = new Set(['low', 'medium', 'high']);
  const statSensitivity = VALID_SENSITIVITIES.has(raw.statSensitivity) ? raw.statSensitivity : 'medium';

  return {
    apiEndpoint,
    ttl: normalizeTtl(raw.ttl),
    enabledPatterns,
    customRules,
    pinPubkey: raw.pinPubkey !== false,
    autoReplace: raw.autoReplace === true,
    statEnabled: raw.statEnabled !== false,
    statSensitivity,
  };
}

async function getSettings() {
  const settings = sanitizeSettings(await storageGet(DEFAULTS));
  return { ...settings, totalPatterns: ALL_PATTERN_IDS.length };
}

function scriptingGetRegisteredContentScripts(filter = {}) {
  return new Promise((resolve, reject) => {
    if (!chrome.scripting?.getRegisteredContentScripts) {
      resolve([]);
      return;
    }
    chrome.scripting.getRegisteredContentScripts(filter, scripts => {
      const err = chrome.runtime.lastError;
      if (err) reject(new Error(err.message));
      else resolve(scripts || []);
    });
  });
}

function scriptingUnregisterContentScripts(filter) {
  return new Promise((resolve, reject) => {
    if (!chrome.scripting?.unregisterContentScripts) {
      resolve();
      return;
    }
    chrome.scripting.unregisterContentScripts(filter, () => {
      const err = chrome.runtime.lastError;
      if (err) reject(new Error(err.message));
      else resolve();
    });
  });
}

function scriptingRegisterContentScripts(scripts) {
  return new Promise((resolve, reject) => {
    if (!chrome.scripting?.registerContentScripts || scripts.length === 0) {
      resolve();
      return;
    }
    chrome.scripting.registerContentScripts(scripts, () => {
      const err = chrome.runtime.lastError;
      if (err) reject(new Error(err.message));
      else resolve();
    });
  });
}

function permissionsContainsOrigin(origin) {
  return new Promise(resolve => {
    if (!chrome.permissions?.contains) {
      resolve(false);
      return;
    }
    chrome.permissions.contains({ origins: [origin] }, granted => {
      resolve(granted === true && !chrome.runtime.lastError);
    });
  });
}

async function filterPermittedMatches(matches) {
  const permitted = [];
  for (const match of matches) {
    if (await permissionsContainsOrigin(match)) permitted.push(match);
  }
  return permitted;
}

async function registerCustomContentScripts(customRules) {
  if (!chrome.scripting?.registerContentScripts) return;

  const registered = await scriptingGetRegisteredContentScripts();
  const customIds = registered
    .map(script => script.id)
    .filter(id => typeof id === 'string' && id.startsWith(CUSTOM_CONTENT_SCRIPT_ID_PREFIX));
  if (customIds.length > 0) {
    await scriptingUnregisterContentScripts({ ids: customIds });
  }

  const matches = await filterPermittedMatches(collectCustomContentScriptMatches(customRules));
  if (matches.length === 0) return;

  const base = {
    matches,
    excludeMatches: BUILTIN_CONTENT_SCRIPT_MATCHES,
    runAt: 'document_start',
    allFrames: true,
    matchAboutBlank: true,
    matchOriginAsFallback: true,
    persistAcrossSessions: true,
  };

  await scriptingRegisterContentScripts([
    {
      id: CUSTOM_INTERCEPTOR_SCRIPT_ID,
      ...base,
      js: ['dist/secretDetector.js', 'interceptor.js'],
      world: 'MAIN',
    },
    {
      id: CUSTOM_BRIDGE_SCRIPT_ID,
      ...base,
      js: ['dist/secretDetector.js', 'bridge.js'],
      css: ['content.css'],
    },
  ]);
}

async function refreshCustomContentScripts() {
  const settings = sanitizeSettings(await storageGet(DEFAULTS));
  await registerCustomContentScripts(settings.customRules);
}

async function getTrustedPubkey(apiEndpoint) {
  const endpoint = normalizeApiEndpoint(apiEndpoint);
  const data = await storageGet({ [TRUSTED_API_KEYS_KEY]: {} });
  const map = data[TRUSTED_API_KEYS_KEY];
  if (!map || typeof map !== 'object' || Array.isArray(map)) return null;
  return normalizePubkeyB64(map[endpoint]);
}

async function saveTrustedPubkey(apiEndpoint, pubkeyB64) {
  const endpoint = normalizeApiEndpoint(apiEndpoint);
  const pubkey = normalizePubkeyB64(pubkeyB64);
  if (!pubkey) throw new Error('invalid server public key');
  const data = await storageGet({ [TRUSTED_API_KEYS_KEY]: {} });
  const map = data[TRUSTED_API_KEYS_KEY] && typeof data[TRUSTED_API_KEYS_KEY] === 'object'
    ? data[TRUSTED_API_KEYS_KEY]
    : {};
  await storageSet({ [TRUSTED_API_KEYS_KEY]: { ...map, [endpoint]: pubkey } });
}

async function removeTrustedPubkey(apiEndpoint) {
  const endpoint = normalizeApiEndpoint(apiEndpoint);
  const data = await storageGet({ [TRUSTED_API_KEYS_KEY]: {} });
  const map = data[TRUSTED_API_KEYS_KEY] && typeof data[TRUSTED_API_KEYS_KEY] === 'object'
    ? { ...data[TRUSTED_API_KEYS_KEY] }
    : {};
  delete map[endpoint];
  await storageSet({ [TRUSTED_API_KEYS_KEY]: map });
}

async function getAllTrustedKeys() {
  const data = await storageGet({ [TRUSTED_API_KEYS_KEY]: {} });
  const map = data[TRUSTED_API_KEYS_KEY];
  if (!map || typeof map !== 'object' || Array.isArray(map)) return [];
  return Object.entries(map)
    .flatMap(([endpoint, pubkey]) => {
      try {
        const normalizedEndpoint = normalizeApiEndpoint(endpoint);
        const normalizedPubkey = normalizePubkeyB64(pubkey);
        return normalizedPubkey ? [{ endpoint: normalizedEndpoint, pubkey: normalizedPubkey }] : [];
      } catch {
        return [];
      }
    });
}

async function resolveApiPubkey(apiEndpoint) {
  const trustedPubkey = await getTrustedPubkey(apiEndpoint);
  if (!trustedPubkey) {
    throw new Error('server public key is not trusted. Test the endpoint in settings and trust its key first');
  }

  const { response, body } = await fetchJson(
    apiUrl(apiEndpoint, '/info'),
    { headers: { Accept: 'application/json' } },
    {
      verificationPubkeyB64: trustedPubkey,
      timeoutMs: 4000,
    },
  );

  if (!response.ok || !body?.ok) throw responseError(response, body, 'failed to read server info');
  const pubkey = normalizePubkeyB64(body.pubkey);
  if (!pubkey) throw new Error('server did not publish a valid signing key');
  if (pubkey !== trustedPubkey) throw new Error('server signing key changed');
  return trustedPubkey;
}

async function probeEndpoint(apiEndpoint) {
  const trustedPubkey = await getTrustedPubkey(apiEndpoint);
  const { response, body } = await fetchJson(
    apiUrl(apiEndpoint, '/info'),
    { headers: { Accept: 'application/json' } },
    {
      verificationPubkeyB64: trustedPubkey,
      allowUnsigned: !trustedPubkey,
      timeoutMs: 4000,
    },
  );
  if (!response.ok || !body?.ok) throw responseError(response, body, 'failed to read server info');
  const pubkey = normalizePubkeyB64(body.pubkey);
  if (!pubkey) throw new Error('server did not publish a valid signing key');
  if (trustedPubkey && pubkey !== trustedPubkey) throw new Error('server signing key changed');
  return { pubkey, isTrusted: !!trustedPubkey };
}

async function testEndpoint(rawEndpoint, pinnedKey = null) {
  const apiEndpoint = normalizeApiEndpoint(rawEndpoint);
  if (pinnedKey && !normalizePubkeyB64(pinnedKey)) throw new Error('invalid pinned public key');
  const { pubkey, isTrusted } = await probeEndpoint(apiEndpoint);

  const pinned = normalizePubkeyB64(pinnedKey);
  const pinMatch = pinned ? (pinned === pubkey ? 'match' : 'mismatch') : null;

  const { response, body } = await fetchJson(
    apiUrl(apiEndpoint, '/api/v1/init?scope=create'),
    { headers: { Accept: 'application/json' } },
    { verificationPubkeyB64: pubkey, timeoutMs: 7000 },
  );
  if (!response.ok) throw responseError(response, body, 'failed to initialize request');
  const init = validateInit(body);
  return {
    endpoint: apiEndpoint,
    pubkey,
    isTrusted,
    pinMatch,
    bits: init.bits,
    ttls: Array.isArray(init.limits?.ttls) ? init.limits.ttls : TTL_OPTIONS,
  };
}

function buildShareUrl(apiEndpoint, nid, keyB64, pubkeyB64, pinPubkey = true) {
  const base = new URL(apiEndpoint);
  base.pathname = '/';
  base.search = '';
  base.searchParams.set('p', nid);
  if (pinPubkey && pubkeyB64) base.searchParams.set('pin', pubkeyB64);
  base.hash = keyB64;
  return base.toString();
}

async function createSecureNote(text, rawApiEndpoint, ttl, pinPubkey = true) {
  if (typeof text !== 'string' || !text.trim()) throw new Error('No text to secure');
  const plaintext = te.encode(text);
  if (plaintext.byteLength > HARD_MAX_PLAINTEXT_BYTES) {
    throw new Error(`Secret exceeds ${HARD_MAX_PLAINTEXT_BYTES.toLocaleString()} bytes`);
  }

  const apiEndpoint = normalizeApiEndpoint(rawApiEndpoint);
  const pubkeyB64 = await resolveApiPubkey(apiEndpoint);

  const { response: initRes, body: initBody } = await fetchJson(
    apiUrl(apiEndpoint, '/api/v1/init?scope=create'),
    { headers: { Accept: 'application/json' } },
    { verificationPubkeyB64: pubkeyB64, timeoutMs: 7000 },
  );
  if (!initRes.ok) throw responseError(initRes, initBody, 'Server init failed');
  const init = validateInit(initBody);

  const maxPlaintext = Number.isInteger(init.limits?.max_plaintext_bytes)
    ? Math.min(init.limits.max_plaintext_bytes, HARD_MAX_PLAINTEXT_BYTES)
    : DEFAULT_MAX_PLAINTEXT_BYTES;
  if (plaintext.byteLength > maxPlaintext) {
    throw new Error(`Secret exceeds server limit of ${maxPlaintext.toLocaleString()} bytes`);
  }

  const effectiveTtl = selectEffectiveTtl(ttl, init.limits);
  const { keyBytes, blobB64, blobBytes, viewTokenB64 } = await encryptNote(plaintext);

  const maxBlob = Number.isInteger(init.limits?.max_blob_bytes) ? init.limits.max_blob_bytes : null;
  if (maxBlob && blobBytes > maxBlob) throw new Error(`Encrypted secret exceeds server limit of ${maxBlob.toLocaleString()} bytes`);

  const nonce = await solvePoW(init.challenge, init.bits, init.expiresAt, effectiveTtl, blobB64);
  const { response: createRes, body: result } = await fetchJson(
    apiUrl(apiEndpoint, '/api/v1/notes'),
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        alg: 'aes-256-gcm',
        challenge: init.challenge,
        nonce,
        ttl: effectiveTtl,
        blob: blobB64,
        view_token: viewTokenB64,
      }),
    },
    { verificationPubkeyB64: pubkeyB64, timeoutMs: 10000 },
  );

  if (!createRes.ok || !result?.ok || !result.nid) {
    throw responseError(createRes, result, 'Note creation failed');
  }
  if (!NID_RE.test(result.nid)) throw new Error('server returned invalid note ID');

  return buildShareUrl(apiEndpoint, result.nid, toB64u(keyBytes), pubkeyB64, pinPubkey);
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.action === 'secureText') {
    (async () => {
      try {
        const { apiEndpoint, ttl, pinPubkey } = await getSettings();
        if (!apiEndpoint) {
          sendResponse({ success: false, error: 'API endpoint not configured. Open SMP - Secure Messages Plugin settings.' });
          return;
        }
        const url = await createSecureNote(msg.text, apiEndpoint, msg.ttl ?? ttl, pinPubkey);
        sendResponse({ success: true, url });
      } catch (err) {
        sendResponse({ success: false, error: err.message || 'Unknown error' });
      }
    })();
    return true;
  }

  if (msg?.action === 'getSettings') {
    getSettings().then(sendResponse);
    return true;
  }

  if (msg?.action === 'testEndpoint') {
    (async () => {
      try {
        sendResponse({ success: true, ...(await testEndpoint(msg.endpoint, msg.pinnedKey ?? null)) });
      } catch (err) {
        sendResponse({ success: false, error: err.message || 'Connection failed' });
      }
    })();
    return true;
  }

  if (msg?.action === 'trustPubkey') {
    (async () => {
      try {
        await saveTrustedPubkey(msg.endpoint, msg.pubkey);
        sendResponse({ success: true });
      } catch (err) {
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true;
  }

  if (msg?.action === 'getTrustedKeys') {
    getAllTrustedKeys().then(keys => sendResponse({ success: true, keys }));
    return true;
  }

  if (msg?.action === 'removeTrustedKey') {
    (async () => {
      try {
        await removeTrustedPubkey(msg.endpoint);
        sendResponse({ success: true });
      } catch (err) {
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true;
  }

  if (msg?.action === 'refreshContentScripts') {
    (async () => {
      try {
        await refreshCustomContentScripts();
        sendResponse({ success: true });
      } catch (err) {
        sendResponse({ success: false, error: err.message || 'Failed to refresh content scripts' });
      }
    })();
    return true;
  }

  return false;
});

chrome.runtime.onInstalled.addListener(() => {
  refreshCustomContentScripts().catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  refreshCustomContentScripts().catch(() => {});
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === 'sync' && changes.customRules) {
    refreshCustomContentScripts().catch(() => {});
  }
});

refreshCustomContentScripts().catch(() => {});
