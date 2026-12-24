'use strict';

// Argon2id for the SecNote proof-of-work; byte-identical copy of secure-notes website/argon2.js.
importScripts('vendor/argon2.js');
importScripts('pow.js');

const te = new TextEncoder();
const td = new TextDecoder();

const TTL_OPTIONS = [43200, 86400];
const DEFAULT_TTL = 86400;
const HARD_MAX_PLAINTEXT_BYTES = 1024 * 1024;
const DEFAULT_MAX_PLAINTEXT_BYTES = 32 * 1024;
const MAX_RESPONSE_BYTES = 64 * 1024;
// Client acceptance ranges from secure-notes docs/pow-spec.md §6; there is no other scheme.
const POW_ALG = 'argon2id-leading-zero-bits';
const POW_SALT_DOMAIN = 'secnote-pow-argon2id-v1';
const POW_NONCE_BYTES = 8;
const MAX_POW_BITS = 12;
const MAX_POW_ROUNDS = 16;
const MAX_POW_M_KIB = 65536;
const MAX_POW_T = 8;
const MAX_POW_P = 4;
const REQUEST_ID_BYTES = 16;
const AES_KEY_BYTES = 32;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const NID_RE = /^[A-Za-z0-9_-]{22}$/;
const KEY_RE = /^[A-Za-z0-9_-]{43}$/;
const PUBKEY_RE = KEY_RE;
const B64U_RE = /^[A-Za-z0-9_-]*$/;
const CHALLENGE_RE = /^[A-Za-z0-9_-]{32}$/;
const TRUSTED_API_KEYS_KEY = 'trustedApiKeys';
// The project's own SecNote instance: on by default, its signing key pinned in the code (no TOFU).
const DEFAULT_API_ENDPOINT = 'https://notes.pwn-all.com';
const DEFAULT_API_PUBKEY = 'f-yi4ogR3hGaQZ3MlWoncdkpWvAzoEmsSiVRUDDFwjw';
// A user who never trusted a server gets the default one; a forgotten key stays forgotten.
const TRUSTED_KEYS_DEFAULT = { [TRUSTED_API_KEYS_KEY]: { [DEFAULT_API_ENDPOINT]: DEFAULT_API_PUBKEY } };
const CUSTOM_CONTENT_SCRIPT_ID_PREFIX = 'secnote-custom-';
const CUSTOM_INTERCEPTOR_SCRIPT_ID = `${CUSTOM_CONTENT_SCRIPT_ID_PREFIX}interceptor`;
const CUSTOM_BRIDGE_SCRIPT_ID = `${CUSTOM_CONTENT_SCRIPT_ID_PREFIX}bridge`;
const BUILTIN_CONTENT_SCRIPT_MATCHES = [
  'https://app.slack.com/*',
  'https://discord.com/*',
  'https://web.telegram.org/*',
  'https://teams.live.com/*',
  'https://web.whatsapp.com/*',
  'https://mail.google.com/*',
  'https://chat.google.com/*',
  'https://www.linkedin.com/*',
  'https://mail.proton.me/*',
  'https://*/owa/*',
  'https://*/*/owa/*',
];

// Built-in sites the user can switch off in Settings; ids and matching mirror bridge.js PLATFORM_RULES.
const BUILTIN_SITES = [
  { id: 'slack', host: /^app\.slack\.com$/ },
  { id: 'discord', host: /^discord\.com$/ },
  { id: 'telegram', host: /^web\.telegram\.org$/ },
  { id: 'teams', host: /^teams\.live\.com$/ },
  { id: 'whatsapp', host: /^web\.whatsapp\.com$/ },
  { id: 'gchat', host: /^chat\.google\.com$/ },
  { id: 'linkedin', host: /^www\.linkedin\.com$/ },
  { id: 'gmail', host: /^mail\.google\.com$/ },
  { id: 'proton', host: /^mail\.proton\.me$/ },
  { id: 'owa', path: /\/owa\// },
];
const BUILTIN_SITE_IDS = BUILTIN_SITES.map(site => site.id);
const ADD_SITE_MENU_ID = 'smp-add-site';
const ENCRYPT_MENU_ID = 'smp-encrypt-selection';
const MAX_CUSTOM_RULES = 50;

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

// Settings saved before these two patterns existed lack them; they are added until the user saves the
// pattern list again. options.js holds the same rule.
const PATTERNS_VERSION = 2;
const AUTO_ENABLE_NEW_PATTERN_IDS = ['language_agnostic_credential', 'high_entropy_token'];
const LEGACY_DEFAULT_PATTERN_IDS = ALL_PATTERN_IDS.filter(id => !AUTO_ENABLE_NEW_PATTERN_IDS.includes(id));

const DEFAULTS = {
  apiEndpoint: DEFAULT_API_ENDPOINT,
  ttl: DEFAULT_TTL,
  enabledPatterns: ALL_PATTERN_IDS,
  patternsVersion: 0,
  customRules: [],
  pinPubkey: true,
  autoReplace: false,
  statEnabled: true,
  statSensitivity: 'medium',
  disabledBuiltins: [],
};

async function sha256(...parts) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', concat(...parts)));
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

async function readLimitedBytes(response, maxBytes = MAX_RESPONSE_BYTES) {
  const contentLength = response.headers.get('content-length');
  if (contentLength && Number.parseInt(contentLength, 10) > maxBytes) {
    throw new Error('response too large');
  }

  if (!response.body || typeof response.body.getReader !== 'function') {
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.length > maxBytes) throw new Error('response too large');
    return bytes;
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
  return bytes;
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

// x-secnote-sig-v2 (secure-notes README "Response signing"): binds the body to this request's
// method, path+query, fresh request id and body hash, so a signed response cannot be replayed
// for another request. The body-only legacy x-secnote-sig is never accepted.
async function verifyResponseSignature(response, bytes, pubkeyB64, context) {
  const sigB64 = response.headers.get('x-secnote-sig-v2');
  if (!sigB64) throw new Error('response signature missing');
  const sigBytes = fromB64u(sigB64, 64, 'response signature');
  const verifyKey = await importEd25519VerifyKey(pubkeyB64);
  const prefix = te.encode(`secnote-response-v2\n${context.method}\n${context.target}\n` +
    `${context.requestId}\n${context.requestHash}\n${response.status}\n`);
  const valid = await crypto.subtle.verify({ name: 'Ed25519' }, verifyKey, sigBytes, concat(prefix, bytes));
  if (!valid) throw new Error('response signature invalid');
}

async function fetchJson(url, fetchOptions = {}, options = {}) {
  const {
    verificationPubkeyB64 = null,
    allowUnsigned = false,
    timeoutMs = 7000,
  } = options;

  const target = new URL(url);
  const context = {
    method: String(fetchOptions.method || 'GET').toUpperCase(),
    target: target.pathname + target.search,
    requestId: toB64u(crypto.getRandomValues(new Uint8Array(REQUEST_ID_BYTES))),
    requestHash: toB64u(await sha256(te.encode(fetchOptions.body || ''))),
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      ...fetchOptions,
      headers: { ...fetchOptions.headers, 'x-secnote-request-id': context.requestId },
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      redirect: 'error',
      signal: controller.signal,
    });
    const bytes = await readLimitedBytes(response);

    if (verificationPubkeyB64) {
      await verifyResponseSignature(response, bytes, verificationPubkeyB64, context);
    } else if (!allowUnsigned) {
      throw new Error('server signing key not configured');
    }

    let body = null;
    if (bytes.length) {
      try {
        body = JSON.parse(td.decode(bytes));
      } catch {
        body = null;
      }
    }
    return { response, body };
  } catch (err) {
    if (err?.name === 'AbortError') throw new Error('request timed out');
    if (err?.name === 'TypeError') throw new Error('could not reach the SecNote server. Check your connection and try again. On your own server, a proxy in front of it may be dropping the Access-Control-Allow-Origin header');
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
    if (!notLonger.length) {
      throw new Error(`this server keeps links for at least ${Math.ceil(serverTtls[0] / 3600)} h, longer than the ${requestedTtl / 3600} h chosen`);
    }
    return notLonger[notLonger.length - 1];
  }

  const maxTtl = limits?.max_ttl_secs;
  if (Number.isInteger(maxTtl) && maxTtl > 0) return Math.min(requestedTtl, maxTtl);
  return requestedTtl;
}

function checkPowInt(value, min, max, name) {
  if (!Number.isInteger(value) || value < min || value > max) throw new Error(`invalid PoW ${name}`);
  return value;
}

function validateInit(body) {
  if (!body?.ok || !body?.pow?.challenge) throw new Error('Unexpected server response during init');
  if (body.pow.alg !== POW_ALG) {
    throw new Error('unsupported PoW scheme; this server needs a SecNote version with Argon2id proof-of-work');
  }

  const bits = checkPowInt(body.pow.bits, 1, MAX_POW_BITS, 'difficulty');
  const rounds = checkPowInt(body.pow.rounds, 1, MAX_POW_ROUNDS, 'rounds');
  const params = body.pow.params || {};
  const p = checkPowInt(params.p, 1, MAX_POW_P, 'parallelism');
  const m = checkPowInt(params.m_kib, 8 * p, MAX_POW_M_KIB, 'memory');
  const t = checkPowInt(params.t, 1, MAX_POW_T, 'time');
  if (params.tag_bytes !== 32 || params.nonce_bytes !== POW_NONCE_BYTES) throw new Error('unsupported PoW parameters');

  const challenge = body.pow.challenge;
  if (typeof challenge !== 'string' || !CHALLENGE_RE.test(challenge)) {
    throw new Error('invalid challenge format');
  }

  const expiresAt = body.pow.expires_at;
  const nowSec = Date.now() / 1000;
  if (!Number.isInteger(expiresAt) || expiresAt <= nowSec || expiresAt > nowSec + 86400) {
    throw new Error('invalid PoW expiry');
  }

  return { challenge, bits, rounds, m, t, p, expiresAt, limits: body.limits || {} };
}

// secure-notes docs/pow-spec.md §4: `rounds` distinct 8-byte nonces whose
// Argon2id(nonce, SHA-256(domain ‖ challenge ‖ SHA-256(ttl_be64 ‖ blob))) tags start with `bits` zero bits.
// `frame` ({ tabId, frameId, opId }) is the guard that asked for the note, and for which send.
async function solvePoW(init, ttl, blobB64, frame = null) {
  const challengeBytes = fromB64u(init.challenge, 24, 'PoW challenge');
  const ttlBuf = new Uint8Array(8);
  const ttlDv = new DataView(ttlBuf.buffer);
  ttlDv.setUint32(0, Math.floor(ttl / 0x100000000) >>> 0, false);
  ttlDv.setUint32(4, ttl >>> 0, false);
  const payloadHash = await sha256(ttlBuf, te.encode(blobB64));
  const salt = await sha256(te.encode(POW_SALT_DOMAIN), challengeBytes, payloadHash);

  // Chrome runs an extension's service worker at background priority (Efficiency mode on Windows,
  // crbug.com/367755343), several times slower than a page, so the tab the user is in solves it.
  // Its answer is checked by the server; if the tab cannot be reached, the worker solves it here in
  // the time that is left. A tab that gave up (cancelled, out of time, frozen) is not tried again.
  const deadline = Date.now() + POW_TIME_LIMIT_MS;
  if (frame) {
    let timer;
    const found = await Promise.race([
      chrome.tabs.sendMessage(frame.tabId, { action: 'solvePow', salt: [...salt], init, opId: frame.opId }, { frameId: frame.frameId }).catch(() => null),
      new Promise(resolve => { timer = setTimeout(resolve, POW_TIME_LIMIT_MS, { error: 'the proof-of-work took too long; try again' }); }),
    ]);
    clearTimeout(timer);
    if (found?.error) throw new Error(found.error);
    if (Array.isArray(found) && found.length === init.rounds * POW_NONCE_BYTES) return toB64u(Uint8Array.from(found));
  }
  return toB64u(await solvePowNonces(salt, init, () => false, deadline));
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

let iconDataUrl = null;
async function getIconDataUrl() {
  if (!iconDataUrl) {
    const bytes = new Uint8Array(await (await fetch(chrome.runtime.getURL('icons/icon48.png'))).arrayBuffer());
    iconDataUrl = `data:image/png;base64,${btoa(String.fromCharCode(...bytes))}`;
  }
  return iconDataUrl;
}

function storageGet(keys) {
  return new Promise((resolve, reject) => chrome.storage.sync.get(keys, values => {
    const err = chrome.runtime.lastError;
    if (err) reject(new Error(`the settings were not read: ${err.message}`)); else resolve(values);
  }));
}

function storageSet(values) {
  return new Promise((resolve, reject) => chrome.storage.sync.set(values, () => {
    const err = chrome.runtime.lastError; // over quota, or too many writes
    if (err) reject(new Error(`the setting was not saved: ${err.message}`)); else resolve();
  }));
}

// One change at a time, also with the settings page, which takes the same lock: two that start from
// the same old value would undo each other (and bring a forgotten key back).
function updateStored(defaults, change) {
  const [key] = Object.keys(defaults);
  return navigator.locks.request('smp-settings', async () => storageSet({ [key]: change((await storageGet(defaults))[key]) }));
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
  if (hadAllLegacyDefaults && !(raw.patternsVersion >= PATTERNS_VERSION)) {
    for (const id of AUTO_ENABLE_NEW_PATTERN_IDS) {
      if (!enabledPatterns.includes(id)) enabledPatterns.push(id);
    }
  }

  const customRules = Array.isArray(raw.customRules)
    ? raw.customRules.slice(0, MAX_CUSTOM_RULES).map(rule => ({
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
    disabledBuiltins: Array.isArray(raw.disabledBuiltins)
      ? BUILTIN_SITE_IDS.filter(id => raw.disabledBuiltins.includes(id))
      : [],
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

function scriptingUpdateContentScripts(scripts) {
  return new Promise((resolve, reject) => {
    chrome.scripting.updateContentScripts(scripts, () => {
      const err = chrome.runtime.lastError;
      if (err) reject(new Error(err.message));
      else resolve();
    });
  });
}

// Scripts already registered are updated in place: unregistering and registering again left a
// moment with none, and a page of a custom site loading then was not guarded.
async function registerCustomContentScripts(customRules) {
  if (!chrome.scripting?.registerContentScripts) return;

  const registeredIds = (await scriptingGetRegisteredContentScripts())
    .map(script => script.id)
    .filter(id => typeof id === 'string' && id.startsWith(CUSTOM_CONTENT_SCRIPT_ID_PREFIX));
  const matches = await filterPermittedMatches(collectCustomContentScriptMatches(customRules));

  const base = {
    matches,
    excludeMatches: BUILTIN_CONTENT_SCRIPT_MATCHES,
    runAt: 'document_start',
    allFrames: true,
    // registerContentScripts has no matchAboutBlank; matchOriginAsFallback covers about:/blob: frames.
    matchOriginAsFallback: true,
    persistAcrossSessions: true,
  };
  const wanted = matches.length === 0 ? [] : [
    {
      id: CUSTOM_INTERCEPTOR_SCRIPT_ID,
      ...base,
      js: ['interceptor.js'],
      world: 'MAIN',
    },
    {
      id: CUSTOM_BRIDGE_SCRIPT_ID,
      ...base,
      js: ['vendor/argon2.js', 'pow.js', 'dist/secretDetector.js', 'bridge.js'],
      css: ['content.css'],
    },
  ];
  const wantedIds = wanted.map(script => script.id);
  const stale = registeredIds.filter(id => !wantedIds.includes(id));
  if (stale.length > 0) await scriptingUnregisterContentScripts({ ids: stale });
  const existing = wanted.filter(script => registeredIds.includes(script.id));
  if (existing.length > 0) await scriptingUpdateContentScripts(existing);
  await scriptingRegisterContentScripts(wanted.filter(script => !registeredIds.includes(script.id)));
}

// Saving settings fires storage.onChanged and the options page's refresh message together; two
// overlapping passes both saw no scripts and the second failed with "Duplicate script ID", so
// refreshes run one at a time.
let customScriptsRefresh = Promise.resolve();

function refreshCustomContentScripts() {
  const run = customScriptsRefresh.then(async () => {
    const settings = sanitizeSettings(await storageGet(DEFAULTS));
    await registerCustomContentScripts(settings.customRules);
  });
  customScriptsRefresh = run.catch(() => {});
  return run;
}

async function getTrustedPubkey(apiEndpoint) {
  const endpoint = normalizeApiEndpoint(apiEndpoint);
  const data = await storageGet(TRUSTED_KEYS_DEFAULT);
  const map = data[TRUSTED_API_KEYS_KEY];
  if (!map || typeof map !== 'object' || Array.isArray(map)) return null;
  return normalizePubkeyB64(map[endpoint]);
}

async function saveTrustedPubkey(apiEndpoint, pubkeyB64) {
  const endpoint = normalizeApiEndpoint(apiEndpoint);
  const pubkey = normalizePubkeyB64(pubkeyB64);
  if (!pubkey) throw new Error('invalid server public key');
  await updateStored(TRUSTED_KEYS_DEFAULT, map => ({ ...map, [endpoint]: pubkey }));
}

async function removeTrustedPubkey(apiEndpoint) {
  const endpoint = normalizeApiEndpoint(apiEndpoint);
  await updateStored(TRUSTED_KEYS_DEFAULT, map => Object.fromEntries(Object.entries(map || {}).filter(([key]) => key !== endpoint)));
}

async function getAllTrustedKeys() {
  const data = await storageGet(TRUSTED_KEYS_DEFAULT);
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

  const { keyChanged } = await probeEndpoint(apiEndpoint);
  if (keyChanged) {
    throw new Error('the server signing key changed. Open SMP settings, press Test connection and trust the new key only if your server admin confirms the change');
  }
  return trustedPubkey;
}

async function probeEndpoint(apiEndpoint) {
  const trustedPubkey = await getTrustedPubkey(apiEndpoint);
  const readInfo = options => fetchJson(
    apiUrl(apiEndpoint, '/info'),
    { headers: { Accept: 'application/json' } },
    { timeoutMs: 4000, ...options },
  );
  let info;
  try {
    info = await readInfo({ verificationPubkeyB64: trustedPubkey, allowUnsigned: !trustedPubkey });
  } catch (err) {
    // A server with a new key signs with it, so the old key's check fails before the keys can be
    // compared. The key it publishes now is read unsigned only to report the change, never trusted.
    if (!trustedPubkey || err.message !== 'response signature invalid') throw err;
    const pubkey = normalizePubkeyB64((await readInfo({ allowUnsigned: true }).catch(() => null))?.body?.pubkey);
    if (!pubkey || pubkey === trustedPubkey) throw err;
    return { pubkey, isTrusted: false, keyChanged: true };
  }
  const { response, body } = info;
  if (!response.ok || !body?.ok) throw responseError(response, body, 'failed to read server info');
  const pubkey = normalizePubkeyB64(body.pubkey);
  if (!pubkey) throw new Error('server did not publish a valid signing key');
  if (trustedPubkey && pubkey !== trustedPubkey) return { pubkey, isTrusted: false, keyChanged: true };
  return { pubkey, isTrusted: !!trustedPubkey, keyChanged: false };
}

async function testEndpoint(rawEndpoint, pinnedKey = null) {
  const apiEndpoint = normalizeApiEndpoint(rawEndpoint);
  if (pinnedKey && !normalizePubkeyB64(pinnedKey)) throw new Error('invalid pinned public key');
  const { pubkey, isTrusted, keyChanged } = await probeEndpoint(apiEndpoint);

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
    keyChanged,
    pinMatch,
    bits: init.bits,
    rounds: init.rounds,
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

async function createSecureNote(text, rawApiEndpoint, ttl, pinPubkey = true, frame = null) {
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

  const nonce = await solvePoW(init, effectiveTtl, blobB64, frame);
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

  return { url: buildShareUrl(apiEndpoint, result.nid, toB64u(keyBytes), pubkeyB64, pinPubkey), ttl: effectiveTtl };
}

// Actions only the extension's own pages (settings, popup) may ask for. Content scripts run in
// pages the extension does not control (any /owa/ path, custom sites), and a compromised page
// renderer must not change the trusted server key, the sites, or make the worker fetch an
// arbitrary address. Content scripts need secureText, getSettings and getIcon only.
const EXTENSION_PAGE_ACTIONS = new Set(['testEndpoint', 'trustPubkey', 'getTrustedKeys', 'removeTrustedKey', 'addCustomSite', 'refreshContentScripts']);

function isExtensionPageSender(sender) {
  return typeof sender?.url === 'string' && sender.url.startsWith(chrome.runtime.getURL('')) && sender.id === chrome.runtime.id;
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (EXTENSION_PAGE_ACTIONS.has(msg?.action) && !isExtensionPageSender(sender)) {
    sendResponse({ success: false, error: 'not allowed from this context' });
    return false;
  }

  if (msg?.action === 'secureText') {
    (async () => {
      try {
        const { apiEndpoint, ttl, pinPubkey } = await getSettings();
        if (!apiEndpoint) {
          sendResponse({ success: false, error: 'API endpoint not configured. Open Secure Messages Plugin settings.' });
          return;
        }
        const frame = Number.isInteger(sender.tab?.id) ? { tabId: sender.tab.id, frameId: sender.frameId ?? 0, opId: msg.opId } : null;
        const note = await createSecureNote(msg.text, apiEndpoint, msg.ttl ?? ttl, pinPubkey, frame);
        sendResponse({ success: true, ...note });
      } catch (err) {
        sendResponse({ success: false, error: err.message || 'Unknown error' });
      }
    })();
    return true;
  }

  // The confirmation dialog lives in the page, which cannot load extension files without making
  // them web-accessible (and the extension detectable); it gets the icon as a data URL instead.
  if (msg?.action === 'getIcon') {
    getIconDataUrl().then(url => sendResponse({ url }), () => sendResponse({ url: null }));
    return true;
  }

  if (msg?.action === 'getSettings') {
    getSettings().then(sendResponse, () => sendResponse(null));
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
    getAllTrustedKeys().then(keys => sendResponse({ success: true, keys }), err => sendResponse({ success: false, error: err.message }));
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

  if (msg?.action === 'addCustomSite') {
    (async () => {
      try {
        const url = new URL(`https://${msg.host}/`);
        if (builtinSiteFor(url) || !customRuleInjectionMatches(customRuleForHost(url.hostname).pattern).length) throw new Error('not a custom site');
        await addCustomSite(url.hostname, msg.tabId, msg.frameId);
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
        await guardOpenTabs(); // the access came back to a rule that was on all the time
        sendResponse({ success: true });
      } catch (err) {
        sendResponse({ success: false, error: err.message || 'Failed to refresh content scripts' });
      }
    })();
    return true;
  }

  return false;
});

// ─── Right-click "Protect messages on this site" ─────────────────────────────

function builtinSiteFor(url) {
  return BUILTIN_SITES.find(site => (!site.host || site.host.test(url.hostname)) && (!site.path || site.path.test(url.pathname))) || null;
}

// The page the clicked field lives in: a frame from another site counts as that site; an editor
// frame without a URL of its own (about:blank, Proton's body) belongs to its page.
function menuClickSiteUrl(info) {
  for (const raw of [info?.frameUrl, info?.pageUrl]) {
    try {
      const url = new URL(raw);
      if (url.protocol === 'https:' || url.protocol === 'http:') return url;
    } catch {}
  }
  return null;
}

function customRuleForHost(host) {
  return { pattern: `*://${host}/**`, label: host, enabled: true, inputType: 'div', inputSelector: '' };
}

// Adds (or re-enables) the custom rule for a host, starts guarding the open tab without a reload and
// says there whether that worked: in the frame of the clicked field.
async function addCustomSite(host, tabId, frameId = 0) {
  const rule = customRuleForHost(host);
  try {
    await updateStored({ customRules: [] }, (rules = []) => {
      if (rules.some(r => r?.pattern === rule.pattern)) return rules.map(r => (r?.pattern === rule.pattern ? { ...r, enabled: true } : r));
      if (rules.length >= MAX_CUSTOM_RULES) throw new Error(`SMP protects up to ${MAX_CUSTOM_RULES} custom sites. Remove one in Settings first.`);
      return [...rules, { id: `rule_${toB64u(crypto.getRandomValues(new Uint8Array(6)))}`, ...rule }];
    });
  } catch (err) {
    await releaseUnusedAccess(rule).catch(() => {});
    throw err;
  }
  await refreshCustomContentScripts();
  if (!Number.isInteger(tabId)) return;
  await injectGuardNow(tabId);
  await showPageToast(tabId, await isGuarded(tabId, frameId)
    ? `SMP now protects messages on ${host}.`
    : `Reload this page: SMP protects messages on ${host} from then on.`);
}

// Chrome gave access to the site before its rule was refused: give back what no rule needs.
async function releaseUnusedAccess(rule) {
  const { customRules } = await storageGet({ customRules: [] });
  const needed = new Set(customRules.flatMap(r => customRuleInjectionMatches(r?.pattern)));
  const origins = customRuleInjectionMatches(rule.pattern).filter(o => !needed.has(o));
  if (origins.length) await new Promise(resolve => chrome.permissions.remove({ origins }, () => resolve(chrome.runtime.lastError)));
}

// The guard of a frame answers once it has read the settings and found a rule for its site.
async function isGuarded(tabId, frameId) {
  for (let i = 0; i < 20; i++) {
    const answer = await chrome.tabs.sendMessage(tabId, { action: 'guardStatus' }, { frameId }).catch(() => null);
    if (answer?.active) return true;
    await new Promise(r => setTimeout(r, 100));
  }
  return false;
}

// Pages of a custom site that were open while it was switched off have no guard yet.
async function guardOpenTabs() {
  const { customRules } = sanitizeSettings(await storageGet(DEFAULTS));
  const url = await filterPermittedMatches(collectCustomContentScriptMatches(customRules));
  if (!url.length) return;
  for (const tab of await chrome.tabs.query({ url })) await injectGuardNow(tab.id);
}

// Frames that already run the guard (the rule was only switched off) are skipped; a frame of another
// site gets it too but stays idle there, as no rule matches.
async function injectGuardNow(tabId, frameId = null) {
  if (!chrome.scripting?.executeScript) return;
  const probes = await chrome.scripting.executeScript({
    target: frameId === null ? { tabId, allFrames: true } : { tabId, frameIds: [frameId] },
    func: () => !!globalThis.SecNoteSecretDetector,
  }).catch(() => []);
  const frameIds = probes.filter(r => r.result === false).map(r => r.frameId);
  if (!frameIds.length) return;
  const target = { tabId, frameIds };
  await chrome.scripting.executeScript({ target, files: ['interceptor.js'], world: 'MAIN' }).catch(() => {});
  await chrome.scripting.insertCSS({ target, files: ['content.css'] }).catch(() => {});
  await chrome.scripting.executeScript({ target, files: ['vendor/argon2.js', 'pow.js', 'dist/secretDetector.js', 'bridge.js'] }).catch(() => {});
}

function showPageToast(tabId, text) {
  if (!Number.isInteger(tabId) || !chrome.scripting?.executeScript) return Promise.resolve();
  return chrome.scripting.executeScript({
    target: { tabId },
    args: [text],
    func: message => {
      document.getElementById('smp-toast-host')?.remove();
      const host = document.createElement('div');
      host.id = 'smp-toast-host';
      const root = host.attachShadow({ mode: 'closed' });
      const box = document.createElement('div');
      box.setAttribute('role', 'status');
      box.textContent = message;
      box.style.cssText = 'position:fixed;z-index:2147483647;right:16px;bottom:16px;max-width:360px;padding:12px 16px;' +
        'border-radius:12px;background:#1d2433;color:#f5f7fb;font:500 14px/1.4 system-ui,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,.25)';
      root.append(box);
      document.documentElement.append(host);
      setTimeout(() => host.remove(), 4500);
    },
  }).catch(() => {});
}

function permissionsContainsAll(origins) {
  return new Promise(resolve => chrome.permissions.contains({ origins }, granted => resolve(granted === true && !chrome.runtime.lastError)));
}

// chrome.permissions.request needs the click's user gesture, so it is the first call made. Where a
// service worker cannot ask (no gesture), Settings asks instead.
function addSiteFromContextMenu(info, tab) {
  const url = menuClickSiteUrl(info);
  const tabId = tab?.id;
  if (!url || (url.protocol === 'http:' && !isLoopbackHostname(url.hostname))) return showPageToast(tabId, 'SMP works on HTTPS sites only.');
  const builtin = builtinSiteFor(url);
  if (builtin) {
    return (async () => {
      const { disabledBuiltins = [] } = await storageGet({ disabledBuiltins: [] });
      if (disabledBuiltins.includes(builtin.id)) {
        await updateStored({ disabledBuiltins: [] }, off => off.filter(id => id !== builtin.id));
        return showPageToast(tabId, `SMP is on again for ${url.hostname}.`);
      }
      return showPageToast(tabId, `SMP already protects ${url.hostname}.`);
    })();
  }
  const host = url.hostname;
  const origins = customRuleInjectionMatches(customRuleForHost(host).pattern);
  if (!origins.length) return showPageToast(tabId, 'SMP works on HTTPS sites only.');
  // A frame without an address of its own belongs to the page.
  const frameId = /^https?:/.test(info.frameUrl || '') ? info.frameId ?? 0 : 0;
  const added = () => addCustomSite(host, tabId, frameId);
  const askInSettings = () => chrome.tabs.create({ url: chrome.runtime.getURL(`options.html#add-site=${encodeURIComponent(host)}&tab=${tabId ?? ''}&frame=${frameId}`) });
  let request;
  try {
    request = new Promise((resolve, reject) => chrome.permissions.request({ origins }, granted => {
      const err = chrome.runtime.lastError;
      if (err) reject(new Error(err.message)); else resolve(granted === true);
    }));
  } catch (err) {
    request = Promise.reject(err);
  }
  return request.then(
    granted => (granted ? added() : showPageToast(tabId, `SMP was not allowed on ${host}.`)),
    async () => ((await permissionsContainsAll(origins)) ? added() : askInSettings()),
  );
}

function createContextMenu() {
  if (!chrome.contextMenus?.create) return;
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: ENCRYPT_MENU_ID, title: 'Encrypt selected text (SMP)', contexts: ['editable'] });
    chrome.contextMenus.create({ id: ADD_SITE_MENU_ID, title: 'Protect messages on this site (SMP)', contexts: ['editable'] });
  });
}

// ─── Right-click "Encrypt selected text" ─────────────────────────────────────

// The click's activeTab grant lets the guard into a frame of a site that is not guarded; there it
// stays idle (no rule matches) and only does this replacement.
async function encryptSelectionFromContextMenu(info, tab) {
  const tabId = tab?.id;
  if (!Number.isInteger(tabId)) return;
  if (!info.selectionText) return showPageToast(tabId, 'Select the text to encrypt first, then right-click it.');
  const ask = async frameId => {
    await injectGuardNow(tabId, frameId);
    return chrome.tabs.sendMessage(tabId, { action: 'encryptSelection' }, { frameId }).catch(() => null);
  };
  const frameId = Number.isInteger(info.frameId) ? info.frameId : 0;
  // A frame no script runs in (Proton's sandboxed mail body) is reached from its page.
  const resp = (await ask(frameId)) || (frameId !== 0 ? await ask(0) : null);
  if (!resp?.success) await showPageToast(tabId, `SMP could not encrypt the text: ${resp?.error || 'this page cannot be changed.'}`);
}

chrome.contextMenus?.onClicked.addListener((info, tab) => {
  if (info.menuItemId === ADD_SITE_MENU_ID) addSiteFromContextMenu(info, tab).catch(err => showPageToast(tab?.id, `This site was not added. ${err.message}`));
  if (info.menuItemId === ENCRYPT_MENU_ID) encryptSelectionFromContextMenu(info, tab).catch(() => {});
});

chrome.runtime.onInstalled.addListener(() => {
  refreshCustomContentScripts().catch(() => {});
  createContextMenu();
});

chrome.runtime.onStartup.addListener(() => {
  refreshCustomContentScripts().catch(() => {});
});

// Access to a custom site given or withdrawn in Chrome's own settings.
for (const event of [chrome.permissions?.onAdded, chrome.permissions?.onRemoved]) {
  event?.addListener(() => refreshCustomContentScripts().then(guardOpenTabs).catch(() => {}));
}

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== 'sync') return;
  if (changes.customRules) refreshCustomContentScripts().then(guardOpenTabs).catch(() => {});
  // The guards cannot watch the storage themselves (see setAccessLevel below).
  chrome.tabs.query({}, tabs => {
    for (const { id } of tabs) chrome.tabs.sendMessage(id, { action: 'settingsChanged' }).catch(() => {});
  });
});

// Content scripts can read and write the extension's storage by default. A page that took over its
// renderer would trust its own server's key there without asking the worker.
chrome.storage.sync.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});

refreshCustomContentScripts().catch(() => {});
