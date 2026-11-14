'use strict';
// background.js (service worker) in a vm context with a chrome.* stub: protocol rules, the
// Argon2id proof-of-work against the secure-notes interoperability vector, and real round trips
// against a SecNote server when its binary is available.
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { startSecNote, serverBinary, ROOT } = require('./helpers/secnote.cjs');

const vector = require('./fixtures/pow-argon2id-vector.json');

function loadBackground({ fetchImpl = fetch, stored = {} } = {}) {
  const store = { ...stored };
  const listeners = [];
  const ctx = {
    console, crypto, TextEncoder, TextDecoder, URL, URLSearchParams, AbortController, setTimeout, clearTimeout,
    btoa, atob, Uint8Array, Uint32Array, DataView, Number, Math, Date, Promise, Error, JSON,
    fetch: (...args) => fetchImpl(...args),
    chrome: {
      runtime: { onMessage: { addListener: fn => listeners.push(fn) }, onInstalled: { addListener() {} }, onStartup: { addListener() {} } },
      storage: {
        sync: {
          get(defaults, cb) {
            const out = {};
            for (const [k, v] of Object.entries(defaults)) out[k] = k in store ? structuredClone(store[k]) : v;
            cb(out);
          },
          set(values, cb) { Object.assign(store, structuredClone(values)); cb?.(); },
        },
        onChanged: { addListener() {} },
      },
    },
  };
  ctx.self = ctx;
  ctx.importScripts = file => vm.runInContext(readFileSync(join(ROOT, 'source', file), 'utf8'), ctx);
  vm.createContext(ctx);
  vm.runInContext(readFileSync(join(ROOT, 'source/background.js'), 'utf8'), ctx);
  ctx.send = msg => new Promise(resolve => {
    for (const fn of listeners) fn(msg, {}, resolve);
  });
  ctx.store = store;
  return ctx;
}

function initBody(overrides = {}) {
  return {
    ok: true,
    pow: {
      scope: 'create', alg: 'argon2id-leading-zero-bits', bits: 4, rounds: 4,
      params: { m_kib: 4096, t: 1, p: 1, tag_bytes: 32, nonce_bytes: 8 },
      expires_at: Math.floor(Date.now() / 1000) + 120, challenge: vector.challenge,
      ...overrides,
    },
    limits: { max_plaintext_bytes: 32768, max_blob_bytes: 49152, ttls: [43200, 86400] },
  };
}

test('Argon2id proof-of-work matches the secure-notes interoperability vector', async () => {
  const bg = loadBackground();
  const init = bg.validateInit(initBody({
    bits: vector.solved.bits, rounds: vector.solved.rounds, params: vector.params, challenge: vector.challenge,
  }));
  const nonce = await bg.solvePoW(init, vector.create.ttl, vector.create.blob);
  assert.equal(nonce, vector.solved.nonce);
});

test('validateInit accepts only the Argon2id scheme within the spec ranges', () => {
  const bg = loadBackground();
  const ok = bg.validateInit(initBody());
  assert.deepEqual([ok.bits, ok.rounds, ok.m, ok.t, ok.p], [4, 4, 4096, 1, 1]);

  const bad = {
    'legacy SHA-256 server (no alg)': { alg: undefined },
    'sha256 alg': { alg: 'sha256-leading-zero-bits' },
    'old 17-bit SHA difficulty': { bits: 17 },
    'zero bits': { bits: 0 },
    'zero rounds': { rounds: 0 },
    'too many rounds': { rounds: 17 },
    'memory above 64 MiB': { params: { m_kib: 65537, t: 1, p: 1, tag_bytes: 32, nonce_bytes: 8 } },
    'too many passes': { params: { m_kib: 4096, t: 9, p: 1, tag_bytes: 32, nonce_bytes: 8 } },
    'other tag size': { params: { m_kib: 4096, t: 1, p: 1, tag_bytes: 16, nonce_bytes: 8 } },
    'missing params': { params: undefined },
    'short challenge': { challenge: 'abc' },
    'expired challenge': { expires_at: 1 },
  };
  for (const [name, override] of Object.entries(bad)) {
    assert.throws(() => bg.validateInit(initBody(override)), Error, name);
  }
});

test('endpoint, custom-site and settings normalisation', () => {
  const bg = loadBackground();
  assert.equal(bg.normalizeApiEndpoint('notes.example.com/some/path?x=1#k'), 'https://notes.example.com');
  assert.equal(bg.normalizeApiEndpoint('http://127.0.0.1:8443'), 'http://127.0.0.1:8443');
  assert.throws(() => bg.normalizeApiEndpoint('http://notes.example.com'));
  assert.throws(() => bg.normalizeApiEndpoint('https://user:pw@notes.example.com'));

  assert.deepEqual([...bg.customRuleInjectionMatches('*://chat.example.com/**')], ['https://chat.example.com/*']);
  assert.deepEqual([...bg.customRuleInjectionMatches('*://localhost:3000/**')], ['https://localhost/*', 'http://localhost/*']);
  assert.deepEqual([...bg.customRuleInjectionMatches('http://chat.example.com/**')], []);
  assert.deepEqual([...bg.customRuleInjectionMatches('https://*/**')], []);

  const s = bg.sanitizeSettings({ ttl: 5, statSensitivity: 'max', enabledPatterns: ['jwt', 'nope'],
    customRules: [{ id: 'r', pattern: 'https://chat.example.com/**', inputType: 'iframe' }, { id: 'x', pattern: 'ftp://x/**' }] });
  assert.equal(s.ttl, 86400);
  assert.equal(s.statSensitivity, 'medium');
  assert.deepEqual([...s.enabledPatterns], ['jwt']);
  assert.equal(s.customRules.length, 1);
  assert.equal(s.customRules[0].inputType, 'div');

  assert.deepEqual([...bg.sanitizeSettings({ disabledBuiltins: ['slack', 'nope', 'owa'] }).disabledBuiltins], ['slack', 'owa']);
  assert.deepEqual([...bg.sanitizeSettings({}).disabledBuiltins], []);

  // Right-click "Protect messages on this site": the clicked field's own site, built-ins recognised.
  const site = info => bg.menuClickSiteUrl(info)?.href ?? null;
  assert.equal(site({ pageUrl: 'https://chat.example.com/room/1' }), 'https://chat.example.com/room/1');
  assert.equal(site({ pageUrl: 'https://app.example.com/', frameUrl: 'https://widget.example.net/embed' }), 'https://widget.example.net/embed');
  assert.equal(site({ pageUrl: 'https://mail.proton.me/u/0/inbox', frameUrl: 'about:blank' }), 'https://mail.proton.me/u/0/inbox');
  assert.equal(site({ pageUrl: 'chrome://settings/' }), null);
  assert.equal(bg.builtinSiteFor(new URL('https://mail.google.com/mail/u/0/')).id, 'gmail');
  assert.equal(bg.builtinSiteFor(new URL('https://mail.contoso.com/owa/#path=/mail')).id, 'owa');
  assert.equal(bg.builtinSiteFor(new URL('https://chat.example.com/')), null);
  assert.equal(bg.customRuleForHost('chat.example.com').pattern, '*://chat.example.com/**');

  assert.equal(bg.selectEffectiveTtl(86400, { ttls: [43200] }), 43200);
  assert.equal(bg.selectEffectiveTtl(43200, { ttls: [43200, 86400] }), 43200);
  assert.equal(bg.buildShareUrl('https://n.example', 'A'.repeat(22), 'K'.repeat(43), 'P'.repeat(43), false),
    `https://n.example/?p=${'A'.repeat(22)}#${'K'.repeat(43)}`);
});

test('concurrent custom-site refreshes do not register duplicate script IDs', async () => {
  // Options' Save triggers two refreshes at once: storage.onChanged and the refreshContentScripts message.
  const bg = loadBackground({ stored: { customRules: [{ id: 'r', pattern: '*://chat.example.com/**', inputType: 'div' }] } });
  const registered = new Map();
  const later = (cb, fn) => setTimeout(() => {
    try { fn(); } catch (err) { bg.chrome.runtime.lastError = { message: err.message }; }
    cb(); delete bg.chrome.runtime.lastError;
  }, 1);
  bg.chrome.permissions = { contains: (_, cb) => cb(true) };
  bg.chrome.scripting = {
    getRegisteredContentScripts: (_, cb) => setTimeout(() => cb([...registered.values()]), 1),
    unregisterContentScripts: ({ ids }, cb) => later(cb, () => ids.forEach(id => registered.delete(id))),
    updateContentScripts: (scripts, cb) => later(cb, () => {
      for (const s of scripts) if (!registered.has(s.id)) throw new Error(`No script with ID '${s.id}'`);
      for (const s of scripts) registered.set(s.id, { ...registered.get(s.id), ...s });
    }),
    registerContentScripts: (scripts, cb) => later(cb, () => {
      for (const s of scripts) if (registered.has(s.id)) throw new Error(`Duplicate script ID '${s.id}'`);
      for (const s of scripts) registered.set(s.id, s);
    }),
  };
  const results = await Promise.all([bg.send({ action: 'refreshContentScripts' }), bg.send({ action: 'refreshContentScripts' })]);
  for (const r of results) assert.equal(r.success, true, r.error);
  assert.deepEqual([...registered.keys()].sort(), ['secnote-custom-bridge', 'secnote-custom-interceptor']);
  // Later refreshes update the scripts in place: a page loading meanwhile is never left unguarded.
  const sizes = [];
  const realUnregister = bg.chrome.scripting.unregisterContentScripts;
  bg.chrome.scripting.unregisterContentScripts = (filter, cb) => realUnregister(filter, () => { sizes.push(registered.size); cb(); });
  bg.store.customRules = [...bg.store.customRules, { id: 's', pattern: '*://chat2.example.com/**', inputType: 'div' }];
  assert.equal((await bg.send({ action: 'refreshContentScripts' })).success, true);
  assert.deepEqual(sizes, [], 'scripts were unregistered during a refresh');
  assert.deepEqual([...registered.get('secnote-custom-bridge').matches].sort(), ['https://chat.example.com/*', 'https://chat2.example.com/*']);
});

const live = serverBinary() ? test : test.skip;

live('creates notes on a real SecNote server that the recipient can open', async t => {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // self-signed test server only
  const server = await startSecNote({ POW_ARGON2_M_KIB: '256', POW_BITS_CREATE: '2', POW_BITS_CREATE_MAX: '2', POW_ROUNDS_CREATE: '3' });
  t.after(() => server.stop());

  const bg = loadBackground();
  const probe = await bg.send({ action: 'testEndpoint', endpoint: server.endpoint, pinnedKey: server.pubkey });
  assert.equal(probe.success, true, probe.error);
  assert.equal(probe.isTrusted, false);
  assert.equal(probe.pinMatch, 'match');
  assert.deepEqual([probe.bits, probe.rounds], [2, 3]);

  const untrusted = await bg.send({ action: 'secureText', text: 'x' });
  assert.match(untrusted.error, /API endpoint not configured/);
  bg.store.apiEndpoint = server.endpoint;
  const notTrusted = await bg.send({ action: 'secureText', text: 'x' });
  assert.match(notTrusted.error, /not trusted/);

  assert.equal((await bg.send({ action: 'trustPubkey', endpoint: server.endpoint, pubkey: server.pubkey })).success, true);
  const text = 'SC:0001 [Password]: Hunter2-Пароль-🔑\nSC:0002 [GitHub Token]: gh\x70_' + 'a1B2'.repeat(9);
  const created = await bg.send({ action: 'secureText', text, ttl: 43200 });
  assert.equal(created.success, true, created.error);
  const url = new URL(created.url);
  assert.equal(url.searchParams.get('pin'), server.pubkey);
  assert.equal(await server.viewNote(created.url), text);
  await assert.rejects(server.viewNote(created.url), /gone/); // one-time view
});

live('rejects responses that are not v2-signed for this exact request', async t => {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  const server = await startSecNote({ POW_ARGON2_M_KIB: '256', POW_BITS_CREATE: '1', POW_BITS_CREATE_MAX: '1', POW_ROUNDS_CREATE: '1' });
  t.after(() => server.stop());
  const stored = { apiEndpoint: server.endpoint, trustedApiKeys: { [server.endpoint]: server.pubkey } };

  // Replay: the first signed /info response is served again for the next /info request.
  let first = null;
  const replaying = loadBackground({ stored, fetchImpl: async (url, opts) => {
    if (!String(url).endsWith('/info')) return fetch(url, opts);
    if (!first) {
      const r = await fetch(url, opts);
      first = { body: await r.arrayBuffer(), status: r.status, headers: [...r.headers] };
    }
    return new Response(first.body, { status: first.status, headers: first.headers });
  } });
  assert.equal((await replaying.send({ action: 'secureText', text: 'one' })).success, true);
  assert.match((await replaying.send({ action: 'secureText', text: 'two' })).error, /signature invalid/);

  // Body-only legacy signature is not enough.
  const legacy = loadBackground({ stored, fetchImpl: async (url, opts) => {
    const r = await fetch(url, opts);
    const headers = new Headers(r.headers);
    headers.delete('x-secnote-sig-v2');
    return new Response(await r.arrayBuffer(), { status: r.status, headers });
  } });
  assert.match((await legacy.send({ action: 'secureText', text: 'x' })).error, /signature missing/);

  // A different trusted key (server restarted with a new SIGNING_KEY) is refused.
  const other = loadBackground({ stored: { ...stored, trustedApiKeys: { [server.endpoint]: 'B'.repeat(43) } } });
  assert.match((await other.send({ action: 'secureText', text: 'x' })).error, /signature invalid|Ed25519/);
});
