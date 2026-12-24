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
  const permissionEvents = [];
  const ctx = {
    console, crypto, TextEncoder, TextDecoder, URL, URLSearchParams, AbortController, setTimeout, clearTimeout,
    btoa, atob, Uint8Array, Uint32Array, DataView, Number, Math, Date, Promise, Error, JSON,
    fetch: (...args) => fetchImpl(...args),
    chrome: {
      runtime: { id: 'smp-test', getURL: path => `chrome-extension://smp-test/${path}`,
        onMessage: { addListener: fn => listeners.push(fn) }, onInstalled: { addListener() {} }, onStartup: { addListener() {} } },
      storage: {
        sync: {
          get(defaults, cb) {
            if (ctx.failReads) {
              setTimeout(() => { ctx.chrome.runtime.lastError = { message: ctx.failReads }; cb(); delete ctx.chrome.runtime.lastError; }, 0);
              return;
            }
            const out = {};
            for (const [k, v] of Object.entries(defaults)) out[k] = k in store ? structuredClone(store[k]) : v;
            setTimeout(cb, 0, out);
          },
          set(values, cb) {
            if (ctx.failWrites) ctx.chrome.runtime.lastError = { message: ctx.failWrites };
            else Object.assign(store, structuredClone(values));
            cb?.();
            delete ctx.chrome.runtime.lastError;
          },
        },
        onChanged: { addListener() {} },
      },
      permissions: { onAdded: { addListener: fn => permissionEvents.push(fn) }, onRemoved: { addListener() {} },
        contains: ({ origins }, cb) => cb(origins.every(o => ctx.access.has(o))),
        remove: ({ origins }, cb) => { origins.forEach(o => ctx.access.delete(o)); cb(true); } },
    },
    access: new Set(), // the sites Chrome gives access to
  };
  ctx.self = ctx;
  ctx.permissionsAdded = () => permissionEvents.forEach(fn => fn());
  // Web Locks: one holder at a time.
  let held = Promise.resolve();
  ctx.navigator = { locks: { request: (name, fn) => { const run = held.then(fn); held = run.catch(() => {}); return run; } } };
  ctx.importScripts = file => vm.runInContext(readFileSync(join(ROOT, 'source', file), 'utf8'), ctx);
  vm.createContext(ctx);
  vm.runInContext(readFileSync(join(ROOT, 'source/background.js'), 'utf8'), ctx);
  const OPTIONS_PAGE = { id: 'smp-test', url: 'chrome-extension://smp-test/options.html' };
  ctx.send = (msg, sender = OPTIONS_PAGE) => new Promise(resolve => {
    for (const fn of listeners) fn(msg, sender, resolve);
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
  assert.equal(bg.selectEffectiveTtl(43200, { ttls: [3600, 86400] }), 3600, 'a shorter life is allowed');
  assert.throws(() => bg.selectEffectiveTtl(43200, { ttls: [86400, 172800] }), /at least 24 h, longer than the 12 h chosen/);
  assert.equal(bg.buildShareUrl('https://n.example', 'A'.repeat(22), 'K'.repeat(43), 'P'.repeat(43), false),
    `https://n.example/?p=${'A'.repeat(22)}#${'K'.repeat(43)}`);
});

test('the two newest patterns can be switched off one by one; settings from before them get them once', () => {
  const bg = loadBackground();
  const all = [...bg.sanitizeSettings({}).enabledPatterns];
  const without = (...ids) => all.filter(id => !ids.includes(id));
  // options.js reads the same stored settings with a copy of the rule.
  const optionsJs = readFileSync(join(ROOT, 'source/options.js'), 'utf8');
  const options = vm.runInNewContext(`${optionsJs.slice(0, optionsJs.indexOf('function isLoopbackHostname'))}; ({ normalizeEnabledPatterns, PATTERNS_VERSION })`);
  for (const ids of [['language_agnostic_credential'], ['high_entropy_token'], ['language_agnostic_credential', 'high_entropy_token']]) {
    const saved = { enabledPatterns: without(...ids), patternsVersion: options.PATTERNS_VERSION };
    assert.deepEqual([...bg.sanitizeSettings(saved).enabledPatterns], without(...ids), `${ids} came back`);
    assert.deepEqual([...options.normalizeEnabledPatterns(saved.enabledPatterns, saved.patternsVersion)], without(...ids));
  }
  const legacy = without('language_agnostic_credential', 'high_entropy_token');
  assert.equal(bg.sanitizeSettings({ enabledPatterns: legacy }).enabledPatterns.length, all.length);
  assert.equal(options.normalizeEnabledPatterns(legacy, 0).length, all.length);
});

test('a setting that was not saved is no success, and a 51st custom site is refused', async () => {
  const bg = loadBackground({ stored: { trustedApiKeys: { 'https://notes.example.com': 'A'.repeat(43) },
    customRules: Array.from({ length: 50 }, (_, i) => ({ id: `r${i}`, pattern: `*://chat${i}.example.com/**`, enabled: false })) } });
  for (const host of ['one.more.example', 'chat7.example.com']) bg.access.add(`https://${host}/*`);
  const full = await bg.send({ action: 'addCustomSite', host: 'one.more.example' });
  assert.deepEqual([full.success, /up to 50 custom sites/.test(full.error)], [false, true], JSON.stringify(full));
  assert.deepEqual([...bg.access], ['https://chat7.example.com/*'], 'the access just given for the refused site stays');
  assert.equal(bg.store.customRules.length, 50);
  assert.equal((await bg.send({ action: 'addCustomSite', host: 'chat7.example.com' })).success, true, 'one of the 50 can be switched on again');
  assert.equal(bg.store.customRules[7].enabled, true);

  bg.failWrites = 'QUOTA_BYTES_PER_ITEM quota exceeded';
  for (const msg of [{ action: 'removeTrustedKey', endpoint: 'https://notes.example.com' }, { action: 'addCustomSite', host: 'chat8.example.com' },
    { action: 'trustPubkey', endpoint: 'https://other.example.com', pubkey: 'B'.repeat(43) }]) {
    const resp = await bg.send(msg);
    assert.deepEqual([resp.success, /not saved: QUOTA/.test(resp.error)], [false, true], `${msg.action}: ${JSON.stringify(resp)}`);
  }
  assert.ok(bg.access.has('https://chat7.example.com/*'));
});

test('settings that cannot be read: every question gets an answer, and nothing is overwritten', { timeout: 5000 }, async () => {
  const stored = { customRules: [{ id: 'r', pattern: '*://chat.example.com/**' }], trustedApiKeys: { 'https://notes.example.com': 'A'.repeat(43) } };
  const bg = loadBackground({ stored });
  bg.failReads = 'IO error';
  assert.equal(await bg.send({ action: 'getSettings' }), null, 'the guard keeps what it has');
  for (const msg of [{ action: 'getTrustedKeys' }, { action: 'secureText', text: 'x' }, { action: 'refreshContentScripts' }, { action: 'addCustomSite', host: 'two.example.com' },
    { action: 'trustPubkey', endpoint: 'https://other.example.com', pubkey: 'B'.repeat(43) }, { action: 'testEndpoint', endpoint: 'https://other.example.com' }]) {
    const resp = await bg.send(msg);
    assert.deepEqual([resp.success, /not read: IO error/.test(resp.error)], [false, true], `${msg.action}: ${JSON.stringify(resp)}`);
  }
  assert.deepEqual(JSON.parse(JSON.stringify(bg.store)), stored);
});

test('access given back to a site: its scripts are registered and its open tabs guarded; the clicked frame is asked', async () => {
  const bg = loadBackground({ stored: { customRules: [{ id: 'r', pattern: '*://chat.example.com/**', inputType: 'div' }] } });
  let registered = [], injected = [];
  bg.chrome.scripting = {
    getRegisteredContentScripts: (_, cb) => cb(registered),
    unregisterContentScripts: (_, cb) => { registered = []; cb(); },
    updateContentScripts: (_, cb) => cb(),
    registerContentScripts: (scripts, cb) => { registered = scripts; cb(); },
    insertCSS: async () => {},
    executeScript: async ({ target, files, args }) => {
      if (files) injected.push([target.tabId, files.at(-1)]);
      return files || args ? [] : [{ frameId: 0, result: false }];
    },
  };
  const asked = [];
  bg.chrome.tabs = { query: async ({ url }) => (url[0] === 'https://chat.example.com/*' ? [{ id: 7 }] : []),
    sendMessage: async (tabId, msg, { frameId }) => { asked.push(frameId); return { active: true }; } };
  const settled = () => new Promise(r => setTimeout(r, 30));
  const guarded = [[7, 'interceptor.js'], [7, 'bridge.js']];

  bg.permissionsAdded(); // for another site
  await settled();
  assert.deepEqual([registered.length, injected], [0, []]);
  bg.access.add('https://chat.example.com/*');
  bg.permissionsAdded(); // in Chrome's own settings
  await settled();
  assert.deepEqual([registered.length, injected], [2, guarded]);
  injected = [];
  assert.equal((await bg.send({ action: 'refreshContentScripts' })).success, true); // from Settings, where the rule was on all the time
  assert.deepEqual(injected, guarded);

  const event = { menuItemId: 'smp-add-site', editable: true, pageUrl: 'https://shop.example.com/', frameUrl: 'https://chat.example.com/widget', frameId: 5 };
  bg.chrome.permissions.request = (_, cb) => cb(true);
  await bg.addSiteFromContextMenu(event, { id: 7 });
  assert.deepEqual(asked, [5]);
});

test('changes to the trusted keys and the sites made at the same time all stay', async () => {
  const [A, B] = ['A'.repeat(43), 'B'.repeat(43)];
  const bg = loadBackground({ stored: { trustedApiKeys: { 'https://old.example.com': A } } });
  const done = await Promise.all([
    bg.send({ action: 'trustPubkey', endpoint: 'https://a.example.com', pubkey: A }),
    bg.send({ action: 'removeTrustedKey', endpoint: 'https://old.example.com' }),
    bg.send({ action: 'trustPubkey', endpoint: 'https://b.example.com', pubkey: B }),
    bg.send({ action: 'addCustomSite', host: 'one.example.com' }),
    bg.send({ action: 'addCustomSite', host: 'two.example.com' }),
  ]);
  for (const r of done) assert.equal(r.success, true, r.error);
  assert.deepEqual(JSON.parse(JSON.stringify(bg.store.trustedApiKeys)), { 'https://a.example.com': A, 'https://b.example.com': B });
  assert.deepEqual(bg.store.customRules.map(r => r.pattern), ['*://one.example.com/**', '*://two.example.com/**']);
});

test('proof-of-work: a time limit of its own, stops when cancelled, and a tab that gave up is not tried again', async () => {
  const bg = loadBackground();
  let now = Date.now();
  bg.Date = { now: () => now };
  let evaluations = 0;
  bg.SecNoteArgon2 = { argon2id: () => { evaluations++; now += 1000; return new Uint8Array(32).fill(255); }, releaseMemory() {} };
  const init = { bits: 12, rounds: 16, m: 65536, t: 8, p: 1, expiresAt: now / 1000 + 86400, challenge: vector.challenge };
  await assert.rejects(bg.solvePowNonces(new Uint8Array(32), init), /too much proof-of-work/);
  assert.ok(evaluations <= 61, `${evaluations} s of work`);

  evaluations = 0;
  await assert.rejects(bg.solvePowNonces(new Uint8Array(32), init, () => evaluations >= 3), /cancelled/);
  assert.equal(evaluations, 3);

  evaluations = 0;
  bg.chrome.tabs = { sendMessage: async () => ({ error: 'cancelled' }) };
  await assert.rejects(bg.solvePoW(init, 86400, 'AAAA', { tabId: 1, frameId: 0, opId: 4 }), /cancelled/);
  assert.equal(evaluations, 0, 'the worker started the search over');

  // One minute for all of it: a frozen tab is not waited for, a lost one leaves the rest of the time.
  bg.setTimeout = (fn, ms, ...args) => setTimeout(fn, ms / 1000, ...args);
  bg.chrome.tabs = { sendMessage: () => new Promise(() => {}) };
  await assert.rejects(bg.solvePoW(init, 86400, 'AAAA', { tabId: 1, frameId: 0, opId: 5 }), /took too long/);
  assert.equal(evaluations, 0);
  bg.chrome.tabs = { sendMessage: async () => { now += 50_000; throw new Error('the tab is gone'); } };
  await assert.rejects(bg.solvePoW(init, 86400, 'AAAA', { tabId: 1, frameId: 0, opId: 6 }), /too much proof-of-work/);
  assert.ok(evaluations <= 11, `${evaluations} s after the 50 of the tab`);
});

test('right-click on a plain HTTP page: refused, no HTTPS rule that would never run there', async () => {
  const bg = loadBackground();
  const toasts = [];
  bg.chrome.scripting = { executeScript: async ({ args }) => { toasts.push(args[0]); } };
  await bg.addSiteFromContextMenu({ menuItemId: 'smp-add-site', editable: true, pageUrl: 'http://chat.example.com/room' }, { id: 7 });
  assert.deepEqual(toasts, ['SMP works on HTTPS sites only.']);
  assert.equal(bg.store.customRules, undefined);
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
  bg.chrome.tabs = { query: async () => [] };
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

test('CWE-346 / CWE-940: privileged actions are refused from content scripts and other extensions', async () => {
  const bg = loadBackground({ stored: { trustedApiKeys: { 'https://notes.example.com': 'A'.repeat(43) } } });
  // A content script runs inside pages the extension does not control (any /owa/ path, custom sites).
  const page = { id: 'smp-test', url: 'https://evil.example/owa/inbox', tab: { id: 3 }, frameId: 0 };
  const otherExtension = { id: 'another-extension', url: 'chrome-extension://another-extension/page.html' };
  const attempts = [
    { action: 'trustPubkey', endpoint: 'https://notes.example.com', pubkey: 'B'.repeat(43) },
    { action: 'removeTrustedKey', endpoint: 'https://notes.example.com' },
    { action: 'getTrustedKeys' },
    { action: 'testEndpoint', endpoint: 'https://internal.example' },
    { action: 'addCustomSite', host: 'evil.example' },
    { action: 'refreshContentScripts' },
  ];
  for (const sender of [page, otherExtension]) {
    for (const msg of attempts) {
      const resp = await bg.send(msg, sender);
      assert.equal(resp.success, false, `${msg.action} from ${sender.url}`);
      assert.match(resp.error, /not allowed/);
    }
  }
  assert.deepEqual(bg.store.trustedApiKeys, { 'https://notes.example.com': 'A'.repeat(43) }, 'the trusted key changed');
  assert.equal(bg.store.customRules, undefined, 'a site was added');
  // The settings page may.
  const keys = await bg.send({ action: 'getTrustedKeys' });
  assert.equal(keys.success, true);
});

test('the project instance is the default server, its key pinned; a forgotten key stays forgotten', async () => {
  const DEFAULT = 'https://notes.pwn-all.com';
  const KEY = 'f-yi4ogR3hGaQZ3MlWoncdkpWvAzoEmsSiVRUDDFwjw';
  const plain = x => JSON.parse(JSON.stringify(x));
  const bg = loadBackground();
  assert.equal((await bg.send({ action: 'getSettings' })).apiEndpoint, DEFAULT);
  assert.equal(bg.normalizePubkeyB64(KEY), KEY);
  assert.equal(await bg.getTrustedPubkey(`${DEFAULT}/`), KEY);
  assert.deepEqual(plain((await bg.send({ action: 'getTrustedKeys' })).keys), [{ endpoint: DEFAULT, pubkey: KEY }]);

  // Trusting another server keeps the default one; forgetting the default one is kept.
  assert.equal((await bg.send({ action: 'trustPubkey', endpoint: 'https://notes.example.com', pubkey: 'A'.repeat(43) })).success, true);
  assert.deepEqual(plain(bg.store.trustedApiKeys), { [DEFAULT]: KEY, 'https://notes.example.com': 'A'.repeat(43) });
  assert.equal((await bg.send({ action: 'removeTrustedKey', endpoint: DEFAULT })).success, true);
  assert.equal(await bg.getTrustedPubkey(DEFAULT), null);

  // A server the user cleared or chose, and keys trusted before, are left as they are.
  assert.equal((await loadBackground({ stored: { apiEndpoint: '' } }).send({ action: 'getSettings' })).apiEndpoint, '');
  const own = loadBackground({ stored: { apiEndpoint: 'https://notes.example.com', trustedApiKeys: { 'https://notes.example.com': 'A'.repeat(43) } } });
  assert.equal((await own.send({ action: 'getSettings' })).apiEndpoint, 'https://notes.example.com');
  assert.equal(await own.getTrustedPubkey(DEFAULT), null);
});

test('right-click "Encrypt selected text": asks the clicked frame, else its page, and shows what went wrong', async () => {
  const bg = loadBackground();
  const menu = [];
  bg.chrome.contextMenus = { removeAll: cb => cb(), create: item => menu.push(`${item.id}:${item.contexts}`) };
  bg.createContextMenu();
  assert.deepEqual(menu, ['smp-encrypt-selection:editable', 'smp-add-site:editable']);

  let calls, toasts, bridges; // bridges: frameId → the bridge's answer in that frame
  bg.chrome.scripting = {
    insertCSS: async () => {},
    executeScript: async ({ target, args, files }) => {
      if (args) { toasts.push(args[0]); return []; }
      if (files) { calls.push(`inject ${target.frameIds}`); return []; }
      return target.frameIds.map(frameId => ({ frameId, result: bridges.has(frameId) }));
    },
  };
  bg.chrome.tabs = {
    sendMessage: async (tabId, msg, { frameId }) => {
      assert.deepEqual([tabId, msg.action], [7, 'encryptSelection']);
      calls.push(`ask ${frameId}`);
      if (!bridges.has(frameId)) throw new Error('Could not establish connection. Receiving end does not exist.');
      return bridges.get(frameId);
    },
  };
  const click = async (info, frames) => {
    calls = []; toasts = []; bridges = new Map(frames);
    await bg.encryptSelectionFromContextMenu({ menuItemId: 'smp-encrypt-selection', editable: true, selectionText: 'hunter2', ...info }, { id: 7 });
    return { calls: calls.filter((c, i) => calls.indexOf(c) === i), toasts };
  };

  // A guarded frame answers itself.
  assert.deepEqual(await click({ frameId: 3 }, [[3, { success: true }]]), { calls: ['ask 3'], toasts: [] });
  // Proton's sandboxed mail body runs no script: its page reaches the editor.
  assert.deepEqual(await click({ frameId: 5 }, [[0, { success: true }]]), { calls: ['inject 5', 'ask 5', 'ask 0'], toasts: [] });
  // A site that is not guarded gets the guard first (the click's activeTab grant).
  assert.deepEqual((await click({ frameId: 0 }, [])).calls, ['inject 0', 'ask 0']);
  // The bridge's own reason is shown on the page.
  const refused = await click({ frameId: 0 }, [[0, { success: false, error: 'Select the text to encrypt in a message field first.' }]]);
  assert.match(refused.toasts.join(), /could not encrypt the text: Select the text/);
  // Nothing selected: no page is touched.
  assert.deepEqual(await click({ frameId: 0, selectionText: '' }, [[0, { success: true }]]),
    { calls: [], toasts: ['Select the text to encrypt first, then right-click it.'] });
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

  bg.store.apiEndpoint = ''; // the user cleared the default server
  const untrusted = await bg.send({ action: 'secureText', text: 'x' });
  assert.match(untrusted.error, /API endpoint not configured/);
  bg.store.apiEndpoint = server.endpoint;
  const notTrusted = await bg.send({ action: 'secureText', text: 'x' });
  assert.match(notTrusted.error, /not trusted/);

  assert.equal((await bg.send({ action: 'trustPubkey', endpoint: server.endpoint, pubkey: server.pubkey })).success, true);
  const text = 'SC:0001 [Password]: Hunter2-Пароль-🔑\nSC:0002 [GitHub Token]: gh\x70_' + 'a1B2'.repeat(9);
  const created = await bg.send({ action: 'secureText', text, ttl: 43200 });
  assert.equal(created.success, true, created.error);
  assert.equal(created.ttl, 43200, 'how long the server keeps it');
  const url = new URL(created.url);
  assert.equal(url.searchParams.get('pin'), server.pubkey);
  assert.equal(await server.viewNote(created.url), text);
  await assert.rejects(server.viewNote(created.url), /gone/); // one-time view

  // From a page, the guard's tab solves the proof (as bridge.js does); a tab that cannot answer
  // leaves it to the service worker.
  const asked = [];
  for (const answer of [msg => bg.solvePowNonces(Uint8Array.from(msg.salt), msg.init).then(n => Array.from(n)), async () => null]) {
    bg.chrome.tabs = { sendMessage: async (tabId, msg, opts) => { asked.push([tabId, msg.action, opts.frameId]); return answer(msg); } };
    const fromTab = await bg.send({ action: 'secureText', text: 'from a tab' }, { id: 'smp-test', tab: { id: 7 }, frameId: 3 });
    assert.equal(fromTab.success, true, fromTab.error);
    assert.equal(await server.viewNote(fromTab.url), 'from a tab');
  }
  assert.deepEqual(asked, [[7, 'solvePow', 3], [7, 'solvePow', 3]]);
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

  // A different trusted key (server restarted with a new SIGNING_KEY) is refused, and the user is
  // told the key changed; Settings gets the new key to confirm, still untrusted.
  const other = loadBackground({ stored: { ...stored, trustedApiKeys: { [server.endpoint]: 'B'.repeat(43) } } });
  assert.match((await other.send({ action: 'secureText', text: 'x' })).error, /signing key changed/);
  const probe = await other.send({ action: 'testEndpoint', endpoint: server.endpoint });
  assert.equal(probe.success, true, probe.error);
  assert.deepEqual([probe.keyChanged, probe.isTrusted, probe.pubkey], [true, false, server.pubkey]);
  assert.equal(other.store.trustedApiKeys[server.endpoint], 'B'.repeat(43));
});

live('CWE-311 / CWE-319: the text and the note key never leave the browser; each note gets a fresh key', async t => {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  const server = await startSecNote({ POW_ARGON2_M_KIB: '256', POW_BITS_CREATE: '1', POW_BITS_CREATE_MAX: '1', POW_ROUNDS_CREATE: '1' });
  t.after(() => server.stop());
  const seen = [];
  const bg = loadBackground({
    stored: { apiEndpoint: server.endpoint, trustedApiKeys: { [server.endpoint]: server.pubkey } },
    fetchImpl: async (url, opts = {}) => {
      seen.push({ url: String(url), method: opts.method || 'GET', headers: JSON.stringify(opts.headers || {}), body: String(opts.body ?? '') });
      return fetch(url, opts);
    },
  });
  const canary = `SC:0001 [Password]: Canary-${Date.now()}-Пароль`;
  const first = await bg.send({ action: 'secureText', text: canary });
  const second = await bg.send({ action: 'secureText', text: canary });
  assert.equal(first.success && second.success, true, first.error || second.error);
  const keyOf = link => new URL(link).hash.slice(1);
  const keys = [keyOf(first.url), keyOf(second.url)];
  for (const key of keys) assert.match(key, /^[A-Za-z0-9_-]{43}$/, '256-bit key in the fragment');
  assert.notEqual(keys[0], keys[1], 'two notes shared a key');
  const sent = seen.map(r => `${r.url}\n${r.headers}\n${r.body}`).join('\n');
  for (const secret of [canary, 'Canary-', ...keys]) assert.ok(!sent.includes(secret), `${secret.slice(0, 12)}… reached the server`);
  for (const r of seen) assert.equal(new URL(r.url).origin, server.endpoint, `request to ${r.url}`);
  const blobs = seen.filter(r => r.method === 'POST' && r.body.includes('"blob"')).map(r => JSON.parse(r.body).blob);
  assert.equal(blobs.length, 2);
  assert.notEqual(blobs[0], blobs[1], 'the same text encrypted to the same blob');
  assert.equal(await server.viewNote(first.url), canary);
});
