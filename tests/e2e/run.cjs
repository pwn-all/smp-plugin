'use strict';
// End-to-end: the unpacked extension in Chromium, mock chat apps served under the real hostnames
// (Playwright routing) and built on the real editor engines, and a real SecNote server.
// For every service a message with secrets is typed and sent; the test captures what actually
// leaves the page (fetch / XHR / WebSocket / worker / form post) and asserts that no raw secret is
// in it, and that the SecNote link in it opens to the original secrets.
//
//   npm install && node tests/e2e/run.cjs
//   SECNOTE_BIN=/path/to/secure_notes   (default ../secure-notes/target/release/secure_notes)
//   PLAYWRIGHT_CHROMIUM=/path/to/chrome (default: Playwright's Chromium; extensions need full Chromium)
const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, cpSync, readFileSync, writeFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { buildSync } = require('esbuild');
const { chromium } = require('playwright');
const { startSecNote, ROOT } = require('../helpers/secnote.cjs');
const { SERVICES, CUSTOM_HOSTS } = require('./services.cjs');

const SECRETS = {
  password: 'Kx9-mQ2vLp7zT',
  github: 'gh\x70_R7tY2uIo9pAs4dFg6hJk8lZx3cVb5nMq1wEe',
  dbPassword: 'S3cr3tPa55w0rd',
};
const LINES = [
  'staging access for the release:',
  `password: ${SECRETS.password}`,
  `token ${SECRETS.github}`,
  `db postgres://app:${SECRETS.dbPassword}@db.internal:5432/app`,
];
const LINK_RE = /https:\/\/127\.0\.0\.1:\d+\/\?p=[A-Za-z0-9_-]{22}(?:&amp;|&)pin=[A-Za-z0-9_-]{43}#[A-Za-z0-9_-]{43}/;

const editorsJs = buildSync({
  entryPoints: [join(__dirname, 'editors.entry.js')], bundle: true, minify: true, format: 'iife', write: false,
  define: { 'process.env.NODE_ENV': '"production"' }, logLevel: 'error',
}).outputFiles[0].text;

let server, context, extensionDir, sw;
const sent = []; // { host, path, body }

function pageHtml(svc) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${svc.name}</title>
<style>[contenteditable], textarea, #composer { display: block; min-height: 40px; min-width: 320px; }</style></head><body>${svc.body}
<script src="/__smp_editors.js"></script>
<script>
const sendTo = ${svc.transport.toString()};
window.__send = text => sendTo(String(text));
(async () => { ${svc.script} ; window.__ready = true; })().catch(e => { window.__error = String(e && e.stack || e); });
</script></body></html>`;
}

// One route per origin; pages are picked by path (Telegram K and A share web.telegram.org).
async function routeOrigin(origin, services) {
  await context.route(`${origin}/**`, async route => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    const host = new URL(origin).host;
    if (path === '/__smp_editors.js') return route.fulfill({ contentType: 'text/javascript', body: editorsJs });
    if (path === '/__worker.js') {
      return route.fulfill({ contentType: 'text/javascript',
        body: "onmessage = e => fetch('/api/worker', { method: 'POST', body: JSON.stringify(e.data) });" });
    }
    if (path.startsWith('/api/') || req.method() === 'POST') {
      sent.push({ host, path, body: req.postDataBuffer()?.toString('utf8') ?? '' });
      return route.fulfill({ contentType: 'application/json', body: '{"ok":true}' });
    }
    const svc = services.find(s => path.startsWith(new URL(s.url).pathname)) || services[0];
    if (svc.frames?.[path]) return route.fulfill({ contentType: 'text/html', body: svc.frames[path] });
    return route.fulfill({ contentType: 'text/html', body: pageHtml(svc) });
  });
}

async function openService(svc) {
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  if (process.env.DEBUG) page.on('console', m => console.log(`[${svc.name}] ${m.type()}: ${m.text()}`));
  await page.goto(svc.url);
  await page.waitForFunction(() => window.__ready || window.__error, null, { timeout: 15000 });
  const err = await page.evaluate(() => window.__error);
  assert.equal(err, undefined, `${svc.name} failed to mount: ${err}`);
  // The bridge loads settings asynchronously from the service worker.
  await page.waitForTimeout(300);
  return { page, errors };
}

async function typeMessage(page, svc, lines) {
  const frame = svc.editorFrame ? page.frameLocator(svc.editorFrame) : page;
  await frame.locator(svc.editor).click();
  for (let i = 0; i < lines.length; i++) {
    if (i) await page.keyboard.press('Shift+Enter');
    await page.keyboard.type(lines[i], { delay: 0 });
  }
}

async function triggerSend(page, svc) {
  if (svc.send === 'enter') await page.keyboard.press('Enter');
  else if (svc.send === 'ctrl+enter') await page.keyboard.press('Control+Enter');
  else await page.locator(svc.send).click();
}

function sentSince(from, host) {
  return sent.slice(from).filter(s => s.host === host);
}

async function waitForSent(from, host, timeout = 30000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const got = sentSince(from, host);
    if (got.length) return got;
    await new Promise(r => setTimeout(r, 100));
  }
  return [];
}

function assertNoRawSecrets(name, payloads) {
  const all = payloads.map(p => p.body).join('\n');
  for (const [label, secret] of Object.entries(SECRETS)) {
    for (const form of [secret, encodeURIComponent(secret)]) {
      assert.ok(!all.includes(form), `${name}: raw ${label} left the page:\n${all}`);
    }
  }
  return all;
}

test.before(async () => {
  // Default server PoW parameters (Argon2id 4 MiB, 4 bits × 4 rounds) to measure the real cost.
  server = await startSecNote();
  extensionDir = mkdtempSync(join(tmpdir(), 'smp-ext-'));
  cpSync(join(ROOT, 'source'), extensionDir, { recursive: true });
  // Custom sites need a granted host permission; a test cannot click Chrome's permission prompt,
  // so the copy declares the test hosts up front. Everything else is the shipped extension.
  const manifest = JSON.parse(readFileSync(join(extensionDir, 'manifest.json'), 'utf8'));
  manifest.host_permissions = [...CUSTOM_HOSTS.map(h => `https://${h}/*`), 'https://127.0.0.1/*'];
  writeFileSync(join(extensionDir, 'manifest.json'), JSON.stringify(manifest, null, 2));

  context = await chromium.launchPersistentContext('', {
    channel: 'chromium', headless: process.env.HEADED !== '1',
    executablePath: process.env.PLAYWRIGHT_CHROMIUM || undefined,
    args: [`--disable-extensions-except=${extensionDir}`, `--load-extension=${extensionDir}`,
      '--ignore-certificate-errors'], // the SecNote test server uses a self-signed certificate
  });
  [sw] = context.serviceWorkers();
  if (!sw) sw = await context.waitForEvent('serviceworker');
  const origins = new Map();
  for (const svc of SERVICES) {
    const origin = new URL(svc.url).origin;
    origins.set(origin, [...(origins.get(origin) || []), svc]);
  }
  for (const [origin, services] of origins) await routeOrigin(origin, services);
  await context.routeWebSocket(/^wss:\/\/web\.whatsapp\.com\//, ws => {
    ws.onMessage(message => sent.push({ host: 'web.whatsapp.com', path: '/ws', body: String(message) }));
  });

  await sw.evaluate(async s => { await chrome.storage.sync.set(s); }, {
    apiEndpoint: server.endpoint,
    trustedApiKeys: { [server.endpoint]: server.pubkey },
    customRules: SERVICES.filter(s => s.custom).map((s, i) => ({ id: `rule${i}`, label: s.name, enabled: true, ...s.custom })),
  });
  await sw.evaluate(() => new Promise((resolve, reject) => {
    const deadline = Date.now() + 5000;
    (function poll() {
      chrome.scripting.getRegisteredContentScripts(scripts => {
        if (scripts.length === 2) resolve();
        else if (Date.now() > deadline) reject(new Error('custom content scripts were not registered'));
        else setTimeout(poll, 100);
      });
    })();
  }));
});

test.after(async () => {
  await context?.close();
  await server?.stop();
  if (extensionDir) rmSync(extensionDir, { recursive: true, force: true });
});

const only = process.env.ONLY ? s => s.name.toLowerCase().includes(process.env.ONLY.toLowerCase()) : () => true;

for (const svc of SERVICES.filter(only)) {
  test(`${svc.name}: secrets are replaced by a working SecNote link before sending`, async t => {
    const host = new URL(svc.url).host;
    const { page, errors } = await openService(svc);
    try {
      await typeMessage(page, svc, LINES);
      const before = sent.length;
      await triggerSend(page, svc);
      const secure = page.locator('#secureBtn');
      await secure.waitFor({ timeout: 5000 }).catch(async err => {
        const state = await page.evaluate(() => ({ hint: document.querySelector('#secnote-manual-send-hint-host')?.shadowRoot?.textContent?.trim(),
          active: document.activeElement?.outerHTML.slice(0, 160) }));
        throw new Error(`${svc.name}: no confirmation dialog (${JSON.stringify(state)}); sent: ${JSON.stringify(sentSince(before, host))}`, { cause: err });
      });
      assert.equal(sentSince(before, host).length, 0, `${svc.name}: message left before the user decided`);
      const started = Date.now();
      await secure.click();
      if (svc.manualResend) {
        // Discord / WhatsApp: the secured text stays in the composer for the user's own send.
        await page.waitForFunction(() => !document.querySelector('#secnote-guard-host'), null, { timeout: 30000 });
        await page.waitForTimeout(300);
        assert.equal(sentSince(before, host).length, 0, `${svc.name}: sent without the user's second Enter`);
        await triggerSend(page, svc);
      }
      await waitForSent(before, host);
      const elapsed = Date.now() - started;
      await page.waitForTimeout(700); // catch duplicate sends
      const payloads = sentSince(before, host);
      assert.ok(payloads.length, `${svc.name}: nothing was sent after Secure & Send` +
        (await page.locator('#errorBox').count() ? `: ${await page.locator('#errorBox').textContent()}` : ''));
      const raw = assertNoRawSecrets(svc.name, payloads);
      assert.equal(payloads.length, 1, `${svc.name}: expected one send, got ${payloads.length}:\n${raw}`);
      const all = raw.includes('%3A%2F%2F') ? decodeURIComponent(raw.replace(/\+/g, ' ')) : raw; // form-encoded bodies
      assert.match(all, /\{SC:0001\}/, `${svc.name}: placeholder missing:\n${all}`);
      const link = all.match(LINK_RE);
      assert.ok(link, `${svc.name}: SecNote link missing:\n${all}`);
      const note = await server.viewNote(link[0].replace('&amp;', '&'));
      for (const secret of Object.values(SECRETS)) assert.ok(note.includes(secret), `${svc.name}: note lacks ${secret}`);
      t.diagnostic(`secured and sent in ${elapsed} ms (Argon2id PoW at the server defaults included)`);
      assert.deepEqual(errors, []);
    } finally {
      await page.close();
    }
  });
}

(only({ name: 'discord' }) ? test : test.skip)('a clean message is sent unchanged, Cancel keeps it, Send as-is sends it', async () => {
  const svc = SERVICES.find(s => s.name.startsWith('Discord'));
  const host = new URL(svc.url).host;
  const { page } = await openService(svc);
  try {
    let before = sent.length;
    await typeMessage(page, svc, ['lunch at 12? build 4f2a9c1 passed, ticket 0b8f6d5e-3c1a-4e2b-9f7d-2a6c8e4b1d03']);
    await triggerSend(page, svc);
    const clean = await waitForSent(before, host, 5000);
    assert.equal(clean.length, 1);
    assert.match(clean[0].body, /ticket 0b8f6d5e/);
    assert.equal(await page.locator('#secureBtn').count(), 0);
    await page.keyboard.press('Control+A'); // the app would clear the composer after sending
    await page.keyboard.press('Backspace');

    await typeMessage(page, svc, [`password: ${SECRETS.password}`]);
    before = sent.length;
    await triggerSend(page, svc);
    await page.locator('#cancelBtn').click();
    await page.waitForTimeout(500);
    assert.equal(sentSince(before, host).length, 0, 'Cancel must not send');

    await triggerSend(page, svc);
    await page.locator('#sendAsIsBtn').click();
    await page.waitForTimeout(300);
    await triggerSend(page, svc); // Discord: the user's own Enter goes through after the decision
    const asIs = await waitForSent(before, host, 5000);
    assert.equal(asIs.length, 1);
    assert.match(asIs[0].body, new RegExp(SECRETS.password), 'Send as-is is the user\'s explicit choice');
  } finally {
    await page.close();
  }
});

(only({ name: 'telegram web k' }) ? test : test.skip)('text after an earlier SecNote footer is scanned and numbering continues', async () => {
  const svc = SERVICES.find(s => s.name.startsWith('Telegram Web K'));
  const host = new URL(svc.url).host;
  const oldFooter = `One-time view of secrets: https://notes.example/?p=${'A'.repeat(22)}#${'B'.repeat(43)}`;
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, ['earlier part: {SC:0001}', oldFooter, `new password: ${SECRETS.password}`]);
    const before = sent.length;
    await triggerSend(page, svc);
    await page.locator('#secureBtn').click({ timeout: 5000 });
    const payloads = await waitForSent(before, host);
    const all = assertNoRawSecrets('footer', payloads);
    assert.match(all, /earlier part: \{SC:0001\}/);
    assert.match(all, /new password: \{SC:0002\}/, 'a new secret must not reuse {SC:0001}');
    assert.ok(all.includes(oldFooter), 'the earlier link must be kept');
    const note = await server.viewNote(all.match(LINK_RE)[0]);
    assert.match(note, new RegExp(`^SC:0002 \\[[^\\]]+\\]: ${SECRETS.password}$`));
  } finally {
    await page.close();
  }
});

(only({ name: 'options' }) ? test : test.skip)('options page: test connection, trust the new server key, save', async () => {
  await sw.evaluate(async endpoint => {
    await chrome.storage.sync.set({ trustedApiKeys: {}, apiEndpoint: '' });
    return endpoint;
  }, server.endpoint);
  const page = await context.newPage();
  try {
    await page.goto(new URL('options.html', sw.url()).href);
    await page.fill('#apiEndpoint', `${server.endpoint}#${server.pubkey}`);
    await page.click('#testBtn');
    await page.waitForFunction(() => /ok|err/.test(document.getElementById('testResult').className), null, { timeout: 15000 });
    const result = await page.textContent('#testResult');
    assert.match(result, /Reachable — trust pending/, result);
    assert.match(result, /PoW Argon2id \d+ bits × \d+/, result);
    assert.equal(await page.textContent('#tofuFullKey'), server.pubkey);
    assert.equal(await page.isVisible('#tofuMismatch'), false);
    await page.click('#tofuTrustBtn');
    await page.waitForFunction(() => document.getElementById('testResult').textContent.includes('Server trusted'));
    await page.click('#saveBtn');
    await page.waitForFunction(() => document.getElementById('saveMsg').classList.contains('visible'));
    assert.equal(await page.textContent('#saveMsg'), '✓ Saved');
    const stored = await sw.evaluate(() => chrome.storage.sync.get(['apiEndpoint', 'trustedApiKeys']));
    assert.equal(stored.apiEndpoint, server.endpoint);
    assert.equal(stored.trustedApiKeys[server.endpoint], server.pubkey);
  } finally {
    await page.close();
  }
});

