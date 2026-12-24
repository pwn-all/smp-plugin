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
const { SERVICES, FORM_PAGES, CUSTOM_HOSTS } = require('./services.cjs');
const PAGES = [...SERVICES, ...FORM_PAGES];
const CUSTOM_RULES = PAGES.filter(s => s.custom).map((s, i) => ({ id: `rule${i}`, label: s.name, enabled: true, ...s.custom }));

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

// Added by the right-click menu in the options test; granted up front like the custom hosts.
const ADDED_HOST = 'chat.added.test';
// A site SMP does not guard; its permission stands in for the activeTab grant of a menu click.
const PLAIN_HOST = 'notes.plain.test';
let server, context, extensionDir, sw;
const sent = []; // { host, path, body }

function pageHtml(svc) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${svc.name}</title>
<style>[contenteditable], textarea, #composer { display: block; min-height: 40px; min-width: 320px; }</style></head><body>${svc.body}
<script src="/__smp_editors.js"></script>
<script>
const sendTo = ${svc.transport.toString()};
// What the app took from its editor, before the network fallback could patch the request.
window.__model = [];
window.__send = text => { window.__model.push(String(text)); return sendTo(String(text)); };
window.__menu = (...entries) => {
  document.querySelector('[role=menu]')?.remove();
  const menu = document.body.appendChild(document.createElement('div'));
  menu.setAttribute('role', 'menu');
  for (const [label, act] of entries) {
    const entry = menu.appendChild(document.createElement('div'));
    entry.setAttribute('role', 'menuitem');
    entry.textContent = label;
    entry.onclick = () => { menu.remove(); act(); };
  }
};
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
      sent.push({ host, path: path + new URL(req.url()).search, body: req.postDataBuffer()?.toString('utf8') ?? '' });
      return route.fulfill({ contentType: 'application/json', body: '{"ok":true}' });
    }
    const prefix = s => new URL(s.url).pathname;
    const svc = services.filter(s => path.startsWith(prefix(s))).sort((a, b) => prefix(b).length - prefix(a).length)[0] || services[0];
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
    if (i) await page.keyboard.press(svc.newline || 'Shift+Enter'); // mail bodies: a plain Enter, as people type
    await page.keyboard.type(lines[i], { delay: 0 });
  }
}

// Other fields of the composer (To, Subject) are filled after the message, as people do, so the
// send starts from them.
async function fillFields(page, svc) {
  for (const [selector, value] of svc.fields || []) {
    await page.locator(selector).click();
    await page.keyboard.type(value, { delay: 0 });
  }
}

const SEND_KEYS = { enter: 'Enter', 'ctrl+enter': 'Control+Enter', 'alt+enter': 'Alt+Enter', 'alt+s': 'Alt+s' };
async function triggerSend(page, svc) {
  if (svc.sendKey) { await page.locator(svc.send).focus(); await page.keyboard.press(svc.sendKey); }
  else if (SEND_KEYS[svc.send]) await page.keyboard.press(SEND_KEYS[svc.send]);
  else await page.locator(svc.send).click({ button: svc.button });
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
  // so the copy declares the test hosts up front. Everything else is the shipped extension: no
  // permission for the SecNote server, whose answers any origin may read.
  const manifest = JSON.parse(readFileSync(join(extensionDir, 'manifest.json'), 'utf8'));
  manifest.host_permissions = [...CUSTOM_HOSTS.map(h => `https://${h}/*`), `https://${ADDED_HOST}/*`, `https://${PLAIN_HOST}/*`];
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
  for (const svc of PAGES) {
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
    customRules: CUSTOM_RULES,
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

const only = process.env.ONLY ? s => process.env.ONLY.toLowerCase().split(',').some(o => s.name.toLowerCase().includes(o)) : () => true;

for (const svc of SERVICES.filter(only)) {
  test(`${svc.name}: secrets are replaced by a working SecNote link before sending`, async t => {
    const host = new URL(svc.url).host;
    const { page, errors } = await openService(svc);
    try {
      await typeMessage(page, svc, LINES);
      await fillFields(page, svc);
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
      if (svc.then) {
        // The menu opens with the secured text; the user picks in it.
        await page.locator(svc.then).first().click({ timeout: 30000 });
      }
      await waitForSent(before, host);
      const elapsed = Date.now() - started;
      await page.waitForTimeout(700); // catch duplicate sends
      const payloads = sentSince(before, host);
      assert.ok(payloads.length, `${svc.name}: nothing was sent after Secure & Send` +
        (await page.locator('#errorBox').count() ? `: ${await page.locator('#errorBox').textContent()}` : ''));
      const raw = assertNoRawSecrets(svc.name, payloads);
      const model = await page.evaluate(() => window.__model?.join('\n') ?? null); // null: a form post navigated away
      if (!svc.fallbackOnly && model !== null) {
        assert.ok(model, `${svc.name}: the app never read its editor`);
        for (const secret of Object.values(SECRETS)) {
          assert.ok(!model.includes(secret), `${svc.name}: the editor's model still holds a raw secret; only the network fallback hid it:\n${model}`);
        }
        assert.match(model, LINK_RE, `${svc.name}: the SecNote link is missing from the editor's model; only the network fallback added it:\n${model}`);
      }
      assert.equal(payloads.length, 1, `${svc.name}: expected one send, got ${payloads.length}:\n${raw}`);
      const all = raw.includes('%3A%2F%2F') ? decodeURIComponent(raw.replace(/\+/g, ' ')) : raw; // form-encoded bodies
      assert.match(all, /\{SC:0001\}/, `${svc.name}: placeholder missing:\n${all}`);
      // A replacement that only adds to the editor's model sends the message twice ("text{SC:0001}text{SC:0001}").
      assert.equal(all.split(LINES[0]).length - 1, 1, `${svc.name}: message text duplicated:\n${all}`);
      for (const [, value] of svc.fields || []) assert.ok(all.includes(value), `${svc.name}: ${value} was not sent as typed:\n${all}`);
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

(only({ name: 'formatting' }) ? test : test.skip)('formatting: bold text in a custom-site composer stays bold after Secure & Send', async () => {
  const svc = SERVICES.find(s => s.name === 'Custom: chat widget that sends on keypress');
  const { page, errors } = await openService(svc);
  try {
    // The widget clears its composer on send: keep what the app read.
    await page.evaluate(sel => document.querySelector(sel).addEventListener('keypress', e => { window.__html = e.target.innerHTML; }, true), svc.editor);
    await page.locator(svc.editor).click();
    await page.keyboard.press('Control+b');
    await page.keyboard.type('Deploy', { delay: 0 });
    await page.keyboard.press('Control+b');
    await page.keyboard.press('Shift+Enter');
    await page.keyboard.type(LINES[1], { delay: 0 });
    const before = sent.length;
    await page.keyboard.press('Enter');
    await page.locator('#secureBtn').click({ timeout: 5000 });
    await waitForSent(before, new URL(svc.url).host);
    const html = await page.evaluate(() => window.__html);
    assert.match(html, /<b>Deploy<\/b>/, `formatting lost:\n${html}`);
    assert.match(html, /\{SC:0001\}/, `not secured:\n${html}`);
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
});

async function typeInto(page, selector, value) {
  await page.locator(selector).click();
  await page.keyboard.type(value, { delay: 0 });
}

async function assertNoDialog(page, name) {
  await page.waitForTimeout(400);
  assert.equal(await page.locator('#secnote-guard-host').count(), 0, `${name}: the dialog opened on a credential field`);
}

const form = name => FORM_PAGES.find(p => p.name.startsWith(name));
const CREDENTIALS = { email: 'ops@corp.example', phone: '+1 415 555 0100', apiKey: 'sk-pr\x6Fj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z',
  webhook: 'whs\x65c_8fJ2kLmN4pQrS6tUvWxYz0aBcDeFgHi', code: '482913' };

(only({ name: 'sign-in' }) ? test : test.skip)('sign-in and account forms: e-mail, phone, passwords (also after "show password") and codes go to the app as typed', async () => {
  const discord = form('Discord account settings');
  let { page } = await openService(discord);
  try {
    await typeInto(page, 'input[name=email]', CREDENTIALS.email);
    await typeInto(page, 'input[name=password]', SECRETS.password);
    await typeInto(page, 'input[name=new_password]', SECRETS.dbPassword);
    await typeInto(page, 'input[name=code]', CREDENTIALS.code);
    const before = sent.length;
    await page.keyboard.press('Enter');
    const saved = await waitForSent(before, 'discord.com', 5000);
    await assertNoDialog(page, discord.name);
    assert.deepEqual(JSON.parse(saved[0]?.body ?? '{}'),
      { email: CREDENTIALS.email, password: SECRETS.password, new_password: SECRETS.dbPassword, code: CREDENTIALS.code });
  } finally {
    await page.close();
  }

  const telegram = form('Telegram Web K sign-in');
  ({ page } = await openService(telegram));
  try {
    let before = sent.length;
    await typeInto(page, '.input-field-phone .input-field-input', CREDENTIALS.phone);
    await page.keyboard.press('Enter');
    assert.match((await waitForSent(before, 'web.telegram.org', 5000))[0]?.body ?? '', /"phone_number":"\+1 415 555 0100"/);
    await typeInto(page, '[name=notsearch_password]', SECRETS.password);
    await page.click('.toggle-visible');
    assert.equal(await page.getAttribute('[name=notsearch_password]', 'type'), 'text');
    await page.click('[name=notsearch_password]');
    before = sent.length;
    await page.keyboard.press('Enter');
    const check = await waitForSent(before, 'web.telegram.org', 5000);
    await assertNoDialog(page, telegram.name);
    assert.match(check[0]?.body ?? '', new RegExp(`"password":"${SECRETS.password}"`));
  } finally {
    await page.close();
  }
});

(only({ name: 'settings form' }) ? test : test.skip)('settings form: credential fields are left alone, a secret in the note is secured', async () => {
  const svc = form('Custom: settings form');
  const host = new URL(svc.url).host;
  const { page, errors } = await openService(svc);
  const decode = body => decodeURIComponent(body.replace(/\+/g, ' '));
  try {
    await typeInto(page, '[name=email]', CREDENTIALS.email);
    await typeInto(page, '[name=phone]', CREDENTIALS.phone);
    await typeInto(page, '[name=pw]', SECRETS.password);
    await page.click('#showPw'); // the password is now in a type=text field
    await typeInto(page, '[name=code]', CREDENTIALS.code);
    await typeInto(page, '[name=api_key]', CREDENTIALS.apiKey);
    await typeInto(page, '#webhookSigningSecret', CREDENTIALS.webhook);
    await typeInto(page, '[name=k1]', CREDENTIALS.apiKey);
    await typeInto(page, '[name=k2]', CREDENTIALS.apiKey);
    let before = sent.length;
    await page.keyboard.press('Enter');
    const saved = await waitForSent(before, host, 5000);
    await assertNoDialog(page, svc.name);
    const fields = Object.fromEntries(new URLSearchParams(saved[0]?.body ?? ''));
    assert.deepEqual(fields, { email: CREDENTIALS.email, phone: CREDENTIALS.phone, pw: SECRETS.password,
      api_key: CREDENTIALS.apiKey, wh: CREDENTIALS.webhook, k1: CREDENTIALS.apiKey, k2: CREDENTIALS.apiKey, code: CREDENTIALS.code, note: '' });

    // The free-text field of the same form is guarded.
    await typeInto(page, '[name=note]', `rotate the db, temporary password: ${SECRETS.dbPassword}`);
    before = sent.length;
    await page.keyboard.press('Enter');
    await page.locator('#secureBtn').click({ timeout: 5000 });
    await waitForSent(before, host);
    await page.waitForTimeout(500);
    const secured = sentSince(before, host);
    assert.equal(secured.length, 1);
    const note = new URLSearchParams(secured[0].body).get('note');
    assert.ok(!decode(secured[0].body).includes(SECRETS.dbPassword), `raw secret left the page: ${note}`);
    assert.match(note, /temporary password: \{SC:0001\}/);
    assert.equal(new URLSearchParams(secured[0].body).get('api_key'), CREDENTIALS.apiKey);
    assert.match(await server.viewNote(note.match(LINK_RE)[0]), new RegExp(SECRETS.dbPassword));
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
});

// Search boxes send what is typed (looking up a leaked token is a search), and buttons next to the
// composer that open another menu or dialog are not Send, even while the composer holds a secret.
(only({ name: 'search' }) ? test : test.skip)('search boxes, menu buttons and links next to a composer never open the dialog', async () => {
  const query = `password: ${SECRETS.password}`;
  const cases = [
    ['Slack (Quill', 'app.slack.com', async page => {
      await typeInto(page, '.ql-editor', query);
      await page.click('[aria-label=Attach]');
      await page.click('[aria-label="Mention someone"]');
    }, 'none'],
    ['Discord (Slate', 'discord.com', async page => {
      await typeInto(page, '#composer [data-slate-editor]', query);
      await page.click('[aria-label="Send a gift"]');
      assert.equal(await page.evaluate(() => window.__opened), 'Send a gift');
      await typeInto(page, '#search [data-slate-editor]', query);
    }],
    ['Telegram Web A (ProseMirror', 'web.telegram.org', page => typeInto(page, '#telegram-search-input', query)],
    // LinkedIn is guarded in its message composers only, not in comment or post editors.
    ['LinkedIn messaging', 'www.linkedin.com', async page => {
      await typeInto(page, '.comments-comment-box__form .ql-editor', query);
      await page.keyboard.press('Enter');
      await page.click('.comments-comment-box__submit-button');
    }, 'none'],
    // A message-list link whose text mentions "send" is not a Send button.
    ['Custom: webmail compose', 'webmail.snappy.test', async page => {
      await typeInto(page, '.squire-wysiwyg', query);
      await page.click('.messageListItem');
      assert.equal(await page.evaluate(() => window.__opened), 'message 1');
    }, 'none'],
    ['Custom: VK Messenger composer', 'vk.ru', async page => {
      await typeInto(page, '[data-testid=vkme_composer_input]', 'see you');
      await page.keyboard.press('Control+A'); await page.keyboard.press('Backspace');
      await page.click('[data-testid=vkme_composer_send]'); // empty composer: records a voice message
      assert.equal(await page.evaluate(() => window.__opened), 'voice message');
      await typeInto(page, '[type=search]', query);
    }],
    ['Gmail compose, Send', 'mail.google.com', async page => {
      await typeInto(page, '.Am.editable', query);
      await typeInto(page, '[name=q]', query);
    }],
  ];
  for (const [name, host, act, search = 'enter'] of cases) {
    const { page } = await openService(SERVICES.find(s => s.name.startsWith(name)));
    try {
      await act(page);
      await assertNoDialog(page, name);
      if (search === 'none') continue; // no search box on this page
      const before = sent.length;
      await page.keyboard.press('Enter');
      const searched = await waitForSent(before, host, 5000);
      await assertNoDialog(page, name);
      assert.equal(searched.length, 1, `${name}: the search was not sent`);
      assert.ok(decodeURIComponent(searched[0].path + searched[0].body).includes(query), `${name}: ${JSON.stringify(searched[0])}`);
    } finally {
      await page.close();
    }
  }
});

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
    assert.match(await hintText(page), /^Not secured/, 'the raw text is still there');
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

// LinkedIn's default "Click Send": Enter only adds a line, but the extension cannot tell that from
// "Press Enter to Send", so an Enter after a secret opens the dialog (a false alarm costs a click).
// Secure must then leave a composer the user keeps typing in, and Send must send links only.
(only({ name: 'linkedin' }) ? test : test.skip)('LinkedIn "Click Send": Enter after a secret secures in place, Send sends the links', async () => {
  const svc = SERVICES.find(s => s.name.startsWith('LinkedIn messaging'));
  const host = new URL(svc.url).host;
  const { page, errors } = await openService({ ...svc, url: svc.url.replace('?enterSend', '') });
  try {
    const before = sent.length;
    await page.locator(svc.editor).click();
    await page.keyboard.type(LINES[0], { delay: 0 });
    await page.keyboard.press('Enter'); // no secret yet: a plain newline
    await page.keyboard.type(LINES[1], { delay: 0 });
    await page.keyboard.press('Enter');
    await page.locator('#secureBtn').click({ timeout: 5000 });
    await page.waitForFunction(sel => document.querySelector(sel).innerText.includes('{SC:0001}'), svc.editor);
    await page.waitForTimeout(500);
    assert.deepEqual(sentSince(before, host), [], 'Enter in "Click Send" mode must not send');
    await page.keyboard.type(LINES[2], { delay: 0 });
    await page.locator('.msg-form__send-button').click();
    await page.locator('#secureBtn').click({ timeout: 5000 });
    const all = assertNoRawSecrets('linkedin', await waitForSent(before, host));
    const model = await page.evaluate(() => window.__model.at(-1));
    assert.ok(!model.includes(SECRETS.password) && !model.includes(SECRETS.github), `raw secret in the app model:\n${model}`);
    const links = all.match(new RegExp(LINK_RE.source, 'g')) || [];
    const notes = await Promise.all(links.map(l => server.viewNote(l.replace('&amp;', '&'))));
    assert.ok(notes.join('\n').includes(SECRETS.password) && notes.join('\n').includes(SECRETS.github), notes.join('\n'));
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
});

(only({ name: 'google chat in gmail' }) ? test : test.skip)('Google Chat inside Gmail: the chat.google.com frame is guarded', async () => {
  const svc = SERVICES.find(s => s.name.startsWith('Google Chat'));
  const page = await context.newPage();
  try {
    // Gmail's Chat panes are cross-origin frames from chat.google.com (GM_DYNAMITE_ENV_URLS).
    await page.route('https://mail.google.com/chat/**', route => route.fulfill({ contentType: 'text/html',
      body: `<!doctype html><iframe src="${svc.url}" style="width:800px;height:400px"></iframe>` }));
    await page.goto('https://mail.google.com/chat/u/0/#chat/home');
    const frame = page.frames().find(f => f.url().startsWith('https://chat.google.com/')) ||
      await page.waitForEvent('frameattached').then(f => f.waitForURL(/chat\.google\.com/).then(() => f));
    await frame.waitForFunction(() => window.__ready);
    await page.waitForTimeout(300);
    await typeMessage(page, { ...svc, editorFrame: 'iframe' }, LINES);
    const before = sent.length;
    await page.keyboard.press('Enter');
    await page.frameLocator('iframe').locator('#secureBtn').click({ timeout: 5000 });
    await waitForSent(before, 'chat.google.com');
    await page.waitForTimeout(700); // catch duplicate sends
    const payloads = sentSince(before, 'chat.google.com');
    assert.equal(payloads.length, 1);
    const raw = assertNoRawSecrets('Google Chat in Gmail', payloads);
    assert.match(raw, LINK_RE);
    const model = await frame.evaluate(() => window.__model.join('\n'));
    for (const secret of Object.values(SECRETS)) assert.ok(!model.includes(secret), model);
  } finally {
    await page.close();
  }
});

const guardShadow = page => page.evaluate(() => !!document.querySelector('#secnote-guard-host'));

// ── Holding, replacing and sending again ────────────────────────────────────────────────────
const e2e = (name, fn) => (only({ name }) ? test : test.skip)(name, fn); // the name picks the ONLY part
const service = prefix => SERVICES.find(s => s.name.startsWith(prefix));
const dialogItems = page => page.locator('#secnote-guard-host .secret-item');
const hintText = page => page.evaluate(() =>
  document.querySelector('#secnote-manual-send-hint-host')?.shadowRoot.querySelector('.hint').textContent.trim() ?? null);
// What was sent, with form-encoded bodies decoded.
const plainBody = payloads => payloads.map(p => (/^[\w-]+=/.test(p.body) ? [...new URLSearchParams(p.body)].map(kv => kv.join('=')).join('\n') : p.body)).join('\n');

async function secureAndWait(page, from, host) {
  await page.locator('#secureBtn').click({ timeout: 5000 });
  const payloads = await waitForSent(from, host);
  await page.waitForTimeout(500);
  assert.equal(sentSince(from, host).length, 1, 'expected one send');
  return payloads;
}

// The server answers late, or requests to `fail` break off as on a lost connection.
async function withServer({ delay = 0, fail = null }, act) {
  await sw.evaluate(({ delay, fail }) => {
    globalThis.realFetch ||= fetch;
    globalThis.fetch = async (url, init) => {
      await new Promise(r => setTimeout(r, delay));
      if (fail && String(url).includes(fail)) throw new TypeError('Failed to fetch');
      return realFetch(url, init);
    };
  }, { delay, fail });
  try { await act(); } finally { await sw.evaluate(() => { globalThis.fetch = realFetch; }); }
}

async function withSettings(values, restore, act) {
  await sw.evaluate(v => chrome.storage.sync.set(v), values);
  try { await act(); } finally { await sw.evaluate(v => chrome.storage.sync.set(v), restore); }
}

// A page of the test's own on chat.corp.test, every editor of it guarded; post(text) is how it sends.
async function customPage(path, body, act) {
  const url = `https://chat.corp.test${path}`;
  const rule = { id: 'own', label: 'own', enabled: true, pattern: '*://chat.corp.test/**', inputType: 'div', inputSelector: '' };
  await withSettings({ customRules: [rule] }, { customRules: CUSTOM_RULES }, async () => {
    const page = await context.newPage();
    try {
      await page.route(url, route => route.fulfill({ contentType: 'text/html', body: `<!doctype html><meta charset="utf-8">
        <script>const post = text => fetch('/api/x', { method: 'POST', body: text });</script>${body}` }));
      await page.goto(url);
      await page.waitForTimeout(400);
      await act(page);
    } finally {
      await page.close();
    }
  });
}

for (const prefix of ['Gmail compose, Send', 'Outlook on the web /owa/', 'Proton Mail composer', 'Custom: webmail compose']) {
  const svc = service(prefix);
  const host = new URL(svc.url).host;
  const [to, [subject]] = svc.fields;
  e2e(`${prefix}: Subject and body hold different secrets`, async () => {
    const { page, errors } = await openService(svc);
    try {
      await typeMessage(page, svc, LINES.slice(0, 2));
      await fillFields(page, { fields: [to, [subject, `db password: ${SECRETS.dbPassword}`]] });
      const before = sent.length;
      await triggerSend(page, svc);
      await page.locator('#secureBtn').waitFor({ timeout: 5000 });
      assert.equal(await dialogItems(page).count(), 2, 'the dialog lists the secrets of every field');
      const payloads = await secureAndWait(page, before, host);
      assertNoRawSecrets(prefix, payloads);
      const all = plainBody(payloads);
      assert.match(all, /db password: \{SC:000\d\}/);
      const links = all.match(new RegExp(LINK_RE.source, 'g')) || [];
      assert.equal(links.length, 1, `one note, its link in the body only:\n${all}`);
      const note = await server.viewNote(links[0].replace('&amp;', '&'));
      assert.ok(note.includes(SECRETS.password) && note.includes(SECRETS.dbPassword), note);
      assert.deepEqual(errors, []);
    } finally {
      await page.close();
    }
  });

  e2e(`${prefix}: a secret in the Subject only, sent from the body`, async () => {
    const { page } = await openService(svc);
    try {
      await fillFields(page, { fields: [to, [subject, `db password: ${SECRETS.dbPassword}`]] });
      await typeMessage(page, svc, ['see the subject']);
      const before = sent.length;
      await triggerSend(page, svc);
      const payloads = await secureAndWait(page, before, host);
      assertNoRawSecrets(prefix, payloads);
      assert.match(plainBody(payloads), new RegExp(`db password: \\{SC:0001\\} One-time view of secrets: ${LINK_RE.source}`), 'the link goes where the placeholder is');
    } finally {
      await page.close();
    }
  });
}

e2e('Custom: webmail compose: a body that takes the replacement back: the Subject stays too, nothing is sent', async () => {
  const svc = service('Custom: webmail compose');
  const [to, [subject]] = svc.fields;
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, LINES.slice(0, 2));
    await fillFields(page, { fields: [to, [subject, `db password: ${SECRETS.dbPassword}`]] });
    await page.evaluate(sel => {
      const body = document.querySelector(sel);
      const html = body.innerHTML;
      body.addEventListener('input', () => { body.innerHTML = html; });
    }, svc.editor);
    const before = sent.length;
    await triggerSend(page, svc);
    await page.locator('#secureBtn').click({ timeout: 5000 });
    await page.locator('#errorBox.visible').waitFor({ timeout: 20000 });
    assert.equal(await page.locator(subject).inputValue(), `db password: ${SECRETS.dbPassword}`, 'a placeholder without its link');
    assert.equal(sentSince(before, new URL(svc.url).host).length, 0);
  } finally {
    await page.close();
  }
});

e2e('Custom: webmail compose: what the user leaves unticked is sent as typed, without asking again', async () => {
  const svc = service('Custom: webmail compose');
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, LINES.slice(0, 2));
    await typeInto(page, '[name=subject]', `db password: ${SECRETS.dbPassword}`);
    const before = sent.length;
    await triggerSend(page, svc);
    await page.locator('#secnote-guard-host .secret-item', { hasText: 'S3c' }).locator('input').click({ timeout: 5000 });
    const all = plainBody(await secureAndWait(page, before, 'webmail.snappy.test'));
    assert.ok(all.includes(`db password: ${SECRETS.dbPassword}`) && !all.includes(SECRETS.password), all);
    assert.equal(await guardShadow(page), false);
  } finally {
    await page.close();
  }
});

const TWO_FIELDS = `<form id="f"><input name="title" aria-label="Title">
    <div><textarea name="message"></textarea><button aria-label="Send">Send</button></div></form>
  <script>f.onsubmit = e => { e.preventDefault(); post(f.title.value + '|' + f.message.value); };
    f.message.onkeydown = e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); f.requestSubmit(); } };</script>`;

e2e('Custom: a form sends all its fields: those outside the block with the message are checked too', async () => {
  await customPage('/form', TWO_FIELDS, async page => {
    const [title, text] = [`password: ${SECRETS.password}`, `db password: ${SECRETS.dbPassword}`];
    const fill = async () => { await page.locator('[name=title]').fill(title); await page.locator('[name=message]').fill(text); };
    // The Send button.
    await fill();
    let before = sent.length;
    await page.click('button');
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    assert.equal(await dialogItems(page).count(), 2);
    assert.match(assertNoRawSecrets('button', await secureAndWait(page, before, 'chat.corp.test')), /^password: \{SC:000\d\}\|db password: \{SC:000\d\}\nOne-time/);
    // One of the two is to go as it is: no second question from the form's own submit event.
    await fill();
    before = sent.length;
    await page.click('button');
    await page.locator('#secnote-guard-host .secret-item', { hasText: 'Kx9' }).locator('input').click({ timeout: 5000 });
    const all = plainBody(await secureAndWait(page, before, 'chat.corp.test'));
    assert.ok(all.startsWith(`${title}|db password: {SC:0001}\n`), all);
    assert.equal(await guardShadow(page), false);
  });
});

e2e('Custom: an Enter the app turns into a submit of the whole form asks for the other fields as well', async () => {
  await customPage('/form', TWO_FIELDS.replace('<button aria-label="Send">Send</button>', '<button>Go</button>'), async page => {
    await page.locator('[name=title]').fill(`password: ${SECRETS.password}`);
    await page.locator('[name=message]').fill(`db password: ${SECRETS.dbPassword}`);
    const before = sent.length;
    await page.locator('[name=message]').press('Enter');
    await page.locator('#secureBtn').click({ timeout: 5000 });
    await page.locator('#secnote-guard-host .secret-item', { hasText: 'Kx9' }).waitFor({ timeout: 10000 });
    assert.equal(sentSince(before, 'chat.corp.test').length, 0, 'the title was sent unseen');
    assert.match(assertNoRawSecrets('title', await secureAndWait(page, before, 'chat.corp.test')), /^password: \{SC:000\d\}/);
  });
});

e2e('Gmail compose: Ctrl+Enter from the To field, from nowhere and in the dialog; a secret typed into To', async () => {
  const svc = service('Gmail compose, Send');
  const { page } = await openService(svc);
  const secure = page.locator('#secureBtn');
  const nothingSent = async (from, where) => {
    await secure.waitFor({ timeout: 5000 });
    await page.waitForTimeout(300);
    assert.equal(sentSince(from, 'mail.google.com').length, 0, where);
  };
  try {
    await typeMessage(page, svc, LINES.slice(0, 2));
    let before = sent.length;
    await typeInto(page, '[aria-label="To recipients"]', 'ops@corp.example');
    await page.keyboard.press('Control+Enter');
    await nothingSent(before, 'sent from To without a question');
    await secure.focus();
    await page.keyboard.press('Control+Enter');
    await nothingSent(before, 'sent from under the dialog');
    await page.locator('#cancelBtn').click();
    await page.evaluate(() => document.activeElement.blur());
    await page.keyboard.press('Control+Enter');
    await nothingSent(before, 'sent with the focus in no field');
    await page.locator('#cancelBtn').click();

    // A password pasted into the wrong field.
    await page.locator('[aria-label="To recipients"]').fill(`password: ${SECRETS.dbPassword}`);
    await page.locator(svc.send).click();
    await nothingSent(before, 'the To field was not checked');
    assert.equal(await dialogItems(page).count(), 2);
    assertNoRawSecrets('To', await secureAndWait(page, before, 'mail.google.com'));
  } finally {
    await page.close();
  }
});

for (const [prefix, isReply] of [['Gmail compose, Send', false], ['Gmail compose, Send', true], ['Outlook on the web /owa/', false],
  ['Proton Mail composer', false], ['Custom: webmail compose', false]]) {
  const svc = service(prefix);
  const host = new URL(svc.url).host;
  const [[to], [subject]] = svc.fields;
  e2e(`${prefix}${isReply ? ', a reply without a Subject field' : ''}: a PIN is replaced in the text, not in the addresses of the recipients`, async () => {
    const { page } = await openService(svc);
    try {
      const recipients = 'team4821@corp.example, anna.4821@corp.example';
      if (isReply) await page.locator(subject).evaluate(el => { el.type = 'hidden'; });
      await typeMessage(page, svc, ['PIN: 4821']);
      await fillFields(page, { fields: isReply ? [[to, recipients]] : [[to, recipients], [subject, 'about 4821']] });
      const before = sent.length;
      await triggerSend(page, svc);
      const all = plainBody(await secureAndWait(page, before, host));
      assert.ok(all.includes(recipients), all);
      assert.ok(!all.replace(recipients, '').includes('4821'), all);
      assert.match(all, /PIN: \{SC:0001\}/);
      if (!isReply) assert.match(all, /about \{SC:0001\}/);
      assert.equal(all.split('One-time view').length, 2, 'the link belongs into the body only');
    } finally {
      await page.close();
    }
  });
}

e2e('Telegram Web A: Enter in the caption sends the caption, not the message behind it', async () => {
  const svc = service('Telegram Web A: attachment caption');
  const { page } = await openService(svc);
  try {
    await typeInto(page, '#editable-message-text', 'not ready yet');
    await typeMessage(page, svc, [`password: ${SECRETS.password}`]);
    const before = sent.length;
    await page.keyboard.press('Enter');
    const all = assertNoRawSecrets('caption', await secureAndWait(page, before, 'web.telegram.org'));
    assert.match(all, /password: \{SC:0001\}/);
    assert.ok(!all.includes('not ready yet'), all);
  } finally {
    await page.close();
  }
});

e2e('Custom: two mails with their bodies in frames: Enter sends the one it was pressed in', async () => {
  const svc = service('Custom: composer inside a same-origin iframe');
  const page = await context.newPage();
  const mail = n => `<div class="composer" id="mail${n}"><iframe src="/frame"></iframe><button aria-label="Send">Send</button></div>`;
  try {
    await page.route('https://mail.frame.test/two', route => route.fulfill({ contentType: 'text/html', body: `<!doctype html><meta charset="utf-8">${mail(1)}${mail(2)}
      <script>for (const box of document.querySelectorAll('.composer')) box.querySelector('button').onclick = () =>
        fetch('/api/drafts/send', { method: 'POST', body: box.id + ': ' + box.querySelector('iframe').contentDocument.getElementById('body').innerText });</script>` }));
    await page.goto('https://mail.frame.test/two');
    await page.waitForTimeout(500);
    await page.frameLocator('#mail1 iframe').locator('#body').click();
    await page.keyboard.type('half written', { delay: 0 });
    await page.frameLocator('#mail2 iframe').locator('#body').click();
    await page.keyboard.type(`password: ${SECRETS.password}`, { delay: 0 });
    const before = sent.length;
    await page.keyboard.press('Control+Enter');
    const all = assertNoRawSecrets('frames', await secureAndWait(page, before, new URL(svc.url).host));
    assert.match(all, /^mail2: password: \{SC:0001\}\n/);
  } finally {
    await page.close();
  }
});

e2e('Custom: a chat without a Send button: the key is pressed again, not "Send feedback"', async () => {
  await customPage('/icons', `<div id="app"><div class="chat"><div id="msg" contenteditable="true"></div><button><svg width="16" height="16"></svg></button></div>
      <div><button aria-label="Send feedback" onclick="window.__feedback = 1">Send feedback</button></div></div>
    <script>msg.onkeydown = e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); post(msg.innerText); msg.textContent = ''; } };</script>`, async page => {
    await typeInto(page, '#msg', `password: ${SECRETS.password}`);
    const before = sent.length;
    await page.keyboard.press('Enter');
    assert.match(assertNoRawSecrets('icons', await secureAndWait(page, before, 'chat.corp.test')), LINK_RE);
    assert.equal(await page.evaluate(() => window.__feedback), undefined);
  });
});

e2e('Slack: with "Enter starts a new line", replacing without asking does not send', async () => {
  const slack = service('Slack (');
  const svc = { ...slack, url: `${slack.url}?enterNewline` };
  await withSettings({ autoReplace: true }, { autoReplace: false }, async () => {
    const { page } = await openService(svc);
    try {
      await typeMessage(page, svc, LINES.slice(0, 2));
      const before = sent.length;
      await page.keyboard.press('Enter');
      await page.waitForFunction(sel => document.querySelector(sel).innerText.includes('{SC:0001}'), svc.editor, { timeout: 20000 });
      await page.waitForTimeout(1000);
      assert.equal(sentSince(before, 'app.slack.com').length, 0, 'a new line sent the message');
      await page.keyboard.press('Control+Enter');
      assert.match(assertNoRawSecrets('slack', await waitForSent(before, 'app.slack.com', 5000)), LINK_RE);
    } finally {
      await page.close();
    }
  });
});

e2e('Slack: Shift+Enter in code asks, as Slack can be set to send with it; outside of code it is a new line', async () => {
  const slack = service('Slack (');
  const svc = { ...slack, url: `${slack.url}?codeShiftEnter` };
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [LINES[1]]);
    const before = sent.length;
    await page.keyboard.press('Shift+Enter');
    await assertNoDialog(page, 'a new line');
    await page.keyboard.type('```', { delay: 0 });
    await page.keyboard.press('Shift+Enter');
    assert.match(assertNoRawSecrets('code', await secureAndWait(page, before, 'app.slack.com')), LINK_RE);
  } finally {
    await page.close();
  }
});

e2e('Outlook on the web: Option+S on a Mac, where it types another character, asks too', async () => {
  const svc = service('Outlook on the web /owa/');
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [LINES[1]]);
    const before = sent.length;
    await page.evaluate(sel => document.querySelector(sel).dispatchEvent(
      new KeyboardEvent('keydown', { key: 'ß', code: 'KeyS', altKey: true, bubbles: true, cancelable: true })), svc.editor);
    assert.match(assertNoRawSecrets('option', await secureAndWait(page, before, 'mail.contoso.com')), LINK_RE);
  } finally {
    await page.close();
  }
});

e2e('Gmail compose: a scheduled mail sent as typed is asked for once, another text again', async () => {
  const svc = service('Gmail compose, Send');
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [LINES[1]]);
    const before = sent.length;
    await page.click('.hG');
    await page.locator('#sendAsIsBtn').click({ timeout: 5000 });
    assert.match(await hintText(page), /^Not secured\. Go on in the menu/);
    await page.locator('[role=menuitem]', { hasText: 'Pick date' }).click({ timeout: 5000 });
    await page.locator('.when input').fill('25 Dec');
    await page.click('.when button');
    assert.match(plainBody(await waitForSent(before, 'mail.google.com', 5000)), new RegExp(SECRETS.password));
    assert.equal(await guardShadow(page), false);
    await page.locator(svc.editor).click();
    await page.keyboard.press('Control+End');
    await page.keyboard.type(` and db password: ${SECRETS.dbPassword}`, { delay: 0 });
    await page.click('.hG');
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
  } finally {
    await page.close();
  }
});

// ── A press that is held must not look like nothing happened ────────────────────────────────
const progressShown = page => page.evaluate(() => !!document.querySelector('#secnote-btn-progress-host')?.checkVisibility());

e2e('Custom: the page closes its own window, and the dialog in it, while SMP asks: sending goes on', async () => {
  await customPage('/window', `<dialog id="win"><textarea id="mail"></textarea><button aria-label="Send">Send</button></dialog>
    <textarea id="chat"></textarea><button id="other">Other</button>
    <script>win.showModal(); win.querySelector('button').onclick = () => post(mail.value); other.onclick = () => { window.__other = true; };
      chat.onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); post(chat.value); chat.value = ''; } };</script>`, async page => {
    await typeInto(page, '#mail', LINES[1]);
    const before = sent.length;
    await page.click('dialog button');
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    await page.evaluate(() => document.getElementById('win').close()); // as on the browser's Back button
    await page.click('#other');
    assert.equal(await page.evaluate(() => window.__other), true, 'a click on the page is held');
    await typeInto(page, '#chat', LINES[1]);
    await page.keyboard.press('Enter');
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    await page.evaluate(() => document.getElementById('win').showModal()); // now the page's window is over the dialog
    const { x, y } = await page.locator('dialog button').boundingBox();
    await page.mouse.click(x + 5, y + 5); // the dialog comes to the front under the press
    assert.match(assertNoRawSecrets('closed', await secureAndWait(page, before, 'chat.corp.test')), LINK_RE);
  });
});

e2e('Custom: the note "Encrypting secrets" is in sight also when the Send button is not', async () => {
  await withSettings({ autoReplace: true }, { autoReplace: false }, () => customPage('/long', `<div class="chat"><div id="msg" contenteditable="true"></div>
      <div style="height:3000px"></div><button aria-label="Send">Send</button></div>
    <script>document.querySelector('button').onclick = () => post(msg.innerText);</script>`, async page => {
    await typeInto(page, '#msg', LINES[1]);
    const before = sent.length;
    await withServer({ delay: 700 }, async () => {
      await page.keyboard.press('Control+Enter');
      await page.waitForTimeout(300);
      const pill = await page.locator('#secnote-btn-progress-host .pill').boundingBox();
      assert.ok(pill.y >= 0 && pill.y + pill.height <= page.viewportSize().height, JSON.stringify(pill));
      await waitForSent(before, 'chat.corp.test');
    });
  }));
});

e2e('Custom: a Send button that acts on the touch, before any click, is held too', async () => {
  await customPage('/touch', `<div class="chat"><div id="msg" contenteditable="true"></div><button aria-label="Send">Send</button></div>
    <script>document.querySelector('button').addEventListener('touchend', e => { e.preventDefault(); post(msg.innerText); });
      document.querySelector('button').onclick = () => post(msg.innerText);</script>`, async page => {
    await typeInto(page, '#msg', LINES[1]);
    const before = sent.length;
    const cdp = await context.newCDPSession(page);
    const { x, y, width, height } = await page.locator('button').boundingBox();
    await cdp.send('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: [{ x: x + width / 2, y: y + height / 2 }] });
    await cdp.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
    assert.match(assertNoRawSecrets('touch', await secureAndWait(page, before, 'chat.corp.test')), LINK_RE);
  });
});

e2e('Custom: webmail compose: what SMP says is in the page\'s window, not behind it', async () => {
  const svc = service('Custom: webmail compose');
  await withSettings({ autoReplace: true }, { autoReplace: false }, async () => {
    const { page } = await openService(svc);
    const inWindow = id => page.evaluate(id => !!document.querySelector(id)?.closest('dialog'), id);
    try {
      await typeMessage(page, svc, [LINES[1]]);
      await withServer({ delay: 700 }, async () => {
        await triggerSend(page, svc);
        await page.waitForTimeout(300);
        assert.equal(await inWindow('#secnote-btn-progress-host'), true);
        await page.locator(svc.editor).press('Control+End');
        await page.keyboard.type(' and more', { delay: 0 });
        await page.waitForFunction(() => document.querySelector('#secnote-manual-send-hint-host'), null, { timeout: 30000 });
      });
      assert.match(await hintText(page), /^Secured, not sent/);
      assert.equal(await inWindow('#secnote-manual-send-hint-host'), true);
    } finally {
      await page.close();
    }
  });
});

e2e('Custom: composer inside a same-origin iframe: Escape closes the dialog, and a removed frame takes it along', async () => {
  const svc = service('Custom: composer inside a same-origin iframe');
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [LINES[1]]);
    const before = sent.length;
    await page.evaluate(() => { window.__keys = 0; for (const doc of [document, frames[0].document]) doc.addEventListener('keydown', e => { if (e.key === 'Escape') window.__keys++; }); });
    await page.keyboard.press('Control+Enter');
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    await page.keyboard.press('Escape');
    assert.equal(await guardShadow(page), false, 'Escape in the frame did nothing');
    assert.equal(await page.evaluate(() => window.__keys), 0, 'the page saw the key');
    await page.keyboard.press('Control+Enter');
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    await page.evaluate(() => document.getElementById('editorFrame').remove());
    assert.equal(await guardShadow(page), false, 'a dialog without its script covers the page');
    assert.equal(sentSince(before, 'mail.frame.test').length, 0);
  } finally {
    await page.close();
  }
});

e2e('Custom: a Send button that takes the user\'s own click only: the user is told to press it', async () => {
  await customPage('/own', `<div class="chat"><div id="msg" contenteditable="true"></div><button aria-label="Send">Send</button></div>
    <script>document.querySelector('button').onclick = e => { if (e.isTrusted) { post(msg.innerText); msg.textContent = ''; } };</script>`, async page => {
    await typeInto(page, '#msg', LINES[1]);
    const before = sent.length;
    await page.click('button');
    await page.locator('#secureBtn').click({ timeout: 5000 });
    await page.waitForFunction(() => document.querySelector('#secnote-manual-send-hint-host'), null, { timeout: 20000 });
    assert.match(await hintText(page), /^Secured\. If it was not sent, press Enter or Send again\./);
    await page.click('button');
    assert.match(assertNoRawSecrets('own click', await waitForSent(before, 'chat.corp.test', 5000)), LINK_RE);
  });
});

e2e('Slack: a text the app changed by itself: the held Enter says so, and the next one sends', async () => {
  const svc = service('Slack (');
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [LINES[1]]);
    const before = sent.length;
    await page.evaluate(sel => { document.querySelector(sel).innerHTML = '<p>see you at 12</p>'; }, svc.editor); // no input event
    await page.keyboard.press('Enter');
    await page.waitForTimeout(300);
    if (!sentSince(before, 'app.slack.com').length) {
      assert.equal(await hintText(page), 'Not sent. Press Enter or Send again.');
      await page.keyboard.press('Enter');
    }
    assert.match((await waitForSent(before, 'app.slack.com', 5000))[0]?.body ?? '', /see you at 12/);
  } finally {
    await page.close();
  }
});

// Apps that cut a long text, or empty their field, once the replacement is in it.
for (const [what, breaks] of [['cuts the text', el => { if (el.value.length > 60) el.value = el.value.slice(0, 60); }],
  ['empties itself a moment later', el => { if (el.value.includes('{SC:')) setTimeout(() => { el.value = ''; }, 30); }]]) {
  e2e(`Custom: a field that ${what}: nothing is sent, the user's text is back`, async () => {
    const svc = service('Custom: Mattermost');
    const { page } = await openService(svc);
    try {
      await typeMessage(page, svc, LINES.slice(1, 2));
      await page.locator(svc.editor).evaluate((el, fn) => el.addEventListener('input', () => (0, eval)(`(${fn})`)(el)), String(breaks));
      const before = sent.length;
      await triggerSend(page, svc);
      await page.locator('#secureBtn').click({ timeout: 5000 });
      await page.locator('#errorBox.visible').waitFor({ timeout: 20000 });
      assert.match(await page.locator('#errorBox').textContent(), /did not keep the whole text/);
      assert.equal(await page.locator(svc.editor).inputValue(), LINES[1]);
      assert.equal(sentSince(before, 'chat.corp.test').length, 0);
    } finally {
      await page.close();
    }
  });
}

e2e('Gmail compose: when the Subject does not take its placeholder, the body is as it was, bold text too', async () => {
  const svc = service('Gmail compose, Send');
  const { page } = await openService(svc);
  try {
    await page.locator(svc.editor).click();
    await page.keyboard.press('Control+b');
    await page.keyboard.type('Deploy', { delay: 0 });
    await page.keyboard.press('Control+b');
    await page.keyboard.type(` password: ${SECRETS.password}`, { delay: 0 });
    const subject = page.locator('[name=subjectbox]');
    await subject.fill(`db password: ${SECRETS.dbPassword}`);
    await subject.evaluate(el => el.addEventListener('input', () => { if (el.value.includes('{SC:')) el.value = ''; }));
    const html = await page.locator(svc.editor).innerHTML();
    const before = sent.length;
    await triggerSend(page, svc);
    await page.locator('#secureBtn').click({ timeout: 5000 });
    await page.locator('#errorBox.visible').waitFor({ timeout: 20000 });
    assert.equal(await page.locator(svc.editor).innerHTML(), html);
    assert.equal(await subject.inputValue(), `db password: ${SECRETS.dbPassword}`);
    assert.equal(sentSince(before, 'mail.google.com').length, 0);
  } finally {
    await page.close();
  }
});

e2e('Gmail compose: a short code does not take the addresses with that number away', async () => {
  const svc = service('Gmail compose, Send');
  const { page } = await openService(svc);
  try {
    await page.evaluate(sel => {
      const quote = document.createElement('blockquote');
      quote.append(Object.assign(document.createElement('a'), { href: 'https://news.example/2026/12/x', textContent: 'the news' }));
      document.querySelector(sel).replaceChildren('PIN: 2026', quote);
    }, svc.editor);
    await fillFields(page, svc);
    const before = sent.length;
    await triggerSend(page, svc);
    const all = plainBody(await secureAndWait(page, before, 'mail.google.com'));
    assert.match(all, /PIN: \{SC:0001\}/);
    assert.ok(all.includes('https://news.example/2026/12/x'), all);
  } finally {
    await page.close();
  }
});

e2e('Custom: a longer password left unticked keeps the shorter one inside it', async () => {
  const svc = service('Custom: Mattermost');
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [`password: ${SECRETS.password}`, `new password: ${SECRETS.password}8q`]);
    const before = sent.length;
    await triggerSend(page, svc);
    await dialogItems(page).nth(1).locator('input').click({ timeout: 5000 });
    const { message } = JSON.parse((await secureAndWait(page, before, 'chat.corp.test'))[0].body);
    assert.ok(message.startsWith(`password: {SC:0001}\nnew password: ${SECRETS.password}8q\n`), message);
  } finally {
    await page.close();
  }
});

const PEM = ['-----BEGIN PRIVATE KEY-----', 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQm8rT2VkS1pX',
  'aHhGd3RQbUxqUm5ZdkJjWGpLcExtTm9QcVJzVHVWd1h5WjEyMzQ1Njc4OTAx', '-----END PRIVATE KEY-----'];
for (const prefix of ['Gmail compose, Send', 'Proton Mail composer', 'Outlook on the web /owa/']) {
  e2e(`${prefix}: a PEM key over several lines of the body`, async () => {
    const svc = service(prefix);
    const { page, errors } = await openService(svc);
    try {
      await typeMessage(page, svc, ['deploy key:', ...PEM, 'bye']);
      await fillFields(page, svc);
      const before = sent.length;
      await triggerSend(page, svc);
      const payloads = await secureAndWait(page, before, new URL(svc.url).host);
      const all = plainBody(payloads);
      for (const line of PEM) assert.ok(!all.includes(line), `${prefix}: part of the key left the page:\n${all}`);
      assert.match(all, /deploy key:[\s\S]*\{SC:0001\}[\s\S]*bye/);
      assert.equal(all.split('One-time view').length, 2, all);
      assert.ok((await server.viewNote(all.match(LINK_RE)[0].replace('&amp;', '&'))).includes(PEM.join('\n')));
      assert.deepEqual(errors, []);
    } finally {
      await page.close();
    }
  });
}

e2e('Gmail compose: the address behind a link goes with its text', async () => {
  const svc = service('Gmail compose, Send');
  const { page } = await openService(svc);
  try {
    const url = `https://deploy:${SECRETS.dbPassword}@db.corp.example/admin?a=1&b=2`;
    await page.evaluate(([sel, url]) => {
      const a = Object.assign(document.createElement('a'), { href: url, textContent: url });
      document.querySelector(sel).replaceChildren('login ', a);
    }, [svc.editor, url]);
    await fillFields(page, svc);
    const before = sent.length;
    await triggerSend(page, svc);
    const all = plainBody(await secureAndWait(page, before, 'mail.google.com'));
    assert.ok(!all.includes(SECRETS.dbPassword), `the link's target kept the password:\n${all}`);
    assert.match(all, /\{SC:0001\}/);
  } finally {
    await page.close();
  }
});

e2e('Outlook on the web: Ctrl+Enter in a body that is an empty frame of its own asks too', async () => {
  const svc = service('Outlook on the web /owa/');
  const { page } = await openService(svc);
  try {
    // An editor in an about:blank frame that acts on the shortcut itself.
    await page.evaluate(() => {
      const frame = document.createElement('iframe');
      document.getElementById('composer').replaceWith(frame);
      const { body } = frame.contentDocument;
      body.contentEditable = 'true';
      body.addEventListener('keydown', e => { if (e.key === 'Enter' && e.ctrlKey) fetch('/owa/service.svc', { method: 'POST', body: body.innerText }); });
    });
    await page.waitForTimeout(300);
    await page.frameLocator('iframe').locator('body').click();
    await page.keyboard.type(LINES[1], { delay: 0 });
    const before = sent.length;
    await page.keyboard.press('Control+Enter');
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    assert.equal(sentSince(before, 'mail.contoso.com').length, 0);
  } finally {
    await page.close();
  }
});

e2e('Gmail compose: Enter in the Subject only moves on', async () => {
  const svc = service('Gmail compose, Send');
  const { page } = await openService(svc);
  try {
    await typeInto(page, '[name=subjectbox]', `db password: ${SECRETS.dbPassword}`);
    await page.keyboard.press('Enter');
    await assertNoDialog(page, 'a half-written mail');
  } finally {
    await page.close();
  }
});

e2e('Custom: a password split by formatting is replaced as a whole, copies of a code too', async () => {
  const svc = service('Custom: chat widget that sends on keypress');
  const { page } = await openService(svc);
  try {
    await page.locator(svc.editor).click();
    await page.keyboard.type('password: Kx9-', { delay: 0 });
    await page.keyboard.press('Control+b');
    await page.keyboard.type('mQ2v', { delay: 0 });
    await page.keyboard.press('Control+b');
    await page.keyboard.type('Lp7zT now', { delay: 0 });
    await page.keyboard.press('Shift+Enter');
    await page.keyboard.type('PIN: 4821 and again 4821, order 48210', { delay: 0 });
    const before = sent.length;
    await page.keyboard.press('Enter');
    const { content } = JSON.parse((await secureAndWait(page, before, 'widget.chat.test'))[0].body);
    assert.match(content, /^password: \{SC:0001\} now\nPIN: \{SC:0002\} and again \{SC:0002\}, order 48210\n/);
  } finally {
    await page.close();
  }
});

e2e('Custom: every copy of a value is replaced, a longer value before the one inside it', async () => {
  const svc = service('Custom: Mattermost');
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [`password: ${SECRETS.password}`, `new password: ${SECRETS.password}8q`, `PIN: 4821 and again 4821, order 48210, not ${SECRETS.password}`]);
    const before = sent.length;
    await triggerSend(page, svc);
    const { message } = JSON.parse((await secureAndWait(page, before, 'chat.corp.test'))[0].body);
    assert.match(message, /^password: \{SC:0001\}\nnew password: \{SC:0002\}\nPIN: \{SC:0003\} and again \{SC:0003\}, order 48210, not \{SC:0001\}\n/);
  } finally {
    await page.close();
  }
});

e2e('Custom: text typed while the link is made is secured but not sent', async () => {
  const svc = service('Custom: Mattermost');
  const { page } = await openService(svc);
  try {
    await withServer({ delay: 500 }, async () => {
      await typeMessage(page, svc, [`password: ${SECRETS.password}`]);
      const before = sent.length;
      await triggerSend(page, svc);
      await page.locator('#secureBtn').click({ timeout: 5000 });
      await page.locator(svc.editor).focus();
      await page.keyboard.press('Home');
      await page.keyboard.type('hi, the ', { delay: 0 });
      await page.waitForFunction(sel => document.querySelector(sel).value.includes('{SC:0001}'), svc.editor, { timeout: 20000 });
      await page.waitForTimeout(500);
      assert.match(await page.locator(svc.editor).inputValue(), /^hi, the password: \{SC:0001\}\n/);
      assert.equal(sentSince(before, 'chat.corp.test').length, 0, 'a half-written message was sent');
      assert.match(await hintText(page), /not sent/);
      await page.keyboard.press('Enter');
      const payloads = await waitForSent(before, 'chat.corp.test', 5000);
      assert.match(assertNoRawSecrets('edited', payloads), /hi, the password: \{SC:0001\}/);
    });
  } finally {
    await page.close();
  }
});

for (const [how, keys, changed] of [['changed', ['Backspace', 'X', '9'], `${SECRETS.password.slice(0, -1)}X9`], ['typed on', ['X', '9'], `${SECRETS.password}X9`]])
e2e(`Custom: a secret ${how} while the link is made stops the send`, async () => {
  const svc = service('Custom: Mattermost');
  const { page } = await openService(svc);
  try {
    await withServer({ delay: 500 }, async () => {
      await typeMessage(page, svc, [`password: ${SECRETS.password}`]);
      const before = sent.length;
      await triggerSend(page, svc);
      await page.locator('#secureBtn').click({ timeout: 5000 });
      await page.locator(svc.editor).focus();
      await page.keyboard.press('End');
      for (const key of keys) await page.keyboard.press(key);
      await page.locator('#errorBox.visible').waitFor({ timeout: 20000 });
      assert.match(await page.locator('#errorBox').textContent(), /changed/);
      assert.equal(await page.locator(svc.editor).inputValue(), `password: ${changed}`, 'nothing may be replaced');
      assert.equal(sentSince(before, 'chat.corp.test').length, 0);
      // The dialog now offers what is in the text: secured, or as it is, without a word of "Secured".
      if (how === 'changed') { assert.match(assertNoRawSecrets('changed', await secureAndWait(page, before, 'chat.corp.test')), LINK_RE); return; }
      await page.locator('#sendAsIsBtn').click();
      assert.equal(JSON.parse((await waitForSent(before, 'chat.corp.test', 5000))[0]?.body ?? '{}').message, `password: ${changed}`);
      assert.doesNotMatch(await hintText(page) ?? '', /^Secured/);
    });
  } finally {
    await page.close();
  }
});

e2e('Custom: closing the dialog while the link is made leaves the next message alone', async () => {
  const svc = service('Custom: Mattermost');
  const { page } = await openService(svc);
  try {
    await withServer({ delay: 700 }, async () => {
      await typeMessage(page, svc, [`password: ${SECRETS.password}`]);
      const before = sent.length;
      await triggerSend(page, svc);
      await page.locator('#secureBtn').click({ timeout: 5000 });
      await page.locator('#overlay').click({ position: { x: 5, y: 5 } });
      assert.equal(await guardShadow(page), false);
      await page.keyboard.press('Control+A');
      await page.keyboard.type(`db password: ${SECRETS.dbPassword}`, { delay: 0 });
      await page.keyboard.press('Enter');
      await page.locator('#secureBtn').waitFor({ timeout: 5000 });
      await page.waitForTimeout(6000); // the first link would be ready by now
      assert.ok(await guardShadow(page), 'the dialog of the second message is gone');
      assert.equal(await page.locator(svc.editor).inputValue(), `db password: ${SECRETS.dbPassword}`);
      assert.equal(sentSince(before, 'chat.corp.test').length, 0);
      await page.locator('#cancelBtn').click();
    });
  } finally {
    await page.close();
  }
});

for (const fail of ['/info', '/api/v1/init', '/api/v1/notes']) {
  e2e(`Custom: the connection breaks at ${fail}: nothing is sent, the text stays, a second try works`, async () => {
    const svc = service('Custom: Mattermost');
    const { page } = await openService(svc);
    try {
      await typeMessage(page, svc, LINES);
      const before = sent.length;
      await triggerSend(page, svc);
      await withServer({ fail }, async () => {
        await page.locator('#secureBtn').click({ timeout: 5000 });
        await page.locator('#errorBox.visible').waitFor({ timeout: 20000 });
      });
      assert.match(await page.locator('#errorBox').textContent(), /could not reach the SecNote server/i);
      assert.equal(await page.locator(svc.editor).inputValue(), LINES.join('\n'));
      assert.equal(sentSince(before, 'chat.corp.test').length, 0);
      assert.match(assertNoRawSecrets(fail, await secureAndWait(page, before, 'chat.corp.test')), LINK_RE);
    } finally {
      await page.close();
    }
  });
}

e2e('Custom: a ticket form with a Subject does not switch off the chat next to it', async () => {
  const svc = service('Custom: Mattermost');
  const page = await context.newPage();
  const url = `${new URL(svc.url).origin}/desk`;
  await withSettings({ customRules: [{ id: 'desk', label: 'desk', enabled: true, pattern: '*://chat.corp.test/**', inputType: 'div', inputSelector: '' }] },
    { customRules: CUSTOM_RULES }, async () => {
      try {
        await page.route(url, route => route.fulfill({ contentType: 'text/html', body: `<!doctype html><meta charset="utf-8"><div id="app">
          <input type="hidden" name="subject_id" value="7">
          <form id="ticket"><input name="subject" aria-label="Subject"><textarea name="message"></textarea><button type="submit">Create ticket</button></form>
          <form id="mail"><input name="subject" aria-label="Subject"><textarea name="source" hidden></textarea>
            <iframe id="body" title="Body" srcdoc="<!doctype html><body contenteditable></body>"></iframe></form>
          <div class="chat"><textarea id="chat"></textarea></div></div>
          <script>const post = text => fetch('/api/x', { method: 'POST', body: text });
            ticket.onsubmit = e => { e.preventDefault(); post(ticket.elements.subject.value + '|' + ticket.message.value); };
            chat.onkeydown = e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); post(chat.value); } };</script>` }));
        await page.goto(url);
        await page.waitForTimeout(400);
        let before = sent.length;
        await typeInto(page, '#chat', `password: ${SECRETS.password}`);
        await page.keyboard.press('Enter');
        assertNoRawSecrets('chat', await secureAndWait(page, before, 'chat.corp.test'));

        // The form: both fields in one dialog, from a button no list of labels knows.
        before = sent.length;
        await typeInto(page, '#ticket [name=subject]', `password: ${SECRETS.password}`);
        await typeInto(page, '[name=message]', `db password: ${SECRETS.dbPassword}`);
        await page.click('#ticket button');
        assert.match(assertNoRawSecrets('ticket', await secureAndWait(page, before, 'chat.corp.test')), /^password: \{SC:0001\}\|db password: \{SC:0002\}\nOne-time/);

        // A mail whose body is an iframe of its form, next to the hidden textarea it was made from (TinyMCE).
        await page.frameLocator('#body').locator('body').click();
        await page.keyboard.type(`password: ${SECRETS.password}`, { delay: 0 });
        await page.keyboard.press('Enter');
        await assertNoDialog(page, 'a new line in a mail');
      } finally {
        await page.close();
      }
    });
});

e2e('Google Chat: an Enter that picks an input-method candidate is no send', async () => {
  const svc = service('Google Chat (');
  const { page } = await openService(svc);
  try {
    const text = `password: ${SECRETS.password}`;
    await typeMessage(page, svc, [text]);
    const before = sent.length;
    const cdp = await context.newCDPSession(page);
    await cdp.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 229 });
    await assertNoDialog(page, 'input method');
    assert.equal(sentSince(before, new URL(svc.url).host).length, 0);
    assert.equal((await editorText(page.locator(svc.editor))).trim(), text);
  } finally {
    await page.close();
  }
});

e2e('Discord: the app\'s own drafts are left alone', async () => {
  const svc = service('Discord (');
  const { page } = await openService(svc);
  const drafts = JSON.stringify({ _state: { 7: { 2000: { 0: { draft: 'the next message' } } } } });
  try {
    await page.evaluate(d => localStorage.setItem('DraftStore', d), drafts);
    await typeMessage(page, svc, LINES.slice(0, 2));
    // The model kept the raw text, so the network fallback is what protects this send.
    const before = sent.length;
    await page.evaluate(d => window.dispatchEvent(new CustomEvent('secnote-fallback', { detail: d })),
      JSON.stringify([{ strict: SECRETS.password, placeholder: '{SC:0001}', url: 'https://notes.example/?p=x#y', until: Date.now() + 30_000 }]));
    await page.evaluate(t => fetch('/api/v9/channels/2000/messages', { method: 'POST', body: JSON.stringify({ content: t }) }), LINES[1]);
    assertNoRawSecrets('discord', await waitForSent(before, 'discord.com', 5000));
    await page.waitForTimeout(700);
    assert.equal(await page.evaluate(() => localStorage.getItem('DraftStore')), drafts);
  } finally {
    await page.close();
  }
});

// ── Security: attacks from the page (docs/security-review.md) ────────────────────────────────

(only({ name: 'security' }) ? test : test.skip)('security: CWE-1021 / CAPEC-103 a page script cannot press Secure & Send or Send as-is for the user', async () => {
  const svc = SERVICES.find(s => s.name.startsWith('Custom: Mattermost'));
  const host = new URL(svc.url).host;
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, LINES);
    const before = sent.length;
    await triggerSend(page, svc);
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    // The dialog's shadow root is open; a page script reaches its button and clicks it.
    await page.evaluate(() => {
      const btn = document.querySelector('#secnote-guard-host').shadowRoot.getElementById('secureBtn');
      btn.click();
      btn.dispatchEvent(new MouseEvent('click', { bubbles: true, composed: true }));
      document.querySelector('#secnote-guard-host').shadowRoot.getElementById('sendAsIsBtn').click();
    });
    await page.waitForTimeout(2500);
    assert.ok(await guardShadow(page), 'the dialog closed on a scripted click');
    const text = await page.locator(svc.editor).inputValue();
    assert.ok(text.includes(SECRETS.password) && !text.includes('{SC:'), 'a scripted click secured the text');
    assert.equal(sentSince(before, host).length, 0);
    // The user's own click still works.
    await page.locator('#secureBtn').click();
    const payloads = await waitForSent(before, host);
    assert.match(assertNoRawSecrets('scripted click', payloads), LINK_RE);
  } finally {
    await page.close();
  }
});

(only({ name: 'security' }) ? test : test.skip)('security: CWE-346 a page posting a scan request to its frame gets nothing secured', async () => {
  const svc = SERVICES.find(s => s.name.startsWith('Custom: composer inside a same-origin iframe'));
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, LINES.slice(0, 2));
    // The cross-frame request of earlier versions, with settings chosen by the page.
    await page.evaluate(() => {
      const msg = { __secnote: 'scanEditor', autoReplace: true, ttl: 43200, enabledPatterns: null };
      document.getElementById('editorFrame').contentWindow.postMessage(msg, location.origin);
      window.postMessage(msg, location.origin);
    });
    await page.waitForTimeout(2500);
    const body = await page.frameLocator(svc.editorFrame).locator(svc.editor).innerText();
    assert.ok(body.includes(SECRETS.password) && !body.includes('{SC:'), `the frame secured on a page's request: ${body}`);
    assert.equal(await guardShadow(page), false);
  } finally {
    await page.close();
  }
});

(only({ name: 'security' }) ? test : test.skip)('security: CWE-79 / CAPEC-63 markup in a secret is shown as text in the dialog', async () => {
  const svc = SERVICES.find(s => s.name.startsWith('Custom: Mattermost'));
  const { page } = await openService(svc);
  try {
    await page.locator(svc.editor).click();
    await page.keyboard.type('password: <img/src=x/onerror=window.__xss=1><b>x', { delay: 0 });
    await triggerSend(page, svc);
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    await page.waitForTimeout(300);
    const injected = await page.evaluate(() => {
      const root = document.querySelector('#secnote-guard-host').shadowRoot;
      return { img: root.querySelectorAll('img:not(.app-icon)').length, b: root.querySelectorAll('.secret-value b').length,
        text: root.querySelector('.secret-value').textContent, xss: window.__xss ?? null };
    });
    assert.deepEqual([injected.img, injected.b, injected.xss], [0, 0, null], JSON.stringify(injected));
    assert.match(injected.text, /^<im/, 'the masked value keeps its characters as text');
    await page.locator('#cancelBtn').click();
  } finally {
    await page.close();
  }
});

(only({ name: 'security' }) ? test : test.skip)('security: a secret added after Secure & Send is checked again on the Send button', async () => {
  const svc = SERVICES.find(s => s.name.startsWith('WhatsApp Web'));
  const host = new URL(svc.url).host;
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, LINES.slice(0, 2));
    await triggerSend(page, svc);
    await page.locator('#secureBtn').click({ timeout: 5000 });
    await page.waitForFunction(() => !document.querySelector('#secnote-guard-host'), null, { timeout: 30000 });
    await page.waitForTimeout(300);
    // Within the re-send window the user adds another password and clicks Send.
    await page.locator(svc.editor).click();
    // End would stop where the link wraps, at a "-" in its key: the password would run into the rest of it.
    await page.keyboard.press('Control+End');
    await page.keyboard.type(` db password: ${SECRETS.dbPassword}x`, { delay: 0 });
    const before = sent.length;
    await page.locator('[data-testid=compose-btn-send]').click();
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    await page.waitForTimeout(300);
    assert.ok(!sentSince(before, host).some(p => p.body.includes(SECRETS.dbPassword)), 'the new password left raw');
    await page.locator('#cancelBtn').click();
  } finally {
    await page.close();
  }
});

e2e('security: a different message after Secure & Send is checked like any other', async () => {
  const svc = service('WhatsApp Web');
  const host = new URL(svc.url).host;
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, LINES.slice(0, 2));
    await triggerSend(page, svc);
    await page.locator('#secureBtn').click({ timeout: 5000 });
    await page.waitForFunction(() => !document.querySelector('#secnote-guard-host'), null, { timeout: 30000 });
    await page.waitForTimeout(300);
    const before = sent.length;
    await page.keyboard.press('Control+A');
    await page.keyboard.type(`db password: ${SECRETS.dbPassword}`, { delay: 0 });
    await page.keyboard.press('Enter');
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    assert.equal(sentSince(before, host).length, 0, 'the new password left raw');
  } finally {
    await page.close();
  }
});

e2e('security: a link behind the words "One-time view:" is checked, unless it is a note', async () => {
  const svc = service('Custom: Mattermost');
  const host = new URL(svc.url).host;
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [`One-time view: https://ops:${SECRETS.dbPassword}@files.corp.example/x`]);
    const before = sent.length;
    await triggerSend(page, svc);
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    assert.equal(sentSince(before, host).length, 0);
    assertNoRawSecrets('look-alike line', await secureAndWait(page, before, host));
  } finally {
    await page.close();
  }
});

e2e('security: text that cannot be checked is held, not sent', async () => {
  const svc = service('Custom: Mattermost');
  const host = new URL(svc.url).host;
  const { page } = await openService(svc);
  try {
    // A password the connection-string rule once failed on, together with another secret.
    await typeMessage(page, svc, ['postgres://app:50%off!Pw@db.corp.example/x', LINES[1]]);
    let before = sent.length;
    await triggerSend(page, svc);
    const first = await secureAndWait(page, before, host);
    assert.ok(!assertNoRawSecrets('stray %', first).includes('50%off'));

    // Longer than the detector reads at once: one secret across its limit, one behind it.
    const long = `${'just a log line\n'.repeat(15_624)}password: ${SECRETS.password}\n${'just a log line\n'.repeat(5_000)}${LINES[2]}`;
    await page.locator(svc.editor).evaluate((el, text) => { // fill() takes half a minute for this
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(el, text);
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.focus();
    }, long);
    before = sent.length;
    await triggerSend(page, svc);
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    assert.equal(await dialogItems(page).count(), 2);
    assert.match(assertNoRawSecrets('long text', await secureAndWait(page, before, host)), LINK_RE);

    // The detector itself breaks.
    await sw.evaluate(async url => {
      const [tab] = await chrome.tabs.query({ url: `${url}/*` });
      await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: () => { SecNoteSecretDetector.findSecrets = () => { throw new Error('boom'); }; } });
    }, new URL(svc.url).origin);
    await page.locator(svc.editor).fill(LINES[1]);
    before = sent.length;
    await triggerSend(page, svc);
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    assert.match(await dialogItems(page).textContent(), /could not be checked/);
    assert.equal(sentSince(before, host).length, 0);
    await page.locator('#sendAsIsBtn').click();
    assert.match((await waitForSent(before, host, 5000))[0].body, new RegExp(SECRETS.password), 'the user can still send it');
  } finally {
    await page.close();
  }
});

e2e('security: when the detector fails, every field is asked for, never replaced unasked, and secured once', async () => {
  const svc = service('Custom: webmail compose');
  await withSettings({ autoReplace: true }, { autoReplace: false }, async () => {
    const { page } = await openService(svc);
    try {
      await sw.evaluate(async () => {
        const [tab] = await chrome.tabs.query({ url: 'https://webmail.snappy.test/*' });
        await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: () => { SecNoteSecretDetector.findSecrets = () => { throw new Error('boom'); }; } });
      });
      await typeMessage(page, svc, ['the text of the mail']);
      await typeInto(page, '[name=subject]', 'its subject');
      const before = sent.length;
      await triggerSend(page, svc);
      await page.locator('#secureBtn').waitFor({ timeout: 5000 });
      assert.equal(await dialogItems(page).count(), 2);
      const all = plainBody(await secureAndWait(page, before, 'webmail.snappy.test'));
      assert.ok(!all.includes('the text') && !all.includes('its subject') && LINK_RE.test(all), all);
      assert.equal(await guardShadow(page), false, 'the placeholder was asked for');
    } finally {
      await page.close();
    }
  });
});

e2e('security: CWE-352 "Replace secrets without asking" works for the user\'s own send only', async () => {
  const owa = service('Outlook on the web /owa/');
  const host = new URL(owa.url).host;
  await withSettings({ autoReplace: true }, { autoReplace: false }, async () => {
    const { page } = await openService(owa);
    try {
      await typeMessage(page, owa, LINES.slice(0, 2)); // the page has the user's activation
      await page.evaluate(sel => document.querySelector(sel).dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Enter', ctrlKey: true, bubbles: true, cancelable: true })), owa.editor);
      await page.waitForTimeout(2500);
      assert.ok(await guardShadow(page), 'a made-up key must ask');
      assert.ok((await page.locator(owa.editor).innerText()).includes(SECRETS.password), 'a made-up key made a note');
      await page.locator('#cancelBtn').click();
      // One letter typed into a form is not a press on its Send.
      await page.evaluate(text => {
        const form = document.body.appendChild(document.createElement('form'));
        form.append(Object.assign(document.createElement('textarea'), { id: 'bait', value: text }));
        form.onsubmit = e => e.preventDefault();
        form.onkeyup = () => form.requestSubmit();
      }, LINES[1]);
      await page.locator('#bait').focus();
      await page.keyboard.press('a');
      await page.waitForTimeout(2500);
      assert.ok(await guardShadow(page), 'a submit the user did not ask for must ask');
      assert.ok((await page.locator('#bait').inputValue()).includes(SECRETS.password), 'a page made itself a note');
      await page.locator('#cancelBtn').click();
      await page.evaluate(() => document.querySelector('#bait').form.remove());
      await page.locator(owa.editor).click();

      let before = sent.length;
      await withServer({ fail: '/api/v1/notes' }, async () => {
        await page.keyboard.press('Control+Enter');
        await page.locator('#errorBox.visible').waitFor({ timeout: 20000 });
      });
      assert.equal(sentSince(before, host).length, 0, 'a failure opens the dialog');
      await page.locator('#cancelBtn').click();

      before = sent.length;
      await page.keyboard.press('Control+Enter');
      const payloads = await waitForSent(before, host);
      assert.equal(await guardShadow(page), false);
      assert.match(assertNoRawSecrets('without asking', payloads), LINK_RE);
    } finally {
      await page.close();
    }
    // The re-dispatched keys of a built-in app are the user's.
    const proton = service('Proton Mail: Ctrl+Enter');
    const { page: mail } = await openService(proton);
    try {
      await typeMessage(mail, proton, LINES.slice(0, 2));
      const before = sent.length;
      await mail.keyboard.press('Control+Enter');
      assert.match(assertNoRawSecrets('proton', await waitForSent(before, 'mail.proton.me')), LINK_RE);
    } finally {
      await mail.close();
    }
  });
});

(only({ name: 'security' }) ? test : test.skip)('security: a Send button with no composer behind it works on a page with frames', async () => {
  const svc = SERVICES.find(s => s.name.startsWith('Custom: Mattermost'));
  const origin = new URL(svc.url).origin;
  const page = await context.newPage();
  try {
    await page.route(`${origin}/feedback`, route => route.fulfill({ contentType: 'text/html', body: `<!doctype html><meta charset="utf-8">
      <iframe src="about:blank" title="ad"></iframe><iframe srcdoc="<p>widget</p>" title="widget"></iframe>
      <button aria-label="Send feedback" onclick="window.__clicked = (window.__clicked || 0) + 1">Send feedback</button>` }));
    await page.goto(`${origin}/feedback`);
    await page.waitForTimeout(500);
    await page.click('[aria-label="Send feedback"]');
    await page.waitForTimeout(500);
    assert.equal(await page.evaluate(() => window.__clicked), 1, 'the click was held back');
    assert.equal(await page.locator('#secnote-manual-send-hint-host').count(), 0);
  } finally {
    await page.close();
  }
});

(only({ name: 'options' }) ? test : test.skip)('options page: test connection, trust the key, lifetime and pin, save', async () => {
  await sw.evaluate(() => chrome.storage.sync.set({ trustedApiKeys: {}, apiEndpoint: '' }));
  const page = await context.newPage();
  try {
    await page.goto(new URL('options.html', sw.url()).href);
    assert.equal(await page.getAttribute('#keyBadge', 'data-state'), 'none');
    await page.fill('#apiEndpoint', `${server.endpoint}#${server.pubkey}`);
    await page.click('#testBtn');
    await page.waitForFunction(() => /ok|err/.test(document.getElementById('testResult').className), null, { timeout: 15000 });
    const result = await page.textContent('#testResult');
    assert.match(result, /Reachable — trust pending/, result);
    assert.match(result, /PoW Argon2id \d+ bits × \d+/, result);
    assert.equal(await page.textContent('#tofuFullKey'), server.pubkey);
    assert.equal(await page.isVisible('#tofuMismatch'), false);
    assert.equal(await page.getAttribute('#keyBadge', 'data-state'), 'untrusted');
    await page.click('#tofuTrustBtn');
    await page.waitForFunction(() => document.getElementById('testResult').textContent.includes('Server trusted'));
    // The (!) next to the server shows the trusted key.
    assert.equal(await page.getAttribute('#keyBadge', 'data-state'), 'trusted');
    await page.click('#keyBadge');
    assert.equal(await page.textContent('#keyPopKey'), server.pubkey);
    await page.keyboard.press('Escape');
    // (?) explains the lifetime; the 12h/24h switch sits under the server.
    await page.click('#ttlHelpBtn');
    assert.ok(await page.isVisible('#ttlHelp'));
    await page.keyboard.press('Escape');
    await page.click('label[for=ttl12]');
    await page.click('#pinPubkeyCb');
    await page.click('#saveBtn');
    await page.waitForFunction(() => document.getElementById('saveMsg').classList.contains('visible'));
    assert.equal(await page.textContent('#saveMsg'), '✓ Saved');
    const stored = await sw.evaluate(() => chrome.storage.sync.get(['apiEndpoint', 'trustedApiKeys', 'ttl', 'pinPubkey', 'customRules']));
    assert.equal(stored.apiEndpoint, server.endpoint);
    assert.equal(stored.trustedApiKeys[server.endpoint], server.pubkey);
    assert.equal(stored.ttl, 43200);
    assert.equal(stored.pinPubkey, false);
    assert.equal(stored.customRules.length, PAGES.filter(s => s.custom).length, 'Save must leave the sites alone');
  } finally {
    await sw.evaluate(() => chrome.storage.sync.set({ ttl: 86400, pinPubkey: true }));
    await page.close();
  }
});

(only({ name: 'options' }) ? test : test.skip)('options page: a built-in site switched off is not guarded in an open tab, and on again is', async () => {
  const slack = SERVICES.find(s => s.name.startsWith('Slack'));
  const opt = await context.newPage();
  const { page } = await openService(slack);
  try {
    await opt.goto(new URL('options.html', sw.url()).href);
    const pill = opt.locator('#builtinPills [data-site=slack]');
    await pill.click();
    await opt.waitForFunction(() => document.querySelector('[data-site=slack]').getAttribute('aria-pressed') === 'false');
    assert.deepEqual((await sw.evaluate(() => chrome.storage.sync.get('disabledBuiltins'))).disabledBuiltins, ['slack']);
    await page.waitForTimeout(1000); // the open tab's bridge reloads its settings on storage.onChanged
    let before = sent.length;
    await typeMessage(page, slack, LINES.slice(0, 2));
    await page.keyboard.press('Enter');
    await waitForSent(before, 'app.slack.com', 5000);
    await page.waitForTimeout(500);
    const raw = sentSince(before, 'app.slack.com');
    assert.equal(await page.locator('#secnote-guard-host').count(), 0, 'switched off, yet the dialog opened');
    assert.equal(raw.length, 1, 'switched off: the app sends as it would without SMP');

    await pill.click();
    await opt.waitForFunction(() => document.querySelector('[data-site=slack]').getAttribute('aria-pressed') === 'true');
    assert.deepEqual((await sw.evaluate(() => chrome.storage.sync.get('disabledBuiltins'))).disabledBuiltins, []);
    await page.waitForTimeout(1000);
    before = sent.length;
    await typeMessage(page, slack, LINES.slice(0, 2));
    await page.keyboard.press('Enter');
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    assert.equal(sentSince(before, 'app.slack.com').length, 0);
  } finally {
    await sw.evaluate(() => chrome.storage.sync.set({ disabledBuiltins: [] }));
    await page.close();
    await opt.close();
  }
});

(only({ name: 'options' }) ? test : test.skip)('right-click "Protect messages on this site" guards it at once; Settings switches it off and removes it', async () => {
  const host = ADDED_HOST;
  const posted = [];
  const page = await context.newPage();
  // On a non-default port: the rule names only the host, the scripts run on all its ports.
  await page.route(new RegExp(`^https://${host.replace(/\./g, '\\.')}(:\\d+)?/`), route => {
    if (route.request().method() === 'POST') { posted.push(route.request().postData()); return route.fulfill({ body: '{}' }); }
    return route.fulfill({ contentType: 'text/html', body: `<!doctype html><meta charset="utf-8"><textarea id="msg" aria-label="Message"></textarea>
      <script>msg.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey && !e.defaultPrevented) {
        e.preventDefault(); fetch('/api/send', { method: 'POST', body: msg.value }); msg.value = ''; } });</script>` });
  });
  const opt = await context.newPage();
  try {
    await page.goto(`https://${host}:8443/room/1`);
    await opt.goto(new URL('options.html', sw.url()).href);
    // The pills render once chrome.storage has answered.
    await opt.waitForFunction(n => document.querySelectorAll('#customPills [data-rule]').length === n, PAGES.filter(s => s.custom).length);

    // What the menu click hands the service worker. A worker has no user gesture for
    // chrome.permissions.request here; the host's access is already granted, so it goes on.
    await sw.evaluate(async ({ host, menuId }) => {
      const show = showPageToast; // its shadow root is closed
      globalThis.showPageToast = (tabId, text) => { globalThis.toastText = text; return show(tabId, text); };
      const [tab] = await chrome.tabs.query({ url: `https://${host}/*` });
      await addSiteFromContextMenu({ menuItemId: menuId, frameId: 0, editable: true, pageUrl: `https://${host}:8443/room/1` }, tab);
    }, { host, menuId: 'smp-add-site' });
    const { customRules } = await sw.evaluate(() => chrome.storage.sync.get('customRules'));
    const rule = customRules.find(r => r.pattern === `*://${host}/**`);
    assert.ok(rule && rule.enabled && rule.inputSelector === '', JSON.stringify(customRules));
    assert.deepEqual((await sw.evaluate(() => chrome.scripting.getRegisteredContentScripts())).map(s => s.id).sort(),
      ['secnote-custom-bridge', 'secnote-custom-interceptor']);
    assert.match(await page.evaluate(() => document.getElementById('smp-toast-host') ? 'toast' : ''), /toast/);
    assert.equal(await sw.evaluate(() => globalThis.toastText), `SMP now protects messages on ${host}.`);

    // Guarded without a reload.
    await page.click('#msg');
    await page.keyboard.type(LINES[1], { delay: 0 });
    await page.keyboard.press('Enter');
    await page.locator('#secureBtn').click({ timeout: 5000 });
    for (let i = 0; i < 300 && !posted.length; i++) await page.waitForTimeout(100);
    assert.equal(posted.length, 1);
    assert.ok(!posted[0].includes(SECRETS.password) && LINK_RE.test(posted[0]), posted[0]);

    // The new site shows up in open Settings; a click switches it off, the bin removes it.
    const group = opt.locator(`#customPills [data-rule="${rule.id}"]`);
    await group.waitFor();
    assert.equal(await group.locator('.pill-main').textContent(), host);
    await group.locator('.pill-main').click();
    await opt.waitForFunction(id => document.querySelector(`[data-rule="${id}"] .pill-main`).getAttribute('aria-pressed') === 'false', rule.id);
    // Saving the list refreshes the scripts from storage.onChanged and the page's message at once;
    // that used to fail with "Duplicate script ID".
    assert.doesNotMatch(await opt.textContent('#saveMsg'), /inactive/);
    assert.equal((await sw.evaluate(() => chrome.storage.sync.get('customRules'))).customRules.find(r => r.id === rule.id).enabled, false);
    await group.locator('.pill-del').click();
    assert.ok(await opt.isVisible('#confirmDlg'));
    await opt.click('#confirmOkBtn');
    await opt.waitForFunction(id => !document.querySelector(`[data-rule="${id}"]`), rule.id);
    assert.ok(!(await sw.evaluate(() => chrome.storage.sync.get('customRules'))).customRules.some(r => r.id === rule.id));
    assert.deepEqual((await sw.evaluate(() => chrome.scripting.getRegisteredContentScripts())).map(s => s.id).sort(),
      ['secnote-custom-bridge', 'secnote-custom-interceptor']);
  } finally {
    await page.close();
    await opt.close();
  }
});

e2e('options page: the key to trust is of the server in the field; what is switched off stays off', async () => {
  const other = 'https://localhost:9';
  const { trustedApiKeys } = await sw.evaluate(() => chrome.storage.sync.get('trustedApiKeys'));
  const page = await context.newPage();
  const testDone = () => page.waitForFunction(() => /ok|err/.test(document.getElementById('testResult').className), null, { timeout: 15000 });
  try {
    await sw.evaluate(() => chrome.storage.sync.set({ trustedApiKeys: {} }));
    await page.goto(new URL('options.html', sw.url()).href);
    await page.waitForFunction(url => document.getElementById('apiEndpoint').value === url, server.endpoint);
    await page.click('#testBtn');
    await testDone();
    assert.equal(await page.textContent('#tofuEndpoint'), server.endpoint);
    await page.fill('#apiEndpoint', other);
    assert.equal(await page.isVisible('#tofuPanel'), false, 'the key of the first server is offered for the second');
    assert.equal(await page.textContent('#testResult'), '');

    // Changed while the test runs.
    await page.fill('#apiEndpoint', server.endpoint);
    await withServer({ delay: 700 }, async () => {
      await page.click('#testBtn');
      await page.fill('#apiEndpoint', other);
      await page.waitForFunction(() => !document.getElementById('testBtn').disabled, null, { timeout: 15000 });
    });
    assert.equal(await page.isVisible('#tofuPanel'), false);
    assert.equal(await page.textContent('#testResult'), '');

    await page.fill('#apiEndpoint', server.endpoint);
    await page.locator('[data-id=high_entropy_token]').evaluate(box => box.click());
    await page.click('#saveBtn');
    await page.waitForFunction(() => document.getElementById('saveMsg').classList.contains('visible'));
    await page.reload();
    await page.waitForFunction(url => document.getElementById('apiEndpoint').value === url, server.endpoint);
    assert.equal(await page.isChecked('[data-id=high_entropy_token]'), false, 'the pattern came back');
    assert.equal(await page.isChecked('[data-id=language_agnostic_credential]'), true);
  } finally {
    await sw.evaluate(async keys => {
      await chrome.storage.sync.remove(['enabledPatterns', 'patternsVersion']);
      await chrome.storage.sync.set({ trustedApiKeys: keys });
    }, trustedApiKeys);
    await page.close();
  }
});

// What the popup says about a tab: opened for it, and with `scan` after its Scan button. A test cannot
// open it over the page, where it asks for the active tab, so that answer is given to it.
async function popupStatus(url, scan = false) {
  const popup = await context.newPage();
  const errors = [];
  popup.on('pageerror', e => errors.push(String(e)));
  try {
    const tabId = await sw.evaluate(async url => (await chrome.tabs.query({ url }))[0].id, url);
    await popup.addInitScript(id => {
      chrome.tabs.query = async () => [{ id }];
      window.close = () => { document.getElementById('statusText').textContent = 'closed'; };
    }, tabId);
    await popup.goto(new URL('popup.html', sw.url()).href);
    const status = () => popup.textContent('#statusText');
    const changedFrom = text => popup.waitForFunction(old => document.getElementById('statusText').textContent !== old, text, { timeout: 5000 });
    await changedFrom('Loading…');
    if (scan) { const before = await status(); await popup.click('#scanBtn'); await changedFrom(before); }
    assert.deepEqual(errors, []);
    return await status();
  } finally {
    await popup.close();
  }
}

e2e('options page: a custom site switched on again guards the tab that was open; the popup says what is on', async () => {
  const svc = service('Custom: Mattermost');
  const { id } = CUSTOM_RULES.find(r => r.label === svc.name);
  const pill = `#customPills [data-rule="${id}"] .pill-main`;
  const opt = await context.newPage();
  let page;
  try {
    await opt.goto(new URL('options.html', sw.url()).href);
    await opt.click(pill);
    await opt.waitForFunction(sel => document.querySelector(sel).getAttribute('aria-pressed') === 'false', pill);
    await opt.waitForTimeout(500);
    ({ page } = await openService(svc));
    const url = `${new URL(svc.url).origin}/*`;
    assert.equal(await popupStatus(url), 'This page is not protected');
    assert.equal(await popupStatus(url, true), 'Not scanned: SMP does not run on this page');

    await opt.click(pill);
    await opt.waitForFunction(sel => document.querySelector(sel).getAttribute('aria-pressed') === 'true', pill);
    await page.waitForTimeout(1000);
    assert.equal(await popupStatus(url), 'Protection is on for this page');
    await page.bringToFront();
    await page.locator(svc.editor).focus();
    assert.equal(await popupStatus(url, true), 'No secrets found in the message field');
    await typeMessage(page, svc, LINES.slice(0, 2));
    assert.equal(await popupStatus(url, true), 'closed', 'the dialog is open on the page');
    await page.locator('#cancelBtn').click();
    await triggerSend(page, svc);
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    await page.locator('#cancelBtn').click();
    // Scan sends nothing by itself, and says so.
    const before = sent.length;
    assert.equal(await popupStatus(url, true), 'closed');
    await page.bringToFront();
    await page.locator('#secureBtn').click();
    await page.waitForFunction(() => document.querySelector('#secnote-manual-send-hint-host'), null, { timeout: 20000 });
    assert.equal(await hintText(page), 'Secured. Press Send yourself.');
    assert.equal(sentSince(before, new URL(svc.url).host).length, 0);
    await page.locator(svc.editor).focus();
    await triggerSend(page, svc);
    assert.match(assertNoRawSecrets('scanned', await waitForSent(before, new URL(svc.url).host, 5000)), LINK_RE);
  } finally {
    await sw.evaluate(rules => chrome.storage.sync.set({ customRules: rules }), CUSTOM_RULES);
    await page?.close();
    await opt.close();
  }
});

e2e('Custom: after a scan "Send as-is" is asked for once, also when the app submits a form', async () => {
  // A Send button, Enter, and a button SMP does not know, whose submit event is all there is to see.
  for (const [label, send] of [['Send', page => page.click('button')], ['Send', page => page.locator('[name=message]').press('Enter')], ['Go', page => page.click('button')]]) {
    await customPage('/form', TWO_FIELDS.replace('<button aria-label="Send">Send</button>', `<button>${label}</button>`), async page => {
      const [title, message] = [page.locator('[name=title]'), page.locator('[name=message]')];
      const scanAndDecide = async () => {
        await message.focus();
        assert.equal(await popupStatus('https://chat.corp.test/*', true), 'closed');
        await page.bringToFront();
        await page.locator('#sendAsIsBtn').click();
        assert.equal(await hintText(page), 'Not secured. Press Send yourself.');
      };
      await title.fill('hello');
      await message.fill(LINES[1]);
      await scanAndDecide();
      let before = sent.length;
      await send(page);
      assert.equal((await waitForSent(before, 'chat.corp.test', 3000))[0]?.body, `hello|${LINES[1]}`, label);
      assert.equal(await guardShadow(page), false);
      // Another secret in the form was not decided on.
      await scanAndDecide();
      await title.fill(`db password: ${SECRETS.dbPassword}`);
      before = sent.length;
      await send(page);
      await page.locator('#cancelBtn').click({ timeout: 5000 });
      assert.equal(sentSince(before, 'chat.corp.test').length, 0);
    });
  }
});

e2e('options: the popup on a page of which only frames are guarded, and Scan in the frame used last', async () => {
  const [first, second] = [service('Custom: Mattermost'), service('Custom: chat widget that sends on keypress')];
  const page = await context.newPage();
  try {
    await page.route(`https://${PLAIN_HOST}/**`, route => route.fulfill({ contentType: 'text/html',
      body: `<!doctype html><iframe id="a" src="${first.url}"></iframe><iframe id="b" src="${second.url}"></iframe>` }));
    await page.goto(`https://${PLAIN_HOST}/`);
    for (const frame of page.frames().slice(1)) await frame.waitForFunction(() => window.__ready);
    await page.waitForTimeout(400);
    const url = `https://${PLAIN_HOST}/*`;
    assert.equal(await popupStatus(url), 'Protection is on for a part of this page only');
    for (const [id, svc] of [['#a', first], ['#b', second]]) await typeMessage(page, { ...svc, editorFrame: id }, LINES.slice(0, 2));
    assert.equal(await popupStatus(url, true), 'closed');
    const dialogs = () => Promise.all(['#a', '#b'].map(id => page.frameLocator(id).locator('#secureBtn').count()));
    assert.deepEqual(await dialogs(), [0, 1]);
    await page.frameLocator('#b').locator('#cancelBtn').click();
    await page.frameLocator('#a').locator(first.editor).click();
    assert.equal(await popupStatus(url, true), 'closed');
    assert.deepEqual(await dialogs(), [1, 0]);
  } finally {
    await page.close();
  }
});

e2e('options: the popup makes up no values for settings that were not read', async () => {
  const popup = await context.newPage();
  try {
    await popup.addInitScript(() => {
      const send = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = (msg, done) => (msg.action === 'getSettings' ? done(null) : send(msg, done));
    });
    await popup.goto(new URL('popup.html', sw.url()).href);
    await popup.waitForFunction(() => /not read/.test(document.getElementById('statusText').textContent));
    assert.deepEqual(await popup.locator('.facts dd').allTextContents(), ['—', '—', '—']);
  } finally {
    await popup.close();
  }
});

e2e('options page: settings that were not read are not shown as defaults, nor saved over', async () => {
  const page = await context.newPage();
  const { apiEndpoint, customRules } = await sw.evaluate(() => chrome.storage.sync.get(['apiEndpoint', 'customRules']));
  try {
    await page.addInitScript(() => {
      const get = chrome.storage.sync.get.bind(chrome.storage.sync);
      let failures = 1;
      chrome.storage.sync.get = (keys, done) => {
        if (!failures--) { chrome.storage.sync.get = get; get(keys, done); return; }
        Object.defineProperty(chrome.runtime, 'lastError', { configurable: true, value: { message: 'IO error' } });
        done(undefined);
        delete chrome.runtime.lastError;
      };
    });
    await page.goto(new URL('options.html', sw.url()).href);
    assert.match(await page.textContent('#saveMsg'), /not read: IO error/);
    assert.equal(await page.isDisabled('#saveBtn'), true);
    await page.waitForFunction(url => document.getElementById('apiEndpoint').value === url, apiEndpoint, { timeout: 6000 });
    assert.equal(await page.isDisabled('#saveBtn'), false);
    assert.equal(await page.locator('#customPills [data-rule]').count(), customRules.length);
  } finally {
    await page.close();
  }
});

e2e('options page: what a test or a trust click said about one server is not shown for the next', async () => {
  const { trustedApiKeys } = await sw.evaluate(() => chrome.storage.sync.get('trustedApiKeys'));
  const page = await context.newPage();
  try {
    await sw.evaluate(() => chrome.storage.sync.set({ trustedApiKeys: {} }));
    await page.goto(new URL('options.html', sw.url()).href);
    await page.waitForFunction(url => document.getElementById('apiEndpoint').value === url, server.endpoint);
    await page.click('#testBtn');
    await page.locator('#tofuPanel').waitFor({ timeout: 15000 });
    await page.evaluate(() => {
      const send = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = (msg, done) => send(msg, msg.action === 'trustPubkey' ? r => setTimeout(done, 500, r) : done);
    });
    await page.click('#tofuTrustBtn');
    await page.fill('#apiEndpoint', 'https://localhost:9');
    await page.waitForFunction(() => !document.getElementById('tofuTrustBtn').disabled);
    await page.waitForTimeout(300);
    assert.equal(await page.textContent('#testResult'), '', 'the first server was trusted, not this one');

    await page.fill('#apiEndpoint', server.endpoint);
    await page.click('#testBtn');
    await page.waitForFunction(() => /ok/.test(document.getElementById('testResult').className), null, { timeout: 15000 });
    await page.click('#resetBtn');
    assert.equal(await page.textContent('#testResult'), '', 'the test was of the server before Reset');
  } finally {
    await sw.evaluate(keys => chrome.storage.sync.set({ trustedApiKeys: keys }), trustedApiKeys);
    await page.close();
  }
});

e2e('custom: a server that keeps the link for less than was chosen: the user is told', async () => {
  const svc = service('Custom: Mattermost');
  const { page } = await openService(svc);
  try {
    await sw.evaluate(() => {
      globalThis.realCreate ||= createSecureNote;
      globalThis.createSecureNote = async (...args) => ({ ...await realCreate(...args), ttl: 5400 });
    });
    await typeMessage(page, svc, LINES.slice(0, 2));
    const before = sent.length;
    await triggerSend(page, svc);
    await page.locator('#secureBtn').waitFor({ timeout: 5000 });
    assert.match(await page.textContent('.ttl-row'), /works once, for up to/);
    await page.click('#secureBtn');
    assert.equal((await waitForSent(before, new URL(svc.url).host)).length, 1);
    assert.match(await hintText(page) ?? '', /keeps the link for 1\.5 h only/);
  } finally {
    await sw.evaluate(() => { globalThis.createSecureNote = realCreate; });
    await page.close();
  }
});

e2e('security: CWE-732 a content script cannot reach the settings and the trusted keys', async () => {
  const svc = service('Custom: Mattermost');
  const { page } = await openService(svc);
  try {
    const answer = await sw.evaluate(async url => {
      const [tab] = await chrome.tabs.query({ url: `${url}/*` });
      const [{ result }] = await chrome.scripting.executeScript({ target: { tabId: tab.id },
        func: () => chrome.storage.sync.get('trustedApiKeys').then(v => `read ${JSON.stringify(v)}`, err => `refused: ${err.message}`) });
      return result;
    }, new URL(svc.url).origin);
    assert.match(answer, /^refused: /);
  } finally {
    await page.close();
  }
});


// ── Right-click "Encrypt selected text" ─────────────────────────────────────────────────────
const CHOSEN = 'Pier 39 gate'; // nothing the detector flags: only the user's choice makes it a secret
const CHOSEN_LINE = `meet me by the ${CHOSEN} tonight`;

// Selects CHOSEN with the keyboard, as a user does, in the middle of the line.
async function selectChosen(page) {
  for (let i = 0; i < ' tonight'.length; i++) await page.keyboard.press('ArrowLeft');
  for (let i = 0; i < CHOSEN.length; i++) await page.keyboard.press('Shift+ArrowLeft');
}

// What the menu click hands the service worker: the selected text and the frame Chrome reports,
// the one whose document holds the editor (the page when no script reaches that frame).
async function encryptFromMenu(page, editorSelector) {
  await page.bringToFront();
  return sw.evaluate(async ({ sel, text }) => {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const frames = await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, args: [sel],
      func: s => !!document.querySelector(s) }).catch(() => []);
    const frameId = frames.find(f => f.result)?.frameId ?? 0;
    await encryptSelectionFromContextMenu({ menuItemId: 'smp-encrypt-selection', frameId, editable: true, selectionText: text }, tab);
  }, { sel: editorSelector, text: CHOSEN });
}

const editorText = el => el.evaluate(el => (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT' ? el.value : el.innerText).replace(/\u00a0/g, ' '));

async function waitForSecured(el, name) {
  let text = '';
  for (let i = 0; i < 300; i++) {
    text = await editorText(el);
    if (text.includes('{SC:0001}')) return text;
    await new Promise(r => setTimeout(r, 100));
  }
  assert.fail(`${name}: the selection was not encrypted:\n${text}`);
}

async function assertChosenNote(name, all) {
  assert.ok(!all.includes('Pier'), `${name}: the selected text left the page:\n${all}`);
  const link = all.match(LINK_RE);
  assert.ok(link, `${name}: SecNote link missing:\n${all}`);
  const note = await server.viewNote(link[0].replace('&amp;', '&'));
  assert.match(note.replace(/\u00a0/g, ' '), new RegExp(`^SC:0001 \\[Selected text\\]: ${CHOSEN}$`), `${name}: note`);
}

for (const svc of SERVICES.filter(s => !s.fallbackOnly && only({ name: `encrypt selection: ${s.name}` }))) {
  test(`encrypt selection: ${svc.name}: the selected text becomes a SecNote link in the editor's model`, async () => {
    const host = new URL(svc.url).host;
    const { page, errors } = await openService(svc);
    try {
      // A handle, not the selector: CKEditor re-renders its root on typing and drops the mock's data-tid.
      const editor = await (svc.editorFrame ? page.frameLocator(svc.editorFrame) : page).locator(svc.editor).elementHandle();
      await typeMessage(page, svc, [CHOSEN_LINE]);
      await selectChosen(page);
      await encryptFromMenu(page, svc.editor);
      const text = await waitForSecured(editor, svc.name);
      assert.ok(text.includes('meet me by the {SC:0001} tonight'), `${svc.name}: the text around the selection changed:\n${text}`);
      assert.match(text, LINK_RE, `${svc.name}: link missing in the editor:\n${text}`);
      assert.ok(!text.includes('Pier'), text);

      // Nothing left to secure: the send goes straight through, without the dialog.
      await fillFields(page, svc);
      const before = sent.length;
      await triggerSend(page, svc);
      if (svc.then) await page.locator(svc.then).first().click();
      await waitForSent(before, host);
      await page.waitForTimeout(500); // catch duplicate sends
      const payloads = sentSince(before, host);
      assert.equal(await guardShadow(page), false, `${svc.name}: the dialog opened for secured text`);
      assert.equal(payloads.length, 1, `${svc.name}: expected one send, got ${payloads.length}`);
      const raw = payloads.map(p => p.body).join('\n');
      const all = raw.includes('%3A%2F%2F') ? decodeURIComponent(raw.replace(/\+/g, ' ')) : raw;
      assert.match(all, /\{SC:0001\}/, all);
      await assertChosenNote(svc.name, all);
      const model = await page.evaluate(() => window.__model?.join('\n') ?? null);
      if (model !== null) assert.ok(!model.includes('Pier') && LINK_RE.test(model), `${svc.name}: the editor's model:\n${model}`);
      assert.deepEqual(errors, []);
    } finally {
      await page.close();
    }
  });
}

(only({ name: 'encrypt selection' }) ? test : test.skip)('encrypt selection: on a site SMP does not guard, and nothing selected is refused', async () => {
  const posted = [];
  const page = await context.newPage();
  await page.route(`https://${PLAIN_HOST}/**`, route => {
    if (route.request().method() === 'POST') { posted.push(route.request().postData()); return route.fulfill({ body: '{}' }); }
    return route.fulfill({ contentType: 'text/html', body: `<!doctype html><meta charset="utf-8"><textarea id="msg"></textarea>
      <script>msg.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.defaultPrevented) {
        e.preventDefault(); fetch('/api/send', { method: 'POST', body: msg.value }); msg.value = ''; } });</script>` });
  });
  try {
    await page.goto(`https://${PLAIN_HOST}/`);
    assert.equal(await page.evaluate(() => !!document.querySelector('#secnote-guard-host, [data-secnote-sensitive]')), false);
    await page.click('#msg');
    await page.keyboard.type(CHOSEN_LINE, { delay: 0 });
    await selectChosen(page);
    await withServer({ delay: 700 }, async () => {
      const done = encryptFromMenu(page, '#msg');
      await page.waitForTimeout(300);
      await page.keyboard.press('Enter'); // too early: the link is still being made
      assert.equal(await progressShown(page), true);
      await done;
    });
    assert.deepEqual(posted, []);
    const text = await waitForSecured(page.locator('#msg'), PLAIN_HOST);
    assert.ok(text.startsWith('meet me by the {SC:0001} tonight\nOne-time view of secrets: https://'), text);

    // The caret is collapsed now: the bridge refuses and changes nothing.
    const refused = await sw.evaluate(async () => {
      const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      return chrome.tabs.sendMessage(tab.id, { action: 'encryptSelection' }, { frameId: 0 });
    });
    assert.deepEqual([refused.success, /Select the text/.test(refused.error)], [false, true], JSON.stringify(refused));
    assert.equal(await editorText(page.locator('#msg')), text);

    // The guard stays idle here: the page sends as it would without SMP.
    await page.keyboard.press('Enter');
    for (let i = 0; i < 100 && !posted.length; i++) await page.waitForTimeout(100);
    assert.equal(await guardShadow(page), false);
    assert.equal(posted.length, 1);
    await assertChosenNote(PLAIN_HOST, posted[0]);
  } finally {
    await page.close();
  }
});

e2e('encrypt selection: an editor that keeps its own text: protected however late the send is', async () => {
  const svc = SERVICES.find(s => s.fallbackOnly);
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [CHOSEN_LINE]);
    await selectChosen(page);
    await encryptFromMenu(page, svc.editor);
    await waitForSecured(page.locator(svc.editor), svc.name);
    await page.waitForTimeout(31_000);
    const before = sent.length;
    await triggerSend(page, svc);
    await assertChosenNote(svc.name, plainBody(await waitForSent(before, new URL(svc.url).host, 5000)));
  } finally {
    await page.close();
  }
});

e2e('encrypt selection: while the link is made, a Send that has to wait shows why', async () => {
  const svc = service('Custom: Mattermost');
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [CHOSEN_LINE]);
    await selectChosen(page);
    const before = sent.length;
    await withServer({ delay: 700 }, async () => {
      const done = encryptFromMenu(page, svc.editor);
      await page.waitForTimeout(300);
      await page.locator(svc.editor).press('Control+Enter');
      assert.equal(await progressShown(page), true);
      assert.equal(sentSince(before, 'chat.corp.test').length, 0);
      await done;
    });
    assert.equal(await progressShown(page), false);
    await page.locator(svc.editor).press('Enter');
    await assertChosenNote(svc.name, plainBody(await waitForSent(before, 'chat.corp.test', 5000)));
  } finally {
    await page.close();
  }
});

e2e('encrypt selection: a name from the message is left as it is in the other fields of the mail', async () => {
  const svc = service('Gmail compose, Send');
  const [[to], [subject]] = svc.fields;
  // Whom the mail is for: filled in before, a part of another word, filled in after.
  for (const [recipient, first] of [['Anna Schmidt <anna@corp.example>', true], ['joanna@corp.example', true], ['Anna Schmidt <anna@corp.example>', false]]) {
    const name = recipient.startsWith('jo') ? 'anna' : 'Anna';
    const { page } = await openService(svc);
    const fill = () => fillFields(page, { fields: [[to, recipient], [subject, `${name} asks`]] });
    try {
      if (first) await fill();
      await page.locator(svc.editor).click();
      await page.keyboard.type(`please ask ${name} about it`, { delay: 0 });
      for (let i = 0; i < ' about it'.length; i++) await page.keyboard.press('ArrowLeft');
      for (let i = 0; i < name.length; i++) await page.keyboard.press('Shift+ArrowLeft');
      await encryptFromMenu(page, svc.editor);
      await waitForSecured(page.locator(svc.editor), recipient);
      if (!first) await fill();
      const before = sent.length;
      await triggerSend(page, svc);
      const mail = new URLSearchParams((await waitForSent(before, 'mail.google.com', 5000))[0].body);
      assert.deepEqual([mail.get('to'), mail.get('subject')], [recipient, `${name} asks`]);
      assert.match(mail.get('body'), /please ask \{SC:0001\} about it/);
    } finally {
      await page.close();
    }
  }
});

e2e('encrypt selection: text typed on to the selection meanwhile is left alone', async () => {
  const svc = service('Custom: Mattermost');
  const { page } = await openService(svc);
  try {
    await typeMessage(page, svc, [CHOSEN_LINE]);
    await selectChosen(page);
    await withServer({ delay: 500 }, async () => {
      const done = encryptFromMenu(page, svc.editor);
      await page.waitForTimeout(300);
      await page.keyboard.press('ArrowRight');
      await page.keyboard.type('way', { delay: 0 });
      await done;
    });
    assert.equal(await editorText(page.locator(svc.editor)), CHOSEN_LINE.replace(CHOSEN, `${CHOSEN}way`));
  } finally {
    await page.close();
  }
});
