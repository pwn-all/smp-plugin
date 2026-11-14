'use strict';
// Opt-in live check (needs the network): the extension in Playwright's Chromium on public editor
// demos and test forms, each added as a custom site. Editor demos get a Send button that reads the
// editor's own model (ProseMirror view, Lexical, CKEditor, Trix, TinyMCE, Slate/Draft via React
// props), so a replacement that only changed the DOM fails. Requests that could carry typed text
// are answered locally and recorded; nothing typed here reaches the sites.
//
//   npm run test:live            ONLY=<name> to run a subset, VERBOSE=1 for what was sent
// Public pages change; a FAIL with "harness:" means the page, not the extension, needs a look.
const { mkdtempSync, cpSync, readFileSync, writeFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { chromium } = require('playwright');
const { startSecNote, ROOT } = require('../helpers/secnote.cjs');

const SECRETS = { password: 'Kx9-mQ2vLp7zT', github: 'gh\x70_R7tY2uIo9pAs4dFg6hJk8lZx3cVb5nMq1wEe', dbPassword: 'S3cr3tPa55w0rd' };
const LINES = ['staging access for the release:', `password: ${SECRETS.password}`, `token ${SECRETS.github}`,
  `db postgres://app:${SECRETS.dbPassword}@db.internal:5432/app`];
const CRED = { password: 'Hunter2-Corp!x', email: 'ops@corp.com', phone: '+1 415 555 0100' };
const LINK_RE = /https:\/\/127\.0\.0\.1:\d+\/\?p=[A-Za-z0-9_-]{22}(?:&amp;|&)pin=[A-Za-z0-9_-]{43}#[A-Za-z0-9_-]{43}/;

// In-page readers of what the app would send: the editor's model, not its DOM.
const FIBER_PROP = `(el, key) => { const k = Object.keys(el).find(k => k.startsWith('__reactFiber') || k.startsWith('__reactInternalInstance'));
  for (let f = k && el[k]; f; f = f.return) { const p = f.memoizedProps; if (p && p[key]) return p[key]; } }`;
const MODEL = {
  dom: `el => el.innerText`,
  prosemirror: `() => view.state.doc.textBetween(0, view.state.doc.content.size, '\\n')`,
  slate: `el => (${FIBER_PROP})(el, 'editor').children.map(function s(n) { return n.text ?? n.children.map(s).join(''); }).join('\\n')`,
  draft: `el => (${FIBER_PROP})(el, 'editorState').getCurrentContent().getPlainText()`,
  lexical: `el => { const out = []; const walk = n => { if (typeof n.text === 'string') out.push(n.text); else if (n.type === 'linebreak') out.push('\\n');
    (n.children || []).forEach(walk); if (n.type === 'paragraph') out.push('\\n'); };
    walk(el.__lexicalEditor.getEditorState().toJSON().root); return out.join(''); }`,
  ckeditor: `el => el.ckeditorInstance.getData()`,
  trix: `el => el.editor.getDocument().toString()`,
  tinymce: `() => tinymce.activeEditor.getContent({ format: 'text' })`,
};

const EDITORS = [
  { name: 'ProseMirror (prosemirror.net basic example)', url: 'https://prosemirror.net/examples/basic/', editor: '.ProseMirror', model: 'prosemirror' },
  { name: 'Slate rich text (slatejs.org)', url: 'https://www.slatejs.org/examples/richtext', editor: '[data-slate-editor]', model: 'slate' },
  { name: 'Slate plain text (slatejs.org)', url: 'https://www.slatejs.org/examples/plaintext', editor: '[data-slate-editor]', model: 'slate' },
  { name: 'Lexical playground', url: 'https://playground.lexical.dev/', editor: '[data-lexical-editor]', model: 'lexical' },
  { name: 'Draft.js (draftjs.org)', url: 'https://draftjs.org/', editor: '.public-DraftEditor-content', model: 'draft' },
  { name: 'CKEditor 5 classic', url: 'https://ckeditor.com/docs/ckeditor5/latest/examples/builds/classic-editor.html', editor: '.ck-editor__editable', model: 'ckeditor' },
  { name: 'Quill (quilljs.com, carousel editor)', url: 'https://quilljs.com/', editor: '.ql-editor', index: 1, model: 'dom' },
  { name: 'Trix (trix-editor.org)', url: 'https://trix-editor.org/', editor: 'trix-editor', model: 'trix' },
  { name: 'TinyMCE 7 webmail compose (iframe editor, Send outside it)', url: 'https://webmail.tinymce.test/compose', editor: '#tinymce',
    frame: 'iframe.tox-edit-area__iframe', model: 'tinymce', ownSend: '#send',
    html: `<!doctype html><meta charset="utf-8"><title>Compose</title><form id="compose" onsubmit="return false">
      <input type="email" name="to" aria-label="To" value="ops@corp.com"> <input name="subject" aria-label="Subject" value="staging">
      <textarea id="body"></textarea><button type="button" id="send">Send</button></form>
      <script src="https://cdn.jsdelivr.net/npm/tinymce@7.6.0/tinymce.min.js"></script>
      <script>tinymce.init({ selector: '#body', license_key: 'gpl', menubar: false, height: 300 });
      document.getElementById('send').onclick = () => { window.__smpSent = tinymce.activeEditor.getContent({ format: 'text' });
        fetch('/mail/send', { method: 'POST', body: JSON.stringify({ to: 'ops@corp.com', body: tinymce.activeEditor.getContent() }) }); };</script>` },
  { name: 'Summernote', url: 'https://summernote.org/', editor: '.note-editable', model: 'dom' },
  { name: 'medium-editor', url: 'https://yabwe.github.io/medium-editor/demo.html', editor: '.editable', model: 'dom' },
  { name: 'chatscope MessageInput (chat UI kit)', url: 'https://chatscope.io/storybook/react/iframe.html?id=components-messageinput--default&viewMode=story',
    editor: '[contenteditable=true]', model: 'dom', chat: true },
];

let server, context, sent = [];
const host = url => new URL(url).host;

async function openPage(url, selector, frame) {
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e).slice(0, 200)));
  if (process.env.DEBUG) page.on('console', m => console.log(`  [console] ${m.text().slice(0, 300)}`));
  await page.goto(url, { waitUntil: 'commit', timeout: 60000 });
  const scope = frame ? page.frameLocator(frame) : page;
  await scope.locator(selector).filter({ visible: true }).first().waitFor({ timeout: 30000 });
  await page.waitForTimeout(1500); // settings load, late scripts
  return { page, scope, errors };
}

async function typeLines(page, lines) {
  for (let i = 0; i < lines.length; i++) {
    if (i) await page.keyboard.press('Shift+Enter');
    await page.keyboard.type(lines[i], { delay: 5 });
  }
}

const dialog = page => page.locator('#secnote-guard-host').count();

function check(text, { needLink = true } = {}) {
  const problems = [];
  for (const [k, v] of Object.entries(SECRETS)) if (text.includes(v) || text.includes(encodeURIComponent(v))) problems.push(`raw ${k}`);
  if (!/\{SC:0001\}|%7BSC%3A0001%7D/.test(text)) problems.push('no {SC:0001}');
  const decoded = (() => { try { return decodeURIComponent(text.replace(/\+/g, ' ')); } catch { return text; } })();
  if (decoded.split(LINES[0]).length - 1 > 1) problems.push('text duplicated');
  if (needLink && !LINK_RE.test(decoded)) problems.push('no SecNote link');
  return { problems, decoded };
}

async function testEditor(site) {
  const { page, scope, errors } = await openPage(site.url, site.editor, site.frame);
  try {
    const sendMode = site.chat ? 'Enter' : site.ownSend ? 'page Send button' : 'Send button';
    if (site.ownSend) {
      // the page's own Send button records what it sends
    } else if (!site.chat) {
      // A messenger's Send button next to the demo editor; it sends what the editor's model holds.
      await page.evaluate(([reader, sel, frame, idx]) => {
        const read = eval(`(${reader})`);
        const root = frame ? document.querySelector(frame).contentDocument : document;
        document.body.insertAdjacentHTML('beforeend', '<div class="composer" style="position:fixed;top:4px;right:4px;z-index:2147483647">' +
          '<button id="smp-send" aria-label="Send">Send</button></div>');
        document.getElementById('smp-send').onclick = () => { window.__smpSent = String(read(root.querySelectorAll(sel)[idx])); };
      }, [MODEL[site.model], site.editor, site.frame, site.index || 0]);
    } else {
      // Storybook's action log receives what the component's onSend got.
      await page.evaluate(() => {
        window.__smpSent = undefined;
        window.__STORYBOOK_ADDONS_CHANNEL__?.on('storybook/actions/action-event', e => {
          window.__smpSent = String(e.data?.args?.[2] ?? JSON.stringify(e)); // onSend(innerHtml, textContent, innerText, nodes)
        });
      });
    }
    await scope.locator(site.editor).nth(site.index || 0).click();
    await page.keyboard.press('Control+A');
    await page.keyboard.press('Backspace');
    await typeLines(page, LINES);
    if (site.chat) await page.keyboard.press('Enter'); else await page.click(site.ownSend || '#smp-send');
    try { await page.locator('#secureBtn').waitFor({ timeout: 6000 }); }
    catch { return { name: site.name, sendMode, ok: false, problems: ['no confirmation dialog'], sent: await page.evaluate(() => window.__smpSent), errors }; }
    const sentBefore = await page.evaluate(() => window.__smpSent);
    if (sentBefore !== undefined) return { name: site.name, sendMode, ok: false, problems: ['sent before the decision'], sent: sentBefore, errors };
    await page.locator('#secureBtn').click();
    const t0 = Date.now();
    await page.waitForFunction(() => window.__smpSent !== undefined || !document.querySelector('#secnote-guard-host'), null, { timeout: 30000 }).catch(() => {});
    await page.waitForFunction(() => window.__smpSent !== undefined, null, { timeout: 5000 }).catch(() => {});
    const out = await page.evaluate(() => window.__smpSent);
    const model = await page.evaluate(([reader, sel, frame, idx]) => {
      const root = frame ? document.querySelector(frame).contentDocument : document;
      try { return String(eval(`(${reader})`)(root.querySelectorAll(sel)[idx])); } catch (e) { return `!${e}`; }
    }, [MODEL[site.model], site.editor, site.frame, site.index || 0]);
    const problems = [];
    if (out === undefined) problems.push('nothing sent after Secure & Send');
    const r = check(out ?? model);
    problems.push(...r.problems);
    const note = (r.decoded.match(LINK_RE) || [])[0];
    if (note) {
      const text = await server.viewNote(note.replace('&amp;', '&')).catch(e => `!${e}`);
      if (!Object.values(SECRETS).every(s => text.includes(s))) problems.push('note lacks the secrets');
    }
    return { name: site.name, sendMode, ok: !problems.length, problems, ms: Date.now() - t0, sent: out, model, errors };
  } finally {
    await page.close();
  }
}

const FORMS = [
  {
    name: 'httpbin.org order form (tel, email, textarea; POST)', url: 'https://httpbin.org/forms/post', ready: 'textarea[name=comments]',
    fill: [['input[name=custname]', 'Test Order'], ['input[name=custtel]', CRED.phone], ['input[name=custemail]', CRED.email]],
    textarea: 'textarea[name=comments]', submit: 'button:has-text("Submit order")', keep: [CRED.phone, CRED.email],
  },
  {
    name: 'selenium.dev web form (password field + textarea; GET)', url: 'https://www.selenium.dev/selenium/web/web-form.html', ready: 'textarea[name=my-textarea]',
    fill: [['input[name=my-text]', 'Test'], ['input[name=my-password]', CRED.password]],
    textarea: 'textarea[name=my-textarea]', submit: 'button[type=submit]', keep: [CRED.password],
  },
  {
    name: 'testpages.eviltester.com HTML form (password + textarea)', url: 'https://testpages.eviltester.com/styled/basic-html-form-test.html', ready: 'textarea[name=comments]',
    fill: [['input[name=username]', 'tester'], ['input[name=password]', CRED.password]],
    textarea: 'textarea[name=comments]', clear: true, submit: 'input[type=submit][value=submit]', keep: [CRED.password],
  },
  {
    name: 'demoqa.com text box (React, email + textarea, no network)', url: 'https://demoqa.com/text-box', ready: 'textarea#currentAddress',
    fill: [['#userName', 'Test'], ['#userEmail', CRED.email]], textarea: '#currentAddress', submit: '#submit', output: '#output', keep: [CRED.email],
  },
];

async function testForm(site) {
  const { page, errors } = await openPage(site.url, site.ready);
  try {
    for (const [sel, value] of site.fill) { await page.click(sel); await page.keyboard.press('Control+A'); await page.keyboard.type(value, { delay: 5 }); }
    if (await dialog(page)) return { name: site.name, ok: false, problems: ['dialog opened on a credential field'] };
    await page.click(site.textarea);
    if (site.clear) { await page.keyboard.press('Control+A'); await page.keyboard.press('Backspace'); }
    await typeLines(page, LINES);
    const before = sent.length;
    await page.locator(site.submit).click();
    try { await page.locator('#secureBtn').waitFor({ timeout: 6000 }); }
    catch { return { name: site.name, ok: false, problems: ['no confirmation dialog'], sent: sent.slice(before), errors }; }
    if (sent.length > before) return { name: site.name, ok: false, problems: ['sent before the decision'], sent: sent.slice(before) };
    await page.locator('#secureBtn').click();
    let out;
    if (site.output) {
      await page.waitForFunction(sel => document.querySelector(sel)?.innerText.trim(), site.output, { timeout: 30000 }).catch(() => {});
      out = await page.locator(site.output).innerText().catch(() => undefined);
    } else {
      const deadline = Date.now() + 30000;
      while (sent.length === before && Date.now() < deadline) await new Promise(r => setTimeout(r, 200));
      out = sent.slice(before).map(s => `${s.url}\n${s.body}`).join('\n') || undefined;
    }
    const problems = [];
    if (out === undefined) problems.push('nothing sent after Secure & Send');
    const r = check(out ?? '');
    problems.push(...r.problems);
    for (const v of site.keep) if (!r.decoded.includes(v)) problems.push(`credential field value not sent as typed: ${v}`);
    return { name: site.name, sendMode: 'Submit button', ok: !problems.length, problems, sent: r.decoded.slice(0, 600), errors };
  } finally {
    await page.close();
  }
}

async function testLogin() {
  const name = 'the-internet.herokuapp.com login (password field, Enter)';
  const { page } = await openPage('https://the-internet.herokuapp.com/login', '#password');
  try {
    await page.fill('#username', 'tomsmith');
    await page.click('#password');
    await page.keyboard.type(SECRETS.password, { delay: 5 });
    const before = sent.length;
    await page.keyboard.press('Enter');
    const deadline = Date.now() + 8000;
    while (sent.length === before && Date.now() < deadline) await new Promise(r => setTimeout(r, 200));
    const problems = [];
    if (await dialog(page)) problems.push('dialog opened on the password field');
    const body = sent.slice(before).map(s => s.body).join('\n');
    if (!body.includes(encodeURIComponent(SECRETS.password)) && !body.includes(SECRETS.password)) problems.push('password not sent as typed');
    return { name, sendMode: 'Enter', ok: !problems.length, problems, sent: body };
  } finally {
    await page.close();
  }
}

(async () => {
  server = await startSecNote();
  const ext = mkdtempSync(join(tmpdir(), 'smp-live-'));
  cpSync(join(ROOT, 'source'), ext, { recursive: true });
  const manifest = JSON.parse(readFileSync(join(ext, 'manifest.json'), 'utf8'));
  manifest.host_permissions = ['https://*/*'];
  writeFileSync(join(ext, 'manifest.json'), JSON.stringify(manifest, null, 2));
  context = await chromium.launchPersistentContext('', {
    channel: 'chromium', headless: true,
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--ignore-certificate-errors'],
  });
  let [sw] = context.serviceWorkers();
  if (!sw) sw = await context.waitForEvent('serviceworker');
  const all = [...EDITORS, ...FORMS, { url: 'https://the-internet.herokuapp.com/login' }];
  const hosts = [...new Set(all.map(s => host(s.url)))];
  await sw.evaluate(async s => { await chrome.storage.sync.set(s); }, {
    apiEndpoint: server.endpoint, trustedApiKeys: { [server.endpoint]: server.pubkey },
    customRules: hosts.map((h, i) => ({ id: `live${i}`, label: h, enabled: true, pattern: `*://${h}/**`, inputType: 'div', inputSelector: '' })),
  });
  await context.route('**/*', route => {
    const req = route.request();
    const url = req.url();
    if (url.startsWith(server.endpoint)) return route.continue();
    const page = EDITORS.find(s => s.html && url.startsWith(s.url));
    if (page && req.method() === 'GET') return route.fulfill({ contentType: 'text/html', body: page.html });
    const typed = req.method() !== 'GET' || /my-textarea=|comments=|%7BSC|Kx9|gh\x70_|S3cr3t/.test(url);
    if (!typed) return route.continue();
    sent.push({ url, body: req.postDataBuffer()?.toString('utf8') ?? '' });
    return route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>ok</title>ok' });
  });
  await new Promise(r => setTimeout(r, 1500));

  const only = process.env.ONLY?.toLowerCase();
  const results = [];
  for (const site of EDITORS) if (!only || site.name.toLowerCase().includes(only)) results.push(await testEditor(site).catch(e => ({ name: site.name, ok: false, problems: [`harness: ${String(e.message).split('\n')[0]}`] })));
  for (const site of FORMS) if (!only || site.name.toLowerCase().includes(only)) results.push(await testForm(site).catch(e => ({ name: site.name, ok: false, problems: [`harness: ${String(e.message).split('\n')[0]}`] })));
  if (!only || 'login'.includes(only) || only.includes('login')) results.push(await testLogin().catch(e => ({ name: 'login', ok: false, problems: [`harness: ${e.message}`] })));

  let failed = 0;
  for (const r of results) {
    failed += !r.ok;
    console.log(`${r.ok ? 'PASS' : 'FAIL'}  ${r.name}${r.sendMode ? ` [${r.sendMode}]` : ''}${r.ms ? ` ${r.ms} ms` : ''}`);
    if (!r.ok) {
      console.log(`      ${r.problems.join('; ')}`);
      if (process.env.VERBOSE) console.log(`      sent: ${JSON.stringify(r.sent)?.slice(0, 700)}\n      model: ${JSON.stringify(r.model)?.slice(0, 400)}\n      errors: ${JSON.stringify(r.errors)?.slice(0, 300)}`);
    }
  }
  console.log(`${results.length - failed}/${results.length} passed`);
  await context.close();
  await server.stop();
  rmSync(ext, { recursive: true, force: true });
  process.exitCode = failed ? 1 : 0;
})();
