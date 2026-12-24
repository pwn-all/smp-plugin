'use strict';
// Opt-in live check (needs the network): the extension in Playwright's Chromium on public editor
// demos, live chat apps (logged out), a webmail demo and test forms, each added as a custom site.
// Editor demos get a Send button that reads the editor's own model (ProseMirror view, Lexical,
// CKEditor, Trix, TinyMCE, RoosterJS, Quill, Vue/React props), so a replacement that only changed
// the DOM fails; chat apps are read the moment Enter reaches them, and must not show a raw secret
// afterwards. Requests other than GET, GETs whose address holds the typed text, and WebSocket messages
// are answered locally and recorded (the SnappyMail demo's own sign-in and folder lists pass). A site
// that encodes typed text into the address of a GET could still receive it: type made-up data only.
//
//   npm run test:live            ONLY=<word>[,<word>] to run a subset, VERBOSE=1 for what was sent,
//                                SHOTS=<dir> for a screenshot of each page at the end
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
const TYPED_RE = /staging|\{SC:|%7BSC|Kx9|gh\x70_|S3cr3t/; // a request carrying typed text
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
  value: `el => el.value`,
  quill: `el => el.parentElement.__quill.getText()`,
  // what Outlook on the web sends: RoosterJS 9 exports its cached content model, not the DOM
  rooster: `() => roosterjs.exportContent(window.__ROOSTERJS_DEVTOOLS_EDITORS__[0], 'PlainText')`,
  vue: `el => el.__vueParentComponent.props.modelValue`,
  // the demo prints its Rust model under "Model:"
  matrix: `() => document.body.innerText.split('Model:')[1].split('Test case:')[0]`,
  ckeditor4: `() => Object.values(CKEDITOR.instances)[0].getData()`,
};
// An expression reading the site's editor model: the editor is found also inside open shadow roots
// (Deep Chat) or a same-origin frame. Built here, not eval'd in the page, whose CSP or Trusted
// Types (Gemini, RoosterJS) refuse eval.
const modelExpr = site => `(() => { const all = (root, sel, out = []) => { out.push(...root.querySelectorAll(sel));
    for (const el of root.querySelectorAll('*')) if (el.shadowRoot) all(el.shadowRoot, sel, out); return out; };
  const doc = ${JSON.stringify(site.frame || '')} ? document.querySelector(${JSON.stringify(site.frame || '')}).contentDocument : document;
  const el = all(doc, ${JSON.stringify(site.editor)})[${site.index || 0}];
  try { return String((${MODEL[site.model]})(el)); } catch (e) { return '!' + e; } })()`;
// Everything the page shows, shadow roots included.
const pageText = () => { const text = root => [...root.querySelectorAll('*')].filter(e => e.shadowRoot)
  .map(e => [...e.shadowRoot.children].map(c => c.innerText || '').join('\n') + text(e.shadowRoot)).join('\n');
  return document.body.innerText + text(document); };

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
    frame: 'iframe.tox-edit-area__iframe', model: 'tinymce', ownSend: '#send', newline: 'Enter',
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
    editor: '[contenteditable=true]', model: 'dom', storybook: true },
  // Live chat apps, logged out. Their composer is read when Enter reaches it; the page is checked after.
  { name: 'Gemini (gemini.google.com, Quill composer)', url: 'https://gemini.google.com/app', dismiss: 'Reject all', editor: '.ql-editor', model: 'quill', enter: true, net: true, page: true },
  { name: 'Duck.ai (React textarea in a form)', url: 'https://duck.ai/', editor: 'textarea[name=user-prompt]', model: 'value', enter: true, net: true, page: true },
  { name: 'HuggingChat (Svelte textarea, role=combobox)', url: 'https://huggingface.co/chat/', dismiss: 'Start chatting', editor: 'textarea', model: 'value', enter: true, net: true, page: true },
  { name: 'assistant-ui (AI chat kit, homepage demo)', url: 'https://www.assistant-ui.com/', editor: 'textarea[data-composer-input]', model: 'value', enter: true, net: true, page: true },
  // Chat widgets and messenger composers
  { name: 'Deep Chat web component (input in a shadow root)', url: 'https://deepchat.dev/', editor: '#text-input', model: 'dom', enter: true, page: true }, // Deep Chat sends its input's text
  { name: 'Bot Framework Web Chat 4.18 (bot widget, Enter submits its form)', url: 'https://bot.webchat.test/', editor: '.webchat__send-box-text-box__input',
    model: 'value', enter: true, own: true, oneLine: true, page: true,
    // Web Chat posts through any Direct Line-shaped object; this one records what Web Chat read from its send box.
    html: `<!doctype html><meta charset="utf-8"><title>Support</title><div id="webchat" style="height:480px"></div>
      <script src="https://cdn.jsdelivr.net/npm/botframework-webchat@4.18.0/dist/webchat.js"></script>
      <script>const subs = new Set(); let n = 0;
      const obs = fn => ({ subscribe(o) { o = typeof o === 'function' ? { next: o } : o; const stop = fn(o); return { unsubscribe() { stop && stop(); } }; } });
      const directLine = { activity$: obs(o => { subs.add(o); return () => subs.delete(o); }), connectionStatus$: obs(o => { o.next(0); o.next(1); o.next(2); }),
        postActivity(a) { window.__smpSent = a.text; fetch('/directline/activities', { method: 'POST', body: JSON.stringify(a) });
          const id = 'a' + ++n; setTimeout(() => subs.forEach(o => o.next({ ...a, id, timestamp: new Date().toISOString() })), 50);
          return obs(o => { o.next(id); o.complete && o.complete(); }); }, end() {} };
      WebChat.renderWebChat({ directLine, userID: 'u1' }, document.getElementById('webchat'));</script>` },
  { name: 'Matrix Rich Text Editor (Element Web rich text composer, Rust/WASM model)', url: 'https://element-hq.github.io/matrix-rich-text-editor/',
    editor: '.editor', model: 'matrix' },
  { name: 'Nextcloud Talk composer (NcRichContenteditable, contenteditable=plaintext-only)', url: 'https://nextcloud-vue-components.netlify.app/#/Components/NcRichContenteditable',
    editor: '.rich-contenteditable__input', model: 'vue' },
  // Mail editors
  { name: 'RoosterJS 9 (Outlook on the web; content model)', url: 'https://microsoft.github.io/roosterjs/', editor: '#RoosterJsContentDiv', model: 'rooster' },
  { name: 'CKEditor 4 LTS (iframe editor; Horde, SOGo)', url: 'https://ckeditor.com/ckeditor-4/demo/', editor: 'body', frame: 'iframe.cke_wysiwyg_frame', model: 'ckeditor4' },
  { name: 'Jodit', url: 'https://xdsoft.net/jodit/', editor: '.jodit-wysiwyg', model: 'dom' },
];

let server, context, sent = [];
const host = url => new URL(url).host;

async function openPage(url, selector, frame, dismiss) {
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e).slice(0, 200)));
  if (process.env.DEBUG) page.on('console', m => console.log(`  [console] ${m.text().slice(0, 300)}`));
  if (process.env.DEBUG) page.on('response', r => r.status() >= 400 && console.log(`  [${r.status()}] ${r.request().method()} ${r.url().slice(0, 160)}`));
  await page.goto(url, { waitUntil: 'commit', timeout: 60000 });
  if (dismiss) { // a cookie banner or welcome dialog over the composer; a click before hydration does nothing
    const btn = page.getByRole('button', { name: dismiss, exact: true }).first();
    await btn.waitFor({ timeout: 20000 }).catch(() => {});
    for (let i = 0; i < 10 && await btn.isVisible().catch(() => false); i++) {
      await btn.click({ timeout: 5000 }).catch(() => {});
      await page.waitForTimeout(1000);
    }
  }
  const scope = frame ? page.frameLocator(frame) : page;
  await scope.locator(selector).filter({ visible: true }).first().waitFor({ timeout: 30000 });
  await page.waitForTimeout(1500); // settings load, late scripts
  return { page, scope, errors };
}

async function typeLines(page, lines, oneLine, newline = 'Shift+Enter') {
  if (oneLine) return page.keyboard.type(lines.join(' '), { delay: 5 });
  for (let i = 0; i < lines.length; i++) {
    if (i) await page.keyboard.press(newline);
    await page.keyboard.type(lines[i], { delay: 5 });
  }
}

const dialog = page => page.locator('#secnote-guard-host').count();
// SHOTS=<dir> keeps a screenshot of every page at the end of its check.
const shot = page => process.env.SHOTS && page.screenshot({ path: join(process.env.SHOTS, `${new URL(page.url()).host}-${Date.now()}.png`) }).catch(() => {});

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
  const { page, scope, errors } = await openPage(site.url, site.editor, site.frame, site.dismiss);
  try {
    const sendMode = site.enter ? 'Enter' : site.storybook ? 'Enter' : site.ownSend ? 'page Send button' : 'Send button';
    if (site.storybook) {
      // Storybook's action log receives what the component's onSend got.
      await page.evaluate(() => {
        window.__smpSent = undefined;
        window.__STORYBOOK_ADDONS_CHANNEL__?.on('storybook/actions/action-event', e => {
          window.__smpSent = String(e.data?.args?.[2] ?? JSON.stringify(e)); // onSend(innerHtml, textContent, innerText, nodes)
        });
      });
    } else if (site.enter && !site.own) {
      // Read the composer's model when the send reaches the app (Enter in the editor, or a press on
      // a button when the extension replays the send with the app's Send button): after the
      // extension's window-level handlers, before the app's own.
      await page.evaluate(`(() => {
        const probe = e => {
          const path = e.composedPath();
          if (window.__smpSent !== undefined || path.some(n => n.id === 'secnote-guard-host')) return;
          const isSend = e.type === 'keydown' ? e.key === 'Enter' && !e.shiftKey && path.some(n => n.isContentEditable || /^(TEXTAREA|INPUT)$/.test(n.tagName))
            : !!path[0].closest?.('button,[role=button],[type=submit]');
          if (isSend) window.__smpSent = ${modelExpr(site)};
        };
        for (const type of ['keydown', 'pointerdown', 'mousedown', 'click']) document.addEventListener(type, probe, true);
      })()`);
    } else if (!site.ownSend && !site.own) {
      // A messenger's Send button next to the demo editor; it sends what the editor's model holds.
      await page.evaluate(`(() => { // DOM calls, not HTML strings: Trusted Types again
        const box = document.body.appendChild(document.createElement('div'));
        box.className = 'composer';
        box.style.cssText = 'position:fixed;top:4px;right:4px;z-index:2147483647';
        const btn = box.appendChild(document.createElement('button'));
        btn.id = 'smp-send'; btn.textContent = 'Send'; btn.setAttribute('aria-label', 'Send');
        btn.onclick = () => { window.__smpSent = ${modelExpr(site)}; };
      })()`);
    }
    await scope.locator(site.editor).nth(site.index || 0).click();
    await page.keyboard.press('Control+A');
    await page.keyboard.press('Backspace');
    await typeLines(page, LINES, site.oneLine, site.newline);
    const before = sent.length;
    const typedSent = () => sent.slice(before).filter(s => TYPED_RE.test(s.url + s.body));
    if (site.enter || site.storybook) await page.keyboard.press('Enter'); else await page.click(site.ownSend || '#smp-send');
    try { await page.locator('#secureBtn').waitFor({ timeout: 6000 }); }
    catch { return { name: site.name, sendMode, ok: false, problems: ['no confirmation dialog'], sent: await page.evaluate(() => window.__smpSent) ?? typedSent()[0], errors }; }
    const sentBefore = await page.evaluate(() => window.__smpSent);
    if (sentBefore !== undefined || typedSent().length) return { name: site.name, sendMode, ok: false, problems: ['sent before the decision'], sent: sentBefore ?? typedSent()[0], errors };
    await page.locator('#secureBtn').click();
    const t0 = Date.now();
    await page.waitForFunction(() => window.__smpSent !== undefined || !document.querySelector('#secnote-guard-host'), null, { timeout: 30000 }).catch(() => {});
    await page.waitForFunction(() => window.__smpSent !== undefined, null, { timeout: 5000 }).catch(() => {});
    const ms = Date.now() - t0;
    const out = await page.evaluate(() => window.__smpSent);
    const problems = [], notes = [];
    if (out === undefined) problems.push('nothing sent after Secure & Send');
    const model = site.enter || site.storybook ? undefined : await page.evaluate(modelExpr(site));
    const r = check(out ?? model ?? '');
    problems.push(...r.problems);
    const note = (r.decoded.match(LINK_RE) || [])[0];
    if (note) {
      const text = await server.viewNote(note.replace('&amp;', '&')).catch(e => `!${e}`);
      if (!Object.values(SECRETS).every(s => text.includes(s))) problems.push('note lacks the secrets');
    }
    if (site.net) {
      for (let i = 0; i < 50 && !typedSent().length; i++) await page.waitForTimeout(200);
      if (!typedSent().length) notes.push('the app sent no request (logged out?)');
      for (const req of typedSent()) for (const p of check(req.url + '\n' + req.body, { needLink: false }).problems) if (p !== 'no {SC:0001}') problems.push(`request: ${p}`);
    }
    if (site.page) {
      // An app shows the message from its own state; a raw secret here means its model kept it.
      await page.waitForTimeout(2500);
      const text = await page.evaluate(pageText);
      for (const [k, v] of Object.entries(SECRETS)) if (text.includes(v)) problems.push(`page shows raw ${k} after sending`);
      notes.push(/\{SC:0001\}/.test(text) ? 'page shows the message with {SC:…}' : 'page shows no message');
    }
    return { name: site.name, sendMode, ok: !problems.length, problems: [...new Set(problems)], notes, ms, sent: out, model, errors };
  } finally {
    await shot(page);
    await page.close();
  }
}

// A real webmail client: SnappyMail's public demo (its published account), Squire editor.
async function testSnappyMail() {
  const name = 'SnappyMail webmail demo (Squire editor; Send is an <a> link)';
  const page = await context.newPage();
  try {
    await page.goto('https://snappymail.eu/demo/', { waitUntil: 'domcontentloaded', timeout: 60000 });
    await page.locator('.buttonLogin').click();
    // The first sign-in asks for a display name: close it without saving.
    const close = page.locator('#V-PopupsIdentity .close').first();
    await close.waitFor({ timeout: 20000 }).then(() => close.click()).catch(() => {});
    const yes = page.locator('#V-PopupsAsk .buttonYes');
    await yes.waitFor({ timeout: 3000 }).then(() => yes.click()).catch(() => {});
    await page.getByTitle('New message').filter({ visible: true }).first().click();
    const compose = page.locator('#V-PopupsCompose');
    const body = compose.locator('.squire-wysiwyg');
    await body.waitFor({ timeout: 15000 });
    await page.waitForTimeout(1000);
    await compose.locator('input[list=emailaddresses-datalist]').filter({ visible: true }).first().click();
    await page.keyboard.type(`${CRED.email},`, { delay: 5 });
    await compose.locator('input[name=subject]').fill('staging');
    await body.click();
    await typeLines(page, LINES, false, 'Enter');
    if (await dialog(page)) return { name, ok: false, problems: ['the dialog opened on Enter in the mail body'] };
    const before = sent.length;
    const mails = () => sent.slice(before).filter(s => /SendMessage/.test(s.body));
    await compose.locator('a.btn-success').click();
    try { await page.locator('#secureBtn').waitFor({ timeout: 6000 }); }
    catch { return { name, sendMode: 'Send link', ok: false, problems: ['no confirmation dialog'], sent: mails()[0]?.body }; }
    if (mails().length) return { name, sendMode: 'Send link', ok: false, problems: ['sent before the decision'], sent: mails()[0].body };
    await page.locator('#secureBtn').click();
    for (let i = 0; i < 150 && !mails().length; i++) await page.waitForTimeout(200);
    const problems = [];
    if (!mails().length) problems.push('nothing sent after Secure & Send');
    const mail = (() => { try { return JSON.parse(mails()[0].body); } catch { return {}; } })();
    const r = check(mail.plain ?? '');                                     // the text part …
    problems.push(...r.problems, ...check(mail.html ?? '').problems.map(p => `html: ${p}`)); // … and the HTML part
    if (!String(mail.to).includes(CRED.email)) problems.push('To address missing');
    const drafts = sent.slice(0).filter(s => /SaveMessage/.test(s.body) && Object.values(SECRETS).some(v => s.body.includes(v)));
    return { name, sendMode: 'Send link', ok: !problems.length, problems, notes: drafts.length ? ['a draft autosave carried the raw text'] : [], sent: r.decoded.slice(0, 600) };
  } finally {
    await shot(page);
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
    await shot(page);
    await page.close();
  }
}

// A real webmail sending real mail: Roundcube with GreenMail (tests/live/mail.compose.yml). The
// body is typed with plain Enter between lines, as people write mail; the check reads the mail as
// the recipient's mailbox received it.
const ROUNDCUBE = process.env.ROUNDCUBE_URL?.replace(/\/$/, '');
const GREENMAIL = (process.env.GREENMAIL_API || 'http://127.0.0.1:18080').replace(/\/$/, '');
const qpDecode = t => t.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
// The text parts of a MIME mail, decoded; an HTML mail carries the text twice (plain and HTML part).
const mimeTextParts = mime => mime.split(/\r?\n--[^\r\n]*\r?\n/).filter(p => /^Content-Type: text\//mi.test(p)).map(p => {
  const [head, ...body] = p.split(/\r?\n\r?\n/);
  return /quoted-printable/i.test(head) ? qpDecode(body.join('\n\n')) : body.join('\n\n');
});

async function testRoundcube(html) {
  const name = `Roundcube 1.6 webmail, ${html ? 'HTML body (TinyMCE 5 in an iframe)' : 'plain-text body'}, delivered by SMTP`;
  const page = await context.newPage();
  try {
    await page.goto(`${ROUNDCUBE}/?_task=mail`);
    if (await page.locator('#rcmloginuser').count()) {
      await page.fill('#rcmloginuser', 'dev@corp.test');
      await page.fill('#rcmloginpwd', 'any');
      await page.click('#rcmloginsubmit');
    }
    await page.waitForFunction(() => window.rcmail?.commands?.compose && !rcmail.busy, null, { timeout: 20000 }); // ignores commands while busy
    await page.click('#taskmenu a.compose'); // a second ?_action=compose URL in a session fails
    await page.waitForSelector('#composebody', { state: 'attached', timeout: 20000 });
    await page.waitForTimeout(1500); // settings load
    if (html) {
      await page.evaluate(() => rcmail.command('toggle-editor', { id: 'composebody', html: true }, '', null));
      await page.frameLocator('#composebody_ifr').locator('body').waitFor();
    }
    const subject = `staging ${html ? 'html' : 'plain'} ${Date.now()}`;
    await page.locator('.recipient-input input').first().click();
    await page.keyboard.type('ops@corp.test,', { delay: 5 });
    await page.fill('#compose-subject', subject);
    await (html ? page.frameLocator('#composebody_ifr').locator('body') : page.locator('#composebody')).click();
    await typeLines(page, LINES, false, 'Enter');
    const problems = [];
    if (await dialog(page)) return { name, ok: false, problems: ['the dialog opened on Enter in the mail body'] };
    await page.click('button.btn-primary.send');
    try { await page.locator('#secureBtn').waitFor({ timeout: 6000 }); }
    catch { return { name, sendMode: 'Send button', ok: false, problems: ['no confirmation dialog'] }; }
    await page.locator('#secureBtn').click();
    let mail;
    for (let i = 0; i < 60 && !mail; i++) {
      await page.waitForTimeout(500);
      const box = await fetch(`${GREENMAIL}/api/user/ops@corp.test/messages/INBOX`).then(r => r.json()).catch(() => []);
      mail = box.find(m => m.subject === subject);
    }
    if (!mail) return { name, sendMode: 'Send button', ok: false, problems: ['no mail delivered after Secure & Send'] };
    const parts = mimeTextParts(mail.mimeMessage).map(part => check(part));
    if (!parts.length) problems.push('no text part in the mail');
    for (const part of parts) problems.push(...part.problems);
    const r = { decoded: parts.map(part => part.decoded).join('\n') };
    const note = (r.decoded.match(LINK_RE) || [])[0];
    if (note) {
      const text = await server.viewNote(note.replace('&amp;', '&')).catch(e => `!${e}`);
      if (!Object.values(SECRETS).every(v => text.includes(v))) problems.push('note lacks the secrets');
    }
    return { name, sendMode: 'Send button', ok: !problems.length, problems: [...new Set(problems)], notes: [`${parts.length} text part(s)`], sent: r.decoded.slice(-700) };
  } finally {
    await shot(page);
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
    await shot(page);
    await page.close();
  }
}

(async () => {
  server = await startSecNote();
  const ext = mkdtempSync(join(tmpdir(), 'smp-live-'));
  cpSync(join(ROOT, 'source'), ext, { recursive: true });
  const manifest = JSON.parse(readFileSync(join(ext, 'manifest.json'), 'utf8'));
  manifest.host_permissions = ['https://*/*', 'http://127.0.0.1/*'];
  writeFileSync(join(ext, 'manifest.json'), JSON.stringify(manifest, null, 2));
  context = await chromium.launchPersistentContext('', {
    channel: 'chromium', headless: true,
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--ignore-certificate-errors'],
    serviceWorkers: 'block', // the sites' own; what a worker of theirs sends would not pass the route below
  });
  let [sw] = context.serviceWorkers();
  if (!sw) sw = await context.waitForEvent('serviceworker');
  const all = [...EDITORS, ...FORMS, { url: 'https://the-internet.herokuapp.com/login' }, { url: 'https://snappymail.eu/demo/' },
    ...(ROUNDCUBE ? [{ url: ROUNDCUBE }] : [])];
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
    const body = req.postDataBuffer()?.toString('utf8') ?? '';
    // The local Roundcube under test: its mail goes to the local GreenMail, which the check reads.
    if (ROUNDCUBE && url.startsWith(ROUNDCUBE)) return route.continue();
    // The webmail demo signs in and lists folders with POST; sending and saving drafts stay local.
    if (/^https:\/\/snappymail\.eu\//.test(url) && !TYPED_RE.test(body) && !/SendMessage|SaveMessage/.test(body)) return route.continue();
    const typed = req.method() !== 'GET' || /my-textarea=|comments=|%7BSC|Kx9|gh\x70_|S3cr3t/.test(url);
    if (!typed) return route.continue();
    sent.push({ url, body });
    return route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>ok</title>ok' });
  });
  // No WebSocket leaves the browser either: every socket is answered here and its messages recorded.
  await context.routeWebSocket(/.*/, ws => ws.onMessage(m => sent.push({ url: ws.url(), body: String(m) })));
  await new Promise(r => setTimeout(r, 1500));

  // ONLY=gemini,rooster runs the sites whose name contains any of the words
  const only = process.env.ONLY?.toLowerCase().split(',');
  const want = name => !only || only.some(o => name.toLowerCase().includes(o));
  const harness = name => e => ({ name, ok: false, problems: [`harness: ${String(e.message).split('\n')[0]}`] });
  const results = [];
  for (const site of EDITORS) if (want(site.name)) results.push(await testEditor(site).catch(harness(site.name)));
  for (const site of FORMS) if (want(site.name)) results.push(await testForm(site).catch(harness(site.name)));
  for (const html of [false, true]) if (ROUNDCUBE && want(`Roundcube ${html ? 'html' : 'plain'}`)) results.push(await testRoundcube(html).catch(harness('Roundcube')));
  if (want('SnappyMail webmail demo')) results.push(await testSnappyMail().catch(harness('SnappyMail webmail demo')));
  if (want('the-internet.herokuapp.com login')) results.push(await testLogin().catch(harness('login')));

  let failed = 0;
  for (const r of results) {
    failed += !r.ok;
    console.log(`${r.ok ? 'PASS' : 'FAIL'}  ${r.name}${r.sendMode ? ` [${r.sendMode}]` : ''}${r.ms ? ` ${r.ms} ms` : ''}${r.notes?.length ? ` (${r.notes.join('; ')})` : ''}`);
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
