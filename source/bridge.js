'use strict';

// ─── Secret detection ─────────────────────────────────────────────────────────

// Sensitivity label → Shannon entropy threshold mapping.
const STAT_ENTROPY_MAP = { low: 4.0, medium: 3.5, high: 3.0 };

// A long message is scanned in parts of this size (a bound for hostile input in one pass), each
// starting before the end of the last one, so that a secret cut by one part is whole in the other.
const SCAN_CHARS = 250_000;
const SCAN_OVERLAP = 20_000;
const UNSCANNED = 'unscanned';

function findSecrets(text, enabledPatterns, statSettings) {
  const enabled = Array.isArray(enabledPatterns) ? new Set(enabledPatterns) : null;

  // Build statistical tier options from extension settings.
  const statEnabled = statSettings?.statEnabled !== false;
  const sensitivity = statSettings?.statSensitivity ?? 'medium';
  const minEntropy  = STAT_ENTROPY_MAP[sensitivity] ?? 3.5;
  const statisticalTier = {
    enabled:    statEnabled && (!enabled || enabled.has('high_entropy_token')),
    minEntropy,
    minEntropyWithContext: Math.min(minEntropy, 3.0),
  };

  try {
    const found = [];
    for (let from = 0; ;) {
      const part = text.slice(from, from + SCAN_CHARS);
      const inPart = globalThis.SecNoteSecretDetector.findSecrets(part, { maxInputChars: SCAN_CHARS, statisticalTier, enabledIds: enabled });
      if (from + SCAN_CHARS >= text.length) return found.concat(inPart);
      found.push(...inPart.filter(f => f.end < part.length));
      // What the end of this part cuts off (a word, a key block without its last line) starts the
      // next one, however long it is.
      let word = part.length;
      while (word && !/\s/.test(part[word - 1])) word--;
      const key = part.lastIndexOf('-----BEGIN ');
      const openKey = /^-----BEGIN [A-Z ]{0,20}PRIVATE KEY/.test(part.slice(key, key + 50)) && !part.includes('-----END ', key);
      const step = Math.min(SCAN_CHARS - SCAN_OVERLAP, word, openKey ? key : word);
      if (step === 0) throw new Error('longer than one part');
      from += step;
    }
  } catch {
    // Not checked is not clean: the whole text is a finding, the send is held and the user decides.
    return [{ id: UNSCANNED, type: 'Text that could not be checked', value: text.trim() }];
  }
}

function maskValue(v) {
  if (v.length <= 6) return '••••••';
  const show = Math.min(3, Math.floor(v.length * 0.15));
  return v.slice(0, show) + '••••••' + v.slice(-2);
}

// ─── Platform / send-key detection ───────────────────────────────────────────
// sendMode values:
//   'enter' — Enter sends, or Ctrl/Cmd+Enter where the app is set to that (instant messaging: Slack, Discord, …)
//   'ctrl'  — Ctrl/Cmd+Enter sends (email composers: Gmail, Outlook, …)
//   'auto'  — detect from element type (notes, AI, social, dev tools, …)

// Built-in supported platforms only.
// Custom sites are added via Settings → Custom Sites.
const PLATFORM_RULES = [
  // ── Supported messaging platforms — Enter sends ──────────────────────────
  { id: 'slack', testHost: /^app\.slack\.com$/,              sendMode: 'enter', _builtin: true }, // app.slack.com
  { id: 'discord', testHost: /^discord\.com$/, testPath: /^\/(channels\/|@me)/, sendMode: 'enter', _builtin: true }, // channels + DMs only
  { id: 'teams', testHost: /^teams\.live\.com$/,             sendMode: 'enter', _builtin: true }, // teams.live.com/v2/
  { id: 'telegram', testHost: /^web\.telegram\.org$/,           sendMode: 'enter', _builtin: true }, // web.telegram.org
  { id: 'whatsapp', testHost: /^web\.whatsapp\.com$/,           sendMode: 'enter', _builtin: true }, // web.whatsapp.com
  // Enter sends, Shift+Enter is a newline; 'auto' also counts Ctrl/Cmd+Enter as a send. Also the
  // Chat frames inside Gmail, which load from chat.google.com.
  { id: 'gchat', testHost: /^chat\.google\.com$/,           sendMode: 'auto',  _builtin: true }, // chat.google.com
  // LinkedIn messaging only (thread page and chat bubbles), not posts or comments. Its send mode
  // is an account setting (default: Enter is a newline, Send sends) not reliably in the DOM, so
  // 'auto' treats Enter as a send: a newline after a secret opens the dialog, which secures the
  // text in place and leaves the send to the user. Guessing "newline" would leak.
  { id: 'linkedin', testHost: /^www\.linkedin\.com$/, inputSelector: '.msg-form__contenteditable', sendMode: 'auto', _builtin: true },

  // ── OWA / Exchange — Ctrl/Cmd+Enter sends ────────────────────────────────
  { id: 'owa', testPath: /\/owa\//,                        sendMode: 'ctrl',  _builtin: true }, // */owa/* (Outlook Web App)

  // ── Gmail — 'auto': the compose window has a Subject field, so Ctrl/Cmd+Enter or Send sends
  // the mail; any other editor there (Google Chat) sends on Enter.
  { id: 'gmail', testHost: /^mail\.google\.com$/,           sendMode: 'auto',  _builtin: true }, // mail.google.com
  // Proton Mail: RoosterJS in a sandboxed about:blank iframe next to the Subject field.
  { id: 'proton', testHost: /^mail\.proton\.me$/,            sendMode: 'auto',  _builtin: true }, // mail.proton.me
];

function matchUrlPattern(pattern, url) {
  try {
    let reStr = '';
    for (let i = 0; i < pattern.length; i++) {
      const ch = pattern[i];
      if (ch === '*' && pattern[i + 1] === '*') { reStr += '.*'; i++; }
      else if (ch === '*') { reStr += '[^/]*'; }
      else if (ch === '?') { reStr += '.'; }
      else { reStr += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&'); }
    }
    return new RegExp('^' + reStr + '$', 'i').test(url);
  } catch {
    return url.toLowerCase().includes(pattern.toLowerCase());
  }
}

function isHttpUrl(url) {
  return url.protocol === 'http:' || url.protocol === 'https:';
}

function getContextUrl() {
  const candidates = [];
  try { candidates.push(location.href); } catch {}
  try { if (document.referrer) candidates.push(document.referrer); } catch {}
  try {
    if (window.top !== window && window.top.location?.href) {
      candidates.push(window.top.location.href);
    }
  } catch {}

  for (const candidate of candidates) {
    try {
      const url = new URL(candidate);
      if (isHttpUrl(url)) return url;
    } catch {}
  }
  return null;
}

// The parent's bridge takes messages from its own origin only, so a frame it cannot reach (a
// cross-origin app such as Google Chat inside Gmail) gets null and sends by itself.
function getParentOrigin() {
  try {
    const origin = window.parent?.location?.origin;
    if (origin && origin !== 'null') return origin;
  } catch {}
  return null;
}

function getActivePlatformRule() {
  const contextUrl = getContextUrl();
  const host = contextUrl?.hostname || location.hostname;
  const path = contextUrl?.pathname || location.pathname;

  for (const rule of PLATFORM_RULES) {
    const hostHit = !rule.testHost || rule.testHost.test(host);
    const pathHit = !rule.testPath || rule.testPath.test(path);
    // A built-in site switched off in Settings is not guarded at all (no custom rule either).
    if (hostHit && pathHit) return settings?.disabledBuiltins?.includes(rule.id) ? null : rule;
  }

  const custom = settings?.customRules;
  if (!custom || !custom.length) return null;

  const url = contextUrl?.href || location.href;
  // Rules added by right-click name the host without a port ("*://chat.corp.example/**"), and the
  // registered scripts run on every port of it: match the URL without its port too.
  let urlWithoutPort = url;
  try { const u = new URL(url); if (u.port) { u.port = ''; urlWithoutPort = u.href; } } catch {}
  for (const rule of custom) {
    if (rule.enabled === false) continue;
    if (!rule.pattern || !(matchUrlPattern(rule.pattern, url) || matchUrlPattern(rule.pattern, urlWithoutPort))) continue;
    return {
      sendMode: 'auto',
      inputType:     rule.inputType     || 'div',
      inputSelector: rule.inputSelector || null,
    };
  }
  return null;
}

function isActiveSite() {
  return getActivePlatformRule() !== null;
}

function isDiscordHost() {
  const contextUrl = getContextUrl();
  const host = contextUrl?.hostname || location.hostname;
  return /^discord\.com$/i.test(host);
}

function isSlackHost() {
  const contextUrl = getContextUrl();
  const host = contextUrl?.hostname || location.hostname;
  return /^app\.slack\.com$/i.test(host);
}

function isTelegramHost() {
  const contextUrl = getContextUrl();
  const host = contextUrl?.hostname || location.hostname;
  return /^web\.telegram\.org$/i.test(host);
}

function isTeamsHost() {
  const contextUrl = getContextUrl();
  const host = contextUrl?.hostname || location.hostname;
  return /^teams\.live\.com$/i.test(host);
}

function isWhatsAppHost() {
  const contextUrl = getContextUrl();
  const host = contextUrl?.hostname || location.hostname;
  return /^web\.whatsapp\.com$/i.test(host);
}

function isDiscordEditor(editor) {
  const el = resolveEditorElement(editor);
  if (!el || !isDiscordHost()) return false;
  if (el.tagName === 'TEXTAREA') return true;
  if (!el.isContentEditable) return false;
  if (el.dataset?.slateEditor === 'true') return true;
  const role = (el.getAttribute('role') || '').toLowerCase();
  const cls = (el.className || '').toString().toLowerCase();
  return role === 'textbox' && cls.includes('slatetextarea');
}

function isSlackEditor(editor) {
  const el = resolveEditorElement(editor);
  if (!el || !isSlackHost() || !el.isContentEditable) return false;
  const role = (el.getAttribute('role') || '').toLowerCase();
  const cls = (el.className || '').toString().toLowerCase();
  return role === 'textbox' && (
    cls.includes('ql-editor') ||
    cls.includes('c-texty_input') ||
    cls.includes('texty') ||
    el.getAttribute('data-qa') === 'texty_input' ||
    el.getAttribute('data-feat') === 'composer'
  );
}

function isTelegramEditor(editor) {
  const el = resolveEditorElement(editor);
  if (!el || !isTelegramHost() || !el.isContentEditable) return false;
  const cls = (el.className || '').toString().toLowerCase();
  return cls.includes('input-message-input') || el.hasAttribute('data-peer-id');
}

// CKEditor 5 and Draft.js (X/Twitter, many CMSs) render from their own model and take a paste
// over their selection as one model change; DOM edits never reach the text they send.
function isPasteModelEditor(editor) {
  return isTeamsEditor(editor) || !!editor?.matches?.('.ck-editor__editable, .public-DraftEditor-content');
}

function isTeamsEditor(editor) {
  const el = resolveEditorElement(editor);
  if (!el || !isTeamsHost() || !el.isContentEditable) return false;
  const role = (el.getAttribute('role') || '').toLowerCase();
  const cls = (el.className || '').toString().toLowerCase();
  return role === 'textbox' && (
    el.getAttribute('data-tid') === 'ckeditor' ||
    el.getAttribute('data-shortcut-context') === 'compose-field' ||
    cls.includes('ck-editor__editable') ||
    cls.includes('ck-content')
  );
}

function isWhatsAppEditor(editor) {
  const el = resolveEditorElement(editor);
  if (!el || !isWhatsAppHost() || !el.isContentEditable) return false;
  return el.getAttribute('data-lexical-editor') === 'true' ||
    el.getAttribute('data-testid') === 'conversation-compose-box-input';
}

function isGuardedChatEditor(editor) {
  return isDiscordEditor(editor) ||
    isSlackEditor(editor) ||
    isTelegramEditor(editor) ||
    isTeamsEditor(editor) ||
    isWhatsAppEditor(editor);
}

// Outlook on the web also sends on Alt+S. By the key's place: with Option it types "ß" on a Mac.
function isOutlookAltS(e) {
  if (!e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || !(e.code === 'KeyS' || /^s$/i.test(e.key))) return false;
  return getActivePlatformRule()?.id === 'owa' ||
    /(?:^|\.)outlook\.(?:office\.com|office365\.com|live\.com|cloud\.microsoft)$/.test((getContextUrl() || location).hostname);
}

// Slack can be set to send code with Shift+Enter (Enter starts a new line in it).
function isInSlackCode(e) {
  const editor = isSlackHost() && resolveEventEditor(e);
  return !!editor && (getEditorText(editor).includes('```') || !!editor.querySelector('pre, code, [class*="code-block"]'));
}

function isSendKeyEvent(e) {
  if (e.key !== 'Enter' && !e.altKey) return false;
  if (e.isComposing || e.keyCode === 229) return false; // this Enter picks an input-method candidate
  const rule = getActivePlatformRule();
  if (!rule) return false;
  if (e.key !== 'Enter') return isOutlookAltS(e);

  const mode = rule.sendMode;

  // Slack and Telegram have a setting where Enter starts a line and Ctrl/Cmd+Enter sends; Telegram
  // also sends on Alt+Enter.
  if (mode === 'enter') return !e.shiftKey || isInSlackCode(e);
  if (mode === 'ctrl')  return e.ctrlKey || e.metaKey;

  // 'auto' — infer from element type (a key re-dispatched on an <iframe>: the editor focused in it)
  let el = eventTarget(e);
  if (el?.tagName === 'IFRAME') el = deepActiveElement();
  // On a button or in no field at all: only a mail is sent from there (see mailFieldFor).
  if (el?.tagName !== 'TEXTAREA' && el?.tagName !== 'INPUT' && !el?.isContentEditable) return e.ctrlKey || e.metaKey;
  // A mail: Enter starts a new line or leaves the Subject (a dialog there would end in pressing
  // Send on a half-written mail); Ctrl/Cmd+Enter and the Send button send.
  if (mailComposer(el)) return e.ctrlKey || e.metaKey;
  // Chat composers send on Enter or Ctrl/Cmd+Enter; Shift+Enter is a newline. A <textarea>
  // whose Enter only adds a line still opens the dialog when it holds a secret: a false alarm
  // costs a click, a missed send leaks the secret.
  return !e.shiftKey;
}

// One step up the page, also out of a shadow root and out of a same-origin iframe (TinyMCE,
// Proton's body).
function parentOf(el) {
  if (el.parentElement) return el.parentElement;
  const host = el.getRootNode?.().host;
  if (host) return host;
  try { return el.ownerDocument?.defaultView?.frameElement || null; } catch { return null; }
}

// The top of the page: what is only here together is not one composer.
function isPageBody(el) {
  if (el.tagName !== 'BODY') return false;
  try { return !el.ownerDocument.defaultView?.frameElement; } catch { return true; }
}

// A mail compose window has a Subject field next to the body (Gmail, Outlook, Proton, Roundcube,
// SnappyMail, Yandex); the body may sit in a same-origin iframe of it (TinyMCE, Proton).
const SUBJECT_FIELD = ['name', 'id', 'aria-label', 'placeholder', 'data-testid']
  .flatMap(a => [`input[${a}*="subject" i]`, `input[${a}*="тема" i]`]).join(',');

// The element that holds the whole mail (Subject and body), or null when this is no mail.
function mailComposer(editor) {
  // Gmail's replies have only a hidden Subject; on other sites a hidden subject_id says nothing.
  const hiddenCounts = getActivePlatformRule()?._builtin;
  const around = new Set();
  for (let el = editor; el; el = parentOf(el)) around.add(el);
  const belongs = field => {
    if (field.type === 'hidden' && !hiddenCounts) return false;
    // A compose window over the page: its Subject says nothing about the fields outside it.
    const dialog = field.closest('dialog,[role="dialog"]');
    if (dialog && !around.has(dialog)) return false;
    // A ticket form next to a chat widget: that Subject has a message field of its own.
    const form = field.form;
    return !form || around.has(form) || !form.querySelector(`textarea, ${CONTENTEDITABLE}`);
  };
  for (let el = parentOf(editor), i = 0; el && i < 20 && !isPageBody(el); el = parentOf(el), i++) {
    if ([...el.querySelectorAll(SUBJECT_FIELD)].some(belongs)) return el;
    if (el.matches('form,dialog,[role="dialog"]')) return null;
  }
  return null;
}

// ─── Editor helpers ───────────────────────────────────────────────────────────

// contenteditable="", "plaintext-only" (Nextcloud Talk) and "true" all make an editor.
const CONTENTEDITABLE = '[contenteditable]:not([contenteditable="false"])';
const EDITOR_QUERY =
  `${CONTENTEDITABLE}, textarea, input:not([type]), input[type="text"], input[type="search"], input[type="url"]`;

// Matches attribute values that identify personal-info / account fields.
// These are never message bodies and must never be scanned for secrets.
const PERSONAL_INFO_RE = /\b(?:user[-_]?name|login|e[-_]?mail|phone|mobile|tel(?:ephone)?|f(?:irst)?[-_]?name|l(?:ast)?[-_]?name|full[-_]?name|address|street|city|state|zip|postal|country|birthday|birthdate|dob|surname|nickname|handle|account|auth(?:entication)?|otp|totp|passcode|pin|search)\b/i;

// Single-line fields made to receive a credential: pasting an API key into "API key" is the point.
const CREDENTIAL_FIELD_RE = /\b(?:pass(?:word|wd|phrase)?|secret|token|(?:api|access|private|license)[- ]?key)\b/i;
// Password inputs stay ignored after a "show password" toggle turns them into type=text.
const passwordInputs = new WeakSet();

function isPersonalInfoField(el) {
  if (!el) return false;

  const tag  = el.tagName;
  const role = (el.getAttribute('role') || '').toLowerCase();
  // Phone, e-mail and one-time-code fields, also contenteditable ones (Telegram's phone field).
  if (/^(?:tel|email|numeric|decimal)$/i.test(el.getAttribute('inputmode') || '')) return true;

  // textarea and contenteditable/role=textbox are always text-composition areas.
  // They can carry aria-haspopup="listbox" for emoji/mention autocomplete without
  // being combobox selectors, so skip all ARIA widget checks for them.
  // Their aria-label / placeholder carry channel and contact names ("Message #auth",
  // "Message #login-issues"), so only developer-set attributes are checked.
  if (tag !== 'INPUT' && (tag === 'TEXTAREA' || el.isContentEditable || role === 'textbox')) {
    // Search boxes built on rich editors: Discord's server search is a Slate combobox labelled
    // "Search Server". A composer with autocomplete can be a combobox too (HuggingChat).
    if (role === 'searchbox') return true;
    if (role === 'combobox' && /\bsearch\b|поиск/i.test(`${el.getAttribute('aria-label') || ''} ${el.getAttribute('placeholder') || ''}`)) return true;
    const hay = [el.name, el.id, el.getAttribute('autocomplete'),
                  el.getAttribute('data-testid')].filter(Boolean).join(' ');
    return PERSONAL_INFO_RE.test(hay);
  }

  // From here on we are dealing with <input> or other non-textarea elements.
  const type = (el.type || '').toLowerCase();
  if (type === 'password') passwordInputs.add(el);
  if (passwordInputs.has(el)) return true;
  // Semantic input types that are never message bodies (search: VK's chat search, site search boxes)
  if (/^(email|tel|number|password|date|datetime-local|time|month|week|color|range|file|search)$/.test(type)) return true;
  // ARIA widget roles — UI controls, not text composition areas
  if (/^(combobox|listbox|option|spinbutton|slider|switch|menu|menuitem|tab|treeitem|grid|gridcell|row)$/.test(role)) return true;
  // aria-haspopup on an <input> means it opens a dropdown — not a free-text editor
  const popup = el.getAttribute('aria-haspopup');
  if (popup && popup !== 'false') return true;
  // Explicit autocomplete hints that identify security / personal-info fields
  const ac = (el.getAttribute('autocomplete') || '').toLowerCase().trim();
  if (/^(?:one-time-code|current-password|new-password|cc-number|cc-exp|cc-csc|cc-name|cc-type|cc-exp-month|cc-exp-year|bday|bday-day|bday-month|bday-year|tel|tel-country-code|tel-national|tel-area-code|tel-local)$/.test(ac)) return true;
  // Heuristic: name, id, autocomplete, placeholder, aria-label and the field's <label>
  const hay = [el.name, el.id, el.getAttribute('autocomplete'),
                el.getAttribute('placeholder'), el.getAttribute('aria-label'),
                el.getAttribute('data-testid'), ...[...(el.labels || [])].map(l => l.textContent.trim().slice(0, 80))].filter(Boolean).join(' ');
  // api_key, notsearch_password, webhookSecret → separate words for \b.
  return PERSONAL_INFO_RE.test(hay) ||
    CREDENTIAL_FIELD_RE.test(hay.replace(/([a-z\d])([A-Z])/g, '$1 $2').replace(/_/g, ' '));
}

// Returns the CSS selector the active rule requires editors to match (custom sites, LinkedIn),
// or null when any editor on the site counts.
function getActiveCustomEditorSelector() {
  const rule = getActivePlatformRule();
  if (!rule) return null;
  const sel = (rule.inputSelector || '').trim();
  return sel || null;
}

// Returns an editor-query CSS string appropriate for the active site.
// Built-in platforms use the broad EDITOR_QUERY; custom sites use the user-specified selector.
function getActiveEditorQuery() {
  const customSel = getActiveCustomEditorSelector();
  if (!customSel) return EDITOR_QUERY;
  const rule = getActivePlatformRule();
  // :is() keeps selectors that already name the tag ("textarea[name=message]") or list alternatives valid.
  switch (rule?.inputType) {
    case 'textarea': return `textarea:is(${customSel})`;
    case 'input':    return `input:is(${customSel})`;
    default:         return `${CONTENTEDITABLE}:is(${customSel})`;
  }
}

function resolveEditorElement(el) {
  if (!el || el.nodeType !== Node.ELEMENT_NODE) return null;
  if (isPersonalInfoField(el)) return null;

  // For custom sites: only match elements that satisfy the user-specified selector.
  const customSel = getActiveCustomEditorSelector();
  if (customSel) {
    try { if (!el.matches(customSel)) return null; } catch { return null; }
  }

  const tag = el.tagName;
  if (tag === 'TEXTAREA') return el;
  if (tag === 'INPUT' && /^(text|search|url)$/i.test(el.type || '')) return el;
  if (el.matches?.(CONTENTEDITABLE)) return el;
  if (el.isContentEditable) return el.closest?.(CONTENTEDITABLE) || el;
  return null;
}

// Events from inside an open shadow root (Deep Chat, other web-component widgets) reach the
// document retargeted to the host element; the first entry of the composed path is the real target.
function eventTarget(e) {
  const t = typeof e.composedPath === 'function' ? e.composedPath()[0] : e.target;
  return t?.nodeType === Node.ELEMENT_NODE ? t : t?.parentElement || e.target;
}

// Also inside same-origin iframes: Proton's composer body is RoosterJS in a sandboxed frame no
// content script runs in, and Proton re-dispatches its key events on the <iframe> element.
function deepActiveElement() {
  let el = document.activeElement;
  for (let i = 0; el && i < 10; i++) {
    let next = el.shadowRoot?.activeElement || null;
    if (!next && el.tagName === 'IFRAME') { try { next = el.contentDocument?.activeElement || null; } catch {} }
    if (!next || next === el) break;
    el = next;
  }
  return el;
}

function resolveEventEditor(e) {
  const direct = resolveEditorElement(e.target);
  if (direct) return direct;

  const path = typeof e.composedPath === 'function' ? e.composedPath() : [];
  for (const node of path) {
    const editor = resolveEditorElement(node);
    if (editor) return editor;
  }

  return resolveEditorElement(deepActiveElement());
}

function isInteractiveEditor(el) {
  return !!resolveEditorElement(el);
}

function getEditorText(el) {
  el = resolveEditorElement(el) || el;
  if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') return el.value;
  return el.innerText;
}

function setEditorText(el, text) {
  el = resolveEditorElement(el) || el;
  if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
    const view = el.ownerDocument?.defaultView || window;
    const proto = el.tagName === 'TEXTAREA'
      ? view.HTMLTextAreaElement?.prototype
      : view.HTMLInputElement?.prototype;
    const nativeValueSetter = proto && Object.getOwnPropertyDescriptor(proto, 'value');
    try {
      if (nativeValueSetter?.set) nativeValueSetter.set.call(el, text);
      else el.value = text;
    } catch {
      el.value = text;
    }
    try {
      if (typeof el.setSelectionRange === 'function') {
        el.setSelectionRange(text.length, text.length);
      }
    } catch {}
    let inputEvent;
    try {
      inputEvent = new view.InputEvent('input', {
        bubbles: true,
        composed: true,
        inputType: 'insertReplacementText',
        data: text,
      });
    } catch {
      inputEvent = new view.Event('input', { bubbles: true, composed: true });
    }
    el.dispatchEvent(inputEvent);
    el.dispatchEvent(new view.Event('change', { bubbles: true, composed: true }));
    return;
  }
  // contenteditable — use execCommand so the platform's internal model updates
  const doc = el.ownerDocument || document;
  const win = doc.defaultView || window;
  el.focus();
  const sel   = win.getSelection();
  const range = doc.createRange();
  range.selectNodeContents(el);
  sel.removeAllRanges();
  sel.addRange(range);
  doc.execCommand('insertText', false, text);
}

function editorScore(editor) {
  if (!editor || !isInteractiveEditor(editor)) return -1;
  const tag = editor.tagName;
  const text = (getEditorText(editor) || '').trim();
  const cls = (editor.className || '').toString().toLowerCase();
  const attrs = [
    editor.getAttribute('aria-label'),
    editor.getAttribute('role'),
    editor.getAttribute('data-qa'),
    editor.getAttribute('data-tid'),
    editor.getAttribute('data-testid'),
    editor.getAttribute('data-shortcut-context'),
    editor.getAttribute('name'),
    editor.getAttribute('placeholder'),
  ].filter(Boolean).join(' ').toLowerCase();

  let score = 0;
  if (cls.includes('ql-editor') || attrs.includes('texty_input')) score += 110; // Slack composer.
  if (cls.includes('input-message-input')) score += 110; // Telegram composer.
  if (attrs.includes('ckeditor') || attrs.includes('compose-field') || cls.includes('ck-editor__editable')) score += 110; // Teams composer.
  if (tag === 'TEXTAREA') score += 45;
  if (editor.isContentEditable) score += 40;
  if (tag === 'INPUT') score += 5;
  if (text.length > 0) score += Math.min(25, text.length);
  if (/\b(to|cc|bcc|recipient|address)\b/.test(attrs)) score -= 80;
  if (tag === 'INPUT' && /^(email|search)$/i.test(editor.type || '')) score -= 25;
  return score;
}

function pickBestEditor(editors) {
  const unique = [...new Set(Array.from(editors, resolveEditorElement).filter(Boolean))];
  return unique
    .filter(editor => (editor.ownerDocument || document).contains(editor))
    .sort((a, b) => editorScore(b) - editorScore(a))[0] || null;
}

// ─── Send button detection ────────────────────────────────────────────────────

const SEND_BTN_SELECTORS = [
  '[data-qa="texty_send_button"]',           // Slack
  '.btn-send',                               // Telegram
  'button.btn-send',
  '[class*="btn-send"]',
  '[data-testid*="send"]',                    // generic
  '[aria-label*="Send"][role="button"]',
  '[aria-label*="Send"][type="button"]',
  'button[aria-label*="Send"]',
  '[aria-label*="Отправить"][role="button"]',
  'button[aria-label*="Отправить"]',          // Russian Outlook/Teams
  'button[title*="Отправить"]',
  '[data-tooltip*="Send"]',
  '[data-tid="sendMessageCommands-send"]',    // Teams
  '[data-tid*="send"][role="button"]',
  '[data-testid="compose-btn-send"]',         // WhatsApp
  // OWA (classic Exchange Web App)
  'button[title="Send"]',
  'button[name="_action_Send"]',
  // New OWA / modern Exchange
  '[data-testid="primaryButton"]',
  // ProtonMail
  '[data-testid="composer:send-button"]',
  // VK Messenger
  '[data-testid="vkme_composer_send"]',
  '.composer-send-button',
  '.aoO',                                     // Gmail
  '[jsname="GBTyxb"]',                        // Google Chat
  '.main-button.send',                        // Telegram Web A: a new message, one to schedule, an edited one
  '.main-button.schedule',
  '.main-button.edit',
];

// "Send" at the start or the end of a label in other interface languages, for buttons known only by
// their label (Outlook on the web, custom sites). interceptor.js holds the same line.
// shortcut: a Send button in a language missing here is not recognised on a click, add its word.
const SEND_LABEL = /^[^\p{L}\d]*(?:(?:senden|absenden|versenden|verzenden|verstuur|versturen|envoyer|enviar|envia|invia|trimite|trimiteți|wyślij|odeslat|odoslať|pošalji|pošlji|küldés|lähetä|skicka|saada|sūtīt|nosūtīt|siųsti|gönder|надіслати|відправити|адправіць|изпрати|изпращане|пошаљи|испрати|αποστολή|שליחה|שלח|إرسال|ارسال|gửi|kirim|hantar|भेजें|পাঠান|அனுப்பு|გაგზავნა|ուղարկել)(?!\p{L})|отправить|送信|发送|發送|传送|傳送|보내기|전송|ส่ง)|(?:(?<!\p{L})(?:senden|absenden|versenden|verzenden|verstuur|versturen|envoyer|enviar|envia|invia|trimite|trimiteți|wyślij|odeslat|odoslať|pošalji|pošlji|küldés|lähetä|skicka|saada|sūtīt|nosūtīt|siųsti|gönder|надіслати|відправити|адправіць|изпрати|изпращане|пошаљи|испрати|αποστολή|שליחה|שלח|إرسال|ارسال|gửi|kirim|hantar|भेजें|পাঠান|அனுப்பு|გაგზავნა|ուղարկել)|отправить|送信|发送|發送|传送|傳送|보내기|전송|ส่ง)[^\p{L}]*$/u;

// Webmail toolbars (SnappyMail, Roundcube) make Send an <a class="btn">, not a <button>.
function buttonOf(el) {
  return el?.closest?.('button,[role="button"],[type="button"],[type="submit"],a') || el;
}

// Telegram's media caption dialogs label their Send button only with its text.
function buttonLabel(target) {
  const text = target.matches('button,[role="button"],a') ? (target.textContent || '').trim().slice(0, 40) : '';
  return (target.getAttribute('aria-label') || target.getAttribute('title') || target.getAttribute('data-tooltip') || text).toLowerCase();
}

function isSendButton(el) {
  if (!el) return false;
  const target = buttonOf(el);
  // Buttons that open a dialog or menu are UI controls, not message-send triggers.
  // e.g. Discord's "Send a gift" button has aria-haspopup="dialog".
  const popup = (target.getAttribute('aria-haspopup') || '').toLowerCase();
  if (popup === 'dialog' || popup === 'menu' || popup === 'true' || popup === 'tree' || popup === 'grid') return false;
  if (SEND_BTN_SELECTORS.some(s => { try { return target.matches(s); } catch { return false; } })) return true;
  const label = buttonLabel(target);
  // A link's text can be a whole chat-list entry ("…can you send me…"): its label must start with Send.
  const words = target.matches('a:not([role="button"])') ? label.match(/^[^\p{L}\d]*\p{L}+/u)?.[0] || '' : label;
  // "send" must appear but not as "send a/an <noun>" (e.g. "Send a gift", "Send an image")
  if ((/\bsend\b/.test(words) || SEND_LABEL.test(words)) && !/\bsend\s+an?\s/i.test(label)) return true;
  // Forms and comment boxes on custom sites label it Submit, Post, Reply…, often on a
  // type=button that sends with fetch, so no submit event follows.
  const rule = getActivePlatformRule();
  return !!rule && !rule._builtin && /^(?:submit|post|reply|publish|comment)\b|^(?:опубликовать|ответить)/.test(label);
}

// Buttons that open the other ways to send ("Schedule send", "Send without sound"). What is in such a
// menu is the app's own, in any language, so the question comes before it opens.
const SEND_MENU_SELECTORS = [
  '[data-qa="texty_send_options_button"]',              // Slack
  '[jsname="ssKfee"]',                                  // Google Chat
  '[data-testid="composer:scheduled-send:open-dropdown"]', // Proton Mail
].join(',');
const SEND_MENU_LABEL = /\bschedule (?:send|message|for later)\b|\bsend (?:options|later)\b/;
const BUTTONS = 'button,[role="button"],[type="button"],[type="submit"]';

function isSendMenu(el) {
  const target = buttonOf(el);
  if (!target?.matches?.(BUTTONS)) return false;
  if (target.matches(SEND_MENU_SELECTORS)) return true;
  if (!target.matches('[aria-haspopup]:not([aria-haspopup="false"]),[aria-expanded]')) return false;
  if (SEND_MENU_LABEL.test(buttonLabel(target))) return true;
  // A split button, whatever its label: Send and, right after it, what opens the menu.
  for (let around = target.parentElement, i = 0; around && i < 3; around = around.parentElement, i++) {
    const [first, second, more] = around.querySelectorAll(BUTTONS);
    if (second) return !more && second === target && isSendButton(first);
  }
  return false;
}

// Saving an edited message sends it anew; forwarding one sends the note written to it. Only near the
// field typed in last when that has no Send button, and not in a mail, where Save keeps a draft.
const SAVE_LABEL = /^(?:save(?: changes)?|done|update|forward|share|сохранить|готово|обновить|переслать)(?!\s*\p{L})/u;

function isSaveButton(el) {
  const target = buttonOf(el);
  const field = lastFocusedEditor;
  if (!target?.matches?.(`${BUTTONS},a`) || !SAVE_LABEL.test(buttonLabel(target).trim())) return false;
  if (!field?.isConnected || !isMessageField(field) || mailComposer(field) || findSendButtonNear(field)) return false;
  const around = new Set();
  for (let up = field; up && !isPageBody(up); up = parentOf(up)) around.add(up);
  for (let up = target, i = 0; up && i < 8; up = parentOf(up), i++) {
    if (around.has(up)) return true;
    if (up.matches('dialog,[role="dialog"]')) return false;
  }
  return false;
}

// ─── State ────────────────────────────────────────────────────────────────────

let settings          = null;  // cached settings
let lastFocusedEditor = null;  // last editor that had focus — fallback for button clicks
let lastFocusAt       = 0;
let allowNextUserSend = null;  // { editor, fields, kept, text, expiresAt } — one real send after manual replay fallback
let usedPass          = null;  // { kept, at } of the last one: a form's submit event can follow at once
let replaying         = null;  // the held send being replayed: what was decided on goes through
const pendingLexicalReplacements = new Map();
const checkedSendEvents = new WeakSet();

// The send being held, from the first finding to the replay (or the encryption of a selection):
//   editor, scopes         the field the send started from; the elements that hold all that goes out with it
//   button | keyEvent | form + submitter   how to send again; none of them: with the Send button
//   menu                   the button opens a menu: { at } on a right-click, where it was
//   scan                   "Scan tab": the user sends
//   selection              "Encrypt selected text": only the field it stands in counts
//   byUser                 a user's own press started it (needed to replace without asking)
//   asked                  the user pressed Send in the dialog
//   fields                 the composer's fields when they were last looked at
//   kept                   the values the user chose to send as they are
//   secured, edited        the replacement is done; the text had changed by then
//   shorter                what to tell when the server keeps the note for less than was asked
//   working                a note is being made or put into the text
// While it is set every other send waits. Cancel clears it, and work still running for it stops at
// the next `op !== pendingSend`.
let pendingSend = null;
let lastOpId = 0;

// A frame's send, whose own script has looked at all of its composer.
const CHECKED_IN_FRAME = { kept: null };

function newOperation(parts) {
  return { id: ++lastOpId, button: null, keyEvent: null, form: null, submitter: null, menu: null, scan: false, selection: false, scopes: [], byUser: false, fields: [], kept: new Set(), ...parts };
}

// Our own footer line ("One-time view of secrets: <url>", bold on Discord) is blanked to the same
// length before scanning, so text typed after it is still scanned. Only a real note link counts: any
// other address behind that label is scanned.
const FOOTER_RE = /(?:\*\*)?One-time view(?: of secrets)?:(?:\*\*)?\s+https?:\/\/[^\s\/?#@]+\/\?p=[\w-]{22}(?:&pin=[\w-]{43})?#[\w-]{43}(?![\w-])/g;

function maskSecNoteFooter(text) {
  return text.replace(FOOTER_RE, line => ' '.repeat(line.length));
}

// One press on a button is several events, each of which asks: a text is scanned once.
let scans = new WeakMap(); // editor → { text, found }; new settings start it over

function getEditorSecrets(editor) {
  const text = getEditorText(editor);
  if (!text || !text.trim()) return [];
  if (scans.get(editor)?.text !== text) {
    const own = maskSecNoteFooter(text);
    // Nothing but placeholders and links: secured, also when the detector is what fails.
    const secured = !/[^\s*]/.test(own.replace(/\{SC:\d{4}\}/g, ''));
    scans.set(editor, { text, found: secured ? [] : findSecrets(own, settings?.enabledPatterns, settings) });
  }
  return scans.get(editor).found;
}

// The editors in an element, also in its same-origin iframes (Proton's RoosterJS, TinyMCE).
function editorsIn(root) {
  const query = getActiveEditorQuery();
  const nodes = [...root.querySelectorAll('iframe')].flatMap(f => {
    try { return [...(f.contentDocument?.querySelectorAll(query) || [])]; } catch { return []; }
  });
  return [...root.querySelectorAll(query), ...(root.tagName === 'FORM' ? root.elements : []), ...nodes].map(resolveEditorElement).filter(Boolean);
}

// To, Cc and Bcc: comboboxes and e-mail fields, which are not message fields anywhere else.
function recipientsIn(mail) {
  if (getActiveCustomEditorSelector()) return []; // the user named the field to check
  const root = mail.closest('form,dialog,[role="dialog"]') || mail;
  return [...root.querySelectorAll(`${EDITOR_QUERY}, input[type="email"]`)]
    .filter(el => !passwordInputs.has(el) && !/search/i.test(`${el.type} ${el.getAttribute('role')} ${el.name}`));
}

// Whether a mail's field says whom it is for: what stands before the Subject; in a reply without one,
// each single-line field.
function isRecipient(field) {
  const mail = mailComposer(field);
  if (!mail || field.matches(SUBJECT_FIELD)) return false;
  const subject = [...mail.querySelectorAll(SUBJECT_FIELD)].find(el => el.type !== 'hidden');
  // The bare flag: a body in a frame is in another document, and has more flags than this one.
  return subject ? field.compareDocumentPosition(subject) === Node.DOCUMENT_POSITION_FOLLOWING : !isMessageField(field);
}

// Everything that goes out with a field: what holds both it and the Send button, the message field
// nearest to that button, the forms of both, the whole mail. None: the field is all there is.
function composerScopes(editor, button) {
  const scopes = [mailComposer(editor), button?.form];
  const around = new Set();
  for (let el = editor; el && !isPageBody(el); el = parentOf(el)) {
    around.add(el);
    if (el.tagName === 'FORM') scopes.push(el);
  }
  let nearest = null;
  for (let el = button; el && !isPageBody(el); el = parentOf(el)) {
    if (around.has(el)) { scopes.push(el); break; }
    if (!nearest && editorsIn(el).some(isMessageField)) scopes.push(nearest = el);
  }
  return [...new Set(scopes)].filter(Boolean);
}

const isMessageField = el => el.tagName !== 'INPUT';

// Everything the held send would send. Looked up again each time: apps render their fields anew.
function composerFindings(op) {
  if (op.selection) return getEditorSecrets(op.editor);
  const mail = mailComposer(op.editor);
  const fields = [...new Set([...op.scopes.filter(s => s.isConnected).flatMap(editorsIn), ...(mail ? recipientsIn(mail) : [])])];
  if (!fields.includes(op.editor)) fields.push(op.editor); // in a shadow root
  op.fields = fields.filter(f => !fields.some(other => other !== f && other.contains(f)));
  const seen = new Set();
  return op.fields.flatMap(getEditorSecrets).filter(s => !seen.has(s.value) && seen.add(s.value));
}

const undecided = (op, findings) => findings.some(s => !op.kept.has(s.value));

function updateDiscordEditorSensitivity(editor) {
  const el = resolveEditorElement(editor);
  if (!isGuardedChatEditor(el)) return;
  const sensitive = isActiveSite() && getEditorSecrets(el).length > 0;
  el.dataset.secnoteSensitive = sensitive ? '1' : '0';
}

function focusEditor(editor) {
  if (!editor) return;
  try { editor.focus({ preventScroll: true }); }
  catch { try { editor.focus(); } catch {} }
}

const textOf = fields => fields.map(getEditorText).join('\n');

function markNextUserSend({ editor, fields, kept, menu }) {
  allowNextUserSend = {
    editor,
    fields,
    kept,
    text: textOf(fields),
    // In a menu the send is several presses away: "Schedule send", a day and a time.
    menu,
    expiresAt: Date.now() + (menu ? 300_000 : 15_000),
  };
  if (isGuardedChatEditor(editor)) {
    editor.dataset.secnoteAllowSendOnce = '1';
  }
}

// The user's re-send after the dialog passes only while the composer holds exactly the text decided
// on; anything else, also an editor that took back the original text, is scanned like any message.
// `use`: this event is the send itself (a press on a button has several events before its click).
function isAllowedUserSend(editor, use) {
  const pass = allowNextUserSend;
  if (!pass || pass.editor !== editor) return false;
  const ok = Date.now() < pass.expiresAt && textOf(pass.fields) === pass.text;
  if (ok && use) usedPass = { kept: pass.kept, at: Date.now() };
  if (ok && (!use || pass.menu)) return true;
  // The page-world interceptor holds its own one-time pass; a changed text withdraws it too.
  if (!ok) delete editor.dataset.secnoteAllowSendOnce;
  allowNextUserSend = null;
  if (ok) hideManualSendHint();
  return ok;
}

// Discord (Slate) and WhatsApp (Lexical) can send stale text from their model on a synthetic
// re-send that follows a replacement at once: the text stays in the composer and the user's own
// next Enter or click sends it.
function needsManualSend(editor) {
  return isDiscordEditor(editor) || isWhatsAppEditor(editor);
}

function safeSend(msg) {
  return new Promise((resolve, reject) => {
    try { chrome.runtime.sendMessage(msg, resolve); }
    catch (err) { reject(err); }
  });
}

async function loadSettings(attempt = 0) {
  const stored = await safeSend({ action: 'getSettings' }).catch(() => null);
  // Not read: what was in force stays (at the start every built-in site with all patterns).
  if (!stored && attempt < 5 && chrome.runtime?.id) setTimeout(loadSettings, 1000 * 2 ** attempt, attempt + 1);
  settings = stored || settings;
  scans = new WeakMap();
  // Switched off in Settings: drop the flags that make interceptor.js hold a send back.
  if (!isActiveSite()) {
    document.querySelectorAll('[data-secnote-sensitive="1"]').forEach(el => { el.dataset.secnoteSensitive = '0'; });
  }
  // Track already-focused editor once custom rules are available
  const editor = resolveEditorElement(deepActiveElement()) ||
    pickBestEditor(document.querySelectorAll(getActiveEditorQuery()));
  if (isActiveSite() && editor) {
    lastFocusedEditor = editor;
  }
}
loadSettings();
// ─── Re-trigger send after text replacement ───────────────────────────────────

// Apps act at different points of a press: Gmail's buttons on mouseup after mousedown, Telegram
// Web A's attachment Send on mousedown, most others on click. A replay goes through all of them.
function pressButton(btn, op) {
  const init = { bubbles: true, cancelable: true, composed: true, view: window, button: 0 };
  const pointer = { ...init, pointerType: 'mouse', isPrimary: true };
  replay(op, () => {
    btn.dispatchEvent(new PointerEvent('pointerdown', { ...pointer, buttons: 1 }));
    btn.dispatchEvent(new MouseEvent('mousedown', { ...init, buttons: 1 }));
    btn.dispatchEvent(new PointerEvent('pointerup', pointer));
    btn.dispatchEvent(new MouseEvent('mouseup', init));
    btn.click();
  });
}

// The app acts on these events before the call returns, and a form's submit event comes meanwhile
// too: that one is let through only when all of the form was decided on.
function replay(op, act) {
  replaying = op;
  try { act(); } finally { replaying = null; }
}

// Opens the menu the user wanted, who goes on in it.
function openSendMenu(op) {
  const { button, menu: { at }, kept, secured, editor, shorter } = op;
  let opened = button.isConnected;
  if (opened && !at) pressButton(button, op);
  // Nobody took the event: this Send button has no menu.
  if (opened && at) replay(op, () => { opened = !button.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, composed: true, view: window, button: 2, ...at })); });
  if (kept.size) markNextUserSend(opened ? op : { ...op, menu: null });
  showManualSendHint(editor, `${secured ? 'Secured.' : 'Not secured.'} ${
    !opened ? 'Press Send again.' : 'Go on in the menu. If it did not open, press its button again.'}${shorter ?? ''}`);
}

// The whole keystroke: some composers send on keypress (React onKeyPress, chatscope) or check
// keyCode/which === 13 (jQuery-era apps).
function pressEnter(op) {
  const { editor, keyEvent } = op;
  const init = { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, ...keyEvent,
    bubbles: true, cancelable: true, composed: true }; // composed: out of a shadow root, like a real key
  replay(op, () => {
    if (editor.dispatchEvent(new KeyboardEvent('keydown', init))) {
      editor.dispatchEvent(new KeyboardEvent('keypress', { ...init, charCode: 13 }));
    }
    editor.dispatchEvent(new KeyboardEvent('keyup', init));
  });
}

// Some apps take keys and clicks only from the user, and in some Enter just starts a new line: a
// message that is still there after our press must not look like a sent one.
function watchSent(op, ms) {
  const { editor } = op;
  const text = getEditorText(editor);
  if (text.trim()) setTimeout(() => {
    if (!pendingSend && editor.checkVisibility() && getEditorText(editor) === text) leaveSendToUser(op, 'If it was not sent, press Enter or Send again.');
  }, ms);
}

// The text stays in the composer and the user's own next Enter or click sends it.
function leaveSendToUser(op, message) {
  markNextUserSend(op);
  showManualSendHint(op.editor, `${op.secured ? 'Secured.' : 'Not secured.'} ${message}${op.shorter ?? ''}`);
}

// Presses the Send button of the composer around a field (or around the frame a field is in).
// The button can be in the page around this frame: its own script presses it, whose guard would
// hold a press from here.
function pressSendNear(el, op) {
  const button = findSendButtonNear(el);
  if (!button) return false;
  if (el.ownerDocument === document && button.ownerDocument !== document) window.parent.postMessage({ __secnote: 'retriggerSend' }, getParentOrigin());
  else pressButton(button, op);
  return true;
}

function endOperation() {
  pendingSend = null;
  hideButtonProgress();
}

// Sends what the user decided on. Everything that goes out is looked at once more first: another
// field, or an edit made while the note was created, may hold a secret nobody has decided on.
function finishSend(op) {
  if (op !== pendingSend) return;
  if (!op.editor.isConnected) { endOperation(); showManualSendHint(null, 'The message field was closed. Nothing was sent.'); return; }
  const findings = composerFindings(op);
  if (undecided(op, findings)) { showModal(op, findings); return; }
  endOperation();
  const { editor, keyEvent, form, submitter } = op;
  // Sent as typed: also what a link was made for a moment ago.
  if (op.kept.size) armFallback(buildBundle([], textOf(op.fields), op.kept));
  if (op.scan) { leaveSendToUser(op, 'Press Send yourself.'); return; }
  if (op.menu) { openSendMenu(op); return; }

  if (needsManualSend(editor)) {
    focusEditor(editor);
    leaveSendToUser(op, `Press Enter or Send again${op.secured ? '' : ' to send it as typed'}.`);
    return;
  }
  // The user approved the text as it was; what they typed since is not ready to go.
  if (op.secured && op.edited) {
    focusEditor(editor);
    showManualSendHint(editor, `Secured, not sent: the text changed meanwhile. Send it again.${op.shorter}`);
    return;
  }

  if (op.shorter) showManualSendHint(editor, `Secured.${op.shorter}`);
  watchSent(op, keyEvent ? 1000 : 3000);
  // interceptor.js (page world) holds a send of its own accord while the editor is marked.
  const marked = isGuardedChatEditor(editor);
  if (marked) editor.dataset.secnoteAllowSendOnce = '1';
  try {
    const button = op.button?.isConnected ? op.button : null; // apps render it anew with the text
    if (form) {
      replay(op, () => form.requestSubmit(submitter?.form === form ? submitter : null));
    } else if (button) {
      pressButton(button, op);
    // A synthetic key has isTrusted=false and some frameworks reject it; a button takes a click
    // from a script. But an Enter only starts a new line for some (Slack and Telegram have a
    // setting): without a word from the user in the dialog, only the key itself is pressed again. The
    // same goes for Shift+Enter, which is a new line for most.
    } else if ((op.asked || op.button || mailComposer(editor)) && !keyEvent?.shiftKey && pressSendNear(editor, op)) {
      return;
    } else if (keyEvent) {
      pressEnter(op);
    } else {
      leaveSendToUser(op, 'Press Send again.');
    }
  } finally {
    if (marked) delete editor.dataset.secnoteAllowSendOnce;
  }
}

// ─── Cross-frame message handling ────────────────────────────────────────────

window.addEventListener('message', async e => {
  if (e.origin !== window.origin) return;

  if (e.data?.__secnote === 'whatsappLexicalReplaced') {
    const pending = pendingLexicalReplacements.get(e.data.id);
    if (pending) pending(e.data);
    return;
  }

  if (!e.data?.__secnote) return;

  // ── Iframe → parent: press Send of the composer the frame is in ───
  if (e.data.__secnote === 'retriggerSend') {
    const frame = [...document.querySelectorAll('iframe')].find(f => f.contentWindow === e.source);
    if (frame && isActiveSite() && !pressSendNear(frame, CHECKED_IN_FRAME)) showManualSendHint(frame, 'Not sent. Press Send again.');
  }
});

// ─── Manual scan from popup (in every page this script is in, also a site switched off in Settings) ───

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  // Sites switched on or off in Settings take effect in open tabs without a reload.
  if (msg.action === 'settingsChanged') loadSettings();
  // Only a frame that is guarded answers.
  if (msg.action === 'guardStatus' && settings && isActiveSite()) sendResponse({ active: true });
  if (msg.action === 'encryptSelection') {
    encryptSelection().then(sendResponse, err => sendResponse({ success: false, error: err?.message || 'Unknown error' }));
    return true;
  }
  // The service worker's share of the work for this tab's note (see solvePoW in background.js).
  if (msg.action === 'solvePow') {
    solvePowNonces(Uint8Array.from(msg.salt), msg.init, () => pendingSend?.id !== msg.opId)
      .then(n => sendResponse(Array.from(n)), err => sendResponse({ error: err.message }));
    return true;
  }
  // The popup asks every frame which of them to scan.
  if (msg.action === 'findField' && fieldToScan()) safeSend({ action: 'messageField', at: lastFocusAt }).catch(() => {});
  if (msg.action === 'manualScan') {
    const editor = fieldToScan();
    if (!editor) return;
    const op = newOperation({ editor, scan: true, byUser: true, scopes: composerScopes(editor, findSendButtonNear(editor)) });
    const findings = composerFindings(op);
    if (findings.length && !isBusy()) holdSend(op, findings);
    sendResponse({ found: findings.length });
  }
});

function fieldToScan() {
  return resolveEditorElement(deepActiveElement()) ||
    (lastFocusedEditor?.isConnected ? lastFocusedEditor : null) ||
    pickBestEditor(document.querySelectorAll(getActiveEditorQuery())) ||
    findEditorInSameOriginFrames();
}

// ─── Modal ────────────────────────────────────────────────────────────────────

let modalHost = null;
let modalKeyHandler = null;
let modalKeyDocs = [];

// Design tokens shared with options.html and popup.html. The page's own color scheme does not
// reach these shadow roots (all: initial), so light-dark() follows the system theme.
const UI_TOKENS = `
  :host {
    all: initial;
    color-scheme: light dark;
    --bg:        light-dark(#f5f6fa, #0e1117);
    --surface:   light-dark(#ffffff, #161a22);
    --surface-2: light-dark(#f0f2f7, #1d222c);
    --border:    light-dark(#e1e4ec, #2a303c);
    --border-strong: light-dark(#c9cedb, #3b4352);
    --text:      light-dark(#151a26, #e9ecf3);
    --muted:     light-dark(#566074, #9ba4b6);
    --accent:    light-dark(#2d5bf0, #86a6ff);
    --on-accent: light-dark(#ffffff, #0b1020);
    --accent-soft: color-mix(in oklab, var(--accent) 12%, transparent);
    --danger:    light-dark(#c0262d, #ff8b8b);
    --ring: 0 0 0 3px color-mix(in oklab, var(--accent) 45%, transparent);
    --font: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }
  *, *::before, *::after { box-sizing: border-box; }
  @media (prefers-reduced-motion: reduce) { *, *::before { animation: none !important; transition: none !important; } }
`;

const MODAL_CSS = `${UI_TOKENS}
  .overlay {
    position: fixed; inset: 0; z-index: 2147483647;
    background: rgb(8 10 16 / .5); backdrop-filter: blur(2px);
    display: flex; align-items: center; justify-content: center; padding: 16px;
    font: 400 14px/1.5 var(--font); color: var(--text); -webkit-font-smoothing: antialiased;
  }
  .modal {
    width: min(520px, 100%); max-height: min(80vh, 640px);
    display: flex; flex-direction: column; overflow: hidden;
    background: var(--surface); border: 1px solid var(--border); border-radius: 16px;
    box-shadow: 0 24px 64px rgb(0 0 0 / .3);
    animation: rise .16s ease-out;
  }
  @keyframes rise { from { opacity: 0; transform: translateY(6px) scale(.99); } }
  :focus-visible { outline: none; box-shadow: var(--ring); }

  .modal-header { display: flex; align-items: flex-start; gap: 12px; padding: 18px 20px 12px; }
  .app-icon { width: 36px; height: 36px; border-radius: 9px; flex: none; }
  .app-icon:not([src]) { visibility: hidden; }
  .titles { flex: 1; min-width: 0; }
  .titles h2 { margin: 0; font-size: 17px; font-weight: 650; letter-spacing: -.01em; }
  .subtitle { margin: 2px 0 0; color: var(--muted); font-size: 13px; }
  .close-btn {
    width: 32px; height: 32px; flex: none; display: grid; place-items: center; cursor: pointer;
    border: 0; border-radius: 8px; background: transparent; color: var(--muted);
  }
  .close-btn:hover { background: var(--surface-2); color: var(--text); }
  .close-btn svg { width: 18px; height: 18px; }

  .modal-body { padding: 4px 20px 16px; overflow-y: auto; flex: 1; display: grid; gap: 12px; }

  .secrets-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 8px; }
  .secret-item {
    display: flex; align-items: center; gap: 12px; padding: 10px 12px; cursor: pointer;
    border: 1px solid var(--border); border-radius: 12px; background: var(--surface);
    transition: border-color .15s, background .15s;
  }
  .secret-item:hover { border-color: var(--border-strong); }
  .secret-item:has(input:checked) { border-color: color-mix(in oklab, var(--accent) 55%, var(--border)); background: var(--accent-soft); }
  .secret-item input { width: 18px; height: 18px; margin: 0; flex: none; accent-color: var(--accent); cursor: pointer; }
  .secret-meta { flex: 1; min-width: 0; display: grid; gap: 3px; cursor: pointer; }
  .secret-type { font-size: 12px; font-weight: 650; color: var(--accent); }
  .secret-value {
    font: 12.5px/1.4 ui-monospace, "SF Mono", "Cascadia Code", Menlo, monospace;
    color: var(--muted); word-break: break-all;
  }

  .ttl-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding-top: 4px; }
  .ttl-row > span { color: var(--muted); font-size: 13px; }
  .segmented { display: inline-flex; padding: 3px; gap: 2px; border-radius: 999px; background: var(--surface-2); border: 1px solid var(--border); }
  .segmented input { position: absolute; opacity: 0; width: 1px; height: 1px; }
  .segmented label {
    min-width: 56px; min-height: 30px; padding: 0 12px; border-radius: 999px; cursor: pointer;
    display: grid; place-items: center; font-weight: 550; font-size: 13px; color: var(--muted);
  }
  .segmented input:checked + label { background: var(--surface); color: var(--text); box-shadow: 0 1px 3px rgb(0 0 0 / .12); }
  .segmented input:focus-visible + label { box-shadow: var(--ring); }

  .progress {
    display: none; align-items: center; gap: 10px; padding: 10px 12px; border-radius: 10px;
    background: var(--accent-soft); color: var(--text); font-size: 13px;
  }
  .progress.visible { display: flex; }
  .spinner {
    width: 16px; height: 16px; flex: none; border-radius: 50%;
    border: 2px solid color-mix(in oklab, var(--accent) 25%, transparent); border-top-color: var(--accent);
    animation: spin .7s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
  .error-box {
    display: none; padding: 10px 12px; border-radius: 10px; font-size: 13px;
    background: color-mix(in oklab, var(--danger) 10%, var(--surface)); color: var(--danger);
  }
  .error-box.visible { display: block; }

  .modal-footer {
    display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 14px 20px;
    border-top: 1px solid var(--border); background: var(--surface);
  }
  .spacer { flex: 1; }
  button.btn {
    min-height: 38px; padding: 0 16px; border-radius: 10px; border: 1px solid transparent; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center; gap: 7px;
    font: 550 14px/1 var(--font); transition: background .15s, border-color .15s; white-space: nowrap;
  }
  button.btn:disabled { opacity: .5; cursor: not-allowed; }
  button.btn svg { width: 16px; height: 16px; flex: none; }
  .btn-ghost { background: transparent; color: var(--muted); }
  .btn-ghost:hover:not(:disabled) { background: var(--surface-2); color: var(--text); }
  .btn-warning { background: transparent; color: var(--danger); border-color: color-mix(in oklab, var(--danger) 45%, var(--border)); }
  .btn-warning:hover:not(:disabled) { background: color-mix(in oklab, var(--danger) 8%, transparent); }
  .btn-primary { background: var(--accent); color: var(--on-accent); }
  .btn-primary:hover:not(:disabled) { background: color-mix(in oklab, var(--accent) 88%, black); }
  @media (max-width: 460px) {
    .modal-footer { display: grid; grid-template-columns: 1fr 1fr; }
    .spacer { display: none; }
    #secureBtn { grid-column: 1 / -1; order: -1; }
  }
`;

const LOCK_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="3"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>';
const CLOSE_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>';

// The extension icon as a data URL from the service worker, fetched once per page.
let appIconUrl = null;
function loadAppIcon(img) {
  if (appIconUrl) { img.src = appIconUrl; return; }
  safeSend({ action: 'getIcon' }).then(resp => {
    if (!resp?.url) return;
    appIconUrl = resp.url;
    img.src = appIconUrl;
  }).catch(() => {});
}

function buildModalHTML(secrets, defaultTtl, kept) {
  const items = secrets.map((s, i) => `
    <li class="secret-item" data-idx="${i}">
      <input type="checkbox" id="s${i}"${kept.has(s.value) ? '' : ' checked'}>
      <label class="secret-meta" for="s${i}">
        <span class="secret-type">${escHtml(s.type)}</span>
        <span class="secret-value">${escHtml(s.maskedValue || maskValue(s.value))}</span>
      </label>
    </li>`).join('');

  const ttlOpts = [[43200, '12h'], [86400, '24h']].map(([v, l]) =>
    `<input type="radio" name="ttl" id="ttl${v}" value="${v}"${v === defaultTtl ? ' checked' : ''}><label for="ttl${v}">${l}</label>`).join('');
  const n = secrets.length;

  return `
    <div class="overlay" id="overlay">
      <div class="modal" role="dialog" aria-modal="true" aria-labelledby="smpTitle" aria-describedby="smpSubtitle">
        <div class="modal-header">
          <img class="app-icon" id="appIcon" alt="">
          <div class="titles">
            <h2 id="smpTitle">Sensitive data detected</h2>
            <p class="subtitle" id="smpSubtitle">${n} item${n > 1 ? 's' : ''} found. Selected ones are replaced with one-time encrypted SecNote links before sending.</p>
          </div>
          <button class="close-btn" id="closeBtn" type="button" aria-label="Cancel" title="Cancel">${CLOSE_SVG}</button>
        </div>
        <div class="modal-body">
          <ul class="secrets-list">${items}</ul>
          <div class="ttl-row">
            <span id="ttlLabel">Link works once, for up to</span>
            <div class="segmented" role="radiogroup" aria-labelledby="ttlLabel">${ttlOpts}</div>
          </div>
          <div class="progress" id="progress" role="status">
            <div class="spinner"></div>
            <span id="progressMsg">Solving proof-of-work…</span>
          </div>
          <div class="error-box" id="errorBox" role="alert"></div>
        </div>
        <div class="modal-footer">
          <button class="btn btn-ghost" id="cancelBtn" type="button">Cancel</button>
          <div class="spacer"></div>
          <button class="btn btn-warning" id="sendAsIsBtn" type="button">Send as-is</button>
          <button class="btn btn-primary" id="secureBtn" type="button">${LOCK_SVG}Secure &amp; Send</button>
        </div>
      </div>
    </div>`;
}

function escHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// A page's modal <dialog> (SnappyMail's compose window) makes everything outside it inert and is above
// it, so what SMP shows goes inside it; the composer, inside it too, stays editable for the replacement.
function uiParent(editor, doc = document) {
  let pageModal = null;
  try { pageModal = editor?.closest?.('dialog:modal') || [...doc.querySelectorAll('dialog:modal')].pop() || null; } catch {}
  return pageModal || doc.documentElement;
}

function showModal(op, secrets, error = null) {
  hideModal();
  hideButtonProgress();
  const { editor } = op;
  const ttl = op.ttl ?? settings?.ttl ?? 86400;
  // A send from a composer in a same-origin iframe: the dialog covers the page, not the frame.
  let targetDoc = document;
  try { if (window !== window.top && window.parent?.document) targetDoc = window.parent.document; } catch {}

  modalHost = targetDoc.createElement('div');
  modalHost.id = 'secnote-guard-host';
  uiParent(editor, targetDoc).appendChild(modalHost);

  const shadow = modalHost.attachShadow({ mode: 'open' });
  shadow.innerHTML = `<style>${MODAL_CSS}</style>${buildModalHTML(secrets, ttl, op.kept)}`;

  const overlay     = shadow.getElementById('overlay');
  const closeBtn    = shadow.getElementById('closeBtn');
  const cancelBtn   = shadow.getElementById('cancelBtn');
  const sendAsIs    = shadow.getElementById('sendAsIsBtn');
  const secureBtn   = shadow.getElementById('secureBtn');
  const progress    = shadow.getElementById('progress');
  const progressMsg = shadow.getElementById('progressMsg');
  const errorBox    = shadow.getElementById('errorBox');
  if (error) { errorBox.textContent = `Error: ${error}`; errorBox.classList.add('visible'); }
  const checkboxes  = [...shadow.querySelectorAll('.secrets-list input[type=checkbox]')];
  loadAppIcon(shadow.getElementById('appIcon'));

  // Work still running for this send stops: it is no longer the pending one.
  const cancelScan = () => {
    if (cancelBtn.disabled) return;
    endOperation();
    hideModal();
    focusEditor(editor);
  };
  overlay.addEventListener('click', e => { if (e.target === overlay) cancelScan(); });
  closeBtn.addEventListener('click', cancelScan);
  cancelBtn.addEventListener('click', cancelScan);
  // Escape cancels wherever the focus is (it usually stays in the page's composer, which can be in a
  // frame), and the page does not see that key press.
  modalKeyHandler = e => {
    if (e.key !== 'Escape' || cancelBtn.disabled) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    cancelScan();
  };
  modalKeyDocs = [...new Set([targetDoc, document, editor.ownerDocument])];
  for (const doc of modalKeyDocs) doc.addEventListener('keydown', modalKeyHandler, true);

  // Keys pressed in the dialog are not for the page: mail apps send on Ctrl+Enter anywhere in it.
  for (const type of ['keydown', 'keypress', 'keyup']) overlay.addEventListener(type, e => e.stopPropagation());

  // Only the user decides: the dialog's shadow root is open to the page, and a script there could
  // send the raw text, or click Secure itself and read the server address from the inserted link.
  const decide = selected => {
    op.asked = true;
    op.kept = new Set(secrets.filter(s => !selected.includes(s)).map(s => s.value));
  };
  sendAsIs.addEventListener('click', e => {
    if (!e.isTrusted) return;
    decide([]);
    hideModal();
    finishSend(op);
  });

  secureBtn.addEventListener('click', async e => {
    if (!e.isTrusted) return;
    const selected = secrets.filter((_, i) => checkboxes[i].checked);
    decide(selected);
    if (selected.length === 0) { hideModal(); finishSend(op); return; }

    secureBtn.disabled = sendAsIs.disabled = true;
    errorBox.classList.remove('visible');
    progressMsg.textContent = `Securing ${selected.length} secret(s)…`;
    progress.classList.add('visible');
    op.ttl = parseInt(shadow.querySelector('input[name=ttl]:checked')?.value || String(ttl), 10);
    // Cancel works until the text is being replaced: half a replacement would be worse than either.
    await secureAndSend(op, selected, () => { cancelBtn.disabled = closeBtn.disabled = true; });
  });
}

function hideModal() {
  if (modalHost) { modalHost.remove(); modalHost = null; }
  for (const doc of modalKeyDocs) doc.removeEventListener('keydown', modalKeyHandler, true);
  modalKeyDocs = [];
}

// Whether another send is still being held. Only as long as the user can see that: the page can take
// the dialog away together with its own compose window, and then nothing would be sent any more.
function isBusy() {
  if (!pendingSend) return false;
  if (modalHost?.checkVisibility()) {
    const parent = uiParent(pendingSend.editor, modalHost.ownerDocument);
    if (modalHost.parentNode !== parent) parent.appendChild(modalHost); // the page opened a window over it
    return true;
  }
  if (pendingSend.working) {
    if (!progressHost?.checkVisibility()) showButtonProgress();
    return true;
  }
  hideModal();
  endOperation();
  return false;
}

// The page is left, or the frame of this composer is removed: its dialog, which can be in the page
// around it, would stay there with dead buttons.
window.addEventListener('pagehide', () => { hideModal(); endOperation(); });

// The dialog of a frame's script can sit in this document (iframe composers), so match it by id.
function isEventFromExtensionUi(e) {
  const path = typeof e.composedPath === 'function' ? e.composedPath() : [];
  return path.some(n => n === modalHost || n?.id === 'secnote-guard-host');
}

// ─── Bundle helpers ───────────────────────────────────────────────────────────

// The page-world interceptor replaces these values in what the app sends. Some chat apps send from an
// internal model, a worker, or a request body built before our change to the editor has fully
// propagated. An event, not postMessage: it must be in place before the first edit, as an editor can
// send in the middle of the replacement. A bundle stays for a while, and as long as its placeholders
// are in the composer the user's next press renews it: that press may be the send.
const FALLBACK_MS = 30_000;
const OWN_LINE = new RegExp(`\\n?${FOOTER_RE.source}`, 'g');
let fallback = []; // bundles, the newest first: it has the last word on a value

function armFallback(added = null) {
  const now = Date.now();
  if (added) fallback.unshift(added);
  for (const b of fallback) {
    if (b === added || b.fields.some(f => f.isConnected && b.items.some(i => i.placeholder && getEditorText(f).includes(i.placeholder)))) b.until = now + FALLBACK_MS;
  }
  fallback = fallback.filter(b => b.until > now).slice(0, 20);
  const items = new Map();
  for (const { items: list, url, until, text, fields } of fallback) {
    for (const item of list) {
      if (items.has(item.value)) continue;
      const strict = item.chosen && ORDINARY.test(item.value)
        ? inContext(item, [text, ...fields.map(f => getEditorText(f).replace(OWN_LINE, ''))]) : outsideAddress(item, text);
      items.set(item.value, { ...item, strict, url, until });
    }
  }
  window.dispatchEvent(new CustomEvent('secnote-fallback', { detail: JSON.stringify([...items.values()].sort(longestFirst)) }));
}

function disarmFallback(bundle) {
  fallback = fallback.filter(b => b !== bundle);
  armFallback();
}

for (const type of ['keydown', 'pointerdown', 'click']) {
  window.addEventListener(type, e => { if (fallback.length && (type !== 'keydown' || e.key === 'Enter' || e.altKey)) armFallback(); }, true);
}

// How a character of a value can look in the editor or in an HTML body the app sends.
const AS_HTML = { '&': '&(?:amp;)?', '<': '(?:<|&lt;)', '>': '(?:>|&gt;)', '"': '(?:"|&quot;|&#34;)', "'": "(?:'|&#39;|&apos;)" };

const longestFirst = (a, b) => b.value.length - a.value.length;

// The edges of a code of digits: it counts on its own only, not inside a longer number and not in a
// placeholder. In request data and addresses an id, a date or a path is no code either.
const EDGES = {
  none: ['', ''],
  number: ['(?<!\\d|\\{SC:)', '(?!\\d)'],
  word: ['(?<![\\p{L}\\p{N}_+/-]|\\d[.,:]|\\{SC:)', '(?![\\p{L}\\p{N}_+/-]|[.,:]\\d)'],
};
const MAX_WORDS = 5000; // about where a pattern of them stops to compile
const GAP = '(?:\\s|&nbsp;|&#160;|<[^<>]{0,200}>)';
const literal = word => word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/[&<>"']/g, c => AS_HTML[c]);

// Selected text that is no secret by its looks: up to three plain words, a mail address, a phone
// number. The same can stand in other data of a request, such as whom the message is for.
const ORDINARY = /^(?:(?:\p{Lu}?[\p{Ll}\p{Lo}\p{M}]+|\p{Lu}+)(?:[\s.'’-]+(?=\p{L})|$)){1,3}$|^[^\s@]+@[^\s@]+\.\p{L}+$|^\+[\d\s().-]+$/u;

// There it counts only next to its neighbours in the same line of the message, two words on either
// side of it, and by itself only where it is a whole line. `texts`: as the message was, and as it is
// now with the placeholder in it (an editor that keeps the value takes what is typed after it).
function inContext({ source, placeholder }, texts) {
  const copy = new RegExp(`${source}|${literal(placeholder)}`, 'gu');
  const words = part => part.split(/\s+/).filter(Boolean);
  const join = list => list.map(literal).join(`${GAP}+`);
  const found = new Set();
  for (const line of texts.join('\n').split('\n')) {
    for (const m of line.matchAll(copy)) {
      const before = line.slice(Math.max(0, m.index - 1000), m.index);
      const after = line.slice(m.index + m[0].length).slice(0, 1000);
      const left = words(before).slice(-2), right = words(after).slice(0, 2);
      const atLeft = left.length ? `(?<=(?<![\\p{L}\\p{N}])${join(left)}${GAP}${/\s$/.test(before) ? '+' : '*'})` : '(?<=(?:^|[\\n>])[^\\S\\n]*)';
      const atRight = right.length ? `(?=${GAP}${/^\s/.test(after) ? '+' : '*'}${join(right)}(?![\\p{L}\\p{N}]))` : '(?=[^\\S\\n]*(?:$|[\\n<]))';
      if (left.length === 2) found.add(`${atLeft}${source}`);
      if (right.length === 2) found.add(`${source}${atRight}`);
      if (left.length < 2 && right.length < 2) found.add(`${left.length || !right.length ? atLeft : ''}${source}${right.length || !left.length ? atRight : ''}`);
    }
  }
  // shortcut: a word that stands in the message in very many places counts everywhere.
  return found.size && found.size <= 200 ? `(?=${source})(?:${[...found].join('|')})` : source;
}

// In a request a value can also be a part of somebody's mail address ("anna.4821@…" next to "PIN: 4821").
// There it stays, unless the message has it in one itself or it follows a colon: "app:<password>@db.example".
function outsideAddress({ value, strict }, text) {
  if (!/^\S{1,64}$/.test(value)) return strict;
  const outside = `(?:(?<=:)|(?<!@[\\p{L}\\p{N}.-]{0,99})(?!${strict}[\\p{L}\\p{N}._%+-]{0,64}@[\\p{L}\\p{N}-]+\\.\\p{L}))${strict}`;
  const count = source => [...text.matchAll(new RegExp(source, 'gu'))].length;
  return count(outside) === count(strict) ? outside : strict;
}

// What to look for in the message `text`: `source` in the composer, `strict` in all the rest.
// Whitespace matches any whitespace (a PEM block has other line breaks in a mail body than in a
// textarea) and the tags between two lines of HTML.
function patternItem({ value, placeholder = null, chosen = false }, text) {
  const words = value.trim().split(/\s+/);
  if (words.length > MAX_WORDS) return null;
  const core = words.map(literal).join(`${GAP}+`);
  const within = edges => EDGES[edges].join(core);
  const count = edges => [...text.matchAll(new RegExp(within(edges), 'gu'))].length;
  let edges = 'none', strictEdges = 'none';
  // The user may have selected a part of a number; "PIN-4821" is a code with a "-" before it.
  if (/^\d+$/.test(value) && count('number')) {
    edges = 'number';
    strictEdges = count('word') === count('number') ? 'word' : 'number';
  }
  return { value, placeholder, chosen, source: within(edges), strict: within(strictEdges) };
}

// Finds every copy of the values, the longest first, so that a value inside a longer one is not cut
// out of it.
function patternOf(items, key = 'source') {
  return new RegExp(items.map(item => `(${item[key]})`).join('|'), 'gu');
}

// Numbers the secrets after any {SC:NNNN} already in the message (an earlier secured part keeps its
// own link and numbers). Returns the note's text and what replaces the values. What the user leaves
// as it is is matched too, without a placeholder: a shorter secret is not cut out of it. `changing`:
// the text without the recipients, in which every copy is replaced.
function buildBundle(secrets, text, kept = [], changing = text) {
  let counter = Math.max(0, ...[...text.matchAll(/\{SC:(\d{4})\}/g)].map(m => Number(m[1])));
  const numbered = secrets.map(s => ({ ...s, placeholder: `{SC:${String(++counter).padStart(4, '0')}}` }));
  const items = [...numbered, ...[...kept].map(value => ({ value }))].map(s => patternItem(s, changing));
  if (items.slice(0, secrets.length).includes(null)) throw new Error('This text is too long to be secured in one piece. Send it as a file, or shorten it.');
  const sorted = items.filter(Boolean).sort(longestFirst);
  return {
    noteText: numbered.map(s => `${s.placeholder.slice(1, -1)} [${s.type}]: ${s.value}`).join('\n'),
    items: sorted,
    pattern: patternOf(sorted),
    url: '',
    text: changing,
    fields: [],
  };
}

function placeholderFor(bundle, groups) {
  return bundle.items[groups.findIndex(g => g !== undefined)].placeholder;
}

function applyBundleToText(text, bundle, editor, footer) {
  const out = text.replace(bundle.pattern, (match, ...groups) => placeholderFor(bundle, groups) ?? match);
  return footer ? out.trimEnd() + (editor.tagName === 'INPUT' ? ' ' : '\n') + footer : out;
}

function textToHtml(text) {
  return text
    .split('\n')
    .map(line => `<p>${escHtml(line) || '<br>'}</p>`)
    .join('');
}

function selectEditorContents(editor) {
  const doc = editor.ownerDocument || document;
  const win = doc.defaultView || window;
  const selection = win.getSelection();
  if (!selection) return false;
  const range = doc.createRange();
  range.selectNodeContents(editor);
  selection.removeAllRanges();
  selection.addRange(range);
  return true;
}

// What is to be replaced in a field. In a mail's To only what was found in it itself or selected there:
// "team4821@…" is no copy of the PIN 4821 in the body.
function bundleFor(field, bundle) {
  if (!isRecipient(field)) return bundle;
  const own = new Set(getEditorSecrets(field).map(s => s.value));
  return { ...bundle, items: bundle.items.map(i => (i.chosen || own.has(i.value) ? i : { ...i, placeholder: null })) };
}

function hasUnprotectedSecrets(editor, bundle) {
  return [...getEditorText(editor).matchAll(bundle.pattern)].some(m => placeholderFor(bundle, m.slice(1)));
}

function dispatchModelReplacementEvents(editor, text, bundle) {
  const doc = editor.ownerDocument || document;
  const win = doc.defaultView || window;

  // A paste over the selection is one model operation in CKEditor 5, ProseMirror, Lexical and
  // Quill. No synthetic beforeinput: CKEditor turns every "\n" of insertReplacementText into an
  // Enter, which a chat app treats as Send.
  selectEditorContents(editor);

  try {
    if (typeof win.DataTransfer === 'function' && typeof win.ClipboardEvent === 'function') {
      const data = new win.DataTransfer();
      data.setData('text/plain', text);
      data.setData('text/html', textToHtml(text));
      const paste = new win.ClipboardEvent('paste', {
        bubbles: true,
        cancelable: true,
        composed: true,
        clipboardData: data,
      });
      editor.dispatchEvent(paste);
      if (isSecuredEditorText(editor, bundle)) {
        editor.dispatchEvent(new win.Event('input', { bubbles: true, composed: true }));
        return;
      }
    }
  } catch {}

  try {
    editor.dispatchEvent(new win.InputEvent('input', {
      bubbles: true,
      composed: true,
      inputType: 'insertReplacementText',
      data: text,
    }));
  } catch {
    editor.dispatchEvent(new win.Event('input', { bubbles: true, composed: true }));
  }

  doc.dispatchEvent(new win.Event('selectionchange', { bubbles: true }));
}

function setVisibleContentEditableText(editor, text) {
  const doc = editor.ownerDocument || document;
  editor.textContent = '';
  const lines = String(text).split('\n');
  lines.forEach((line, index) => {
    if (index > 0) editor.appendChild(doc.createElement('br'));
    if (line) editor.appendChild(doc.createTextNode(line));
  });
  if (!editor.childNodes.length) editor.appendChild(doc.createElement('br'));
}

// An empty composer is not a secured one.
function isSecuredEditorText(editor, bundle) {
  const current = getEditorText(editor);
  return bundle.items.some(i => i.placeholder && current.includes(i.placeholder)) && !hasUnprotectedSecrets(editor, bundle);
}

// Lexical (WhatsApp Web, or any custom site) keeps its own model; interceptor.js updates it.
function isLexicalEditor(editor) {
  return editor?.getAttribute?.('data-lexical-editor') === 'true' || isWhatsAppEditor(editor);
}

function requestPageLexicalReplace(editor, text) {
  if (!isLexicalEditor(editor)) return false;
  const doc = editor.ownerDocument || document;
  const win = doc.defaultView || window;
  const id = `${Date.now()}-${Math.random().toString(36).slice(2)}`;

  try {
    editor.dataset.secnoteLexicalReplaceId = id;
    editor.dataset.secnoteLexicalReplaceText = text;
    editor.dataset.secnoteLexicalReplaceResult = '';
    editor.dispatchEvent(new win.Event('secnote-whatsapp-lexical-replace', {
      bubbles: true,
      composed: true,
    }));
    return editor.dataset.secnoteLexicalReplaceId === id &&
      editor.dataset.secnoteLexicalReplaceResult === 'ok';
  } catch {
    editor.dataset.secnoteLastReplaceError = 'sync-event-throw';
    return false;
  } finally {
    if (editor.dataset.secnoteLexicalReplaceResult !== 'ok' && editor.dataset.secnoteLexicalReplaceError) {
      editor.dataset.secnoteLastReplaceError = editor.dataset.secnoteLexicalReplaceError;
    }
    delete editor.dataset.secnoteLexicalReplaceId;
    delete editor.dataset.secnoteLexicalReplaceText;
    delete editor.dataset.secnoteLexicalReplaceResult;
    delete editor.dataset.secnoteLexicalReplaceError;
    try {
      doc.dispatchEvent(new win.Event('selectionchange', { bubbles: true }));
    } catch {}
  }
}

function requestPageLexicalReplaceMessage(editor, text) {
  if (!isLexicalEditor(editor)) return Promise.resolve(false);
  const doc = editor.ownerDocument || document;
  const win = doc.defaultView || window;
  const id = `${Date.now()}-${Math.random().toString(36).slice(2)}`;

  return new Promise(resolve => {
    const onDomReply = () => {
      if (editor.dataset.secnoteLexicalReplaceId !== id) return;
      finish({
        ok: editor.dataset.secnoteLexicalReplaceResult === 'ok',
        error: editor.dataset.secnoteLexicalReplaceError || '',
      });
    };

    const finish = data => {
      clearTimeout(timer);
      pendingLexicalReplacements.delete(id);
      try { editor.removeEventListener('secnote-whatsapp-lexical-replaced', onDomReply, true); } catch {}
      if (data?.error) editor.dataset.secnoteLastReplaceError = data.error;
      delete editor.dataset.secnoteLexicalReplaceId;
      resolve(data?.ok === true);
    };

    const timer = setTimeout(() => {
      editor.dataset.secnoteLastReplaceError = 'message-timeout';
      finish({ ok: false, error: 'message-timeout' });
    }, 3000);

    pendingLexicalReplacements.set(id, finish);
    try {
      editor.dataset.secnoteLexicalReplaceId = id;
      editor.dataset.secnoteLexicalReplaceText = text;
      editor.dataset.secnoteLexicalReplaceResult = '';
      editor.dataset.secnoteLexicalReplaceError = '';
      editor.addEventListener('secnote-whatsapp-lexical-replaced', onDomReply, true);
      window.postMessage({
        __secnote: 'whatsappLexicalReplace',
        id,
        text,
      }, window.origin);
      editor.dispatchEvent(new win.Event('secnote-whatsapp-lexical-replace-message', {
        bubbles: true,
        composed: true,
      }));
    } catch {
      editor.dataset.secnoteLastReplaceError = 'message-throw';
      finish({ ok: false, error: 'message-throw' });
    }
  });
}

async function requestPageLexicalReplaceAsync(editor, text) {
  if (requestPageLexicalReplace(editor, text)) return true;
  return requestPageLexicalReplaceMessage(editor, text);
}

function restoreVisibleContent(editor, text) {
  setVisibleContentEditableText(editor, text);
  try { editor.focus({ preventScroll: true }); }
  catch { try { editor.focus(); } catch {} }
}

function replaceLexicalText(editor, text, bundle) {
  const originalText = getEditorText(editor);

  if (requestPageLexicalReplace(editor, text)) {
    return true;
  }

  // Do not fall back to paste/execCommand for WhatsApp. Lexical can accept those
  // synthetic edits at the wrong internal cursor and append secured text after the
  // plaintext secret. If the page-world Lexical state update fails, leave the
  // message unsent and restore what the user had typed.
  if (getEditorText(editor) !== originalText) {
    requestPageLexicalReplace(editor, originalText);
  }
  if (getEditorText(editor) !== originalText) {
    restoreVisibleContent(editor, originalText);
  }
  return isSecuredEditorText(editor, bundle);
}

async function replaceLexicalTextAsync(editor, text, bundle) {
  const originalText = getEditorText(editor);

  if (await requestPageLexicalReplaceAsync(editor, text)) {
    return true;
  }

  if (getEditorText(editor) !== originalText) {
    restoreVisibleContent(editor, originalText);
  }
  return isSecuredEditorText(editor, bundle);
}

// Discord's Slate textbox may lack data-slate-editor.
function isSlateEditor(editor) {
  return editor.hasAttribute('data-slate-editor') ||
    (editor.getAttribute('role') === 'textbox' && (editor.className || '').toLowerCase().includes('slatetextarea'));
}

function replaceContentEditableText(editor, text, bundle) {
  const doc = editor.ownerDocument || document;
  const win = doc.defaultView || window;
  const lines = text.split('\n');
  editor.focus();

  // WhatsApp is Lexical-backed. Browser editing APIs can append into Lexical's
  // stale internal selection, so replacement is delegated to interceptor.js in
  // the page world where the Lexical editor object is reachable.
  if (editor.getAttribute('data-lexical-editor') === 'true' || isWhatsAppEditor(editor)) {
    return replaceLexicalText(editor, text, bundle);
  }

  if (!selectEditorContents(editor)) {
    editor.textContent = text;
    editor.dispatchEvent(new win.Event('input', { bubbles: true, composed: true }));
    return !hasUnprotectedSecrets(editor, bundle);
  }

  if (isPasteModelEditor(editor)) {
    dispatchModelReplacementEvents(editor, text, bundle);
    if (isSecuredEditorText(editor, bundle)) return true;
    selectEditorContents(editor);
  }

  // Slate (Discord, Notion…) keeps its own model, and Chromium fires no beforeinput for
  // execCommand: the DOM showed the placeholders while Discord sent the raw text from the model,
  // covered only by the network fallback. Slate's beforeinput handler replaces the event's target
  // range in the model. Without targetRanges it writes at its own, possibly stale, caret instead:
  // that appended the whole new text to the original ("text{SC:0001}text{SC:0001}").
  if (isSlateEditor(editor)) {
    editor.dispatchEvent(new win.InputEvent('beforeinput', {
      bubbles: true, cancelable: true, composed: true, inputType: 'insertReplacementText', data: text,
      targetRanges: [new win.StaticRange({ startContainer: editor, startOffset: 0, endContainer: editor, endOffset: editor.childNodes.length })],
    }));
    return !hasUnprotectedSecrets(editor, bundle); // re-checked after Slate renders
  }

  let inserted = false;
  try {
    // Delete the selection first: inserting over it, Element's rich text composer (a Rust model)
    // dropped the first line.
    doc.execCommand('delete', false, null);
    inserted = doc.execCommand('insertText', false, lines[0]);
    for (let i = 1; i < lines.length; i++) {
      const broke = doc.execCommand('insertLineBreak', false, null);
      if (!broke) doc.execCommand('insertText', false, '\n');
      if (lines[i]) doc.execCommand('insertText', false, lines[i]);
    }
  } catch {
    inserted = false;
  }

  if (!inserted) {
    editor.textContent = text;
  }

  // Editors that keep a model read execCommand's DOM mutations (Quill, ProseMirror, Trix). The
  // paste is only the fallback: an app that handles paste itself can empty the composer a moment
  // later (Gemini reads the system clipboard, not the synthetic one), and an empty composer is
  // not a secured one.
  if (!inserted || !isSecuredEditorText(editor, bundle)) dispatchModelReplacementEvents(editor, text, bundle);

  return isSecuredEditorText(editor, bundle);
}

// Apply bundle replacements to a contenteditable editor.
//
// Two strategies depending on the editor framework:
//
//  • Slate (Discord, Notion…) — model-authoritative: direct DOM writes are reverted on the
//    next Slate render cycle.  Route every change through execCommand so Slate's own
//    beforeinput handler fires and updates its internal tree.  Use insertLineBreak (≡
//    Shift+Enter) for the footer newline — insertParagraph (≡ Enter) would send the message.
//
//  • RoosterJS / generic contenteditable (ProtonMail…) — replacement inside the DOM (replaceInDom)
//    preserves HTML structure (signatures, quotes) and avoids the heavy change pipeline that
//    causes "Editor is already disposed" on RoosterJS when full content is replaced.
const FORMATTING = 'b,strong,i,em,u,s,a,ul,ol,blockquote,pre,code,img,table,h1,h2,h3,h4,[style]';

// ── Slate path ──────────────────────────────────────────────────────────────────
// data-slate-editor may be present with an empty value (falsy string) in newer
// Slate builds, so check attribute presence rather than the dataset value.
// Also cover Discord's Slate textbox which may lack the attribute entirely.
function keepsOwnModel(editor) {
  return isSlateEditor(editor) ||
    editor.getAttribute('data-lexical-editor') === 'true' ||
    isWhatsAppEditor(editor) ||
    isSlackEditor(editor) ||
    editor.matches('.ql-editor') || // Quill on any site drops a <div> appended to its root
    isTelegramEditor(editor) ||
    isPasteModelEditor(editor) ||
    // Any other plain-text composer may keep its own model that only sees typing-like edits
    // (Element's rich text composer); a mail body or formatted text keeps its formatting,
    // signature and quote with the text-node edit.
    (!mailComposer(editor) && !editor.querySelector(FORMATTING));
}

function applyBundleToEditor(editor, bundle, footer) {
  const text = applyBundleToText(getEditorText(editor), bundle, editor, footer);
  if (!editor.isContentEditable) {
    setEditorText(editor, text);
    return !hasUnprotectedSecrets(editor, bundle);
  }

  if (keepsOwnModel(editor)) return replaceContentEditableText(editor, text, bundle);

  // ── DOM path (RoosterJS, generic) ───────────────────────────────────────────
  if (!replaceInDom(editor, bundle)) return false;
  if (footer) {
    const line = editor.ownerDocument.createElement('div');
    line.textContent = footer;
    editor.appendChild(line);
  }
  editor.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertText' }));
  return !hasUnprotectedSecrets(editor, bundle);
}

// The text of an element as innerText shows it, with a line break at every <br> and block edge, and
// the text node behind each part of it: a value can span lines (a PEM block) or formatting.
function flattenText(root) {
  const win = root.ownerDocument.defaultView || window;
  const parts = [];
  let text = '';
  const breakLine = () => { if (text && !text.endsWith('\n')) text += '\n'; };
  const visit = node => {
    if (node.nodeType === Node.TEXT_NODE) {
      parts.push({ node, start: text.length });
      text += node.data;
    } else if (node.nodeType === Node.ELEMENT_NODE) {
      if (node.tagName === 'BR') { text += '\n'; return; }
      const block = !/^(?:inline|contents)/.test(win.getComputedStyle(node).display);
      if (block) breakLine();
      node.childNodes.forEach(visit);
      if (block) breakLine();
    }
  };
  root.childNodes.forEach(visit);
  return { text, parts };
}

function replaceInDom(editor, bundle) {
  const { text, parts } = flattenText(editor);
  // All or nothing: a value that is shown but not found here leaves the text as it is.
  const shown = getEditorText(editor);
  if (bundle.items.some(i => shown.search(patternOf([i])) !== -1 && text.search(patternOf([i])) === -1)) return false;
  // From the last to the first: what is still to be replaced keeps its place.
  for (const match of [...text.matchAll(bundle.pattern)].reverse()) {
    const placeholder = placeholderFor(bundle, match.slice(1));
    if (!placeholder) continue;
    const end = match.index + match[0].length;
    const inside = parts.filter(p => p.start < end && p.start + p.node.length > match.index);
    const first = inside[0];
    const last = inside[inside.length - 1];
    const range = editor.ownerDocument.createRange();
    range.setStart(first.node, match.index - first.start);
    range.setEnd(last.node, end - last.start);
    range.deleteContents();
    first.node.insertData(match.index - first.start, placeholder);
  }
  // The address behind a link (href, Gmail's data-saferedirecturl) can hold the value too.
  const inAddress = patternOf(bundle.items.filter(i => i.placeholder), 'strict');
  for (const el of editor.querySelectorAll('*')) {
    for (const { name, value } of [...el.attributes]) {
      if (/^(?:id|class|style)$/.test(name)) continue;
      let decoded = value;
      try { decoded = decodeURIComponent(value); } catch {}
      if (value.search(inAddress) !== -1 || decoded.search(inAddress) !== -1) el.removeAttribute(name);
    }
  }
  return true;
}

async function applyBundleToEditorAsync(editor, bundle, footer) {
  delete editor.dataset.secnoteLastReplaceError;
  let replaced;
  if (editor.isContentEditable && isLexicalEditor(editor)) {
    replaced = await replaceLexicalTextAsync(editor, applyBundleToText(getEditorText(editor), bundle, editor, footer), bundle) &&
      !hasUnprotectedSecrets(editor, bundle);
  } else {
    if (editor.isContentEditable) {
      // Model-driven editors pick up a programmatic DOM selection on the next selectionchange
      // task; inserting before that writes at the stale caret instead of replacing the text.
      focusEditor(editor);
      selectEditorContents(editor);
      await new Promise(r => setTimeout(r, 0));
    }
    replaced = applyBundleToEditor(editor, bundle, footer);
    // Slate renders its model on a later frame; the DOM is then what the app sends.
    for (let i = 0; !replaced && editor.isContentEditable && isSlateEditor(editor) && i < 40; i++) {
      await new Promise(r => setTimeout(r, 25));
      replaced = !hasUnprotectedSecrets(editor, bundle);
    }
  }
  updateDiscordEditorSensitivity(editor);
  return replaced;
}

// ─── Secure ───────────────────────────────────────────────────────────────────

const settle = ms => new Promise(r => setTimeout(r, ms));

// The letter or digit on each side of every copy of a selected text: typed on, it is another secret.
function edgesOf(item, text) {
  return [...text.matchAll(patternOf([item]))].map(m => [text[m.index - 1], text[m.index + m[0].length]]
    .map(c => (/[\p{L}\p{N}]/u.test(c ?? '') ? c : ' ')).join(''));
}

// Everything that should be in a field is there: the link and each placeholder as often as they
// should be, and all the words around them in their order. Editors change line breaks, spaces and
// quotes, and the user may have typed on: neither counts.
function holdsText(field, { wanted, marks }) {
  if (!field.isConnected) return false;
  const plain = t => t.replace(/[\u200b\u2060\ufeff]/g, '');
  const text = plain(getEditorText(field));
  const count = (t, mark) => t.split(mark).length;
  let at = 0;
  return marks.every(mark => count(text, mark) === count(wanted, mark)) && (plain(wanted).match(/[\p{L}\p{N}]+/gu) || [])
    .every(word => { const found = text.indexOf(word, at); at = found + word.length; return found !== -1; });
}

// Puts back what the user had typed.
async function restoreDraft({ field, text, nodes }) {
  if (!field.isConnected || getEditorText(field) === text) return;
  if (!nodes) {
    setEditorText(field, text);
    if (field.value !== text) field.value = text; // the app cut it again on the event: at least it is shown
    return;
  }
  if (keepsOwnModel(field)) {
    const wanted = { wanted: text, marks: [] };
    const asBundle = { items: [{ placeholder: text.match(/\S+/)?.[0] ?? '' }], pattern: /(?!)/gu };
    if (isLexicalEditor(field)) await requestPageLexicalReplaceAsync(field, text);
    else replaceContentEditableText(field, text, asBundle);
    await settle(80);
    if (holdsText(field, wanted)) return;
  }
  field.replaceChildren(...nodes);
  field.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertText' }));
}

// Makes one note of the chosen findings and puts their placeholders and the link into the
// composer's fields. Returns false when the user cancelled meanwhile; throws the reason when it
// did not work: the fields are as they were then, and nothing may be sent.
async function secureFindings(op, secrets, onReplace = () => {}) {
  op.secured = op.edited = false;
  const draft = textOf(op.fields);
  const bundle = buildBundle(secrets, draft, op.kept, textOf(op.fields.filter(f => op.selection || !isRecipient(f) || getEditorSecrets(f).length)));
  let resp;
  try { resp = await safeSend({ action: 'secureText', text: bundle.noteText, ttl: op.ttl, opId: op.id }); }
  catch { throw new Error('Extension was reloaded — please refresh this page.'); }
  if (op !== pendingSend) return false;
  if (!resp?.success) throw new Error(resp?.error || 'No response from the extension.');
  bundle.url = resp.url;
  op.shorter = resp.ttl < op.ttl ? ` This server keeps the link for ${+(resp.ttl / 3600).toFixed(1)} h only.` : '';

  // The user can go on typing while the note is made: work with the text as it is now, and touch
  // nothing if a value in it is no longer the one in the note ("…zT" became "…zTX9").
  const found = new Set(composerFindings(op).map(s => s.value));
  const now = textOf(op.fields);
  op.edited = now !== draft;
  const intact = item => {
    if (!item.chosen) return (!op.edited || found.has(item.value)) && now.search(patternOf([item])) !== -1;
    const before = new Set(edgesOf(item, draft));
    const after = edgesOf(item, now);
    return after.length > 0 && after.every(edge => before.has(edge));
  };
  if (!op.editor.isConnected || !bundle.items.every(item => !item.placeholder || intact(item))) {
    throw new Error('The text changed while the link was made. Nothing was replaced or sent.');
  }

  onReplace();
  const targets = op.fields.filter(f => hasUnprotectedSecrets(f, bundleFor(f, bundle)));
  // The link goes next to the placeholders, but not into a Subject line when the body gets it.
  const long = targets.filter(isMessageField);
  const footer = `${isDiscordEditor(op.editor) ? '**One-time view of secrets:**' : 'One-time view of secrets:'} ${bundle.url}`;
  const marks = [bundle.url, ...bundle.items.map(i => i.placeholder).filter(Boolean)];
  const drafts = targets.map(field => {
    const text = getEditorText(field);
    const ownFooter = !long.length || long.includes(field) ? footer : '';
    const own = bundleFor(field, bundle);
    return { field, text, own, nodes: field.isContentEditable ? [...field.childNodes].map(n => n.cloneNode(true)) : null,
      footer: ownFooter, wanted: applyBundleToText(text, own, field, ownFooter), marks };
  });
  bundle.fields = targets;
  armFallback(bundle);
  try {
    for (const { field, own, footer } of drafts) {
      if (await applyBundleToEditorAsync(field, own, footer)) continue;
      const detail = field.dataset.secnoteLastReplaceError;
      throw new Error(`Could not replace the secret in this composer${detail ? ` (${detail})` : ''}. Nothing was sent.`);
    }
    // Some apps cut the text, or take the old one back, a moment later.
    await settle(80);
    composerFindings(op); // a field drawn anew
    if (!drafts.every(d => [d.field, ...op.fields].some(f => holdsText(f, d))) || op.fields.some(f => hasUnprotectedSecrets(f, bundleFor(f, bundle)))) {
      throw new Error('The message field did not keep the whole text with the link, so your text was put back. Nothing was sent.');
    }
  } catch (err) {
    disarmFallback(bundle);
    for (const d of drafts) await restoreDraft(d);
    throw err;
  }
  op.secured = true;
  return true;
}

// Secures and sends; when that fails, the dialog shows why and what is left to decide.
async function secureAndSend(op, secrets, onReplace) {
  let error = null;
  op.working = true;
  try {
    if (!await secureFindings(op, secrets, onReplace)) return;
  } catch (err) {
    error = err?.message || 'Unknown error';
  } finally {
    op.working = false;
  }
  if (op !== pendingSend) return;
  if (!error) {
    hideModal();
    finishSend(op);
    return;
  }
  const findings = composerFindings(op);
  if (findings.length) { showModal(op, findings, error); return; }
  hideModal();
  endOperation();
  focusEditor(op.editor);
  showManualSendHint(op.editor, error);
}

// ─── Encrypt the selection (right-click → Encrypt selected text) ──────────────

// The text the user selected inside the field, trimmed; '' when nothing in it is selected.
function selectedEditorText(editor) {
  if (editor.tagName === 'TEXTAREA' || editor.tagName === 'INPUT') {
    return editor.value.slice(editor.selectionStart ?? 0, editor.selectionEnd ?? 0).trim();
  }
  // The editor's own document or shadow root: the window's selection stops at a shadow host.
  const sel = editor.getRootNode().getSelection?.();
  if (!sel?.rangeCount || !editor.contains(sel.getRangeAt(0).commonAncestorContainer)) return '';
  return sel.toString().trim();
}

// The user marks the selection a secret. Every copy of it in the field is replaced, like a
// detected secret: the editor replacement and the network fallback both work by value.
async function encryptSelection() {
  const editor = resolveEditorElement(deepActiveElement());
  const value = editor ? selectedEditorText(editor) : '';
  if (!value) return { success: false, error: 'Select the text to encrypt in a message field first.' };
  if (isBusy()) return { success: false, error: 'SMP is busy, try again in a moment.' };
  const secret = { value, type: 'Selected text', chosen: true };
  const item = patternItem(secret, getEditorText(editor));
  if (item && getEditorText(editor).search(patternOf([item])) === -1) return { success: false, error: 'Select text within one paragraph.' };
  const op = pendingSend = newOperation({ editor, selection: true, fields: [editor], ttl: settings?.ttl, working: true });
  showButtonProgress(); // Send waits until the link is there
  try {
    await secureFindings(op, [secret]);
    if (op.shorter) showManualSendHint(editor, `Secured.${op.shorter}`);
    return { success: true };
  } catch (err) {
    return { success: false, error: err.message };
  } finally {
    if (op === pendingSend) endOperation();
  }
}

// ─── Button progress indicator ────────────────────────────────────────────────

let progressHost = null;

function showButtonProgress(button) {
  hideButtonProgress();
  const ref = button || findSendButtonNear(pendingSend.editor) || pendingSend.editor;
  const rect = ref.getBoundingClientRect();

  progressHost = document.createElement('div');
  progressHost.id = 'secnote-btn-progress-host';
  uiParent(pendingSend.editor).appendChild(progressHost);

  const shadow = progressHost.attachShadow({ mode: 'open' });
  shadow.innerHTML = `
    <style>${UI_TOKENS}
      .pill {
        position: fixed; z-index: 2147483647;
        display: flex; align-items: center; gap: 8px;
        background: var(--surface); border: 1px solid var(--border);
        border-radius: 999px; padding: 6px 12px 6px 10px;
        font: 550 12px/1.2 var(--font); color: var(--text);
        box-shadow: 0 6px 20px rgb(0 0 0 / .18);
        pointer-events: none; white-space: nowrap;
        animation: fadein .15s ease;
      }
      @keyframes fadein { from { opacity:0; transform:translateY(4px); } to { opacity:1; transform:none; } }
      .spinner {
        width: 13px; height: 13px; flex-shrink: 0; border-radius: 50%;
        border: 2px solid color-mix(in oklab, var(--accent) 25%, transparent); border-top-color: var(--accent);
        animation: spin .65s linear infinite;
      }
      @keyframes spin { to { transform: rotate(360deg); } }
    </style>
    <div class="pill">
      <div class="spinner"></div>
      Encrypting secrets…
    </div>`;

  const pill = shadow.querySelector('.pill');
  // Above the button, below it near the top of the viewport, and in sight also when the button is not.
  const top = rect.top > 48 ? rect.top - 44 : rect.bottom + 8;
  pill.style.top = `${Math.max(8, Math.min(top, window.innerHeight - 44))}px`;
  // Align left edge with button, clamp to viewport
  const left = Math.min(rect.left, window.innerWidth - 220);
  pill.style.left = Math.max(8, left) + 'px';
}

function hideButtonProgress() {
  if (progressHost) { progressHost.remove(); progressHost = null; }
}

let manualSendHintHost = null;
let manualSendHintTimer = 0;

function showManualSendHint(editor, message = 'Secured. Press Enter or Send again.') {
  hideManualSendHint();
  const rect = editor?.getBoundingClientRect?.();
  manualSendHintHost = document.createElement('div');
  manualSendHintHost.id = 'secnote-manual-send-hint-host';
  uiParent(editor).appendChild(manualSendHintHost);

  const shadow = manualSendHintHost.attachShadow({ mode: 'open' });
  shadow.innerHTML = `
    <style>${UI_TOKENS}
      .hint {
        position: fixed; z-index: 2147483647;
        display: flex; align-items: center; gap: 7px;
        background: var(--surface); border: 1px solid var(--border);
        border-radius: 10px; padding: 7px 11px;
        font: 550 12px/1.3 var(--font); color: var(--text);
        box-shadow: 0 6px 20px rgb(0 0 0 / .18);
        pointer-events: none; width: max-content; max-width: calc(100vw - 16px);
      }
      .hint svg { width: 14px; height: 14px; color: var(--accent); flex: none; }
    </style>
    <div class="hint" role="status">${LOCK_SVG}${escHtml(message)}</div>`;

  const hint = shadow.querySelector('.hint');
  const top = rect ? Math.max(8, Math.min(rect.top, window.innerHeight) - 38) : 12;
  const left = rect ? Math.max(8, Math.min(rect.left, window.innerWidth - hint.offsetWidth - 8)) : 12;
  hint.style.top = `${top}px`;
  hint.style.left = `${left}px`;
  manualSendHintTimer = setTimeout(hideManualSendHint, Math.max(4000, message.length * 60));
}

function hideManualSendHint() {
  clearTimeout(manualSendHintTimer); // of an earlier hint, it would take the next one away
  if (manualSendHintHost) {
    manualSendHintHost.remove();
    manualSendHintHost = null;
  }
}

// ─── Scan button (removed — detection is automatic on Send) ──────────────────

// ─── Core scan + intercept logic ──────────────────────────────────────────────

// Holds a send whose text has findings: asks, or replaces them at once when the user chose that.
function holdSend(op, findings) {
  pendingSend = op;
  // Text that could not be checked is for the user to look at.
  if (settings?.autoReplace && op.byUser && !findings.some(f => f.id === UNSCANNED)) {
    showButtonProgress(op.button);
    op.ttl = settings.ttl;
    secureAndSend(op, findings);
  } else {
    showModal(op, findings);
  }
}

// "Replace without asking" is for the user's own send. A page can make up key and click events (any
// address with /owa/ in it runs this script) and would get notes made and see the server address.
// Built-in apps re-dispatch the user's keys (Proton's body) or are held by interceptor.js, whose
// notice is an event of the page too: a recent real press has to do there.
function isUsersOwn(e) {
  return !!navigator.userActivation?.isActive && (e.isTrusted || !!getActivePlatformRule()?.testHost);
}

// ─── Event interception ───────────────────────────────────────────────────────

function hold(e) {
  e.stopImmediatePropagation();
  e.preventDefault();
}

function handleSendKeydown(e) {
  if (checkedSendEvents.has(e)) return;
  checkedSendEvents.add(e);

  if (replaying) return;
  // Selected text can be encrypted on any site, also where no rule says which key sends.
  const maySend = isSendKeyEvent(e) || (pendingSend?.selection && e.key === 'Enter' && !e.shiftKey && !e.isComposing && e.keyCode !== 229);
  if (maySend && isBusy()) { hold(e); return; }
  if (!isSendKeyEvent(e)) return;

  const isEnter = e.key === 'Enter'; // Alt+S sends again with the Send button
  const modified = e.ctrlKey || e.metaKey || !isEnter;
  const target = eventTarget(e);
  const field = resolveEventEditor(e);
  const editor = field || (modified ? mailFieldFor(target) : null);
  if (!editor || isAllowedUserSend(editor, true)) return;
  // Enter in a single-line form field submits the form; a replayed key event would not (a mail's
  // Subject can be in a form without the body: there the key goes to the app). In a chat Enter sends
  // this editor, or what its Send button sends; Ctrl/Cmd+Enter is how a mail or a form with several
  // fields is sent.
  const form = editor.tagName === 'INPUT' && !mailComposer(editor) ? editor.form : null;
  const button = findSendButtonNear(editor);
  const op = newOperation({
    editor, form, keyEvent: isEnter ? { ctrlKey: e.ctrlKey, metaKey: e.metaKey, altKey: e.altKey, shiftKey: e.shiftKey } : null,
    byUser: isUsersOwn(e) && (!!field || !!mailComposer(editor)?.contains(target)),
    scopes: form ? [form] : button || modified ? composerScopes(editor, button) : [],
  });
  const findings = composerFindings(op);
  if (findings.length === 0) return;
  hold(e);
  holdSend(op, findings);
}

// Ctrl/Cmd+Enter sends a mail from any of its controls (the To field, a button), and in an app that
// listens on the whole page from outside of it too: the message field of that mail.
function mailFieldFor(target) {
  const mail = mailComposer(target);
  const own = mail ? editorsIn(mail) : [];
  const last = lastFocusedEditor?.isConnected && mailComposer(lastFocusedEditor) ? lastFocusedEditor : null;
  return !own.length || own.includes(last) ? last : pickBestEditor(own);
}

window.addEventListener('keydown', handleSendKeydown, true);
document.addEventListener('keydown', handleSendKeydown, true);

// interceptor.js held a send back because the editor was marked. What is in it is looked up here:
// the event comes from the page's world.
function handlePageGuardSend(e) {
  if (isBusy() || !isActiveSite()) return;
  const editor = resolveEventEditor(e);
  if (!editor) return;
  updateDiscordEditorSensitivity(editor);
  const button = e.detail?.click ? findSendButtonNear(editor) : null;
  const op = newOperation({ editor, button, scopes: button ? composerScopes(editor, button) : [], byUser: isUsersOwn(e),
    keyEvent: { ctrlKey: !!e.detail?.ctrlKey, metaKey: !!e.detail?.metaKey, altKey: !!e.detail?.altKey } });
  const findings = composerFindings(op);
  if (findings.length) holdSend(op, findings);
  // The mark was of an older text (an app can change its field without an input event).
  else showManualSendHint(editor, 'Not sent. Press Enter or Send again.');
}

document.addEventListener('secnote-guard-send-blocked', handlePageGuardSend, true);

document.addEventListener('input', e => {
  const editor = resolveEventEditor(e);
  updateDiscordEditorSensitivity(editor);
}, true);

// Gmail sends on mouseup, Telegram Web A's attachment dialog on mousedown and React Aria buttons on
// pointerup, all before the click. So every event of a press on a send button whose composer holds
// a secret is held back, and the dialog opens on its click, where the replay picks up.
// A <div role=button> (Gmail) handles Enter and Space itself, no click follows: there the key press
// is the one that opens the dialog, as it is for a menu, which can open on a key also in a <button>.
// A right-click or long press on Send opens a menu in Telegram and Teams: that is a press too.
let lastUserPress = null; // { target, enter, at } of the user's last click or Enter

function handleSendButtonPress(e) {
  if (replaying || isEventFromExtensionUi(e)) return;
  const isKey = e.type === 'keydown' || e.type === 'keyup';
  const isTouch = e.type.startsWith('touch');
  const isRightClick = e.type === 'contextmenu';
  const target = eventTarget(e);
  if (!target?.closest) return;
  const isMenu = (!isKey || /^(?:Enter| |ArrowDown|ArrowUp)$/.test(e.key)) && isSendMenu(target);
  if (isKey && !isMenu && ((e.key !== 'Enter' && e.key !== ' ') || target.closest(`button,a[href],input,textarea,select,summary,${CONTENTEDITABLE}`))) {
    if (e.isTrusted && e.type === 'keydown' && e.key === 'Enter') lastUserPress = { target, enter: true, at: Date.now() };
    return;
  }
  const opens = e.type === 'click' || e.type === 'keydown' || isRightClick;
  if (opens && e.isTrusted && !isRightClick) lastUserPress = { target, enter: e.key === 'Enter', at: Date.now() };
  if (!opens && !isKey && !isTouch && e.button !== 0) return;
  // The click follows the touch only when that is not cancelled.
  const holdPress = () => (isTouch ? e.stopImmediatePropagation() : hold(e));
  const isPress = isSendButton(target) || (!isRightClick && (isMenu || isSaveButton(target)));
  if (pendingSend && (isPress || (e.type === 'click' && modalHost)) && isBusy()) { holdPress(); return; }
  if (!isPress || pendingSend || !getActivePlatformRule()) return;

  const button = buttonOf(target);
  // No composer next to the button: one in a same-origin child frame may hold the secret (it is
  // read directly; frames of other origins guard their own composers). If none does, the button
  // has no message behind it ("Send feedback", LinkedIn's "Send without a note") and works as usual.
  const near = findEditorNearButton(target);
  const editor = near || pickBestEditor(editorsIn(document).filter(ed => ed.ownerDocument !== document && getEditorSecrets(ed).length));
  if (!editor) return;
  // After the dialog on Discord and WhatsApp: the user's own send (checked on every event of the
  // press, used up by its click).
  if (isAllowedUserSend(editor, opens)) return;
  const menu = isRightClick ? { at: { clientX: e.clientX, clientY: e.clientY } } : isMenu ? {} : null;
  const op = newOperation({ editor, button, menu, byUser: isUsersOwn(e), scopes: composerScopes(editor, button) });
  const findings = composerFindings(op);
  if (findings.length === 0) return;
  holdPress();
  if (opens) holdSend(op, findings);
}

for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click', 'contextmenu', 'touchstart', 'touchend', 'keydown', 'keyup']) {
  window.addEventListener(type, handleSendButtonPress, true);
}

window.addEventListener('submit', e => {
  // The app's own submit after our press on its button or Enter: the form may hold more than that.
  if (replaying && !replaying.kept) return;
  if (isBusy()) { hold(e); return; }
  const form = e.target;
  if (!isActiveSite() || form?.tagName !== 'FORM') return;

  // A form's fields go out together (a subject line can sit next to the message body).
  const fields = editorsIn(form);
  // The press before this event has used the user's pass up, unless SMP does not know that button.
  fields.some(field => isAllowedUserSend(field, true));
  const editor = pickBestEditor(fields.filter(ed => getEditorSecrets(ed).length)) || pickBestEditor(fields);
  if (!editor) return;
  // A submit event is trusted even when a script asked for it; the user's Enter in this form, or
  // press on its submit button, is not.
  const { target, enter, at } = lastUserPress || {};
  const button = target && buttonOf(target);
  const byUser = Date.now() - at < 1000 && (enter ? form.contains(target) : button.type === 'submit' && button.form === form);
  const op = newOperation({ editor, form, submitter: e.submitter, scopes: [form], byUser,
    kept: new Set(replaying?.kept ?? (Date.now() - usedPass?.at < 1000 ? usedPass.kept : [])) });
  const findings = composerFindings(op);
  if (!undecided(op, findings)) return;
  hold(e);
  holdSend(op, findings);
}, true);

// "Send feedback", "Send invite", "Schedule Send": not the Send of this message.
const SENDS_ELSE = /\bschedule\b|\bsend\s+(?!(?:message|msg|now|reply|mail|e-?mail|comment|text|chat|prompt|question|to|as|via|with)\b)\p{L}/iu;

// The Send button of the field's own composer: on the way up from the field, inside the dialog it is
// in, labelled as nothing else, and with no other message field nearer to it.
function findSendButtonNear(editor) {
  const around = new Set();
  for (let el = editor; el && !isPageBody(el); el = parentOf(el)) around.add(el);
  const isOurs = button => {
    const label = buttonLabel(buttonOf(button));
    if (!isSendButton(button) || isSendMenu(button) || (label && (SENDS_ELSE.test(label) || !(/\bsend\b/.test(label) || SEND_LABEL.test(label))))) return false;
    for (let el = button; el && !around.has(el); el = parentOf(el)) if (editorsIn(el).some(isMessageField)) return false;
    return true;
  };
  for (const el of [...around].slice(1, 21)) {
    const found = [...el.querySelectorAll(SEND_BTN_SELECTORS.join(','))];
    // Not the box around it, which can carry a similar name (Telegram Web K, Proton Mail).
    const button = found.find(b => b.matches(`${BUTTONS},a`) && isOurs(b)) || found.find(isOurs);
    if (button) return button;
    if (el.matches('dialog,[role="dialog"]')) return null;
  }
  return null;
}

function findEditorInSameOriginFrames(root = document) {
  for (const iframe of root.querySelectorAll('iframe')) {
    try {
      const doc = iframe.contentDocument;
      if (!doc) continue;
      const editor = pickBestEditor(doc.querySelectorAll(getActiveEditorQuery()));
      if (editor) return editor;
    } catch { /* cross-origin */ }
  }
  return null;
}

function findEditorNearButton(btn) {
  const clickedComposer = btn.closest?.('form,[role="dialog"],[data-testid*="composer"],[data-qa*="composer"],[data-tid*="compose"],[data-tid*="chat-input"],.composer,.composer-container,.input-message-container,.chat-input');
  if (clickedComposer) {
    const candidates = [
      pickBestEditor(clickedComposer.querySelectorAll(getActiveEditorQuery())),
      findEditorInSameOriginFrames(clickedComposer),
      lastFocusedEditor && clickedComposer.contains(lastFocusedEditor) ? lastFocusedEditor : null,
    ].filter(Boolean);
    const composerEditor = pickBestEditor(candidates);
    if (composerEditor) return composerEditor;
    if (lastFocusedEditor && clickedComposer.contains(lastFocusedEditor)) return lastFocusedEditor;
  }

  if (lastFocusedEditor?.isConnected) {
    return lastFocusedEditor;
  }

  // Walk up the DOM looking for an editor in each ancestor's subtree.
  // 20 levels covers deeply-nested composers (ProtonMail, Outlook PWA, etc.)
  let el = btn;
  for (let i = 0; i < 20; i++) {
    if (!el || el === document.body) break;
    const editor = pickBestEditor(el.querySelectorAll(getActiveEditorQuery()));
    if (editor) return editor;
    el = el.parentElement;
  }

  // Also search inside same-origin iframes (e.g. ProtonMail RoosterJS editor)
  const frameEditor = findEditorInSameOriginFrames();
  if (frameEditor) return frameEditor;

  // Clicking the send button shifts focus away from the editor, so
  // document.activeElement is now the button — use the last tracked editor instead.
  if (lastFocusedEditor?.isConnected && isInteractiveEditor(lastFocusedEditor)) {
    return lastFocusedEditor;
  }
  return resolveEditorElement(deepActiveElement());
}

// ─── Focus tracking (lastFocusedEditor — used by button-click send detection) ─

document.addEventListener('focusin', e => {
  if (!isActiveSite()) return;
  const editor = resolveEditorElement(eventTarget(e));
  if (editor) {
    lastFocusedEditor = editor;
    lastFocusAt = Date.now();
    updateDiscordEditorSensitivity(editor);
  }
});
