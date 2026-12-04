'use strict';

// ─── Secret detection ─────────────────────────────────────────────────────────

// Values already wrapped in {SC:…} are previously protected SecNote references.
const ALREADY_PROTECTED_RE = /^\{SC:[^}]+\}$/;

// Sensitivity label → Shannon entropy threshold mapping.
const STAT_ENTROPY_MAP = { low: 4.0, medium: 3.5, high: 3.0 };

function findSecrets(text, enabledPatterns, statSettings) {
  const detector = globalThis.SecNoteSecretDetector;
  if (!detector?.findSecrets) return [];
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

  return detector
    .findSecrets(text, { maxInputChars: 250_000, statisticalTier })
    .filter(s => {
      if (!enabled) return true;
      if (enabled.has(s.id)) return true;
      // inline_credential findings are the URL query-param sub-type of high_entropy_token;
      // surface them whenever the high_entropy_token pattern is toggled on.
      if (s.id === 'inline_credential' && enabled.has('high_entropy_token')) return true;
      return false;
    })
    .filter(s => !ALREADY_PROTECTED_RE.test(s.value));
}

function maskValue(v) {
  if (v.length <= 6) return '••••••';
  const show = Math.min(3, Math.floor(v.length * 0.15));
  return v.slice(0, show) + '••••••' + v.slice(-2);
}

// ─── Platform / send-key detection ───────────────────────────────────────────
// sendMode values:
//   'enter' — plain Enter sends (instant messaging: Slack, Discord, …)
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

function getPlatformId() {
  if (isDiscordHost()) return 'discord';
  if (isSlackHost()) return 'slack';
  if (isTelegramHost()) return 'telegram';
  if (isTeamsHost()) return 'teams';
  if (isWhatsAppHost()) return 'whatsapp';
  return 'generic';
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

function isSendKeyEvent(e) {
  if (e.key !== 'Enter') return false;
  const rule = getActivePlatformRule();
  if (!rule) return false;

  const mode = rule.sendMode;

  if (mode === 'enter') return !e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey;
  if (mode === 'ctrl')  return e.ctrlKey || e.metaKey;

  // 'auto' — infer from element type (a key re-dispatched on an <iframe>: the editor focused in it)
  let el = eventTarget(e);
  if (el?.tagName === 'IFRAME') el = deepActiveElement();
  if (el?.tagName !== 'INPUT' && (el?.tagName === 'TEXTAREA' || el?.isContentEditable) && isMailComposer(el)) {
    // A mail body: Enter starts a new line (a dialog there would end in pressing Send on a
    // half-written mail); Ctrl/Cmd+Enter and the Send button send.
    return e.ctrlKey || e.metaKey;
  }
  // Chat composers send on Enter or Ctrl/Cmd+Enter; Shift+Enter is a newline. A <textarea>
  // whose Enter only adds a line still opens the dialog when it holds a secret: a false alarm
  // costs a click, a missed send leaks the secret.
  if (el?.tagName === 'TEXTAREA' || el?.isContentEditable || el?.tagName === 'INPUT') return !e.shiftKey;
  return false;
}

// A mail compose window has a Subject field next to the body (Gmail, Outlook, Proton, Roundcube,
// SnappyMail, Yandex); the body may sit in a same-origin iframe of it (TinyMCE, Proton).
const SUBJECT_FIELD = ['name', 'id', 'aria-label', 'placeholder', 'data-testid']
  .flatMap(a => [`input[${a}*="subject" i]`, `input[${a}*="тема" i]`]).join(',');

function isMailComposer(editor) {
  for (let el = editor, i = 0; el && i < 20; i++) {
    el = el.parentElement || (() => { try { return el.ownerDocument?.defaultView?.frameElement || null; } catch { return null; } })();
    if (el?.querySelector?.(SUBJECT_FIELD)) return true;
  }
  return false;
}

// ─── Editor helpers ───────────────────────────────────────────────────────────

// contenteditable="", "plaintext-only" (Nextcloud Talk) and "true" all make an editor.
const CONTENTEDITABLE = '[contenteditable]:not([contenteditable="false"])';
const EDITOR_QUERY =
  `${CONTENTEDITABLE}, textarea, input[type="text"], input[type="search"], input[type="url"]`;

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
  if (tag === 'TEXTAREA' || el.isContentEditable || role === 'textbox') {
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
  // Attribute-based heuristic: name, id, autocomplete, placeholder, aria-label
  const hay = [el.name, el.id, el.getAttribute('autocomplete'),
                el.getAttribute('placeholder'), el.getAttribute('aria-label'),
                el.getAttribute('data-testid')].filter(Boolean).join(' ');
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
];

// Webmail toolbars (SnappyMail, Roundcube) make Send an <a class="btn">, not a <button>.
function buttonOf(el) {
  return el?.closest?.('button,[role="button"],[type="button"],[type="submit"],a') || el;
}

function isSendButton(el) {
  if (!el) return false;
  const target = buttonOf(el);
  // Buttons that open a dialog or menu are UI controls, not message-send triggers.
  // e.g. Discord's "Send a gift" button has aria-haspopup="dialog".
  const popup = (target.getAttribute('aria-haspopup') || '').toLowerCase();
  if (popup === 'dialog' || popup === 'menu' || popup === 'true' || popup === 'tree' || popup === 'grid') return false;
  if (SEND_BTN_SELECTORS.some(s => { try { return target.matches(s); } catch { return false; } })) return true;
  // Telegram's media caption dialogs label their Send button only with its text.
  const text = target.matches('button,[role="button"],a') ? (target.textContent || '').trim().slice(0, 40) : '';
  const label = (target.getAttribute('aria-label') || target.getAttribute('title') || target.getAttribute('data-tooltip') || text).toLowerCase();
  // A link's text can be a whole chat-list entry ("…can you send me…"): its label must start with Send.
  const sendRe = target.matches('a:not([role="button"])') ? /^[^\p{L}\d]*(?:send\b|отправить)/u : /\bsend\b|^отправить/;
  // "send" must appear but not as "send a/an <noun>" (e.g. "Send a gift", "Send an image")
  if (sendRe.test(label) && !/\bsend\s+an?\s/i.test(label)) return true;
  // Forms and comment boxes on custom sites label it Submit, Post, Reply…, often on a
  // type=button that sends with fetch, so no submit event follows.
  const rule = getActivePlatformRule();
  return !!rule && !rule._builtin && /^(?:submit|post|reply|publish|comment)\b|^(?:опубликовать|ответить)/.test(label);
}

// ─── State ────────────────────────────────────────────────────────────────────

let skipNext          = false; // prevent modal re-entry after we re-trigger send
let pendingSend       = null;  // { editor, button|null, keyEvent|null, form|null, submitter|null }
let scanInProgress    = false; // block concurrent scan/replace cycles
let settings          = null;  // cached settings
let lastFocusedEditor = null;  // last editor that had focus — fallback for button clicks
let allowNextUserSend = null;  // { editor, text, expiresAt } — one real send after manual replay fallback
const pendingLexicalReplacements = new Map();
const checkedSendEvents = new WeakSet();

// Our own footer line ("One-time view of secrets: <url>", bold on Discord) is blanked to the same
// length before scanning, so offsets stay valid and text typed after it is still scanned.
const FOOTER_LINE_RE = /^(?:\*\*)?One-time view(?: of secrets)?:(?:\*\*)?[ \t]+https?:\/\/\S+[ \t]*$/gm;

function maskSecNoteFooter(text) {
  return text.replace(FOOTER_LINE_RE, line => ' '.repeat(line.length));
}

function getFooterForEditor(editor, url) {
  if (isDiscordEditor(editor)) return '\n**One-time view of secrets:** ' + url;
  return '\nOne-time view of secrets: ' + url;
}

function getEditorSecrets(editor) {
  const text = getEditorText(editor);
  if (!text || !text.trim()) return [];
  return findSecrets(maskSecNoteFooter(text), settings?.enabledPatterns, settings);
}

function editorWithSecretsInSameOriginFrames() {
  return pickEditorWithSecrets([...document.querySelectorAll('iframe')].flatMap(f => {
    try { return [...(f.contentDocument?.querySelectorAll(getActiveEditorQuery()) || [])]; } catch { return []; }
  }));
}

function pickEditorWithSecrets(nodes) {
  return pickBestEditor([...nodes].map(resolveEditorElement).filter(ed => ed && getEditorSecrets(ed).length));
}

// Mail composers send To, Subject and body together, and the field focused last (Subject) is often
// not the one holding the secret: look at every field the editor shares a container with the button.
function composerEditorWithSecrets(editor, button) {
  if (!editor || getEditorSecrets(editor).length) return editor;
  for (let el = button; el && el !== document.body; el = el.parentElement) {
    if (el.contains(editor)) {
      // The body may be in a same-origin iframe of the composer (Proton's RoosterJS, TinyMCE).
      const frameEditors = [...el.querySelectorAll('iframe')].flatMap(f => {
        try { return [...(f.contentDocument?.querySelectorAll(getActiveEditorQuery()) || [])]; } catch { return []; }
      });
      return pickEditorWithSecrets([...el.querySelectorAll(getActiveEditorQuery()), ...frameEditors]) || editor;
    }
  }
  return editor;
}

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

function markNextUserSend(editor) {
  if (!editor) return;
  allowNextUserSend = {
    editor,
    text: getEditorText(editor),
    expiresAt: Date.now() + 15_000,
  };
  if (isGuardedChatEditor(editor)) {
    editor.dataset.secnoteAllowSendOnce = '1';
  }
}

// The user's re-send after "Secure & Send" passes only while the composer still holds what was
// secured: a secret typed meanwhile is scanned like any other.
function allowedUserSendMatches(editor) {
  if (!allowNextUserSend) return false;
  const { editor: allowedEditor, text, expiresAt } = allowNextUserSend;
  if (editor !== allowedEditor || !allowedEditor.isConnected || Date.now() > expiresAt) return false;
  const currentText = getEditorText(editor);
  // Slate/React may revert our {SC:} replacement after we stored the text.
  // When that happens the stored text has our placeholders but the editor reverted —
  // the fetch interceptor (pendingFetchReplace) protects the outgoing payload, so allow through.
  return currentText === text || (text.includes('{SC:') && !currentText.includes('{SC:'));
}

function consumeAllowedUserSend(editor) {
  if (!allowNextUserSend) return false;
  const { editor: allowedEditor, expiresAt } = allowNextUserSend;
  if (!allowedEditor?.isConnected || Date.now() > expiresAt) {
    allowNextUserSend = null;
    return false;
  }
  if (editor !== allowedEditor) return false;
  const ok = allowedUserSendMatches(editor);
  // The page-world interceptor holds its own one-time pass; a changed text withdraws it too.
  if (!ok) delete editor.dataset.secnoteAllowSendOnce;
  allowNextUserSend = null;
  if (ok) hideManualSendHint();
  return ok;
}

function shouldUseManualSendFallback({ editor }) {
  // Discord (Slate): Slate may revert our DOM replacement, but the fetch interceptor
  // (pendingFetchReplace) catches the outgoing JSON body and protects it even when the
  // editor reverts. Manual send ensures the user's trusted Enter re-reads Slate's model.
  // WhatsApp (Lexical): a synthetic immediate re-send can race the editor model and
  // send stale/plaintext content. Leave the secured text visible and let the next
  // trusted user send go through.
  return !!(editor && (isDiscordEditor(editor) || isWhatsAppEditor(editor)));
}

function finishWithManualSendFallback(editor) {
  scanInProgress = false;
  hideButtonProgress();
  pendingSend = null;
  focusEditor(editor);
  markNextUserSend(editor);
  showManualSendHint(editor);
}

function safeSend(msg) {
  return new Promise((resolve, reject) => {
    try { chrome.runtime.sendMessage(msg, resolve); }
    catch (err) { reject(err); }
  });
}

async function loadSettings() {
  settings = await safeSend({ action: 'getSettings' }).catch(() => null);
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
// Sites switched on or off in Settings take effect in open tabs without a reload.
chrome.storage?.onChanged?.addListener((_, area) => { if (area === 'sync') loadSettings(); });

// ─── Re-trigger send after text replacement ───────────────────────────────────

// Apps act at different points of a press: Gmail's buttons on mouseup after mousedown, Telegram
// Web A's attachment Send on mousedown, most others on click. A replay goes through all of them.
let replayingPress = false;

function pressButton(btn) {
  const init = { bubbles: true, cancelable: true, composed: true, view: window, button: 0 };
  const pointer = { ...init, pointerType: 'mouse', isPrimary: true };
  replayingPress = true;
  try {
    btn.dispatchEvent(new PointerEvent('pointerdown', { ...pointer, buttons: 1 }));
    btn.dispatchEvent(new MouseEvent('mousedown', { ...init, buttons: 1 }));
    btn.dispatchEvent(new PointerEvent('pointerup', pointer));
    btn.dispatchEvent(new MouseEvent('mouseup', init));
    btn.click();
  } finally {
    replayingPress = false;
  }
}

function retriggerSend() {
  scanInProgress = false;
  hideButtonProgress();
  if (!pendingSend) return;
  const { button, editor, keyEvent, form, submitter } = pendingSend;
  pendingSend = null;

  if (shouldUseManualSendFallback({ editor, button, keyEvent, form })) {
    // Discord's submit path can use cached React/Slate state even after the editor
    // DOM is replaced. Leave the secured text in place and allow the user's next
    // real Enter/click to pass through without rescanning.
    finishWithManualSendFallback(editor);
    return;
  }

  // Allow interceptor.js (MAIN world) to pass through the programmatic re-send.
  // interceptor.js has its own click listener that re-checks secnoteSensitive — it doesn't
  // share bridge.js's skipNext flag. Without this, non-Discord platforms loop: interceptor
  // re-blocks the re-triggered click → secnote-guard-send-blocked fires → handlePageGuardSend
  // → triggerScan → second modal.
  if (editor && isGuardedChatEditor(editor)) {
    editor.dataset.secnoteAllowSendOnce = '1';
  }

  if (form) {
    try {
      if (typeof form.requestSubmit === 'function') {
        skipNext = true;
        if (submitter && submitter.form === form) form.requestSubmit(submitter);
        else form.requestSubmit();
        queueMicrotask(() => { if (skipNext) skipNext = false; });
      } else {
        HTMLFormElement.prototype.submit.call(form);
      }
    } catch {
      skipNext = false;
      HTMLFormElement.prototype.submit.call(form);
    }
  } else if (button) {
    pressButton(button);
  } else if (editor && keyEvent) {
    const parentOrigin = window !== window.top ? getParentOrigin() : null;
    if (parentOrigin) {
      // An editor frame of the page: ask the parent frame to re-trigger (it owns the send button)
      window.parent.postMessage({ __secnote: 'retriggerSend', keyEvent }, parentOrigin);
    } else {
      // Prefer clicking the send button — synthetic KeyboardEvents have isTrusted=false and
      // frameworks like Discord's Slate plugin reject them for the send action. A programmatic
      // button.click() is accepted by React regardless of isTrusted.
      // querySelectorAll + find(isSendButton) ensures we never accidentally click a button
      // that merely contains the word "Send" (e.g. Discord's "Send a gift" button).
      const btn = findSendButtonNear(editor) ||
        [...document.querySelectorAll(SEND_BTN_SELECTORS.join(','))].find(isSendButton) || null;
      if (btn) {
        pressButton(btn);
      } else {
        // The whole keystroke: some composers send on keypress (React onKeyPress, chatscope) or
        // check keyCode/which === 13 (jQuery-era apps).
        skipNext = true;
        const init = { key: keyEvent.key, code: 'Enter', keyCode: 13, which: 13, ctrlKey: keyEvent.ctrlKey,
          metaKey: keyEvent.metaKey, shiftKey: keyEvent.shiftKey, bubbles: true, cancelable: true, composed: true }; // composed: out of a shadow root, like a real key
        if (editor.dispatchEvent(new KeyboardEvent('keydown', init))) {
          editor.dispatchEvent(new KeyboardEvent('keypress', { ...init, charCode: 13 }));
        }
        editor.dispatchEvent(new KeyboardEvent('keyup', init));
      }
      queueMicrotask(() => { if (skipNext) skipNext = false; });
    }
  }
  // Manual scan (button=null, keyEvent=null, form=null): text replaced, user sends manually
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

  // ── Iframe → parent: re-trigger send (after modal confirm or Ctrl+Enter) ───
  if (e.data.__secnote === 'retriggerSend' && window === window.top) {
    if (![...document.querySelectorAll('iframe')].some(f => f.contentWindow === e.source)) return;
    if (!isActiveSite()) return;
    const btn = [...document.querySelectorAll(SEND_BTN_SELECTORS.join(','))].find(isSendButton) || null;
    if (btn) pressButton(btn);
  }
});

// ─── Manual scan from popup (works on any site, not gated by isActiveSite) ───

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.action === 'encryptSelection') {
    encryptSelection().then(sendResponse, err => sendResponse({ success: false, error: err?.message || 'Unknown error' }));
    return true;
  }
  // The service worker's share of the work for this tab's note (see solvePoW in background.js).
  if (msg.action === 'solvePow') {
    solvePowNonces(Uint8Array.from(msg.salt), msg.init).then(n => sendResponse(Array.from(n)), () => sendResponse(null));
    return true;
  }
  if (msg.action === 'manualScan') {
    const editor =
      resolveEditorElement(deepActiveElement()) ||
      (lastFocusedEditor?.isConnected ? lastFocusedEditor : null) ||
      pickBestEditor(document.querySelectorAll(getActiveEditorQuery())) ||
      findEditorInSameOriginFrames();
    if (editor) {
      triggerScan(editor, null, null);
    }
  }
});

// ─── Modal ────────────────────────────────────────────────────────────────────

let modalHost = null;
let modalKeyHandler = null;
let modalKeyDoc = null;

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

function buildModalHTML(secrets, defaultTtl) {
  const items = secrets.map((s, i) => `
    <li class="secret-item" data-idx="${i}">
      <input type="checkbox" id="s${i}" checked>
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
            <span id="ttlLabel">Link self-destructs after</span>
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

function showModal(secrets, editor, targetDoc = document, error = null) {
  hideModal();
  const ttl = settings?.ttl ?? 86400;

  modalHost = targetDoc.createElement('div');
  modalHost.id = 'secnote-guard-host';
  // A page's modal <dialog> (SnappyMail's compose window) makes everything outside it inert, so
  // the confirmation goes inside it; the composer, inside it too, stays editable for the replacement.
  let pageModal = null;
  try { pageModal = editor?.closest?.('dialog:modal') || [...targetDoc.querySelectorAll('dialog:modal')].pop() || null; } catch {}
  (pageModal || targetDoc.documentElement).appendChild(modalHost);

  const shadow = modalHost.attachShadow({ mode: 'open' });
  shadow.innerHTML = `<style>${MODAL_CSS}</style>${buildModalHTML(secrets, ttl)}`;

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

  const cancelScan = () => { scanInProgress = false; pendingSend = null; hideButtonProgress(); hideModal(); focusEditor(editor); };
  overlay.addEventListener('click', e => { if (e.target === overlay) cancelScan(); });
  closeBtn.addEventListener('click', cancelScan);
  cancelBtn.addEventListener('click', cancelScan);
  // Escape cancels wherever the focus is (it usually stays in the page's composer), and the page
  // does not see that key press.
  modalKeyHandler = e => {
    if (e.key !== 'Escape' || cancelBtn.disabled) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    cancelScan();
  };
  modalKeyDoc = targetDoc;
  targetDoc.addEventListener('keydown', modalKeyHandler, true);

  sendAsIs.addEventListener('click', () => {
    hideModal();
    retriggerSend();
  });

  // Only the user may create notes: the dialog's shadow root is open to the page, and a script
  // there could click Secure itself and read the server address from the inserted link.
  secureBtn.addEventListener('click', async e => {
    if (!e.isTrusted) return;
    const selectedIndices = checkboxes.reduce((acc, cb, i) => {
      if (cb.checked) acc.push(i);
      return acc;
    }, []);

    if (selectedIndices.length === 0) { retriggerSend(); hideModal(); return; }

    secureBtn.disabled = sendAsIs.disabled = cancelBtn.disabled = closeBtn.disabled = true;
    progress.classList.add('visible');
    errorBox.classList.remove('visible');

    const chosenTtl = parseInt(shadow.querySelector('input[name=ttl]:checked')?.value || String(ttl), 10);
    const selected = selectedIndices.map(i => secrets[i]);
    const { numbered, bundleText } = buildBundle(selected, getEditorText(editor));

    progressMsg.textContent = `Securing ${numbered.filter((s,i,a) => a.findIndex(x=>x.value===s.value)===i).length} secret(s)…`;

    let resp;
    try {
      resp = await safeSend({ action: 'secureText', text: bundleText, ttl: chosenTtl });
    } catch {
      progress.classList.remove('visible');
      errorBox.textContent = 'Extension was reloaded — please refresh this page.';
      errorBox.classList.add('visible');
      secureBtn.disabled = sendAsIs.disabled = cancelBtn.disabled = closeBtn.disabled = false;
      return;
    }

    const failed = resp?.success ? null : (resp?.error || 'Unknown error');

    progress.classList.remove('visible');

    if (failed) {
      errorBox.textContent = `Error: ${failed}`;
      errorBox.classList.add('visible');
      secureBtn.disabled = sendAsIs.disabled = cancelBtn.disabled = closeBtn.disabled = false;
      return;
    }

    const replaced = await applyBundleToEditorAsync(editor, numbered, resp.url);
    if (!replaced) {
      progress.classList.remove('visible');
      const detail = editor.dataset.secnoteLastReplaceError;
      errorBox.textContent = detail
        ? `Could not replace the secret in this composer (${detail}). The message was not sent.`
        : 'Could not replace the secret in this composer. The message was not sent.';
      errorBox.classList.add('visible');
      secureBtn.disabled = sendAsIs.disabled = cancelBtn.disabled = closeBtn.disabled = false;
      return;
    }
    hideModal();
    setTimeout(retriggerSend, 80);
  });
}

function hideModal() {
  if (modalHost) { modalHost.remove(); modalHost = null; }
  if (modalKeyHandler) { modalKeyDoc?.removeEventListener('keydown', modalKeyHandler, true); modalKeyHandler = modalKeyDoc = null; }
}

// The dialog of a frame's script can sit in this document (iframe composers), so match it by id.
function isEventFromExtensionUi(e) {
  const path = typeof e.composedPath === 'function' ? e.composedPath() : [];
  return path.some(n => n === modalHost || n?.id === 'secnote-guard-host');
}

// ─── Bundle helpers ───────────────────────────────────────────────────────────

// Signal the MAIN-world interceptor to repair the next outgoing app payload.
// Some chat apps send from an internal model, a worker, or a request body built
// before our visible DOM update has fully propagated.
// window.origin, not location.origin: in an about:blank composer frame (Proton) location.origin is
// "null" while the document has its parent's origin, and postMessage to "null" throws.
function postFetchReplace(numbered, url) {
  try {
    window.postMessage({
      __secnote_fetch_replace: true,
      numbered: numbered.map(s => ({ value: s.value, placeholder: s.placeholder })),
      url,
      host: getPlatformId(),
    }, window.origin);
  } catch {} // an opaque-origin frame; the replacement in the editor still runs
}

async function secureOne(value, ttl) {
  return safeSend({ action: 'secureText', text: value, ttl });
}

// Assign sequential SC IDs, deduplicating by value, after any {SC:NNNN} already in the
// message (an earlier secured part keeps its own link and numbers).
// Returns secrets annotated with { scId, placeholder } plus the bundle text.
function buildBundle(secrets, messageText = '') {
  const valueToId = new Map();
  let counter = Math.max(0, ...[...messageText.matchAll(/\{SC:(\d{4})\}/g)].map(m => Number(m[1])));
  const numbered = secrets.map(s => {
    if (!valueToId.has(s.value)) valueToId.set(s.value, ++counter);
    const scId = String(valueToId.get(s.value)).padStart(4, '0');
    return { ...s, scId, placeholder: `{SC:${scId}}` };
  });
  const seen = new Set();
  const lines = [];
  for (const s of numbered) {
    if (!seen.has(s.value)) {
      seen.add(s.value);
      lines.push(`SC:${s.scId} [${s.type}]: ${s.value}`);
    }
  }
  return { numbered, bundleText: lines.join('\n') };
}

function applyBundleToText(text, numberedSecrets, url, editor = null) {
  const sorted = [...numberedSecrets].sort((a, b) => b.start - a.start);
  for (const s of sorted) {
    text = text.slice(0, s.start) + s.placeholder + text.slice(s.end);
  }
  return text.trimEnd() + getFooterForEditor(editor, url);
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

function hasUnprotectedSecrets(editor, numberedSecrets) {
  const current = getEditorText(editor);
  return numberedSecrets.some(s => s.value && current.includes(s.value));
}

function dispatchModelReplacementEvents(editor, text) {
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
      if (getEditorText(editor).includes('{SC:')) {
        editor.dispatchEvent(new win.Event('input', { bubbles: true, composed: true }));
        return true;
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
  return false;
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

function isSecuredEditorText(editor, numberedSecrets) {
  const current = getEditorText(editor);
  return current.includes('{SC:') && !hasUnprotectedSecrets(editor, numberedSecrets);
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

function replaceLexicalText(editor, text, numberedSecrets) {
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
  return isSecuredEditorText(editor, numberedSecrets);
}

async function replaceLexicalTextAsync(editor, text, numberedSecrets) {
  const originalText = getEditorText(editor);

  if (await requestPageLexicalReplaceAsync(editor, text)) {
    return true;
  }

  if (getEditorText(editor) !== originalText) {
    restoreVisibleContent(editor, originalText);
  }
  return isSecuredEditorText(editor, numberedSecrets);
}

// Discord's Slate textbox may lack data-slate-editor.
function isSlateEditor(editor) {
  return editor.hasAttribute('data-slate-editor') ||
    (editor.getAttribute('role') === 'textbox' && (editor.className || '').toLowerCase().includes('slatetextarea'));
}

function replaceContentEditableText(editor, text, numberedSecrets = []) {
  const doc = editor.ownerDocument || document;
  const win = doc.defaultView || window;
  const lines = text.split('\n');
  editor.focus();

  // WhatsApp is Lexical-backed. Browser editing APIs can append into Lexical's
  // stale internal selection, so replacement is delegated to interceptor.js in
  // the page world where the Lexical editor object is reachable.
  if (editor.getAttribute('data-lexical-editor') === 'true' || isWhatsAppEditor(editor)) {
    return replaceLexicalText(editor, text, numberedSecrets);
  }

  if (!selectEditorContents(editor)) {
    editor.textContent = text;
    editor.dispatchEvent(new win.Event('input', { bubbles: true, composed: true }));
    return !hasUnprotectedSecrets(editor, numberedSecrets);
  }

  if (isPasteModelEditor(editor)) {
    dispatchModelReplacementEvents(editor, text);
    if (getEditorText(editor).includes('{SC:')) return !hasUnprotectedSecrets(editor, numberedSecrets);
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
    return !hasUnprotectedSecrets(editor, numberedSecrets); // re-checked after Slate renders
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
  if (!inserted || !isSecuredEditorText(editor, numberedSecrets)) dispatchModelReplacementEvents(editor, text);

  return isSecuredEditorText(editor, numberedSecrets);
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
//  • RoosterJS / generic contenteditable (ProtonMail…) — surgical TreeWalker replacement
//    preserves HTML structure (signatures, quotes) and avoids the heavy change pipeline that
//    causes "Editor is already disposed" on RoosterJS when full content is replaced.
const FORMATTING = 'b,strong,i,em,u,s,a,ul,ol,blockquote,pre,code,img,table,h1,h2,h3,h4,[style]';

function applyBundleToEditor(editor, numberedSecrets, url) {
  if (!editor.isContentEditable) {
    setEditorText(editor, applyBundleToText(getEditorText(editor), numberedSecrets, url, editor));
    updateDiscordEditorSensitivity(editor);
    return !hasUnprotectedSecrets(editor, numberedSecrets);
  }

  const doc = editor.ownerDocument;

  // ── Slate path ────────────────────────────────────────────────────────────────
  // data-slate-editor may be present with an empty value (falsy string) in newer
  // Slate builds, so check attribute presence rather than the dataset value.
  // Also cover Discord's Slate textbox which may lack the attribute entirely.
  const isModelDrivenChatEditor = isSlateEditor(editor) ||
    editor.getAttribute('data-lexical-editor') === 'true' ||
    isWhatsAppEditor(editor) ||
    isSlackEditor(editor) ||
    editor.matches('.ql-editor') || // Quill on any site drops a <div> appended to its root
    isTelegramEditor(editor) ||
    isPasteModelEditor(editor) ||
    // Any other plain-text composer may keep its own model that only sees typing-like edits
    // (Element's rich text composer); a mail body or formatted text keeps its formatting,
    // signature and quote with the text-node edit below.
    (!isMailComposer(editor) && !editor.querySelector(FORMATTING));
  if (isModelDrivenChatEditor) {
    const replaced = replaceContentEditableText(editor, applyBundleToText(getEditorText(editor), numberedSecrets, url, editor), numberedSecrets);
    updateDiscordEditorSensitivity(editor);
    return replaced;
  }

  // ── TreeWalker path (RoosterJS, generic) ─────────────────────────────────────
  const replacements = new Map();
  for (const s of numberedSecrets) {
    if (!replacements.has(s.value)) replacements.set(s.value, s.placeholder);
  }

  // Snapshot text nodes before mutating — live DOM changes (e.g. MutationObserver in Quill)
  // invalidate a live TreeWalker mid-walk and cause nodes to be skipped.
  const walker = doc.createTreeWalker(editor, NodeFilter.SHOW_TEXT);
  const textNodes = [];
  let node;
  while ((node = walker.nextNode())) textNodes.push(node);

  for (const textNode of textNodes) {
    let v = textNode.nodeValue;
    for (const [secret, placeholder] of replacements) {
      if (v.includes(secret)) v = v.split(secret).join(placeholder);
    }
    if (v !== textNode.nodeValue) textNode.nodeValue = v;
  }

  const footer = doc.createElement('div');
  footer.textContent = getFooterForEditor(editor, url).trim();
  editor.appendChild(footer);

  editor.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertText' }));
  updateDiscordEditorSensitivity(editor);
  return !hasUnprotectedSecrets(editor, numberedSecrets);
}

async function applyBundleToEditorAsync(editor, numberedSecrets, url) {
  // Arm the page-world network fallback before touching the editor: some editors (CKEditor 5)
  // run the app's Enter handler for inserted line breaks and send mid-replacement.
  postFetchReplace(numberedSecrets, url);
  let replaced;
  if (editor?.isContentEditable && isLexicalEditor(editor)) {
    const text = applyBundleToText(getEditorText(editor), numberedSecrets, url, editor);
    replaced = await replaceLexicalTextAsync(editor, text, numberedSecrets) && !hasUnprotectedSecrets(editor, numberedSecrets);
    updateDiscordEditorSensitivity(editor);
  } else {
    if (editor?.isContentEditable) {
      // Model-driven editors pick up a programmatic DOM selection on the next selectionchange
      // task; inserting before that writes at the stale caret instead of replacing the text.
      focusEditor(editor);
      selectEditorContents(editor);
      await new Promise(r => setTimeout(r, 0));
    }
    replaced = applyBundleToEditor(editor, numberedSecrets, url);
    // Slate renders its model on a later frame; the DOM is then what the app sends.
    for (let i = 0; !replaced && editor?.isContentEditable && isSlateEditor(editor) && i < 40; i++) {
      await new Promise(r => setTimeout(r, 25));
      replaced = !hasUnprotectedSecrets(editor, numberedSecrets);
    }
  }
  if (!replaced) postFetchReplace([], ''); // disarm: the message is not sent
  return replaced;
}

// ─── Auto-replace (no modal) ──────────────────────────────────────────────────

async function autoReplaceAll(editor, secrets) {
  const ttl = settings?.ttl;

  try {
    const { numbered, bundleText } = buildBundle(secrets, getEditorText(editor));
    const resp = await secureOne(bundleText, ttl);
    if (!resp?.success) {
      showModal(secrets, editor, document, resp?.error || 'No response from the extension.');
      return;
    }
    const replaced = await applyBundleToEditorAsync(editor, numbered, resp.url);
    if (!replaced) {
      hideButtonProgress();
      scanInProgress = false;
      pendingSend = null;
      focusEditor(editor);
      const detail = editor.dataset.secnoteLastReplaceError;
      showManualSendHint(editor, detail ? `Secret was not replaced (${detail}).` : 'Secret was not replaced. Message not sent.');
      return;
    }
    setTimeout(retriggerSend, 80);
  } catch {
    hideButtonProgress();
    scanInProgress = false;
    pendingSend = null;
  }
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
  if (scanInProgress) return { success: false, error: 'SMP is busy, try again in a moment.' };
  const text = getEditorText(editor);
  const secrets = [];
  for (let i = text.indexOf(value); i !== -1; i = text.indexOf(value, i + value.length)) {
    secrets.push({ value, start: i, end: i + value.length, type: 'Selected text' });
  }
  if (!secrets.length) return { success: false, error: 'Select text within one paragraph.' };
  scanInProgress = true;
  try {
    const { numbered, bundleText } = buildBundle(secrets, text);
    const resp = await secureOne(bundleText, settings?.ttl);
    if (!resp?.success) return { success: false, error: resp?.error || 'No response from the extension.' };
    if (!(await applyBundleToEditorAsync(editor, numbered, resp.url))) {
      return { success: false, error: `The text was not replaced (${editor.dataset.secnoteLastReplaceError || 'editor refused'}).` };
    }
    return { success: true };
  } finally {
    scanInProgress = false;
  }
}

// ─── Button progress indicator ────────────────────────────────────────────────

let progressHost = null;

function showButtonProgress(button) {
  hideButtonProgress();
  const ref = button || [...document.querySelectorAll(SEND_BTN_SELECTORS.join(','))].find(isSendButton) || null;
  if (!ref) return;
  const rect = ref.getBoundingClientRect();

  progressHost = document.createElement('div');
  progressHost.id = 'secnote-btn-progress-host';
  document.documentElement.appendChild(progressHost);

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
  const GAP = 8;
  // Prefer above the button; fall back to below if near top of viewport
  if (rect.top > 48) {
    pill.style.top  = (rect.top - 36 - GAP) + 'px';
  } else {
    pill.style.top  = (rect.bottom + GAP) + 'px';
  }
  // Align left edge with button, clamp to viewport
  const left = Math.min(rect.left, window.innerWidth - 220);
  pill.style.left = Math.max(8, left) + 'px';
}

function hideButtonProgress() {
  if (progressHost) { progressHost.remove(); progressHost = null; }
}

let manualSendHintHost = null;

function showManualSendHint(editor, message = 'Secured. Press Enter or Send again.') {
  hideManualSendHint();
  const rect = editor?.getBoundingClientRect?.();
  manualSendHintHost = document.createElement('div');
  manualSendHintHost.id = 'secnote-manual-send-hint-host';
  document.documentElement.appendChild(manualSendHintHost);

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
        pointer-events: none; white-space: nowrap;
      }
      .hint svg { width: 14px; height: 14px; color: var(--accent); flex: none; }
    </style>
    <div class="hint" role="status">${LOCK_SVG}${escHtml(message)}</div>`;

  const hint = shadow.querySelector('.hint');
  const top = rect ? Math.max(8, rect.top - 38) : 12;
  const left = rect ? Math.max(8, Math.min(rect.left, window.innerWidth - 260)) : 12;
  hint.style.top = `${top}px`;
  hint.style.left = `${left}px`;
  setTimeout(hideManualSendHint, 4000);
}

function hideManualSendHint() {
  if (manualSendHintHost) {
    manualSendHintHost.remove();
    manualSendHintHost = null;
  }
}

// ─── Scan button (removed — detection is automatic on Send) ──────────────────

// ─── Core scan + intercept logic ──────────────────────────────────────────────

function triggerScan(editor, button, keyEvent, form = null, submitter = null, precomputedSecrets = null) {
  if (!editor) return;
  if (scanInProgress) return; // drop extra presses while a cycle is running
  const hasSendAction = !!(button || keyEvent || form);
  pendingSend = { editor, button, keyEvent, form, submitter };

  const text = getEditorText(editor);
  if (!text || !text.trim()) {
    if (hasSendAction) retriggerSend();
    else pendingSend = null;
    return;
  }

  // Strip our own footer before scanning so the SecNote URL (which contains
  // high-entropy strings) never triggers another replacement cycle.
  const secrets = precomputedSecrets ?? findSecrets(maskSecNoteFooter(text), settings?.enabledPatterns, settings);
  if (secrets.length === 0) {
    if (hasSendAction) retriggerSend();
    else pendingSend = null;
    return;
  }

  scanInProgress = true;
  showButtonProgress(button);
  if (settings?.autoReplace) {
    autoReplaceAll(editor, secrets);
  } else {
    // A send from a composer in a same-origin iframe (Proton's body): the dialog covers the page,
    // not the frame.
    let targetDoc = document;
    try { if (window !== window.top && window.parent?.document) targetDoc = window.parent.document; } catch {}
    showModal(secrets, editor, targetDoc);
  }
}

// ─── Event interception ───────────────────────────────────────────────────────

function handleSendKeydown(e) {
  if (checkedSendEvents.has(e)) return;
  checkedSendEvents.add(e);

  if (skipNext) { skipNext = false; return; }
  if (!isSendKeyEvent(e)) return;
  if (scanInProgress) { e.stopImmediatePropagation(); e.preventDefault(); return; }

  let editor = resolveEventEditor(e);
  if (!editor) return;
  if (consumeAllowedUserSend(editor)) return;
  if (e.ctrlKey || e.metaKey) editor = composerEditorWithSecrets(editor, findSendButtonNear(editor));

  const secrets = getEditorSecrets(editor);
  if (secrets.length === 0) return;

  e.stopImmediatePropagation();
  e.preventDefault();

  const keyEvent = { key: e.key, ctrlKey: e.ctrlKey, metaKey: e.metaKey, shiftKey: e.shiftKey };
  // Enter in a single-line form field submits the form; a replayed key event would not.
  const form = editor.tagName === 'INPUT' ? editor.form : null;
  triggerScan(editor, null, keyEvent, form, null, secrets);
}

window.addEventListener('keydown', handleSendKeydown, true);
document.addEventListener('keydown', handleSendKeydown, true);

function handlePageGuardSend(e) {
  if (scanInProgress || !isActiveSite()) return;
  const editor = resolveEventEditor(e);
  if (!editor) return;
  // Prefer secrets forwarded by interceptor.js (MAIN world) via event detail — this works
  // even when bridge.js's own scan can't see the editor (e.g. Teams cross-origin iframe,
  // hostname mismatch, or transient isolated-world detector unavailability).
  let detailSecrets = null;
  try {
    detailSecrets = Array.isArray(e.detail?.secrets) && e.detail.secrets.length > 0
      ? e.detail.secrets.map(s => ({ ...s }))
      : null;
  } catch {}
  const secrets = detailSecrets ?? getEditorSecrets(editor);
  updateDiscordEditorSensitivity(editor);
  if (secrets.length === 0) return;
  const keyEvent = { key: 'Enter', ctrlKey: false, metaKey: false, shiftKey: false };
  triggerScan(editor, null, keyEvent, null, null, secrets);
}

document.addEventListener('secnote-guard-send-blocked', handlePageGuardSend, true);
document.addEventListener('secnote-guard-discord-send', handlePageGuardSend, true);

document.addEventListener('input', e => {
  const editor = resolveEventEditor(e);
  updateDiscordEditorSensitivity(editor);
}, true);

// Gmail sends on mouseup, Telegram Web A's attachment dialog on mousedown and React Aria buttons on
// pointerup, all before the click. So every event of a press on a send button whose composer holds
// a secret is held back, and the dialog opens on its click, where the replay picks up.
function handleSendButtonPress(e) {
  if (replayingPress || isEventFromExtensionUi(e)) return;
  const isClick = e.type === 'click';
  if (!isClick && e.button !== 0) return;
  if (isClick && skipNext) { skipNext = false; return; }
  const target = eventTarget(e);
  if (scanInProgress) {
    if (isClick || isSendButton(target)) { e.stopImmediatePropagation(); e.preventDefault(); }
    return;
  }
  if (!getActivePlatformRule()) return;
  if (!isSendButton(target)) return;

  const button = buttonOf(target);
  // No composer next to the button: one in a same-origin child frame may hold the secret (it is
  // read directly; frames of other origins guard their own composers). If none does, the button
  // has no message behind it ("Send feedback", LinkedIn's "Send without a note") and works as usual.
  const editor = composerEditorWithSecrets(findEditorNearButton(target), button) || editorWithSecretsInSameOriginFrames();

  if (editor) {
    // After "Secure & Send" on Discord (manual re-send path), allowNextUserSend is set: the
    // user's re-send goes through if the text is still what was secured (checked on every event of
    // the press, used up by its click).
    if (allowNextUserSend?.editor === editor && (isClick ? consumeAllowedUserSend(editor) : allowedUserSendMatches(editor))) return;
    const secrets = getEditorSecrets(editor);
    if (secrets.length === 0) return;
    e.stopImmediatePropagation();
    e.preventDefault();
    if (isClick) triggerScan(editor, button, null, null, null, secrets);
  }
}

for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
  window.addEventListener(type, handleSendButtonPress, true);
}

window.addEventListener('submit', e => {
  if (skipNext) { skipNext = false; return; }
  if (scanInProgress) { e.stopImmediatePropagation(); e.preventDefault(); return; }
  if (!isActiveSite()) return;

  const form = e.target;
  if (!form) return;

  // The form's field that holds a secret (a subject line can sit next to the message body)
  const editor = pickEditorWithSecrets(form.querySelectorAll(getActiveEditorQuery()));
  if (!editor) return;

  const secrets = getEditorSecrets(editor);
  if (secrets.length === 0) return;

  e.preventDefault();
  e.stopImmediatePropagation();

  triggerScan(editor, null, null, form, e.submitter || null, secrets);
}, true);

// Walk up from editor to find the nearest send button in the same composer container.
function findSendButtonNear(editor) {
  let el = editor;
  for (let i = 0; i < 15; i++) {
    if (!el || el === document.body) break;
    for (const sel of SEND_BTN_SELECTORS) {
      try {
        const btn = el.querySelector(sel);
        if (btn && isSendButton(btn)) return btn;
      } catch {}
    }
    el = el.parentElement;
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
    updateDiscordEditorSensitivity(editor);
  }
});
