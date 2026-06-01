'use strict';

(() => {
  if (window.__secnotePageInterceptorInstalled) return;
  window.__secnotePageInterceptorInstalled = true;

  const secnoteMessageToken =
    (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function')
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2)}`;

  function isDiscordHost() {
    return /^discord\.com$/i.test(location.hostname);
  }

  function isSlackHost() {
    return /^app\.slack\.com$/i.test(location.hostname);
  }

  function isTelegramHost() {
    return /^web\.telegram\.org$/i.test(location.hostname);
  }

  function isTeamsHost() {
    return /^teams\.live\.com$/i.test(location.hostname);
  }

  function isWhatsAppHost() {
    return /^web\.whatsapp\.com$/i.test(location.hostname);
  }

  function getPlatformId() {
    if (isDiscordHost()) return 'discord';
    if (isSlackHost()) return 'slack';
    if (isTelegramHost()) return 'telegram';
    if (isTeamsHost()) return 'teams';
    if (isWhatsAppHost()) return 'whatsapp';
    return 'unknown';
  }

  function isPatchableMessageHost() {
    return isDiscordHost() || isSlackHost() || isTelegramHost() || isTeamsHost() || isWhatsAppHost();
  }

  // Matches SecNote-protected placeholders in the form `{SC:...}` so they are not re-processed as raw secrets.
  const ALREADY_PROTECTED_RE = /^\{SC:[^}]+\}$/;
  const FOOTER_MARKERS = [
    '\n**One-time view of secrets:**',
    '\n**One-time view of secrets:',
    '\nOne-time view of secrets:',
    '\nOne-time view:',
  ];
  const STAT_ENTROPY_MAP = { low: 4.0, medium: 3.5, high: 3.0 };
  let settings = null;
  let lastFocusedEditor = null;

  function findSecrets(text) {
    const detector = globalThis.SecNoteSecretDetector;
    if (!detector?.findSecrets) return [];
    const enabled = Array.isArray(settings?.enabledPatterns) ? new Set(settings.enabledPatterns) : null;
    const statEnabled = settings?.statEnabled !== false;
    const sensitivity = settings?.statSensitivity ?? 'medium';
    const minEntropy = STAT_ENTROPY_MAP[sensitivity] ?? 3.5;
    const statisticalTier = {
      enabled: statEnabled && (!enabled || enabled.has('high_entropy_token')),
      minEntropy,
      minEntropyWithContext: Math.min(minEntropy, 3.0),
    };
    return detector
      .findSecrets(text, { maxInputChars: 250_000, statisticalTier })
      .filter(s => !enabled || enabled.has(s.id) || (s.id === 'inline_credential' && enabled.has('high_entropy_token')))
      .filter(s => !ALREADY_PROTECTED_RE.test(s.value));
  }

  function stripSecNoteFooter(text) {
    let first = -1;
    for (const marker of FOOTER_MARKERS) {
      const idx = text.indexOf(marker);
      if (idx !== -1 && (first === -1 || idx < first)) first = idx;
    }
    return first === -1 ? text : text.slice(0, first);
  }

  function getEditorText(editor) {
    if (!editor) return '';
    if (editor.tagName === 'TEXTAREA' || editor.tagName === 'INPUT') return editor.value || '';
    return editor.innerText || editor.textContent || '';
  }

  function getEditorSecrets(editor) {
    const text = stripSecNoteFooter(getEditorText(editor));
    if (!text.trim()) return [];
    return findSecrets(text);
  }

  function isPlainSendEnter(event) {
    return event.key === 'Enter' &&
      !event.shiftKey &&
      !event.ctrlKey &&
      !event.metaKey &&
      !event.altKey;
  }

  // ─── Editor detection ──────────────────────────────────────────────────────

  function isDiscordEditor(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return false;
    if (node.tagName === 'TEXTAREA') return true;
    if (node.getAttribute('contenteditable') !== 'true') return false;
    if (node.dataset?.slateEditor === 'true') return true;
    const role = (node.getAttribute('role') || '').toLowerCase();
    const cls = (node.className || '').toString().toLowerCase();
    return role === 'textbox' && cls.includes('slatetextarea');
  }

  function isSlackEditor(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return false;
    if (node.getAttribute('contenteditable') !== 'true') return false;

    const role = (node.getAttribute('role') || '').toLowerCase();
    if (role !== 'textbox') return false;

    const cls = (node.className || '').toString().toLowerCase();
    // Slack uses Quill or custom rich text editors
    return cls.includes('ql-editor') ||
           cls.includes('c-texty_input') ||
           cls.includes('texty') ||
           cls.includes('message_input') ||
           node.getAttribute('data-qa') === 'texty_input' ||
           node.getAttribute('data-feat') === 'composer' ||
           node.closest('.c-message__editor') !== null ||
           node.closest('[data-qa="message_input"]') !== null;
  }

  function isTelegramEditor(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return false;
    if (node.getAttribute('contenteditable') !== 'true') return false;
    const cls = (node.className || '').toString().toLowerCase();
    return cls.includes('input-message-input') || node.hasAttribute('data-peer-id');
  }

  function isTeamsEditor(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return false;
    if (node.getAttribute('contenteditable') !== 'true') return false;
    const role = (node.getAttribute('role') || '').toLowerCase();
    const cls = (node.className || '').toString().toLowerCase();
    return role === 'textbox' && (
      node.getAttribute('data-tid') === 'ckeditor' ||
      node.getAttribute('data-shortcut-context') === 'compose-field' ||
      cls.includes('ck-editor__editable') ||
      cls.includes('ck-content')
    );
  }

  function isWhatsAppEditor(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return false;
    if (node.getAttribute('contenteditable') !== 'true') return false;
    return node.getAttribute('data-lexical-editor') === 'true' ||
      node.getAttribute('data-testid') === 'conversation-compose-box-input';
  }

  function findEditorFromEvent(event, predicate) {
    if (predicate(event.target)) return event.target;
    const path = typeof event.composedPath === 'function' ? event.composedPath() : [];
    for (const node of path) {
      if (predicate(node)) return node;
    }
    return predicate(document.activeElement) ? document.activeElement : null;
  }

  function resolveMessageEditor(event) {
    if (isDiscordHost()) {
      return findEditorFromEvent(event, isDiscordEditor);
    }

    if (isSlackHost()) {
      return findEditorFromEvent(event, isSlackEditor);
    }

    if (isTelegramHost()) {
      return findEditorFromEvent(event, isTelegramEditor);
    }

    if (isTeamsHost()) {
      return findEditorFromEvent(event, isTeamsEditor);
    }

    if (isWhatsAppHost()) {
      return findEditorFromEvent(event, isWhatsAppEditor);
    }

    return null;
  }

  // ─── WhatsApp Lexical replacement ─────────────────────────────────────────

  function findLexicalEditorValue(value, seen = new WeakSet(), depth = 0) {
    if (!value || (typeof value !== 'object' && typeof value !== 'function')) return null;
    if (seen.has(value) || depth > 2) return null;
    seen.add(value);

    if (
      typeof value.getEditorState === 'function' &&
      typeof value.setEditorState === 'function' &&
      typeof value.parseEditorState === 'function'
    ) {
      return value;
    }

    const candidateKeys = ['_editor', '__editor', 'editor', 'current', 'value'];
    for (const key of candidateKeys) {
      let nested;
      try { nested = value[key]; } catch { continue; }
      const found = findLexicalEditorValue(nested, seen, depth + 1);
      if (found) return found;
    }

    return null;
  }

  function getLexicalEditorFromDom(root) {
    if (root?.__lexicalEditor) return root.__lexicalEditor;

    const scanNode = node => {
      const candidateKeys = [
        '__lexicalEditor',
        '_lexicalEditor',
        '__editor',
        '_editor',
        'editor',
        'current',
        'value'
      ];
      const candidatePrefixes = ['__reactFiber$', '__reactProps$', '__reactContainer$'];
      for (const key of candidateKeys) {
        let value;
        try { value = node[key]; } catch { continue; }
        const found = findLexicalEditorValue(value);
        if (found) return found;
      }
      let enumerableKeys = [];
      try { enumerableKeys = Object.keys(node); } catch {}
      for (const key of enumerableKeys) {
        if (!candidatePrefixes.some(prefix => key.startsWith(prefix))) continue;
        let value;
        try { value = node[key]; } catch { continue; }
        const found = findLexicalEditorValue(value);
        if (found) return found;
      }
      return null;
    };

    const direct = scanNode(root);
    if (direct) return direct;

    const descendants = root.querySelectorAll ? root.querySelectorAll('*') : [];
    for (const node of descendants) {
      const found = scanNode(node);
      if (found) return found;
    }

    for (let node = root.parentElement; node; node = node.parentElement) {
      const found = scanNode(node);
      if (found) return found;
    }
    return null;
  }

  function findFirstJsonNode(node, predicate) {
    if (!node || typeof node !== 'object') return null;
    if (predicate(node)) return node;
    const children = Array.isArray(node.children) ? node.children : [];
    for (const child of children) {
      const found = findFirstJsonNode(child, predicate);
      if (found) return found;
    }
    return null;
  }

  function getLexicalJsonText(node) {
    if (!node || typeof node !== 'object') return '';
    if (node.type === 'linebreak') return '\n';
    if (typeof node.text === 'string') return node.text;
    const children = Array.isArray(node.children) ? node.children : [];
    return children.map(getLexicalJsonText).join('');
  }

  function getLexicalJsonPlainText(stateJson) {
    const root = stateJson?.root;
    const children = Array.isArray(root?.children) ? root.children : [];
    return children.map(getLexicalJsonText).join('\n');
  }

  function makeLexicalTextNode(template, text) {
    return {
      detail: typeof template?.detail === 'number' ? template.detail : 0,
      format: typeof template?.format === 'number' ? template.format : 0,
      mode: typeof template?.mode === 'string' ? template.mode : 'normal',
      style: typeof template?.style === 'string' ? template.style : '',
      text,
      type: typeof template?.type === 'string' ? template.type : 'text',
      version: typeof template?.version === 'number' ? template.version : 1,
    };
  }

  function makeLexicalLineBreakNode(template) {
    return {
      type: typeof template?.type === 'string' ? template.type : 'linebreak',
      version: typeof template?.version === 'number' ? template.version : 1,
    };
  }

  function makeLexicalInlineChildren(text, textTemplate, lineBreakTemplate) {
    const parts = String(text).split(/(\r?\n)/);
    const children = [];
    for (const part of parts) {
      if (!part) continue;
      if (part === '\n' || part === '\r\n') {
        children.push(makeLexicalLineBreakNode(lineBreakTemplate));
      } else {
        children.push(makeLexicalTextNode(textTemplate, part));
      }
    }
    return children;
  }

  function makeLexicalParagraphNode(template, text, textTemplate) {
    const paragraph = {
      direction: template && 'direction' in template ? template.direction : 'ltr',
      format: template && 'format' in template ? template.format : '',
      indent: typeof template?.indent === 'number' ? template.indent : 0,
      type: typeof template?.type === 'string' ? template.type : 'paragraph',
      version: typeof template?.version === 'number' ? template.version : 1,
    };
    if (template && typeof template === 'object') {
      for (const key of Object.keys(template)) {
        if (!(key in paragraph) && key !== 'children') paragraph[key] = template[key];
      }
    }
    paragraph.children = Array.isArray(text) ? text : (text ? [makeLexicalTextNode(textTemplate, text)] : []);
    return paragraph;
  }

  function buildLexicalReplacementJson(editor, text) {
    const currentJson = editor.getEditorState().toJSON();
    const rootTemplate = currentJson?.root && typeof currentJson.root === 'object'
      ? currentJson.root
      : { type: 'root', version: 1, children: [], direction: null, format: '', indent: 0 };
    const paragraphTemplate = findFirstJsonNode(rootTemplate, node =>
      Array.isArray(node.children) && node.type !== 'root'
    ) || { type: 'paragraph', version: 1, direction: 'ltr', format: '', indent: 0, children: [] };
    const textTemplate = findFirstJsonNode(rootTemplate, node =>
      typeof node.text === 'string'
    ) || { type: 'text', version: 1, detail: 0, format: 0, mode: 'normal', style: '' };
    const lineBreakTemplate = findFirstJsonNode(rootTemplate, node =>
      node.type === 'linebreak'
    ) || { type: 'linebreak', version: 1 };
    const root = { ...rootTemplate };
    root.children = [
      makeLexicalParagraphNode(
        paragraphTemplate,
        makeLexicalInlineChildren(text, textTemplate, lineBreakTemplate),
        textTemplate,
      )
    ];
    return { ...currentJson, root };
  }

  function getRegisteredLexicalKlass(editor, type) {
    const entry = editor?._nodes?.get?.(type);
    return entry?.klass || (typeof entry === 'function' ? entry : null);
  }

  function getCurrentLexicalText(editor) {
    try {
      return getLexicalJsonPlainText(editor.getEditorState().toJSON()).replace(/\r\n/g, '\n');
    } catch {
      return '';
    }
  }

  function replaceWhatsAppViaInternalUpdate(editor, text) {
    let currentJson = null;
    try { currentJson = editor.getEditorState().toJSON(); } catch {}
    const rootTemplate = currentJson?.root && typeof currentJson.root === 'object'
      ? currentJson.root
      : null;
    const paragraphTemplate = findFirstJsonNode(rootTemplate, node =>
      Array.isArray(node.children) && node.type !== 'root'
    ) || { type: 'paragraph', direction: 'ltr', format: '', indent: 0 };
    const textTemplate = findFirstJsonNode(rootTemplate, node =>
      typeof node.text === 'string'
    ) || { type: 'text', detail: 0, format: 0, mode: 'normal', style: '' };

    const ParagraphKlass = getRegisteredLexicalKlass(editor, paragraphTemplate.type) ||
      getRegisteredLexicalKlass(editor, 'paragraph');
    const TextKlass = getRegisteredLexicalKlass(editor, textTemplate.type) ||
      getRegisteredLexicalKlass(editor, 'text');
    const LineBreakKlass = getRegisteredLexicalKlass(editor, 'linebreak');

    if (!ParagraphKlass || !TextKlass) return false;

    try {
      editor.update(() => {
        const state = editor._pendingEditorState || editor._editorState;
        const root = state?._nodeMap?.get?.('root');
        if (!root?.clear || !root?.append) throw new Error('missing root node');

        const paragraph = new ParagraphKlass();
        if (typeof paragraph.setDirection === 'function' && paragraphTemplate.direction) {
          paragraph.setDirection(paragraphTemplate.direction);
        }
        if (typeof paragraph.setFormat === 'function' && paragraphTemplate.format) {
          paragraph.setFormat(paragraphTemplate.format);
        }

        const children = [];
        const parts = String(text).split(/(\r?\n)/);
        for (const part of parts) {
          if (!part) continue;
          if (part === '\n' || part === '\r\n') {
            if (LineBreakKlass) children.push(new LineBreakKlass());
          } else {
            const textNode = new TextKlass(part);
            if (typeof textNode.setFormat === 'function' && typeof textTemplate.format === 'number') {
              textNode.setFormat(textTemplate.format);
            }
            if (typeof textNode.setStyle === 'function' && typeof textTemplate.style === 'string') {
              textNode.setStyle(textTemplate.style);
            }
            children.push(textNode);
          }
        }

        if (!children.length) children.push(new TextKlass(''));
        paragraph.append(...children);
        root.clear().append(paragraph);
        if (typeof paragraph.selectEnd === 'function') paragraph.selectEnd();
      }, { tag: 'secnote-replace', discrete: true });
      return getCurrentLexicalText(editor) === String(text).replace(/\r\n/g, '\n');
    } catch {
      return false;
    }
  }

  function replaceWhatsAppLexicalText(root, text) {
    const lexicalEditor = getLexicalEditorFromDom(root);
    root.dataset.secnoteLexicalReplaceError = '';
    if (!lexicalEditor) {
      root.dataset.secnoteLexicalReplaceError = 'no-lexical-editor';
      return false;
    }

    let previousState = null;
    try {
      previousState = lexicalEditor.getEditorState();
      const nextJson = buildLexicalReplacementJson(lexicalEditor, text);
      const nextState = lexicalEditor.parseEditorState(nextJson);
      lexicalEditor.setEditorState(nextState, { tag: 'secnote-replace' });
      try { root.focus({ preventScroll: true }); }
      catch { try { root.focus(); } catch {} }

      if (getCurrentLexicalText(lexicalEditor) === String(text).replace(/\r\n/g, '\n')) return true;

      try { lexicalEditor.setEditorState(previousState, { tag: 'secnote-restore' }); } catch {}
      if (replaceWhatsAppViaInternalUpdate(lexicalEditor, text)) {
        try { root.focus({ preventScroll: true }); }
        catch { try { root.focus(); } catch {} }
        return true;
      }
      try { lexicalEditor.setEditorState(previousState, { tag: 'secnote-restore' }); } catch {}
      root.dataset.secnoteLexicalReplaceError = 'verify-failed';
      return false;
    } catch {
      try { if (previousState) lexicalEditor.setEditorState(previousState, { tag: 'secnote-restore' }); } catch {}
      if (replaceWhatsAppViaInternalUpdate(lexicalEditor, text)) {
        try { root.focus({ preventScroll: true }); }
        catch { try { root.focus(); } catch {} }
        return true;
      }
      try { if (previousState) lexicalEditor.setEditorState(previousState, { tag: 'secnote-restore' }); } catch {}
      root.dataset.secnoteLexicalReplaceError = 'replace-throw';
      return false;
    }
  }

  function findWhatsAppEditorByReplaceId(id) {
    if (!id) return null;
    const editors = document.querySelectorAll('[contenteditable="true"][data-lexical-editor="true"], [data-testid="conversation-compose-box-input"]');
    for (const editor of editors) {
      if (editor.dataset?.secnoteLexicalReplaceId === id && isWhatsAppEditor(editor)) return editor;
    }
    return null;
  }

  document.addEventListener('secnote-whatsapp-lexical-replace', event => {
    if (!isWhatsAppHost()) return;
    const editor = isWhatsAppEditor(event.target)
      ? event.target
      : event.target?.closest?.('[contenteditable="true"][data-lexical-editor="true"]');
    if (!isWhatsAppEditor(editor)) return;

    event.preventDefault();
    event.stopImmediatePropagation();

    const text = editor.dataset.secnoteLexicalReplaceText || '';
    let ok = false;
    try { ok = replaceWhatsAppLexicalText(editor, text); } catch {}
    editor.dataset.secnoteLexicalReplaceResult = ok ? 'ok' : 'failed';
  }, true);

  function sendWhatsAppReplaceResult(id, editor, ok, error) {
    if (editor) {
      editor.dataset.secnoteLexicalReplaceResult = ok ? 'ok' : 'failed';
      editor.dataset.secnoteLexicalReplaceError = error || '';
      try {
        editor.dispatchEvent(new Event('secnote-whatsapp-lexical-replaced', {
          bubbles: true,
          composed: true,
        }));
      } catch {}
    }

    window.postMessage({
      __secnote: 'whatsappLexicalReplaced',
      secnoteMessageToken,
      id,
      ok,
      error,
    }, window.location.origin);
  }

  function handleWhatsAppLexicalReplaceRequest(id, text, editor) {
    editor = editor || findWhatsAppEditorByReplaceId(id);
    let ok = false;
    let error = 'editor-not-found';

    if (editor) {
      try {
        ok = replaceWhatsAppLexicalText(editor, String(text || ''));
        error = editor.dataset.secnoteLexicalReplaceError || (ok ? '' : 'replace-failed');
      } catch {
        error = 'replace-throw';
      }
    }

    sendWhatsAppReplaceResult(id, editor, ok, error);
  }

  window.addEventListener('message', event => {
    if (event.source !== window) return;
    if (event.origin !== window.location.origin) return;
    if (event.data?.__secnote !== 'whatsappLexicalReplace') return;
    if (!isWhatsAppHost()) return;
    handleWhatsAppLexicalReplaceRequest(event.data.id || '', event.data.text || '', null);
  }, true);

  document.addEventListener('secnote-whatsapp-lexical-replace-message', event => {
    if (!isWhatsAppHost()) return;
    const editor = isWhatsAppEditor(event.target)
      ? event.target
      : event.target?.closest?.('[contenteditable="true"][data-lexical-editor="true"]');
    if (!isWhatsAppEditor(editor)) return;

    event.preventDefault();
    event.stopImmediatePropagation();
    handleWhatsAppLexicalReplaceRequest(
      editor.dataset.secnoteLexicalReplaceId || '',
      editor.dataset.secnoteLexicalReplaceText || '',
      editor,
    );
  }, true);

  // ─── Send blocking + coordination ──────────────────────────────────────────

  function allowOnce(editor) {
    if (editor.dataset.secnoteAllowSendOnce !== '1') return false;
    delete editor.dataset.secnoteAllowSendOnce;
    return true;
  }

  function shouldBlock(editor) {
    if (!editor) return null;
    if (allowOnce(editor)) return null;
    if (editor.dataset.secnoteSensitive === '1') return [];
    const secrets = getEditorSecrets(editor);
    if (secrets.length === 0) return null;
    editor.dataset.secnoteSensitive = '1';
    return secrets;
  }

  function blockAndNotify(event, editor, secrets) {
    event.preventDefault();
    event.stopImmediatePropagation();

    // Pass the detected secrets in the event detail so bridge.js (isolated world)
    // can show the modal even if its own scan fails (e.g. Teams cross-origin iframe,
    // or timing differences between worlds).
    editor.dispatchEvent(new CustomEvent('secnote-guard-send-blocked', {
      bubbles: true,
      composed: true,
      detail: { host: getPlatformId(), secrets: secrets || [] }
    }));

    // Keep old Discord-specific event for backward compatibility
    if (isDiscordHost()) {
      editor.dispatchEvent(new CustomEvent('secnote-guard-discord-send', {
        bubbles: true,
        composed: true,
      }));
    }
  }

  // WeakSet deduplicates the same KeyboardEvent instance seen by both
  // window and document capture listeners.
  // Safe here: we do not retain event objects elsewhere, and WeakSet entries
  // do not keep keys alive, so processed events are collectible after dispatch.
  const checkedKeydownEvents = new WeakSet();

  function onKeydown(event) {
    if (checkedKeydownEvents.has(event)) return;
    checkedKeydownEvents.add(event);
    if (!isPlainSendEnter(event)) return;
    const editor = resolveMessageEditor(event);
    const secrets = shouldBlock(editor);
    if (secrets === null) return;
    blockAndNotify(event, editor, secrets);
  }

  window.addEventListener('keydown', onKeydown, true);
  document.addEventListener('keydown', onKeydown, true);

  const SEND_BTN_SELECTORS = [
    '[data-qa="texty_send_button"]',
    '.btn-send',
    'button.btn-send',
    '[class*="btn-send"]',
    '[data-testid*="send"]',
    '[aria-label*="Send"][role="button"]',
    '[aria-label*="Send"][type="button"]',
    'button[aria-label*="Send"]',
    '[aria-label*="Отправить"][role="button"]',
    'button[aria-label*="Отправить"]',
    'button[title*="Отправить"]',
    '[data-tooltip*="Send"]',
    '[data-tid="sendMessageCommands-send"]',
    '[data-tid*="send"][role="button"]',
  ];
  const SEND_BTN_SELECTOR_COMBINED = SEND_BTN_SELECTORS.join(',');

  function isSendButton(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return false;
    const target = node.closest?.('button,[role="button"],[type="button"],[type="submit"]') || node;
    const popup = (target.getAttribute('aria-haspopup') || '').toLowerCase();
    if (popup === 'dialog' || popup === 'menu' || popup === 'tree' || popup === 'grid') return false;
    try {
      if (target.matches(SEND_BTN_SELECTOR_COMBINED)) return true;
    } catch {}
    const label = (target.getAttribute('aria-label') || target.getAttribute('title') || target.getAttribute('data-tooltip') || '').toLowerCase();
    return /\bsend\b/.test(label) && !/\bsend\s+an?\s/i.test(label);
  }

  function isAnyPlatformEditor(node) {
    return isDiscordEditor(node) || isSlackEditor(node) || isTelegramEditor(node) ||
      isTeamsEditor(node) || isWhatsAppEditor(node);
  }

  function shadowParent(el) {
    const root = el?.getRootNode?.();
    return root instanceof ShadowRoot ? root.host : null;
  }

  function queryEditorInSubtree(root) {
    if (!root?.querySelector) return null;
    const el = root.querySelector('[contenteditable="true"], textarea');
    if (isAnyPlatformEditor(el)) return el;
    // One level of shadow root children (sufficient for shadow-DOM component models)
    if (root.shadowRoot) {
      const found = root.shadowRoot.querySelector('[contenteditable="true"], textarea');
      if (isAnyPlatformEditor(found)) return found;
    }
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
    let child = walker.nextNode();
    while (child) {
      if (child.shadowRoot) {
        const found = child.shadowRoot.querySelector('[contenteditable="true"], textarea');
        if (isAnyPlatformEditor(found)) return found;
      }
      child = walker.nextNode();
    }
    return null;
  }

  function findEditorNearButton(button) {
    if (lastFocusedEditor && document.contains(lastFocusedEditor)) {
      if (button?.contains?.(lastFocusedEditor) || lastFocusedEditor.contains?.(button)) return lastFocusedEditor;
      let scope = button;
      for (let i = 0; i < 20; i++) {
        if (!scope || scope === document.body) break;
        if (scope.contains?.(lastFocusedEditor)) return lastFocusedEditor;
        scope = scope.parentElement || shadowParent(scope);
      }
    }
    let el = button;
    for (let i = 0; i < 20; i++) {
      if (!el || el === document.body) break;
      const editor = queryEditorInSubtree(el);
      if (editor) return editor;
      el = el.parentElement || shadowParent(el);
    }
    return null;
  }

  window.addEventListener('click', event => {
    if (!isPatchableMessageHost()) return;
    if (!isSendButton(event.target)) return;
    const button = event.target.closest?.('button,[role="button"]') || event.target;
    const editor = findEditorNearButton(button);
    if (!editor || !document.contains(editor)) return;
    const secrets = shouldBlock(editor);
    if (secrets === null) return;
    blockAndNotify(event, editor, secrets);
  }, true);

  document.addEventListener('focusin', event => {
    const editor = resolveMessageEditor(event);
    if (editor) lastFocusedEditor = editor;
  }, true);

  // ─── Request interception ──────────────────────────────────────────────────

  let pendingFetchReplace = null;

  window.addEventListener('message', e => {
    if (e.source !== window) return;
    if (!e.data) return;
    if (e.data?.__secnote_settings === true) {
      settings = e.data.settings || null;
      return;
    }
    if (e.data?.__secnote_fetch_replace !== true) return;
    if (pendingFetchReplace) {
      pendingFetchReplace._cancelled = true;
      pendingFetchReplace._cancelReason = 'superseded';
      if (pendingFetchReplace._timeout) clearTimeout(pendingFetchReplace._timeout);
      if (pendingFetchReplace._usedTimeout) clearTimeout(pendingFetchReplace._usedTimeout);
      pendingFetchReplace = null;
    }

    const entry = {
      numbered: Array.isArray(e.data.numbered) ? e.data.numbered : [],
      url: e.data.url || '',
      host: e.data.host || getPlatformId()
    };

    entry._timeout = setTimeout(() => {
      if (pendingFetchReplace === entry) pendingFetchReplace = null;
      entry._timeout = null;
    }, 30_000);

    pendingFetchReplace = entry;
  });

  // ─── Draft clearing ────────────────────────────────────────────────────────

  function clearDiscordChannelDraft() {
    try {
      const match = location.pathname.match(/\/channels\/[^/]+\/(\d+)/);
      if (!match) return;
      const channelId = match[1];
      const raw = localStorage.getItem('DraftStore');
      if (!raw) return;
      const store = JSON.parse(raw);
      if (!store?._state) return;
      let changed = false;
      for (const guildKey of Object.keys(store._state)) {
        if (store._state[guildKey]?.[channelId]) {
          delete store._state[guildKey][channelId];
          changed = true;
        }
      }
      if (changed) localStorage.setItem('DraftStore', JSON.stringify(store));
    } catch {}
  }

  // ─── Body protection helpers ───────────────────────────────────────────────

  function getFooter(pending) {
    const url = pending.url || '';
    if (isDiscordHost() || pending.host === 'discord') {
      return '\n**One-time view of secrets:** ' + url;
    } else {
      return '\nOne-time view of secrets: ' + url;
    }
  }

  function getFooterMarkers(pending) {
    if (isDiscordHost() || pending.host === 'discord') {
      return ['**One-time view of secrets:**', '**One-time view of secrets:'];
    } else {
      return ['One-time view of secrets:', 'One-time view:'];
    }
  }

  function textIncludesCandidate(text, candidate) {
    if (!candidate) return false;
    if (text.includes(candidate)) return true;
    try { return text.includes(encodeURIComponent(candidate)); } catch { return false; }
  }

  function textHasProtectedValue(text, pending) {
    return pending.numbered.some(s =>
      textIncludesCandidate(text, s.value) ||
      textIncludesCandidate(text, s.placeholder)
    );
  }

  function protectTextValue(text, pending) {
    let out = text;

    // 1. Replace real secrets with placeholders
    for (const s of pending.numbered) {
      if (s.value && s.placeholder) {
        out = out.split(s.value).join(s.placeholder);
      }
    }

    // 2. Append footer if we still have protected content and a URL
    const alreadyHasFooter = out.includes(pending.url) ||
      getFooterMarkers(pending).some(marker => out.includes(marker));

    if (
      textHasProtectedValue(out, pending) &&
      pending.url &&
      !alreadyHasFooter
    ) {
      out = out.trimEnd() + getFooter(pending);
    }

    return out;
  }

  function protectJsonValue(value, pending) {
    if (typeof value === 'string') return protectTextValue(value, pending);
    if (Array.isArray(value)) return value.map(item => protectJsonValue(item, pending));
    if (value && typeof value === 'object') {
      const copy = { ...value };
      for (const key of Object.keys(copy)) copy[key] = protectJsonValue(copy[key], pending);
      return copy;
    }
    return value;
  }

  function protectUrlEncodedBody(body, pending) {
    try {
      // URLSearchParams accepts arbitrary strings; only treat plausible form data as URL-encoded.
      if (typeof body !== 'string' || (!body.includes('=') && !body.includes('&'))) return null;
      const params = new URLSearchParams(body);
      let changed = false;
      for (const key of [...params.keys()]) {
        const values = params.getAll(key);
        params.delete(key);
        for (const value of values) {
          let next;
          const trimmed = value.trim();
          if (
            (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
            (trimmed.startsWith('[') && trimmed.endsWith(']'))
          ) {
            try {
              const parsed = JSON.parse(value);
              next = JSON.stringify(protectJsonValue(parsed, pending));
            } catch {
              next = protectTextValue(value, pending);
            }
          } else {
            next = protectTextValue(value, pending);
          }
          if (next !== value) changed = true;
          params.append(key, next);
        }
      }
      return changed ? params.toString() : null;
    } catch {
      return null;
    }
  }

  function markReplacementUsed(pending) {
    if (!pending) return;
    // Consume immediately on first use to avoid extending shared lifetime
    // when the same pending object is reused by overlapping requests.
    const consumedNow = pendingFetchReplace === pending;
    if (consumedNow) {
      pendingFetchReplace = null;
      if (pending._timeout) clearTimeout(pending._timeout);
      pending._timeout = null;
    }
    if (pending._usedTimeout) {
      clearTimeout(pending._usedTimeout);
      pending._usedTimeout = null;
    }
    // Keep a lightweight fallback for local cleanup only when not already consumed.
    if (!consumedNow) {
      pending._usedTimeout = setTimeout(() => {
        if (pendingFetchReplace === pending) {
          pendingFetchReplace = null;
          if (pending._timeout) clearTimeout(pending._timeout);
          pending._timeout = null;
        }
        pending._usedTimeout = null;
      }, 5000);
    }
  }

  function finalizeReplacement(pending, replacement) {
    markReplacementUsed(pending);
    return replacement;
  }

  function isSkippableObject(value) {
    return (typeof Node !== 'undefined' && value instanceof Node) ||
      (typeof Window !== 'undefined' && value instanceof Window) ||
      (typeof Blob !== 'undefined' && value instanceof Blob) ||
      (typeof ArrayBuffer !== 'undefined' && value instanceof ArrayBuffer) ||
      (typeof DataView !== 'undefined' && value instanceof DataView) ||
      (typeof URLSearchParams !== 'undefined' && value instanceof URLSearchParams) ||
      (typeof FormData !== 'undefined' && value instanceof FormData) ||
      ArrayBuffer.isView(value);
  }

  function cloneObjectShell(value) {
    const proto = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null ? {} : Object.create(proto);
  }

  function protectStructuredValue(value, pending, seen = new WeakMap()) {
    if (typeof value === 'string') {
      const next = protectTextValue(value, pending);
      return { value: next, changed: next !== value };
    }

    if (Array.isArray(value)) {
      if (seen.has(value)) return { value: seen.get(value), changed: false };
      let changed = false;
      const out = [];
      seen.set(value, out);
      for (const item of value) {
        const next = protectStructuredValue(item, pending, seen);
        out.push(next.value);
        changed = changed || next.changed;
      }
      return { value: changed ? out : value, changed };
    }

    if (typeof Map !== 'undefined' && value instanceof Map) {
      if (seen.has(value)) return { value: seen.get(value), changed: false };
      let changed = false;
      const out = new Map();
      seen.set(value, out);
      for (const [key, item] of value.entries()) {
        const next = protectStructuredValue(item, pending, seen);
        out.set(key, next.value);
        changed = changed || next.changed;
      }
      return { value: changed ? out : value, changed };
    }

    if (value && typeof value === 'object' && !isSkippableObject(value)) {
      const keys = Object.keys(value);
      if (!keys.length) return { value, changed: false };
      if (seen.has(value)) return { value: seen.get(value), changed: false };
      let changed = false;
      const out = cloneObjectShell(value);
      seen.set(value, out);
      for (const key of keys) {
        const next = protectStructuredValue(value[key], pending, seen);
        out[key] = next.value;
        changed = changed || next.changed;
      }
      return { value: changed ? out : value, changed };
    }

    return { value, changed: false };
  }

  function replaceProtectedMessageBody(body, pending) {
    if (!pending || !isPatchableMessageHost()) return null;

    if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
      const raw = body.toString();
      if (!textHasProtectedValue(raw, pending)) return null;
      const nextBody = protectUrlEncodedBody(raw, pending);
      if (nextBody === null || nextBody === raw) return null;
      return finalizeReplacement(pending, new URLSearchParams(nextBody));
    }

    if (typeof FormData !== 'undefined' && body instanceof FormData) {
      let changed = false;
      const nextBody = new FormData();
      for (const [key, value] of body.entries()) {
        if (typeof value === 'string') {
          const nextValue = protectTextValue(value, pending);
          if (nextValue !== value) changed = true;
          nextBody.append(key, nextValue);
        } else if (typeof File !== 'undefined' && value instanceof File) {
          nextBody.append(key, value, value.name);
        } else {
          nextBody.append(key, value);
        }
      }
      return changed ? finalizeReplacement(pending, nextBody) : null;
    }

    if (typeof body !== 'string' || !textHasProtectedValue(body, pending)) return null;

    try {
      const protectedParsed = protectJsonValue(JSON.parse(body), pending);
      const nextBody = JSON.stringify(protectedParsed);
      if (nextBody === body) return null;
      return finalizeReplacement(pending, nextBody);
    } catch {
      const nextBody = protectUrlEncodedBody(body, pending);
      if (nextBody !== null && nextBody !== body) return finalizeReplacement(pending, nextBody);
      const nextText = protectTextValue(body, pending);
      if (nextText === body) return null;
      return finalizeReplacement(pending, nextText);
    }
  }

  function replaceProtectedPayload(payload) {
    const pending = pendingFetchReplace;
    if (!pending || !isPatchableMessageHost()) return null;

    const bodyReplacement = replaceProtectedMessageBody(payload, pending);
    if (bodyReplacement !== null) return bodyReplacement;

    // `replaceProtectedMessageBody` is authoritative for body-like payloads.
    // If it returned null, don't re-process these via structured fallback.
    if (
      typeof payload === 'string' ||
      (typeof URLSearchParams !== 'undefined' && payload instanceof URLSearchParams) ||
      (typeof FormData !== 'undefined' && payload instanceof FormData)
    ) {
      return null;
    }

    const structured = protectStructuredValue(payload, pending);
    if (!structured.changed) return null;
    return finalizeReplacement(pending, structured.value);
  }

  // ─── Fetch + XHR interception ──────────────────────────────────────────────

  function afterProtectedSend(responsePromise) {
    // Only clear Discord drafts for now
    if (isDiscordHost()) {
      responsePromise.then(() => setTimeout(clearDiscordChannelDraft, 300)).catch(() => {});
    }
  }

  function makeFetchProxy(base) {
    return async function secnoteFetchProxy(input, init) {
      // Skip non-http(s) absolute URLs (chrome-extension://, blob:, data:, …) — they can't carry secrets.
      // Relative URLs (e.g. "/api/messages") are intentionally allowed; in the browser they resolve
      // against the current origin and are expected to be normal app HTTP(S) endpoints.
      const url = typeof input === 'string' ? input : (input instanceof URL ? input.href : (input?.url ?? ''));
      if (url) {
        const colon = url.indexOf(':');
        if (colon === -1) {
          // Relative URL: no scheme to validate.
        } else {
          const scheme = url.slice(0, colon).toLowerCase();
          if (scheme !== 'http' && scheme !== 'https') return base.call(this, input, init);
        }
      }
      const replacedBody = replaceProtectedPayload(init?.body);
      if (replacedBody !== null) {
        const resp = base.call(this, input, { ...init, body: replacedBody });
        afterProtectedSend(resp);
        return resp;
      }
      return base.call(this, input, init);
    };
  }

  let _fetchBase = window.fetch;
  let _fetchProxy = makeFetchProxy(_fetchBase);

  Object.defineProperty(window, 'fetch', {
    get() { return _fetchProxy; },
    set(newFetch) { if (typeof newFetch !== 'function') return; _fetchBase = newFetch; _fetchProxy = makeFetchProxy(_fetchBase); },
    configurable: true,
  });

  // XHR patch (used by Slack and some Discord paths)
  const xhrSend = XMLHttpRequest.prototype.send;

  XMLHttpRequest.prototype.send = function secnoteXhrSend(body) {
    const replacedBody = replaceProtectedPayload(body);
    if (replacedBody !== null) {
      if (isDiscordHost()) {
        this.addEventListener('loadend', () => setTimeout(clearDiscordChannelDraft, 300), { once: true });
      }
      return xhrSend.call(this, replacedBody);
    }
    return xhrSend.call(this, body);
  };

  try {
    if (navigator.sendBeacon) {
      const beaconSend = navigator.sendBeacon.bind(navigator);
      navigator.sendBeacon = function secnoteSendBeacon(url, data) {
        const replacedBody = replaceProtectedPayload(data);
        if (replacedBody !== null) return beaconSend(url, replacedBody);
        return beaconSend(url, data);
      };
    }
  } catch {}

  try {
    if (window.WebSocket?.prototype?.send) {
      const wsSend = WebSocket.prototype.send;
      WebSocket.prototype.send = function secnoteWebSocketSend(data) {
        const replacedBody = replaceProtectedPayload(data);
        if (replacedBody !== null) {
          afterProtectedSend(Promise.resolve());
          return wsSend.call(this, replacedBody);
        }
        return wsSend.call(this, data);
      };
    }
  } catch {}

  function patchPostMessageTarget(proto) {
    if (!proto?.postMessage) return;
    const original = proto.postMessage;
    try {
      proto.postMessage = function secnotePostMessage(message, ...rest) {
        const replacedMessage = replaceProtectedPayload(message);
        if (replacedMessage !== null) {
          return original.call(this, replacedMessage, ...rest);
        }
        return original.call(this, message, ...rest);
      };
    } catch {}
  }

  patchPostMessageTarget(window.Worker?.prototype);
  patchPostMessageTarget(window.MessagePort?.prototype);
  patchPostMessageTarget(window.BroadcastChannel?.prototype);

})();
