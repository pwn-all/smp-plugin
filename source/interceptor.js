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

  function isPatchableMessageHost() {
    return isDiscordHost() || isSlackHost() || isTelegramHost() || isTeamsHost() || isWhatsAppHost();
  }

  // Secret detection lives in bridge.js (isolated world). Chromium injects a content-script file
  // once per frame, into the first world that lists it, so the detector cannot run in both worlds;
  // bridge.js marks the composer with data-secnote-sensitive="1" while it holds a secret.
  let lastFocusedEditor = null;

  // Also Ctrl/Cmd+Enter: Slack and Telegram have a setting where only that sends. Telegram also sends on
  // Alt+Enter. Not the Enter that picks an input-method candidate.
  function isSendEnter(event) {
    return event.key === 'Enter' && !event.shiftKey && !event.isComposing && event.keyCode !== 229;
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
    }, window.origin);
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
    if (event.origin !== window.origin) return;
    if (event.data?.__secnote !== 'whatsappLexicalReplace') return;
    handleWhatsAppLexicalReplaceRequest(event.data.id || '', event.data.text || '', null);
  }, true);

  document.addEventListener('secnote-whatsapp-lexical-replace-message', event => {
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
    return !!editor && !allowOnce(editor) && editor.dataset.secnoteSensitive === '1';
  }

  // bridge.js (isolated world) scans the editor itself and opens the dialog.
  function blockAndNotify(event, editor) {
    event.preventDefault();
    event.stopImmediatePropagation();
    editor.dispatchEvent(new CustomEvent('secnote-guard-send-blocked', {
      bubbles: true,
      composed: true,
      detail: { click: event.type === 'click', ctrlKey: !!event.ctrlKey, metaKey: !!event.metaKey, altKey: !!event.altKey }
    }));
  }

  // WeakSet deduplicates the same KeyboardEvent instance seen by both
  // window and document capture listeners.
  // Safe here: we do not retain event objects elsewhere, and WeakSet entries
  // do not keep keys alive, so processed events are collectible after dispatch.
  const checkedKeydownEvents = new WeakSet();

  function onKeydown(event) {
    if (checkedKeydownEvents.has(event)) return;
    checkedKeydownEvents.add(event);
    if (!isSendEnter(event)) return;
    const editor = resolveMessageEditor(event);
    if (shouldBlock(editor)) blockAndNotify(event, editor);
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
    '.main-button.send',
    '.main-button.schedule',
    '.main-button.edit',
  ];
  const SEND_LABEL = /^[^\p{L}\d]*(?:(?:senden|absenden|versenden|verzenden|verstuur|versturen|envoyer|enviar|envia|invia|trimite|trimiteți|wyślij|odeslat|odoslať|pošalji|pošlji|küldés|lähetä|skicka|saada|sūtīt|nosūtīt|siųsti|gönder|надіслати|відправити|адправіць|изпрати|изпращане|пошаљи|испрати|αποστολή|שליחה|שלח|إرسال|ارسال|gửi|kirim|hantar|भेजें|পাঠান|அனுப்பு|გაგზავნა|ուղարկել)(?!\p{L})|отправить|送信|发送|發送|传送|傳送|보내기|전송|ส่ง)|(?:(?<!\p{L})(?:senden|absenden|versenden|verzenden|verstuur|versturen|envoyer|enviar|envia|invia|trimite|trimiteți|wyślij|odeslat|odoslať|pošalji|pošlji|küldés|lähetä|skicka|saada|sūtīt|nosūtīt|siųsti|gönder|надіслати|відправити|адправіць|изпрати|изпращане|пошаљи|испрати|αποστολή|שליחה|שלח|إرسال|ارسال|gửi|kirim|hantar|भेजें|পাঠান|அனுப்பு|გაგზავნა|ուղարկել)|отправить|送信|发送|發送|传送|傳送|보내기|전송|ส่ง)[^\p{L}]*$/u;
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
    return (/\bsend\b/.test(label) || SEND_LABEL.test(label)) && !/\bsend\s+an?\s/i.test(label);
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
    if (shouldBlock(editor)) blockAndNotify(event, editor);
  }, true);

  document.addEventListener('focusin', event => {
    const editor = resolveMessageEditor(event);
    if (editor) lastFocusedEditor = editor;
  }, true);

  // ─── Request interception ──────────────────────────────────────────────────

  // Armed by bridge.js right before it replaces secrets in an editor, on any site this script runs on:
  // apps whose editor model ignores the replacement, or that send in the middle of it, still send
  // placeholders. The list is all there is to replace, the longest value first, without a
  // placeholder for what the user leaves as it is. A value stays for a while instead of ending with its
  // first use: a draft save or a message to a worker can carry the same text before the real send.
  let armed = []; // { placeholder, url, chosen, until }
  let armedPattern = null;
  let disarm = 0;

  window.addEventListener('secnote-fallback', event => {
    armed = JSON.parse(event.detail);
    armedPattern = new RegExp(armed.map(item => `(${item.strict})`).join('|'), 'gu');
    clearTimeout(disarm);
    disarm = setTimeout(() => { armed = []; armedPattern = null; }, Math.max(0, ...armed.map(item => item.until - Date.now())));
  });

  const isArmed = () => armed.some(item => item.placeholder && item.until > Date.now());

  // The link opens the secret, so only the site the user wrote on gets it: a request to another one
  // (analytics, a logger) that happens to hold the same text gets the bare placeholder. The site is
  // this host and the hosts under it, and all of the domain for the apps we know.
  const APP_DOMAINS = ['slack.com', 'discord.com', 'telegram.org', 'whatsapp.com', 'live.com', 'google.com', 'linkedin.com', 'proton.me'];
  const isIn = (host, domain) => host === domain || host.endsWith(`.${domain}`);
  function isSameSite(url) {
    try {
      const { hostname } = new URL(url, document.baseURI);
      return isIn(hostname, location.hostname) || APP_DOMAINS.some(domain => isIn(location.hostname, domain) && isIn(hostname, domain));
    } catch { return false; }
  }

  function protectText(text, withLink) {
    const urls = new Set();
    const now = Date.now();
    let out = text.replace(armedPattern, (match, ...groups) => {
      const { placeholder, url, chosen, until } = armed[groups.findIndex(g => g !== undefined)];
      // A field that is nothing but the number is an id or an amount, not the message with a PIN in
      // it (unless the user selected that very text).
      if (!placeholder || until <= now || (!chosen && match === text && /^\d+$/.test(match))) return match;
      urls.add(url);
      return placeholder;
    });
    for (const url of urls) {
      if (withLink && !out.includes(url)) out = `${out.trimEnd()}\n${isDiscordHost() ? '**One-time view of secrets:**' : 'One-time view of secrets:'} ${url}`;
    }
    return out;
  }

  function isJson(text) {
    try { JSON.parse(text); return true; } catch { return false; }
  }

  // JSON behind a short word, also one after the other: the frames of Socket.IO (42["msg",…]), SockJS
  // (a["…"]) and SignalR, or JSON line by line. null when the text is anything else.
  function protectFrames(body, withLink) {
    let out = '';
    for (const part of body.split(/(\x1e|\r?\n)/)) {
      const [, word, json] = part.match(/^([^\s"[\]{}]{0,200})([[{][^]*)$/) || [];
      if (/^[\s\x1e]*$/.test(part)) out += part;
      else if (json && isJson(json) && protectText(word) === word) out += word + protectBody(json, withLink);
      else return null;
    }
    return out;
  }

  // Frames that say how long they are, which a server refuses once that is wrong: STOMP, closed by a
  // NUL, and Socket.IO 2 by polling (34:42["msg",…], several in a row). null when the text is neither.
  function protectCounted(body, withLink, whole) {
    const nul = body.indexOf('\0');
    if (nul !== -1 && !body.slice(nul + 1).trim()) {
      const [head] = body.match(/^[^\0]*?\r?\n\r?\n/) || [''];
      const text = body.slice(head.length, nul);
      const next = protectBody(text, withLink, true);
      return next === text ? body : head.replace(/^(content-length:)\d+/m, `$1${new Blob([next]).size}`) + next + body.slice(nul);
    }
    let out = '';
    for (let at = 0; at < body.length;) {
      const [count, size] = (whole && body.slice(at, at + 8).match(/^(\d{1,7}):/)) || [];
      const packet = count && body.substr(at + count.length, Number(size));
      if (packet?.length !== Number(size)) return null;
      const next = protectBody(packet, withLink, true);
      out += next === packet ? count + packet : `${next.length}:${next}`;
      at += count.length + packet.length;
    }
    return out;
  }

  // Everything but the text with a secret keeps its bytes: ids beyond 2^53 and the order of keys
  // would not survive parsing and writing the whole body again. `whole`: all that is sent, not a text in it.
  function protectBody(body, withLink, whole = false) {
    if (/^\s*[[{"]/.test(body) && isJson(body)) {
      return body.replace(/("(?:[^"\\]+|\\.)*")(\s*:)?/g, (all, literal, colon) => {
        if (colon) return all; // a key
        const value = JSON.parse(literal);
        const next = protectBody(value, withLink); // JSON in a JSON string too (Slack, Google Chat)
        return next === value ? literal : JSON.stringify(next);
      });
    }
    return protectCounted(body, withLink, whole) ?? (whole ? protectFrames(body, withLink) : null) ?? protectText(body, withLink);
  }

  // A form sent as a string, by its content type; without one, a string that can hardly be anything else.
  function isForm(body, type) {
    return type ? /urlencoded/i.test(type) : /^[^\s=&]+=[^\s&]*(?:&[^\s=&]+=[^\s&]*)+$/.test(body);
  }

  function protectForm(body, withLink) {
    return body.split('&').map(pair => {
      const eq = pair.indexOf('=');
      try {
        const value = decodeURIComponent(pair.slice(eq + 1).replace(/\+/g, ' '));
        const next = protectBody(value, withLink);
        return next === value ? pair : `${pair.slice(0, eq + 1)}${encodeURIComponent(next).replace(/%20/g, '+')}`;
      } catch { return pair; }
    }).join('&');
  }

  // The body of a request; `type` is its content type, if it was given one.
  function protectPayload(body, withLink, type) {
    return typeof body === 'string' && isForm(body, type) ? protectForm(body, withLink) : protectValue(body, withLink);
  }

  // Messages to workers and ports, and form bodies. Returns the value itself when nothing in it changed.
  // shortcut: bytes (Blob, ArrayBuffer) are not looked into, their format is the app's own.
  function protectValue(value, withLink, seen) {
    if (typeof value === 'string') return protectBody(value, withLink, !seen);
    if (!value || typeof value !== 'object' || value instanceof Node || value instanceof Window || ArrayBuffer.isView(value)) return value;
    seen ??= new Map();
    if (seen.has(value)) return seen.get(value);

    let entries, copy, put;
    if (value instanceof FormData || value instanceof URLSearchParams) {
      entries = [...value.entries()];
      copy = new value.constructor();
      put = (key, item) => (item instanceof File ? copy.append(key, item, item.name) : copy.append(key, item));
    } else if (value instanceof Map) {
      entries = [...value.entries()];
      copy = new Map();
      put = (key, item) => copy.set(key, item);
    } else if (Array.isArray(value)) {
      entries = [...value.entries()];
      copy = [];
      put = (key, item) => { copy[key] = item; };
    } else {
      entries = Object.entries(value);
      copy = Object.create(Object.getPrototypeOf(value));
      put = (key, item) => { copy[key] = item; };
    }
    seen.set(value, value); // a cycle keeps pointing at the original
    const next = entries.map(([key, item]) => [key, protectValue(item, withLink, seen)]);
    if (next.every(([, item], i) => item === entries[i][1])) return value;
    next.forEach(([key, item]) => put(key, item));
    seen.set(value, copy);
    return copy;
  }

  // ─── Fetch + XHR interception ──────────────────────────────────────────────

  // The text of a request's body; null for one that is large, or still being written after a second:
  // a message is neither, and the request must not wait for its own end.
  const MAX_BODY = 5_000_000;
  async function textOf(request) {
    const reader = request.clone().body.getReader();
    const chunks = [];
    let size = 0, late = false;
    const timer = setTimeout(() => { late = true; reader.cancel().catch(() => {}); }, 1000);
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (late) return null;
        if (done) return new Blob(chunks).text();
        chunks.push(value);
        size += value.length;
        if (size > MAX_BODY) { reader.cancel().catch(() => {}); return null; }
      }
    } finally {
      clearTimeout(timer);
    }
  }

  async function protectRequest(input, init) {
    const url = input instanceof Request ? input.url : String(input);
    const withLink = isSameSite(url);
    const type = (init?.headers ? new Headers(init.headers) : input instanceof Request ? input.headers : new Headers()).get('content-type');
    if (init?.body != null) {
      const body = protectPayload(init.body, withLink, type);
      return [input, body === init.body ? init : { ...init, body }];
    }
    // fetch(new Request(…, { body })): the body is readable from a copy only.
    if (input instanceof Request && input.body && /text|json|urlencoded/.test(type || '')) {
      const text = await textOf(input);
      const body = text === null ? text : protectPayload(text, withLink, type);
      if (body !== text) return [new Request(input, { body }), init];
    }
    return [input, init];
  }

  function makeFetchProxy(base) {
    return async function secnoteFetchProxy(input, init) {
      if (isArmed()) {
        try { [input, init] = await protectRequest(input, init); } catch {} // a bad call: fetch reports it
      }
      return base.call(this, input, init);
    };
  }

  let _fetchProxy = makeFetchProxy(window.fetch);

  Object.defineProperty(window, 'fetch', {
    get() { return _fetchProxy; },
    set(newFetch) { if (typeof newFetch === 'function') _fetchProxy = makeFetchProxy(newFetch); },
    configurable: true,
  });

  // XHR (used by Slack and some Discord paths) names its address in open(), its type later.
  const xhrUrls = new WeakMap();
  const xhrTypes = new WeakMap();
  const xhrOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function secnoteXhrOpen(...args) {
    xhrUrls.set(this, String(args[1]));
    xhrTypes.delete(this);
    return xhrOpen.apply(this, args);
  };
  const xhrSetHeader = XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.setRequestHeader = function secnoteXhrSetHeader(name, value) {
    if (String(name).toLowerCase() === 'content-type') xhrTypes.set(this, String(value));
    return xhrSetHeader.call(this, name, value);
  };
  const xhrSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function secnoteXhrSend(body) {
    return xhrSend.call(this, isArmed() ? protectPayload(body, isSameSite(xhrUrls.get(this)), xhrTypes.get(this)) : body);
  };

  if (navigator.sendBeacon) {
    const beaconSend = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function secnoteSendBeacon(url, data) {
      return beaconSend(url, isArmed() ? protectPayload(data, isSameSite(url)) : data);
    };
  }

  if (window.WebSocket?.prototype?.send) {
    const wsSend = WebSocket.prototype.send;
    WebSocket.prototype.send = function secnoteWebSocketSend(data) {
      return wsSend.call(this, isArmed() ? protectValue(data, isSameSite(this.url)) : data);
    };
  }

  function patchPostMessageTarget(proto) {
    if (!proto?.postMessage) return;
    const original = proto.postMessage;
    proto.postMessage = function secnotePostMessage(message, ...rest) {
      return original.call(this, isArmed() ? protectValue(message, true) : message, ...rest);
    };
  }

  patchPostMessageTarget(window.Worker?.prototype);
  patchPostMessageTarget(window.ServiceWorker?.prototype);
  patchPostMessageTarget(window.MessagePort?.prototype);
  patchPostMessageTarget(window.BroadcastChannel?.prototype);

})();
