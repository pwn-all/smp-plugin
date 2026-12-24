'use strict';
// Mock chat services. Built-in ones are served under the hostnames the extension ships for and
// mimic those apps' composer markup and editor engine; custom ones are configured as Settings →
// Custom sites and cover common composer designs found elsewhere.
//
// transport(text) runs in the page and is how the "app" sends the message; script mounts the
// editor and wires the app's own Enter / button handling to window.__send(text). A mock opens a menu
// with window.__menu([label, action], …); `then` is what the user presses in it to send.

const fetchJson = path => new Function('text',
  `return fetch(${JSON.stringify(path)}, { method: 'POST', headers: { 'content-type': 'application/json' },
     body: JSON.stringify({ content: text, nonce: String(Date.now()) }) });`);

const viaWorker = text => window.__worker.postMessage({
  type: 'invoke', method: 'messages.sendMessage', params: { peer: { id: 777 }, message: text, random_id: Date.now() },
});

const SERVICES = [
  {
    // Layout as app.slack.com renders it: formatting toolbar, the Quill editor next to Quill's
    // hidden clipboard contenteditable, and "Send now" (aria-disabled while empty) beside
    // "Schedule for later", which opens a menu. A sent message is edited (?edit) in an editor of its
    // own, with "Save Changes" below it (slack.com/help, "Edit or delete messages").
    name: 'Slack (Quill composer, multipart XHR)',
    url: 'https://app.slack.com/client/T0001/C0001',
    body: `<div class="p-message_pane_input" data-qa="message_input_container"><div class="p-workspace__input" role="group" aria-label="composer">
      <div role="toolbar" aria-label="Formatting"><button type="button" data-qa="bold-composer-button" aria-label="Bold">B</button>
        <button type="button" data-qa="link-composer-button" aria-label="Link">L</button>
        <button type="button" data-qa="code-block-composer-button" aria-label="Code block">C</button></div>
      <div data-qa="message_input" data-message-input="true" class="c-texty_input_unstyled"></div>
      <div role="toolbar" aria-label="Composer actions"><button type="button" data-qa="shortcuts_menu_trigger__Channel" aria-label="Attach" aria-haspopup="menu">+</button>
        <button type="button" data-qa="texty_mention_button" aria-label="Mention someone">@</button>
        <span class="c-wysiwyg_container__send_button--with_options">
          <button type="button" data-qa="texty_send_button" aria-disabled="true" aria-label="Send now">Send</button>
          <button type="button" data-qa="texty_send_options_button" aria-disabled="true" aria-label="Schedule for later" aria-haspopup="menu">v</button></span></div></div></div>`,
    // The channel name lands in the composer's aria-label.
    script: `const input = document.querySelector('[data-qa=message_input]');
      const enterNewline = location.search.includes('enterNewline');
      const ed = SMPEditors.quill(input, { onEnter: () => (enterNewline ? ed.quill.insertText(ed.quill.getSelection().index, '\\n', 'user') : __send(ed.getText())) });
      Object.entries({ role: 'textbox', 'data-qa': 'texty_input', 'aria-label': 'Message #login-issues', 'aria-multiline': 'true' })
        .forEach(([k, v]) => ed.root.setAttribute(k, v));
      input.insertAdjacentHTML('beforeend', '<div class="ql-clipboard" contenteditable="true" tabindex="-1" aria-hidden="true"></div>');
      const sendBtn = document.querySelector('[data-qa=texty_send_button]');
      const sync = () => document.querySelectorAll('.c-wysiwyg_container__send_button--with_options button')
        .forEach(b => b.setAttribute('aria-disabled', String(!ed.getText().trim())));
      ed.root.addEventListener('input', () => setTimeout(sync));
      sendBtn.onclick = () => { if (sendBtn.getAttribute('aria-disabled') !== 'true') __send(ed.getText()); };
      // Preferences → "When writing a message, press Enter to start a new line": Ctrl/Cmd+Enter sends.
      ed.root.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) __send(ed.getText()); }, true);
      // Preferences → "When typing code with \`\`\`, Enter should not send the message": Shift+Enter does.
      if (location.search.includes('codeShiftEnter')) ed.root.addEventListener('keydown', e => {
        if (e.key === 'Enter' && e.shiftKey && ed.getText().includes('\`\`\`')) { e.preventDefault(); e.stopPropagation(); __send(ed.getText()); } }, true);
      document.querySelector('[data-qa=texty_send_options_button]').onclick = () => __menu(['Tomorrow at 9:00 AM', () => __send(ed.getText())], ['Custom time', () => {}]);
      if (location.search.includes('edit')) {
        document.body.insertAdjacentHTML('afterbegin', '<div class="c-message__editor"><div id="edit"></div><div><button type="button" class="cancel">Cancel</button><button type="button" class="save">Save Changes</button></div></div>');
        const edit = SMPEditors.quill(document.getElementById('edit'), { onEnter: () => __send(edit.getText()) });
        Object.entries({ role: 'textbox', 'data-qa': 'texty_input' }).forEach(([k, v]) => edit.root.setAttribute(k, v));
        document.querySelector('.c-message__editor .save').onclick = () => __send(edit.getText());
      }`,
    editor: '.ql-editor',
    send: 'enter',
    transport: text => {
      const fd = new FormData();
      fd.append('channel', 'C0001');
      fd.append('blocks', JSON.stringify([{ type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text }] }] }]));
      const xhr = new XMLHttpRequest();
      xhr.open('POST', '/api/chat.postMessage');
      xhr.send(fd);
    },
  },
  {
    // Attributes and layout as on discord.com: the composer is a Slate textbox with a mention
    // popup (aria-haspopup=listbox), the buttons next to it open dialogs, the server search is a
    // second Slate editor with role=combobox, and a hidden <textarea> measures text width.
    name: 'Discord (Slate + React composer, JSON fetch)',
    url: 'https://discord.com/channels/1000/2000',
    body: `<section class="title"><div class="search"><div id="search"></div></div></section>
      <main class="chat"><ol class="messages"><li id="chat-messages-2000-1">deploy notes <div class="channelTextArea" id="edit"></div></li></ol>
      <form class="form"><div class="channelTextArea"><div id="composer"></div>
        <div class="buttons"><div class="button" aria-label="Send a gift" aria-haspopup="dialog" role="button" tabindex="0">gift</div>
          <div class="button" aria-label="Open GIF picker" aria-haspopup="dialog" role="button" tabindex="0">GIF</div></div></div></form></main>
      <textarea style="visibility:hidden;overflow:hidden;position:absolute;z-index:-1000;top:0;right:0"></textarea>`,
    // The edit box of a sent message is a second Slate editor; Enter saves it with a PATCH.
    script: `const ed = SMPEditors.slate(document.getElementById('composer'), { onEnter: () => __send(ed.getText()),
        attrs: { 'aria-label': 'Message #auth', 'aria-haspopup': 'listbox', 'aria-autocomplete': 'list', 'data-can-focus': 'true' } });
      const edit = SMPEditors.slate(document.getElementById('edit'), { onEnter: () => __model.push(edit.getText()) && fetch('/api/v9/channels/2000/messages/1', {
        method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ content: edit.getText() }) }) });
      const search = SMPEditors.slate(document.getElementById('search'), {
        onEnter: () => fetch('/api/v9/guilds/1000/messages/search?content=' + encodeURIComponent(search.getText())),
        attrs: { role: 'combobox', 'aria-label': 'Search Server', 'aria-autocomplete': 'list', 'aria-expanded': 'false' } });
      document.querySelectorAll('.buttons [role=button]').forEach(b => { b.onclick = () => { window.__opened = b.getAttribute('aria-label'); }; });
      await new Promise(r => setTimeout(r, 100));`,
    editor: '#composer [data-slate-editor]',
    send: 'enter',
    manualResend: true,
    transport: fetchJson('/api/v9/channels/2000/messages'),
  },
  {
    // As in tweb: the Send button in a box with a similar class name; a right-click on it opens the
    // menu with the other ways to send, which lives in an overlay of its own; Alt+Enter sends too.
    name: 'Telegram Web K (contenteditable, MTProto worker)',
    url: 'https://web.telegram.org/k/#@durov',
    body: `<div class="chat-input-container"><div class="input-message-container"><div class="input-message-input" contenteditable="true" data-peer-id="777" dir="auto"></div></div>
      <div class="btn-send-container"><button class="btn-icon btn-send" aria-label="Send">Send</button></div></div>
      <div class="popup popup-send-photo popup-new-media active"><div class="popup-header"><span class="popup-title">Send Photo</span>
        <button class="btn-primary btn-color-primary">Send</button></div>
        <div class="input-field"><div class="input-field-input" contenteditable="true" role="textbox" aria-multiline="true"></div></div></div>`,
    script: `window.__worker = new Worker('/__worker.js');
      const el = document.querySelector('.input-message-input');
      el.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); __send(el.innerText); } });
      document.querySelector('.btn-send').onclick = () => __send(el.innerText);
      document.querySelector('.btn-send').oncontextmenu = e => { e.preventDefault();
        __menu(['Send Without Sound', () => __send(el.innerText)], ['Schedule Message', () => __send(el.innerText)]); };
      const caption = document.querySelector('.popup-new-media .input-field-input');
      document.querySelector('.popup-new-media .btn-primary').onclick = () => __send(caption.innerText);`,
    editor: '.input-message-input',
    send: 'enter',
    transport: viaWorker,
  },
  {
    // Telegram Web A composes with ProseMirror (Tiptap). Its main Send button acts on click
    // (noFastClick); the attachment dialog's Send is a Button without it, which acts on mousedown.
    // While a sent message is edited (?edit) it saves that: class "edit", label "Edit message".
    name: 'Telegram Web A (ProseMirror composer, MTProto worker)',
    url: 'https://web.telegram.org/a/#777',
    body: `<div id="LeftColumn"><input id="telegram-search-input" class="form-control" type="text" dir="auto" placeholder="Search" autocomplete="off"></div>
      <div class="Composer"><div class="message-input-wrapper"><div id="pm"></div></div>
        <button type="button" class="Button send main-button default secondary round click-allowed" title="Send Message" aria-label="Send Message"><i class="icon icon-send"></i></button></div>
      <div class="Modal AttachmentModal open" role="dialog"><div class="modal-content"><div id="pm-modal"></div>
        <button type="button" class="Button smaller primary inline"><i class="icon icon-new-send"></i>Send</button></div></div>`,
    script: `window.__worker = new Worker('/__worker.js');
      const attrs = { class: 'form-control allow-selection', role: 'textbox', dir: 'auto', translate: 'no' };
      const ed = SMPEditors.prosemirror(document.getElementById('pm'), { onEnter: () => __send(ed.getText()),
        attrs: { ...attrs, id: 'editable-message-text', 'aria-label': 'Message' } });
      const main = document.querySelector('.main-button');
      if (location.search.includes('edit')) { main.classList.replace('send', 'edit'); main.title = main.ariaLabel = 'Edit message'; }
      main.onclick = () => __send(ed.getText());
      main.oncontextmenu = e => { e.preventDefault(); if (main.matches('.send')) __menu(['Send Without Sound', () => __send(ed.getText())]); };
      const caption = SMPEditors.prosemirror(document.getElementById('pm-modal'), { onEnter: () => __send(caption.getText()),
        attrs: { ...attrs, id: 'editable-message-text-modal', 'aria-label': 'Add a caption...' } });
      document.querySelector('.AttachmentModal button').addEventListener('mousedown', e => { if (e.button === 0) __send(caption.getText()); });
      document.getElementById('telegram-search-input').addEventListener('keydown', e => { if (e.key === 'Enter')
        window.__worker.postMessage({ type: 'invoke', method: 'messages.searchGlobal', params: { q: e.target.value } }); });`,
    editor: '#editable-message-text',
    send: 'enter',
    transport: viaWorker,
  },
  {
    name: 'Microsoft Teams (CKEditor 5 composer, send button, HTML body)',
    url: 'https://teams.live.com/v2/',
    body: `<div data-tid="chat-input"><div id="composer"></div>
      <button data-tid="sendMessageCommands-send" aria-label="Send" title="Send (Enter)">Send</button></div>`,
    script: `const ed = await SMPEditors.ckeditor(document.getElementById('composer'), { onEnter: () => __send(ed.getText()) });
      ed.root.setAttribute('data-tid', 'ckeditor');
      const btn = document.querySelector('[data-tid=sendMessageCommands-send]');
      // Editing a sent message ends with "Done" (support.microsoft.com, "Edit or delete a sent message").
      if (location.search.includes('edit')) btn.outerHTML = '<button type="button" aria-label="Done" title="Done">✓</button>';
      else btn.oncontextmenu = e => { e.preventDefault(); __menu(['Schedule send', () => __send(ed.getText())]); };
      document.querySelector('[data-tid=chat-input] > button:last-child').onclick = () => __send(ed.getText());`,
    editor: '[data-tid=ckeditor]',
    send: '[data-tid=sendMessageCommands-send]',
    transport: text => fetch('/api/chatsvc/consumer/v1/users/ME/conversations/48:notes/messages', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ content: text, messagetype: 'RichText/Html', contenttype: 'text' }),
    }),
  },
  {
    name: 'WhatsApp Web (Lexical composer, WebSocket)',
    url: 'https://web.whatsapp.com/',
    body: `<footer><div id="composer" contenteditable="true" role="textbox" aria-label="Type a message to Kate" data-testid="conversation-compose-box-input" data-tab="10"></div>
      <button data-testid="compose-btn-send" aria-label="Send">Send</button></footer>`,
    script: `window.__ws = new WebSocket('wss://web.whatsapp.com/ws/chat');
      await new Promise(r => window.__ws.addEventListener('open', r, { once: true }));
      const ed = SMPEditors.lexical(document.getElementById('composer'), { onEnter: () => __send(ed.getText()) });
      const btn = document.querySelector('[data-testid=compose-btn-send]');
      btn.onclick = () => __send(ed.getText());
      // Editing a sent message ends with "Done" (faq.whatsapp.com, "How to edit messages").
      if (location.search.includes('edit')) { btn.dataset.testid = 'edit-done'; btn.ariaLabel = 'Done'; btn.textContent = '✓'; }`,
    editor: '[data-testid=conversation-compose-box-input]',
    send: 'enter',
    manualResend: true,
    transport: text => window.__ws.send(JSON.stringify({ tag: 'message', type: 'chat', body: text })),
  },
  {
    name: 'Outlook on the web /owa/ (RoosterJS, Ctrl+Enter)',
    url: 'https://mail.contoso.com/owa/#path=/mail/inbox',
    body: `<div role="main"><div contenteditable="true" role="textbox" aria-label="To"></div>
      <input type="text" aria-label="Add a subject" maxlength="255">
      <div id="composer" aria-label="Message body" style="min-height:120px"></div>
      <div class="split"><button title="Send" aria-label="Send">Send</button><button aria-label="More send options" aria-haspopup="true" aria-expanded="false">⌄</button></div></div>`,
    // Ctrl/Cmd+Enter, or Alt+S (support.microsoft.com, "Keyboard shortcuts in Outlook").
    script: `const ed = SMPEditors.rooster(document.getElementById('composer'));
      const send = () => __send(ed.getText());
      document.addEventListener('keydown', e => { if ((e.key === 'Enter' && (e.ctrlKey || e.metaKey)) || (e.altKey && e.code === 'KeyS')) { e.preventDefault(); send(); } });
      document.querySelector('button[title=Send]').onclick = send;
      document.querySelector('.split [aria-haspopup]').onclick = () => __menu(['Schedule send', send]);`,
    editor: '#composer',
    newline: 'Enter',
    fields: [['[aria-label=To]', 'ops@corp.example'], ['[aria-label="Add a subject"]', 'staging access']],
    send: 'ctrl+enter',
    transport: text => fetch('/owa/service.svc?action=CreateItem', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ToRecipients: [document.querySelector('[aria-label=To]').innerText],
        Subject: document.querySelector('[aria-label="Add a subject"]').value,
        Body: { BodyType: 'Text', Value: text }, MessageDisposition: 'SendAndSaveCopy' }),
    }),
  },

  {
    // chat.google.com (also the Chat frames inside Gmail) as it renders a space (no user data):
    // a Closure g_editable contenteditable above the formatting toolbar, and "Send message"
    // (disabled while empty) next to "Schedule send". The app bundle was not in the saved page, so
    // the mock takes the strict reading: the text sent is a model kept from input events, not the DOM.
    name: 'Google Chat (g_editable composer, Send message button)',
    url: 'https://chat.google.com/app/chat/AAAAAAAAAAA',
    body: `<div role="main" aria-label="Space"><c-wiz role="region"><div class="AYGmkd fb0g6"><div class="KCm9Q GdHcWc uhTKS ypYOfc"><div class="tAVIoc I9OJHe">
        <div jsname="yrriRe" class="hj99tb KRoqRc editable" role="textbox" aria-label="History is on" aria-multiline="true" spellcheck="true"
          id="hj99tb0" g_editable="true" contenteditable="true"><div><br></div></div></div></div>
      <div role="toolbar" aria-label="Formatting options"><div role="button" aria-label="Bold">B</div><div role="button" aria-label="Italic">I</div>
        <button aria-label="Insert link">L</button></div>
      <button aria-label="Add emoji">:)</button><button aria-label="Upload file">+</button>
      <button jsname="ssKfee" aria-label="Schedule send" disabled>⏱</button>
      <button jsname="GBTyxb" aria-label="Send message" disabled>➤</button></div></c-wiz></div>`,
    script: `const ed = document.getElementById('hj99tb0'), btn = document.querySelector('[jsname=GBTyxb]');
      let model = '';
      ed.addEventListener('input', () => {
        model = [...ed.childNodes].map(n => n.nodeType === 1 ? n.innerText.replace(/\\n$/, '') : n.textContent).join('\\n');
        btn.disabled = !model.trim();
      });
      const send = () => { if (!model.trim()) return; __send(model); ed.innerHTML = '<div><br></div>'; model = ''; btn.disabled = true; };
      const later = document.querySelector('[jsname=ssKfee]');
      later.disabled = false;
      later.onclick = () => __menu(['Tomorrow morning', send]);
      // Editing a sent message ends with "Update" (support.google.com/chat, "Edit or delete a message").
      if (location.search.includes('edit')) { later.remove(); btn.removeAttribute('jsname'); btn.className = 'save'; btn.ariaLabel = ''; btn.textContent = 'Update'; }
      ed.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && e.keyCode !== 229) { e.preventDefault(); send(); } });
      btn.addEventListener('click', send);`,
    editor: '.hj99tb.editable',
    send: 'enter',
    transport: text => fetch('/u/0/_/DynamiteWebUi/data/batchexecute?rpcids=Xk1Ide', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify([[['Xk1Ide', JSON.stringify([null, text]), null, 'generic']]]) }),
  },

  // ── Custom sites ──────────────────────────────────────────────────────────
  {
    name: 'Custom: Mattermost-style React <textarea>, Enter sends',
    url: 'https://chat.corp.test/team/channels/town-square',
    custom: { pattern: '*://chat.corp.test/**', inputType: 'textarea', inputSelector: '#post_textbox' },
    body: '<div id="root"></div>',
    script: `const ed = SMPEditors.reactTextarea(document.getElementById('root'), {
        onEnter: () => __send(ed.getText()), attrs: { id: 'post_textbox', placeholder: 'Write to Town Square' } });
      await new Promise(r => setTimeout(r, 50));`,
    editor: '#post_textbox',
    send: 'enter',
    transport: text => fetch('/api/v4/posts', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ channel_id: 'town-square', message: text }) }),
  },
  {
    name: 'Custom: ChatGPT-style ProseMirror prompt',
    url: 'https://chat.ai.test/c/1',
    custom: { pattern: '*://chat.ai.test/**', inputType: 'div', inputSelector: '#prompt-textarea' },
    body: `<form class="composer"><div id="pm"></div>
      <button type="button" data-testid="send-button" aria-label="Send prompt">Send</button></form>`,
    script: `const ed = SMPEditors.prosemirror(document.getElementById('pm'), {
        onEnter: () => __send(ed.getText()), attrs: { id: 'prompt-textarea' } });
      document.querySelector('[data-testid=send-button]').onclick = () => __send(ed.getText());`,
    editor: '#prompt-textarea',
    send: 'enter',
    transport: text => fetch('/backend-api/conversation', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'next', messages: [{ author: { role: 'user' }, content: { content_type: 'text', parts: [text] } }] }) }),
  },
  {
    name: 'Custom: Lexical rich composer on another site',
    url: 'https://chat.lexical.test/room/1',
    custom: { pattern: '*://chat.lexical.test/**', inputType: 'div', inputSelector: '.composer-input' },
    body: '<div class="composer"><div class="composer-input" id="composer" contenteditable="true" role="textbox" aria-label="Write a message"></div></div>',
    script: 'const ed = SMPEditors.lexical(document.getElementById(\'composer\'), { onEnter: () => __send(ed.getText()) });',
    editor: '.composer-input',
    send: 'enter',
    transport: fetchJson('/api/rooms/1/messages'),
  },
  {
    // mail.google.com compose window as Gmail renders it (no user data): To and Subject in one
    // <form>, the body in a table after it next to a hidden plain-text <textarea>, and goog.ui
    // buttons that act on mouseup after a mousedown on them, never on click. Built in: no custom rule.
    // The arrow next to Send opens "Schedule send" (support.google.com/mail, "Schedule emails to
    // send"); its last step is a dialog with a button of that name.
    name: 'Gmail compose, Send acts on mouseup',
    url: 'https://mail.google.com/mail/u/0/#inbox?compose=new',
    body: `<form role="search"><input name="q" placeholder="Search mail" aria-label="Search mail" aria-haspopup="true" autocomplete="off"></form>
      <div class="nH Hd" role="dialog"><div role="region" aria-label="New Message">
        <form class="bAs" method="POST" enctype="multipart/form-data">
          <input class="agP aFw" aria-label="To recipients" aria-autocomplete="list" aria-haspopup="listbox" type="text" role="combobox" autocomplete="off">
          <input name="subjectbox" class="aoT" autocomplete="off" placeholder="Subject" aria-label="Subject">
          <input type="hidden" name="composeid" value="1"><input type="hidden" name="subject" value=""></form>
        <table class="iN"><tbody><tr><td>
          <div class="Ar As" style="display:none"><textarea class="Ak aiL" aria-label="Message Body" form="nosend"></textarea></div>
          <div class="Ar Au"><div class="Am aiL Al editable" aria-label="Message Body" g_editable="true" role="textbox" aria-multiline="true"
            contenteditable="true" tabindex="1" style="min-height:80px"><br></div></div></td></tr></tbody></table>
        <table class="IZ"><tbody><tr class="btC"><td class="gU Up"><div class="dC">
          <div class="T-I J-J5-Ji aoO v7 T-I-atl L3" role="button" tabindex="1" data-tooltip="Send ‪(⌘Enter)‬" aria-label="Send ‪(⌘Enter)‬">Send</div>
          <div class="T-I J-J5-Ji hG T-I-atl L3" role="button" tabindex="1" aria-label="More send options" data-tooltip="More send options"
            aria-expanded="false" aria-haspopup="true">▾</div></div></td></tr></tbody></table></div></div>`,
    script: `const body = document.querySelector('.Am.editable');
      const send = () => __send(body.innerHTML);
      const gButton = (el, action) => { let down = false;
        el.addEventListener('mousedown', e => { if (e.button === 0) down = true; });
        el.addEventListener('mouseup', e => { if (down && e.button === 0) action(); down = false; });
        // goog.ui.Button: Enter acts on keydown, Space on keyup.
        el.addEventListener('keydown', e => { if (e.key === 'Enter') { e.stopPropagation(); action(); } });
        el.addEventListener('keyup', e => { if (e.key === ' ') action(); }); };
      gButton(document.querySelector('.aoO'), send);
      const more = document.querySelector('.hG');
      const openMenu = () => __menu(['Tomorrow morning', send], ['Pick date & time', () => {
        document.body.insertAdjacentHTML('beforeend', '<div role="dialog" aria-label="Pick date & time" class="when"><input type="text" aria-label="Date"><button type="button">Schedule send</button></div>');
        document.querySelector('.when button').onclick = send; }]);
      gButton(more, openMenu);
      more.addEventListener('keydown', e => { if (e.key === 'ArrowDown') openMenu(); });
      document.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); send(); } });
      document.querySelector('[name=q]').addEventListener('keydown', e => { if (e.key === 'Enter')
        fetch('/sync/u/0/i/bv', { method: 'POST', body: JSON.stringify({ q: e.target.value }) }); });`,
    editor: '.Am.editable',
    newline: 'Enter',
    fields: [['[aria-label="To recipients"]', 'ops@corp.example'], ['[name=subjectbox]', 'staging access']],
    send: '.aoO',
    transport: text => fetch('/mail/u/0/sendmail', { method: 'POST', body: new URLSearchParams({
      to: document.querySelector('[aria-label="To recipients"]').value, subject: document.querySelector('[name=subjectbox]').value, body: text }) }),
  },
  {
    // Help desks and CMSs embed CKEditor 5 and often send with a type=button labelled Submit
    // that posts editor.getData() with fetch, so no form submit event follows.
    name: 'Custom: CKEditor 5 help-desk reply, "Submit" button (type=button)',
    url: 'https://support.desk.test/tickets/42',
    custom: { pattern: '*://support.desk.test/**', inputType: 'div', inputSelector: '' },
    body: '<form class="reply"><div id="composer"></div><button type="button" class="btn-primary">Submit</button></form>',
    script: `const ed = await SMPEditors.ckeditor(document.getElementById('composer'), { onEnter: () => {} });
      document.querySelector('.reply button').onclick = () => __send(ed.getText());`,
    editor: '.ck-editor__editable',
    send: '.reply button',
    transport: fetchJson('/api/tickets/42/replies'),
  },
  {
    // Quill outside Slack (comment boxes, CRMs): it drops markup appended to its root, so the
    // SecNote line has to go through its model too.
    name: 'Custom: Quill comment box on another site',
    url: 'https://crm.quill.test/deals/7',
    custom: { pattern: '*://crm.quill.test/**', inputType: 'div', inputSelector: '' },
    body: '<div class="comment"><div id="composer"></div><button type="button" aria-label="Send comment">Send</button></div>',
    script: `const ed = SMPEditors.quill(document.getElementById('composer'), { onEnter: () => __send(ed.getText()) });
      document.querySelector('.comment button').onclick = () => __send(ed.getText());`,
    editor: '.ql-editor',
    send: '.comment button',
    transport: fetchJson('/api/deals/7/comments'),
  },
  {
    // Chat widgets that send on keypress (React onKeyPress, e.g. chatscope's MessageInput) and
    // have no labelled Send button: the replay after Secure & Send must be a whole keystroke.
    name: 'Custom: chat widget that sends on keypress',
    url: 'https://widget.chat.test/support',
    custom: { pattern: '*://widget.chat.test/**', inputType: 'div', inputSelector: '' },
    body: '<div class="cs-message-input"><div class="cs-message-input__content-editor" contenteditable="true"></div><button class="cs-button cs-button--send"></button></div>',
    script: `const el = document.querySelector('.cs-message-input__content-editor');
      el.addEventListener('keypress', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); __send(el.innerText); el.textContent = ''; } });`,
    editor: '.cs-message-input__content-editor',
    send: 'enter',
    transport: fetchJson('/api/support/messages'),
  },
  {
    // Webmail clients (SnappyMail, Roundcube) make Send an <a class="btn"> link. SnappyMail opens
    // compose as a modal <dialog>, which makes the rest of the page inert. The body is a
    // Squire-style editor (its DOM is its model) written as <div contenteditable>, and the Subject
    // is filled last, so the send starts from a field without the secret.
    name: 'Custom: webmail compose, Send is an <a> link, body is <div contenteditable>',
    url: 'https://webmail.snappy.test/#/mailbox/INBOX/compose',
    custom: { pattern: '*://webmail.snappy.test/**', inputType: 'div', inputSelector: '' },
    body: `<dialog id="V-PopupsCompose"><div class="btn-toolbar">
        <a class="btn btn-success" data-bind="command: sendCommand"><i class="fontastic">✈</i> <span class="hide-mobile">Send</span></a>
        <a class="btn button-save"><i class="fontastic">💾</i> <span class="hide-mobile">Save</span></a></div>
      <input type="text" list="emailaddresses-datalist" autocomplete="off" aria-label="To">
      <input type="text" name="subject" autocomplete="off" aria-label="Subject">
      <div class="squire-wysiwyg" contenteditable spellcheck="true"></div>
      <p>In reply to <a class="messageListItem" href="#/mailbox/INBOX/1">Re: can you send me the staging password?</a></p></dialog>`,
    script: `document.getElementById('V-PopupsCompose').showModal();
      const body = document.querySelector('.squire-wysiwyg');
      document.querySelector('a.btn-success').onclick = () => __send(body.innerText);
      document.querySelector('.messageListItem').onclick = e => { e.preventDefault(); window.__opened = 'message 1'; };`,
    editor: '.squire-wysiwyg',
    newline: 'Enter',
    fields: [['[aria-label=To]', 'ops@corp.example'], ['[name=subject]', 'staging access']],
    send: 'a.btn-success',
    transport: text => fetch('/?/Json/&q[]=/0/', { method: 'POST', body: JSON.stringify({ Action: 'SendMessage',
      to: document.querySelector('[aria-label=To]').value, subject: document.querySelector('[name=subject]').value, plain: text }) }),
  },
  {
    // Proton Mail (mail.proton.me) composer as its open-source WebClients renders it: RoosterJS in
    // a sandboxed iframe without src, driven by the page; Send outside the frame, in a group with the
    // button for the scheduled sends (ComposerSendButton); the frame's key events re-dispatched on
    // the <iframe> element (useBubbleIframeEvents) for Ctrl+Enter.
    name: 'Proton Mail composer (RoosterJS in a sandboxed iframe)',
    url: 'https://mail.proton.me/u/0/inbox',
    body: `<div class="composer" data-testid="composer">
      <input id="to-composer-1" data-testid="composer:to" aria-label="To" autocomplete="off">
      <input id="subject-composer-1" data-testid="composer:subject" placeholder="Subject" autocomplete="off">
      <div class="editor-wrapper"><iframe title="Email composer" data-testid="rooster-iframe" style="width:600px;height:200px"
        sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox"></iframe></div>
      <div class="button-group" data-testid="composer:send-actions">
        <button type="button" class="button button-solid-norm composer-send-button" data-testid="composer:send-button">Send</button>
        <button type="button" class="button composer-actions-secondary" data-testid="composer:scheduled-send:open-dropdown" title="Open actions dropdown"
          aria-expanded="false">⌄</button></div></div>`,
    script: `const frame = document.querySelector('[data-testid=rooster-iframe]');
      const doc = frame.contentDocument;
      doc.body.innerHTML = '<div id="rooster-editor" style="min-height:150px"></div>';
      const ed = SMPEditors.rooster(doc.getElementById('rooster-editor'));
      for (const type of ['keydown', 'keyup']) doc.addEventListener(type, e => frame.dispatchEvent(new KeyboardEvent(type, e)));
      const send = () => __send(ed.getText());
      document.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); send(); } });
      document.querySelector('[data-testid="composer:send-button"]').onclick = send;
      document.querySelector('.composer-actions-secondary').onclick = () => __menu(['Tomorrow', send]);`,
    editorFrame: '[data-testid=rooster-iframe]',
    editor: '#rooster-editor',
    newline: 'Enter',
    fields: [['[data-testid="composer:to"]', 'ops@corp.example'], ['[data-testid="composer:subject"]', 'staging access']],
    send: '[data-testid="composer:send-button"]',
    transport: text => fetch('/api/mail/v4/messages', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ Message: { ToList: [{ Address: document.querySelector('[data-testid="composer:to"]').value }],
        Subject: document.querySelector('[data-testid="composer:subject"]').value, Body: text, MIMEType: 'text/plain' } }) }),
  },
  {
    // VK Messenger (vk.ru/im) as vk.ru renders it (structure only): VK's own editor on a
    // contenteditable <span>, a Send button that records a voice message while the composer is
    // empty, and a type=search chat search. VK is not built in; users add it as a custom site.
    name: 'Custom: VK Messenger composer (contenteditable span)',
    url: 'https://vk.ru/im/convo/2000000001',
    custom: { pattern: '*://vk.ru/**', inputType: 'div', inputSelector: '' },
    body: `<section class="ConvoList"><div class="ConvoList__search vkuiSearch__host"><label for="search-:r12:" class="vkuiSearch__label">Поиск</label>
        <input class="vkuiSearch__nativeInput" type="search" id="search-:r12:" placeholder="Поиск" autocomplete="off" aria-label="Поиск по чатам и сообщениям"></div></section>
      <div class="ConvoMain__composer"><div class="ConvoMain__composerContent ConvoComposer"><div class="ConvoComposer__inputPanel">
        <button class="ConvoComposer__button" aria-label="Загрузить файл" data-testid="vkme_composer_attach_button">+</button>
        <div role="presentation" class="ComposerInput ConvoComposer__inputWrapper"><span aria-hidden="true" class="ComposerInput__placeholder">Сообщение</span>
          <div role="presentation"><span contenteditable="true" class="ComposerInput__input ConvoComposer__input" data-placeholder="Сообщение" inputmode="text"
            data-testid="vkme_composer_input" translate="no" role="textbox" aria-multiline="true" aria-label="Сообщение" aria-disabled="false"></span></div></div>
        <button data-testid="sticker-menu-button" class="ConvoComposer__button" aria-label="Выбрать эмодзи или стикер">☺</button></div>
        <div class="DropdownReforged"><div class="DropdownReforged__trigger"><button class="ConvoComposer__button ConvoComposer__sendButton--mic"
          aria-label="Начать запись голосового сообщения" data-testid="vkme_composer_send">➤</button></div></div></div></div>`,
    script: `const input = document.querySelector('[data-testid=vkme_composer_input]');
      const btn = document.querySelector('[data-testid=vkme_composer_send]');
      const sync = () => { const has = !!input.innerText.trim();
        btn.className = 'ConvoComposer__button ConvoComposer__sendButton--' + (has ? 'submit' : 'mic');
        btn.setAttribute('aria-label', has ? 'Отправить' : 'Начать запись голосового сообщения'); };
      input.addEventListener('input', sync);
      const send = () => { if (!input.innerText.trim()) { window.__opened = 'voice message'; return; } __send(input.innerText); input.textContent = ''; sync(); };
      input.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); } });
      btn.onclick = send;
      document.querySelector('[type=search]').addEventListener('keydown', e => { if (e.key === 'Enter') fetch('/api/im/search?q=' + encodeURIComponent(e.target.value)); });`,
    editor: '[data-testid=vkme_composer_input]',
    send: 'enter',
    transport: text => fetch('/api.php?act=a_send', { method: 'POST', body: new URLSearchParams({ peer_id: '2000000001', msg: text }) }),
  },
  {
    // www.linkedin.com/messaging as a Russian-language account renders it (no user data): the Ember
    // composer with <p> lines, Send ("Отправить", disabled while empty) in the form, and the
    // send-mode radios in a hovercard outside it. The text sent is LinkedIn's own model, kept from
    // input events. pressEnterToSend defaults to false, so Enter is a newline unless the user
    // turned on "Press Enter to Send" (?enterSend here).
    name: 'LinkedIn messaging, "Press Enter to Send" on',
    url: 'https://www.linkedin.com/messaging/thread/2-MDAwMQ==/?enterSend',
    body: `<form class="msg-form msg-form--thread-footer-feature"><div class="msg-form__msg-content-container msg-form__message-texteditor">
        <div class="msg-form__contenteditable t-14 t-black--light t-normal flex-grow-1 full-height notranslate" contenteditable="true" role="textbox"
          dir="auto" aria-multiline="true" aria-label="Напишите сообщение…"><p><br></p></div>
        <div aria-hidden="true" class="msg-form__placeholder" data-placeholder="Напишите сообщение…"></div></div>
      <footer class="msg-form__footer"><div class="msg-form__left-actions"><input name="persist" value="true" type="hidden">
        <button class="msg-form__footer-action" type="button" aria-label="Прикрепить изображение">+</button>
        <button class="msg-form__footer-action emoji-hoverable-trigger" type="button" aria-label="Открыть клавиатуру с эмодзи">:)</button></div>
        <div class="msg-form__right-actions"><button class="msg-form__send-button artdeco-button artdeco-button--1" disabled type="submit">Отправить</button>
          <button class="msg-form__send-toggle artdeco-button artdeco-button--circle" type="button" aria-expanded="false">
            <span class="a11y-text">Открыть параметры отправки</span></button></div></footer></form>
      <div class="artdeco-hoverable-content"><fieldset><legend>Choose a send option</legend>
        <input id="enter-to-send-send-mode-toggle-presenter-ember1" name="send-settings-send-mode-toggle-presenter-ember1" value="enterSend"
          data-test-msg-ui-send-mode-toggle-presenter__enter-to-send-input type="radio"><label for="enter-to-send-send-mode-toggle-presenter-ember1">Press Enter to Send</label>
        <input id="click-to-send-send-mode-toggle-presenter-ember1" name="send-settings-send-mode-toggle-presenter-ember1" value="send"
          data-test-msg-ui-send-mode-toggle-presenter__click-to-send-input type="radio"><label for="click-to-send-send-mode-toggle-presenter-ember1">Click Send</label></fieldset></div>
      <div class="comments-comment-box__form"><div class="ql-editor" contenteditable="true" role="textbox" aria-label="Добавить комментарий…"></div>
        <button class="comments-comment-box__submit-button artdeco-button" type="button">Комментировать</button></div>`,
    script: `const form = document.querySelector('.msg-form'), ed = form.querySelector('.msg-form__contenteditable');
      const btn = form.querySelector('.msg-form__send-button'), enterSend = location.search.includes('enterSend');
      document.querySelector(enterSend ? '[value=enterSend]' : '[value=send]').checked = true;
      let model = '';
      ed.addEventListener('input', () => {
        model = [...ed.childNodes].map(n => n.nodeType === 1 ? n.innerText.replace(/\\n$/, '') : n.textContent).join('\\n');
        btn.disabled = !model.trim();
      });
      ed.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey && enterSend && model.trim()) { e.preventDefault(); form.requestSubmit(); } });
      form.addEventListener('submit', e => { e.preventDefault(); if (!model.trim()) return;
        __send(model); ed.innerHTML = '<p><br></p>'; model = ''; btn.disabled = true; });`,
    editor: '.msg-form__contenteditable',
    send: 'enter',
    transport: text => fetch('/voyager/api/voyagerMessagingDashMessengerMessages?action=createMessage', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: { body: { attributes: [], text } }, dedupeByClientGeneratedToken: false }) }),
  },
  {
    // Web-component chat widgets (Deep Chat and others) keep the composer in an open shadow root:
    // key and focus events reach the page retargeted to the host element.
    name: 'Custom: chat web component, composer in a shadow root',
    url: 'https://bot.shadow.test/help',
    custom: { pattern: '*://bot.shadow.test/**', inputType: 'div', inputSelector: '' },
    body: '<chat-box></chat-box>',
    script: `customElements.define('chat-box', class extends HTMLElement { constructor() { super();
        this.attachShadow({ mode: 'open' }).innerHTML = '<div id="input"><div id="text-input" contenteditable="true" style="min-height:40px;min-width:320px"></div>' +
          '<div class="input-button" role="button" tabindex="0"><svg width="16" height="16"></svg></div></div>'; } });
      const box = document.querySelector('chat-box'), input = box.shadowRoot.getElementById('text-input');
      // The component listens on itself (as Lit components do): only a composed key event gets there.
      box.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey && e.composedPath()[0] === input) {
        e.preventDefault(); __send(input.innerText); input.textContent = ''; } });`,
    editor: '#text-input',
    send: 'enter',
    transport: fetchJson('/api/chat'),
  },
  {
    // AI chat composers with autocomplete (HuggingChat) are a <textarea role="combobox">; only a
    // combobox labelled as a search is a search box.
    name: 'Custom: AI chat <textarea role=combobox>, Enter sends',
    url: 'https://chat.combobox.test/',
    custom: { pattern: '*://chat.combobox.test/**', inputType: 'div', inputSelector: '' },
    body: `<form class="chat"><textarea rows="1" role="combobox" aria-autocomplete="list" aria-expanded="false" placeholder="Ask anything"></textarea>
      <button type="submit" aria-label="Send message">↑</button></form>`,
    script: `const form = document.querySelector('.chat'), ta = form.querySelector('textarea');
      form.addEventListener('submit', e => { e.preventDefault(); __send(ta.value); ta.value = ''; });
      ta.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); form.requestSubmit(); } });`,
    editor: '.chat textarea',
    send: 'enter',
    transport: fetchJson('/chat/conversation/1'),
  },
  {
    // Gemini's prompt is Quill, but the app handles paste itself from the system clipboard, where
    // a synthetic paste put nothing: the composer is emptied just after the paste event.
    name: 'Custom: Quill prompt whose app handles paste itself',
    url: 'https://prompt.quill.test/app',
    custom: { pattern: '*://prompt.quill.test/**', inputType: 'div', inputSelector: '' },
    body: '<div class="text-input-field"><div id="composer"></div></div>',
    script: `const ed = SMPEditors.quill(document.getElementById('composer'), { onEnter: () => { __send(ed.getText()); ed.quill.setText(''); } });
      const systemClipboard = () => Promise.resolve('');
      ed.root.addEventListener('paste', e => { e.stopImmediatePropagation(); systemClipboard().then(text => ed.quill.setText(text)); }, true);`,
    editor: '.ql-editor',
    send: 'enter',
    transport: fetchJson('/_/BardChatUi/data/StreamGenerate'),
  },
  {
    name: 'Custom: classic forum <form method=post> with textarea',
    url: 'https://forum.board.test/t/42/reply',
    custom: { pattern: '*://forum.board.test/**', inputType: 'textarea', inputSelector: 'textarea[name=message]' },
    body: `<form method="post" action="/t/42/reply"><input type="hidden" name="csrf" value="x">
      <textarea name="message" rows="6" cols="60"></textarea><button type="submit">Post reply</button></form>`,
    script: '',
    editor: 'textarea[name=message]',
    send: 'button[type=submit]',
    transport: () => {},
  },
  {
    name: 'Custom: composer inside a same-origin iframe, Send button outside',
    url: 'https://mail.frame.test/compose',
    custom: { pattern: '*://mail.frame.test/**', inputType: 'div', inputSelector: '' },
    frames: { '/frame': '<!doctype html><meta charset="utf-8"><body><div id="body" contenteditable="true" style="min-height:80px"></div></body>' },
    body: '<div class="composer"><iframe src="/frame" id="editorFrame"></iframe><button aria-label="Send">Send</button></div>',
    script: `const f = document.getElementById('editorFrame');
      if (!f.contentDocument?.getElementById('body')) await new Promise(r => f.addEventListener('load', r, { once: true }));
      document.querySelector('button').onclick = () => __send(f.contentDocument.getElementById('body').innerText);`,
    editorFrame: '#editorFrame',
    editor: '#body',
    send: 'button[aria-label=Send]',
    transport: fetchJson('/api/drafts/send'),
  },
  {
    // Canvas-style editors (Google Docs-like) keep their own model from keystrokes; replacing the
    // DOM does not change what they send, so only the page-world network fallback protects them.
    name: 'Custom: keystroke-model editor that ignores DOM edits',
    fallbackOnly: true,
    url: 'https://docs.canvas.test/d/1/edit',
    custom: { pattern: '*://docs.canvas.test/**', inputType: 'div', inputSelector: '.kix-input' },
    body: '<div class="kix-input" contenteditable="true" role="textbox" aria-label="Document content"></div>',
    script: `const el = document.querySelector('.kix-input');
      let model = '';
      el.addEventListener('keydown', e => {
        if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); __send(model); return; }
        if (e.key === 'Enter') model += '\\n';
        else if (e.key === 'Backspace') model = model.slice(0, -1);
        else if (e.key.length === 1) model += e.key;
      });`,
    editor: '.kix-input',
    send: 'enter',
    transport: fetchJson('/api/docs/1/save'),
  },
];

// Other composers on the same pages.
const page = prefix => SERVICES.find(s => s.name.startsWith(prefix));
SERVICES.push(
  { ...page('Slack'), name: 'Slack: "Send now" button', send: '[data-qa=texty_send_button]' },
  { ...page('Discord'), name: 'Discord: editing a sent message (second Slate editor, PATCH)', editor: '#edit [data-slate-editor]' },
  { ...page('Telegram Web K'), name: 'Telegram Web K: photo caption popup, Send button labelled by text',
    editor: '.popup-new-media .input-field-input', send: '.popup-new-media .btn-primary' },
  { ...page('Telegram Web A'), name: 'Telegram Web A: Send button (click)', send: '.main-button' },
  { ...page('Google Chat'), name: 'Google Chat: Send message button', send: '[jsname=GBTyxb]' },
  { ...page('Telegram Web A'), name: 'Telegram Web A: attachment caption modal, Send acts on mousedown',
    editor: '#editable-message-text-modal', send: '.AttachmentModal button' },
  // custom: the site rule comes from the page above.
  { ...page('Gmail compose'), name: 'Gmail compose, Ctrl+Enter from the Subject line', send: 'ctrl+enter' },
  { ...page('Gmail compose'), name: 'Gmail compose: Enter on the focused Send button', sendKey: 'Enter' },
  { ...page('Gmail compose'), name: 'Gmail compose: Space on the focused Send button', sendKey: 'Space' },
  { ...page('Gmail compose'), name: 'Gmail compose in French: Send is "Envoyer"', url: 'https://mail.google.com/mail/u/1/#inbox?compose=new',
    body: page('Gmail compose').body.replaceAll('Send ‪', 'Envoyer ‪').replace('>Send</div>', '>Envoyer</div>') },
  { ...page('Outlook'), name: 'Outlook on the web in French: "Envoyer" is the only mark of Send', url: 'https://mail.contoso.com/fr/owa/',
    body: page('Outlook').body.replace('<button title="Send" aria-label="Send">Send</button>', '<button title="Envoyer (Ctrl+Entrée)">Envoyer</button>')
      .replace('More send options', 'Plus d’options'),
    script: page('Outlook').script.replace('button[title=Send]', 'button[title^=Envoyer]'), send: 'button[title^=Envoyer]' },
  { ...page('Slack'), name: 'Slack: Ctrl+Enter sends (Enter starts a new line)', send: 'ctrl+enter' },
  { ...page('Telegram Web K'), name: 'Telegram Web K: Ctrl+Enter', send: 'ctrl+enter' },
  { ...page('WhatsApp'), name: 'WhatsApp Web: Ctrl+Enter', send: 'ctrl+enter' },
  { ...page('Proton Mail composer'), name: 'Proton Mail: Ctrl+Enter in the body (re-dispatched on the iframe)',
    fields: undefined, send: 'ctrl+enter' },
  { ...page('Custom: VK'), custom: undefined, name: 'Custom: VK Messenger: Send button (records voice while empty)', send: '[data-testid=vkme_composer_send]' },
);
// The other ways to send: a menu next to Send or on a right-click on it, keys, saving an edit.
SERVICES.push(
  { ...page('Slack'), name: 'Slack: "Schedule for later" menu', send: '[data-qa=texty_send_options_button]', then: '[role=menuitem]' },
  { ...page('Slack'), name: 'Slack: editing a sent message, "Save Changes"', url: 'https://app.slack.com/client/T0001/C0001?edit',
    editor: '#edit .ql-editor', send: '.c-message__editor .save' },
  { ...page('Gmail compose'), name: 'Gmail compose: "More send options" menu', send: '.hG', then: '[role=menuitem]' },
  { ...page('Gmail compose'), name: 'Gmail compose: "More send options" menu, opened with the arrow key', send: '.hG', sendKey: 'ArrowDown', then: '[role=menuitem]' },
  { ...page('Google Chat'), name: 'Google Chat: "Schedule send" menu', send: '[jsname=ssKfee]', then: '[role=menuitem]' },
  { ...page('Google Chat'), name: 'Google Chat: editing a sent message, "Update"', url: 'https://chat.google.com/app/chat/AAAAAAAAAAA?edit', send: '.save' },
  { ...page('Proton Mail composer'), name: 'Proton Mail: menu with the scheduled sends', send: '.composer-actions-secondary', then: '[role=menuitem]' },
  { ...page('Outlook'), name: 'Outlook on the web: "More send options" menu', send: '.split [aria-haspopup]', then: '[role=menuitem]' },
  { ...page('Outlook on the web in French'), name: 'Outlook on the web in French: the menu next to Send, known by its place only', send: '.split [aria-haspopup]', then: '[role=menuitem]' },
  { ...page('Outlook'), name: 'Outlook on the web: Alt+S in the body', fields: undefined, send: 'alt+s' },
  { ...page('Outlook'), name: 'Outlook on the web: Alt+S in the Subject', send: 'alt+s' },
  { ...page('Outlook'), name: 'Custom: Outlook on the web at outlook.office.com, Alt+S', url: 'https://outlook.office.com/mail/', send: 'alt+s',
    custom: { pattern: '*://outlook.office.com/**', inputType: 'div', inputSelector: '' } },
  { ...page('Telegram Web K'), name: 'Telegram Web K: Alt+Enter', send: 'alt+enter' },
  { ...page('Telegram Web K'), name: 'Telegram Web K: right-click on Send, "Send Without Sound"', send: '.btn-send', button: 'right', then: '[role=menuitem]' },
  { ...page('Telegram Web A'), name: 'Telegram Web A: right-click on Send, "Send Without Sound"', send: '.main-button', button: 'right', then: '[role=menuitem]' },
  { ...page('Telegram Web A'), name: 'Telegram Web A: editing a sent message, the button', url: 'https://web.telegram.org/a/?edit#777', send: '.main-button' },
  { ...page('Microsoft Teams'), name: 'Microsoft Teams: right-click on Send, "Schedule send"', button: 'right', then: '[role=menuitem]' },
  { ...page('Microsoft Teams'), name: 'Microsoft Teams: editing a sent message, "Done"', url: 'https://teams.live.com/v2/?edit', send: '[aria-label=Done]' },
  { ...page('WhatsApp'), name: 'WhatsApp Web: editing a sent message, "Done"', url: 'https://web.whatsapp.com/?edit', send: '[aria-label=Done]' },
);

// Sign-in and settings forms on protected sites. Their fields are for credentials, so what is typed
// there must reach the app unchanged and never open the dialog.
const FORM_PAGES = [
  {
    // Discord changes the password and e-mail in modals over the app (/channels/@me), where the
    // extension is active.
    name: 'Discord account settings',
    url: 'https://discord.com/channels/@me',
    body: `<div role="dialog" aria-label="Update your password"><form id="account">
      <input class="inputDefault" name="email" type="text" aria-label="Email" autocomplete="off">
      <input class="inputDefault" name="password" type="password" aria-label="Current Password">
      <input class="inputDefault" name="new_password" type="password" aria-label="New Password">
      <input class="inputDefault" name="code" type="text" inputmode="numeric" maxlength="10" aria-label="Enter Discord Auth/Backup Code">
      <button type="submit">Done</button></form></div>`,
    script: `document.getElementById('account').onsubmit = e => { e.preventDefault(); const f = e.target;
      __send(JSON.stringify({ email: f.email.value, password: f.password.value, new_password: f.new_password.value, code: f.code.value })); };`,
    transport: text => fetch('/api/v9/users/@me', { method: 'PATCH', headers: { 'content-type': 'application/json' }, body: text }),
  },
  {
    // tweb markup: the phone field is a contenteditable with inputmode=decimal; the 2FA password
    // input has a show-password toggle that turns it into type=text.
    name: 'Telegram Web K sign-in',
    url: 'https://web.telegram.org/k/login',
    body: `<div class="input-field input-field-phone"><div class="input-field-input" contenteditable="true" role="textbox"
        aria-multiline="false" dir="ltr" inputmode="decimal"></div></div>
      <div class="input-field input-field-password"><input type="password" required name="notsearch_password" autocomplete="off" class="input-field-input">
        <div class="btn-icon toggle-visible" role="button" aria-label="Show password" aria-pressed="false">show</div></div>`,
    script: `window.__worker = new Worker('/__worker.js');
      const phone = document.querySelector('.input-field-phone .input-field-input');
      const pw = document.querySelector('[name=notsearch_password]');
      phone.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault();
        __send(JSON.stringify({ method: 'auth.sendCode', phone_number: phone.innerText })); } });
      pw.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault();
        __send(JSON.stringify({ method: 'auth.checkPassword', password: pw.value })); } });
      document.querySelector('.toggle-visible').onclick = () => { pw.type = pw.type === 'password' ? 'text' : 'password'; };`,
    transport: text => window.__worker.postMessage(JSON.parse(text)),
  },
  {
    // A custom rule that guards every <input> of an admin site.
    name: 'Custom: settings form, every <input> guarded',
    url: 'https://admin.corp.test/settings/integrations',
    custom: { pattern: '*://admin.corp.test/**', inputType: 'input', inputSelector: 'input' },
    body: `<form id="settings"><input type="email" name="email"><input type="tel" name="phone">
      <input type="password" name="pw"><button type="button" id="showPw" aria-label="Show password">show</button>
      <input type="text" name="api_key" placeholder="API key">
      <label for="webhookSigningSecret">Webhook signing secret</label><input type="text" name="wh" id="webhookSigningSecret">
      <label>Access token <input type="text" name="k1"></label><input type="text" role="textbox" name="k2" aria-label="API key">
      <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code">
      <input type="text" name="note" placeholder="Note for the team"><button type="submit">Save</button></form>`,
    script: `const form = document.getElementById('settings');
      document.getElementById('showPw').onclick = () => { form.pw.type = form.pw.type === 'password' ? 'text' : 'password'; };
      form.onsubmit = e => { e.preventDefault(); __send(new URLSearchParams(new FormData(form)).toString()); };`,
    transport: text => fetch('/api/settings', { method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: text }),
  },
];

const CUSTOM_HOSTS = [...SERVICES, ...FORM_PAGES].filter(s => s.custom).map(s => new URL(s.url).host);

module.exports = { SERVICES, FORM_PAGES, CUSTOM_HOSTS };
