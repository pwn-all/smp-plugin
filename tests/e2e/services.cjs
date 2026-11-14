'use strict';
// Mock chat services. Built-in ones are served under the hostnames the extension ships for and
// mimic those apps' composer markup and editor engine; custom ones are configured as Settings →
// Custom sites and cover common composer designs found elsewhere.
//
// transport(text) runs in the page and is how the "app" sends the message; script mounts the
// editor and wires the app's own Enter / button handling to window.__send(text).

const fetchJson = path => new Function('text',
  `return fetch(${JSON.stringify(path)}, { method: 'POST', headers: { 'content-type': 'application/json' },
     body: JSON.stringify({ content: text, nonce: String(Date.now()) }) });`);

const viaWorker = text => window.__worker.postMessage({
  type: 'invoke', method: 'messages.sendMessage', params: { peer: { id: 777 }, message: text, random_id: Date.now() },
});

const SERVICES = [
  {
    name: 'Slack (Quill composer, multipart XHR)',
    url: 'https://app.slack.com/client/T0001/C0001',
    body: `<div class="p-message_pane_input"><div id="composer"></div>
      <button data-qa="texty_send_button" aria-label="Send now">Send</button></div>`,
    // The channel name lands in the composer's aria-label.
    script: `const ed = SMPEditors.quill(document.getElementById('composer'), { onEnter: () => __send(ed.getText()) });
      Object.entries({ role: 'textbox', 'data-qa': 'texty_input', 'aria-label': 'Message #login-issues' })
        .forEach(([k, v]) => ed.root.setAttribute(k, v));
      document.querySelector('[data-qa=texty_send_button]').onclick = () => __send(ed.getText());`,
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
    name: 'Discord (Slate + React composer, JSON fetch)',
    url: 'https://discord.com/channels/1000/2000',
    body: `<main class="chat"><ol class="messages"><li id="chat-messages-2000-1">deploy notes <div class="channelTextArea" id="edit"></div></li></ol>
      <form class="form"><div class="channelTextArea" id="composer"></div></form></main>`,
    // The edit box of a sent message is a second Slate editor; Enter saves it with a PATCH.
    script: `const ed = SMPEditors.slate(document.getElementById('composer'), {
        onEnter: () => __send(ed.getText()), attrs: { 'aria-label': 'Message #auth' } });
      const edit = SMPEditors.slate(document.getElementById('edit'), { onEnter: () => fetch('/api/v9/channels/2000/messages/1', {
        method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ content: edit.getText() }) }) });
      await new Promise(r => setTimeout(r, 100));`,
    editor: '#composer [data-slate-editor]',
    send: 'enter',
    manualResend: true,
    transport: fetchJson('/api/v9/channels/2000/messages'),
  },
  {
    name: 'Telegram Web K (contenteditable, MTProto worker)',
    url: 'https://web.telegram.org/k/#@durov',
    body: `<div class="input-message-container"><div class="input-message-input" contenteditable="true" data-peer-id="777" dir="auto"></div></div>
      <button class="btn-icon btn-send" aria-label="Send">Send</button>
      <div class="popup popup-send-photo popup-new-media active"><div class="popup-header"><span class="popup-title">Send Photo</span>
        <button class="btn-primary btn-color-primary">Send</button></div>
        <div class="input-field"><div class="input-field-input" contenteditable="true" role="textbox" aria-multiline="true"></div></div></div>`,
    script: `window.__worker = new Worker('/__worker.js');
      const el = document.querySelector('.input-message-input');
      el.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); __send(el.innerText); } });
      document.querySelector('.btn-send').onclick = () => __send(el.innerText);
      const caption = document.querySelector('.popup-new-media .input-field-input');
      document.querySelector('.popup-new-media .btn-primary').onclick = () => __send(caption.innerText);`,
    editor: '.input-message-input',
    send: 'enter',
    transport: viaWorker,
  },
  {
    name: 'Telegram Web A (#editable-message-text, MTProto worker)',
    url: 'https://web.telegram.org/a/#777',
    body: `<div class="message-input-wrapper"><div id="editable-message-text" class="form-control allow-selection" contenteditable="true"
        role="textbox" dir="auto" tabindex="0" aria-label="Message"></div></div>
      <button class="Button send default secondary round" aria-label="Send Message" title="Send Message">Send</button>
      <div class="Modal AttachmentModal open" role="dialog"><div class="modal-content">
        <div id="editable-message-text-modal" class="form-control allow-selection" contenteditable="true" role="textbox" dir="auto" aria-label="Add a caption..."></div>
        <button class="Button smaller primary inline"><i class="icon icon-new-send"></i>Send</button></div></div>`,
    script: `window.__worker = new Worker('/__worker.js');
      const el = document.getElementById('editable-message-text');
      el.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); __send(el.innerText); } });
      document.querySelector('button.send').onclick = () => __send(el.innerText);
      const caption = document.getElementById('editable-message-text-modal');
      document.querySelector('.AttachmentModal button').onclick = () => __send(caption.innerText);`,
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
      document.querySelector('[data-tid=sendMessageCommands-send]').onclick = () => __send(ed.getText());`,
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
      document.querySelector('[data-testid=compose-btn-send]').onclick = () => __send(ed.getText());`,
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
      <button title="Send" aria-label="Send">Send</button></div>`,
    script: `const ed = SMPEditors.rooster(document.getElementById('composer'));
      const send = () => __send(ed.getText());
      document.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); send(); } });
      document.querySelector('button[title=Send]').onclick = send;`,
    editor: '#composer',
    fields: [['[aria-label=To]', 'ops@corp.example'], ['[aria-label="Add a subject"]', 'staging access']],
    send: 'ctrl+enter',
    transport: text => fetch('/owa/service.svc?action=CreateItem', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ToRecipients: [document.querySelector('[aria-label=To]').innerText],
        Subject: document.querySelector('[aria-label="Add a subject"]').value,
        Body: { BodyType: 'Text', Value: text }, MessageDisposition: 'SendAndSaveCopy' }),
    }),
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
    name: 'Custom: Gmail-style contenteditable, Send button, form-encoded fetch',
    url: 'https://mail.webmail.test/mail/u/0/#inbox?compose=new',
    custom: { pattern: '*://mail.webmail.test/**', inputType: 'div', inputSelector: '[aria-label="Message Body"]' },
    body: `<div role="dialog" aria-label="New Message"><input role="combobox" aria-label="To recipients" autocomplete="off">
      <input name="subjectbox" placeholder="Subject" aria-label="Subject">
      <div contenteditable="true" role="textbox" aria-label="Message Body" g_editable="true" style="min-height:80px"></div>
      <div role="button" tabindex="0" aria-label="Send ‪(Ctrl-Enter)‬" data-tooltip="Send ‪(Ctrl-Enter)‬">Send</div></div>`,
    script: `const el = document.querySelector('[aria-label="Message Body"]');
      document.querySelector('[role=button]').onclick = () => __send(el.innerHTML);`,
    editor: '[aria-label="Message Body"]',
    fields: [['[aria-label="To recipients"]', 'ops@corp.example'], ['[name=subjectbox]', 'staging access']],
    send: '[role=button][data-tooltip^=Send]',
    transport: text => fetch('/mail/u/0/sendmail', { method: 'POST', body: new URLSearchParams({
      to: document.querySelector('[aria-label="To recipients"]').value, subject: document.querySelector('[name=subjectbox]').value, body: text }) }),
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
  { ...page('Discord'), name: 'Discord: editing a sent message (second Slate editor, PATCH)', editor: '#edit [data-slate-editor]' },
  { ...page('Telegram Web K'), name: 'Telegram Web K: photo caption popup, Send button labelled by text',
    editor: '.popup-new-media .input-field-input', send: '.popup-new-media .btn-primary' },
  { ...page('Telegram Web A'), name: 'Telegram Web A: attachment caption modal, Send button labelled by text',
    editor: '#editable-message-text-modal', send: '.AttachmentModal button' },
);

// Sign-in and settings forms on protected sites. Their fields are for credentials, so what is typed
// there must reach the app unchanged and never open the dialog.
const FORM_PAGES = [
  {
    name: 'Discord sign-in',
    url: 'https://discord.com/login',
    body: `<form id="login"><input class="inputDefault" name="email" type="text" aria-label="Email or Phone Number" autocomplete="off">
      <input class="inputDefault" name="password" type="password" aria-label="Password" autocomplete="off">
      <button type="submit">Log In</button></form>`,
    script: `document.getElementById('login').onsubmit = e => { e.preventDefault();
      __send(JSON.stringify({ login: e.target.email.value, password: e.target.password.value })); };`,
    transport: text => fetch('/api/v9/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: text }),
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
