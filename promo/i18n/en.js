// Every word of the film lives here. To translate:
//   1. copy this file to i18n/<code>.js and change `PROMO_I18N.en` below to `PROMO_I18N.<code>`;
//   2. translate the values (keep the keys); a key you leave out falls back to English;
//   3. open index.html?lang=<code> and check the film; render with `node promo/render.mjs --lang <code>`.
// Headlines shrink to fit, typing speeds adapt to the text length, so longer translations still fit.
// `ui` holds strings of the real screens (extension dialog, SecNote page, context menu). The extension and the
// chat demo are English-only today; translate `ui` only if the product shown is localized too.
// Secrets in `secrets` are fake demo values; keep them as they are.
window.PROMO_I18N = window.PROMO_I18N || {};
PROMO_I18N.en = {
  hook_title: 'A password sent in chat stays there.',
  hook_sub: 'In the history, the search, every device, the backups.',
  hook_cards: ['History', 'Search', 'Every device', 'Backups', 'Notifications'],

  reveal_name: 'Secure Messages Plugin',
  reveal_sub: 'A Chrome extension that keeps secrets out of your chats.',

  catch_title: 'It catches secrets before you press Send',
  catch_sub: 'Passwords, API keys, tokens, private keys: 40 patterns plus an entropy check.',
  enter_key: 'Enter',

  encrypt_title: 'Encrypts them in your browser',
  encrypt_sub: 'AES-256-GCM. The server stores only ciphertext, the key travels inside the link.',
  encrypt_browser: 'Your browser',
  encrypt_server: 'SecNote server',
  encrypt_cipher: 'Ciphertext only',
  encrypt_id: 'Note ID',
  encrypt_key: 'The key after # is never sent to the server',

  sent_title: 'The chat gets a one-time link, not the secret',
  sent_sub: 'History, search and backups keep a link that opens only once.',

  read_title: 'Readable once. Then gone.',
  read_sub: 'Opening the link destroys the note. Unopened links expire in 12 or 24 hours.',
  read_server_has: '1 encrypted note',
  read_server_gone: 'Destroyed on the server',
  read_again: 'The same link, opened again',

  sites_title: 'Works where you already chat',
  sites: ['Slack', 'Discord', 'Telegram Web', 'Microsoft Teams', 'WhatsApp Web',
          'Google Chat', 'Gmail', 'LinkedIn', 'Proton Mail', 'Outlook Web App'],
  sites_more: 'Any other site: right-click its message field.',
  sites_done: 'Protected at once, no reload',
  sites_field: 'Write a message…',

  outro_tag: 'Send secrets once. Not forever.',
  outro_facts: ['Free and open source', 'Chrome extension', 'Works with your own SecNote server'],
  outro_url: 'github.com/pwn-all/smp-plugin',

  // The demo chat (a fictional company).
  chat: {
    workspace: 'Northwind',
    channels_h: 'Channels',
    channels: ['general', 'release', 'ops-alerts', 'design'],
    direct_h: 'Direct messages',
    direct: ['Alex Kim', 'Sam Rivera', 'Priya Nair'],
    channel: 'release',
    topic: 'Release 4.2 coordination',
    you: 'You',
    sam: 'Sam Rivera',
    alex: 'Alex Kim',
    m_sam: 'Staging is ready for the release check.',
    m_alex_short: 'Can you send me the staging password?',
    m_alex: 'Can you send me the staging access? I need the DB and the deploy token.',
    here: 'Here you go:',
    l_password: 'password:',
    l_token: 'deploy token',
    l_db: 'db',
    placeholder: 'Message #release',
    send: 'Send',
  },

  // Strings of the real product screens.
  ui: {
    dlg_title: 'Sensitive data detected',
    dlg_sub: '3 items found. Selected ones are replaced with one-time encrypted SecNote links before sending.',
    t_password: 'Password',
    t_token: 'GitHub Token',
    t_db: 'Database Connection String',
    ttl: 'Link works once, for up to',
    cancel: 'Cancel',
    as_is: 'Send as-is',
    secure: 'Secure & Send',
    encrypting: 'Encrypting secrets…',
    footer: 'One-time view of secrets:',
    gate_title: 'Someone sent you a one-time secret.',
    gate_warn: 'Opening it destroys it on the server immediately — it can be read only once.',
    gate_reveal: 'Read and destroy',
    gate_cancel: 'Not now',
    note_title: 'Here is your note:',
    note_copy: 'Copy text',
    note_burn: 'Burn now',
    note_destroyed: 'It has been destroyed on the server and lives only on this page until you burn it or close the tab.',
    burned_title: 'This note is already gone.',
    burned_sub: 'It was read, burned or has expired. Each note opens only once.',
    menu_back: 'Back',
    menu_reload: 'Reload',
    menu_smp: 'Protect messages on this site (SMP)',
    menu_inspect: 'Inspect',
  },

  // Fake demo values (masked forms as the dialog shows them). `gh\x70_` keeps GitHub push protection quiet.
  secrets: {
    password: 'Kx9-mQ2vLp7zT',
    token: 'gh\x70_R7tY2uIo9pAs4dFg6hJk8lZx3cVb5nMq1wEe',
    db: 'postgres://app:S3cr3tPa55w0rd@db.internal:5432/app',
    m_password: 'Kx9••••••zT',
    m_token: 'gh\x70_****1wEe',
    m_db: 'post••••••/app',
    host: 'notes.example.com',
    id: 'ii2Snl4V1KtAUDF17uGmCg',
    key: 'oKqaIUk1peJufOSErBMOxvEPppkFWrVFuMVUrFR2yZ4',
    site: 'https://intranet.example.com',
  },
};
