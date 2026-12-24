<div align="center">

<img src="logo.png" alt="SMP Logo" width="300" />

# Secure Messages Plugin

**Automatically replaces raw secrets in chats with encrypted SecNote links.**

[![Version](https://img.shields.io/badge/version-2.2.0-blue?style=flat-square)](source/manifest.json)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-brightgreen?style=flat-square&logo=googlechrome)](https://developer.chrome.com/docs/extensions/mv3/)
[![Chrome 137+](https://img.shields.io/badge/Chrome-137%2B-yellow?style=flat-square&logo=googlechrome)](https://www.google.com/chrome/)
[![E2E Encrypted](https://img.shields.io/badge/E2E-AES--256--GCM-red?style=flat-square&logo=gnuprivacyguard)]()

A Chrome extension (Manifest V3) that detects passwords, API keys, tokens, and other secrets in web-based messaging apps and replaces the original plaintext with encrypted [SecNote](https://github.com/pwn-all/secure-notes) links before sending.

Requires a SecNote server with the Argon2id proof-of-work and `x-secnote-sig-v2` response signatures (secure-notes from November 2026, [docs/pow-spec.md](https://github.com/pwn-all/secure-notes/blob/main/docs/pow-spec.md)). Older servers that issue SHA-256 challenges are refused with a clear error.

Generated SecNote URLs are bearer secrets until first successful view or expiry. When a URL is posted into a chat, the chat platform can store and read that URL, including the fragment key. SMP prevents the original raw secret string from being posted, but it does not hide the generated SecNote link from the messaging platform. With the original unmodified SecNote server software, a viewed note is deleted; forwarding the same URL after that point should not reveal the note again.

</div>

---

## Features

| | |
|---|---|
| **40 detection patterns** | API keys (OpenAI, Anthropic, AWS, GitHub, Stripe, GCP, Azure, and more), JWTs, bearer tokens, private keys, TOTP URIs, connection strings, and high-entropy generic tokens |
| **Shannon entropy analysis** | Optional statistical detection for secrets that don't match a named pattern; configurable sensitivity |
| **Confirmation modal** | Intercepts the send action and shows a Shadow DOM dialog listing every detected secret before the original plaintext is transmitted; on Send every field of a mail composer or form (To, Subject, body) is checked and listed, and all of them are replaced before the message goes out; what you leave unticked is sent as typed. In the fields before the Subject (To, Cc, Bcc) only what was found there itself is replaced: `team4821@…` is no copy of the PIN 4821 in the body. If the app cuts or drops a part of the replaced text, every field gets back what you typed and nothing is sent. The whole press on a Send button is held back, so apps that send on mousedown or mouseup (Gmail, Telegram Web A's attachment dialog) are covered too, and so are Enter or Space on a focused Send button and the [other ways to send](#what-counts-as-sending): scheduled sends, Alt+S in Outlook, saving an edited message. Text that cannot be checked is held as well, never sent silently |
| **Leaves credential fields alone** | Password (also after "show password"), e-mail, phone, one-time-code and API key / token / secret inputs (told by their type, name or label), and search boxes, are never scanned, so sign-in, settings and search work as usual; a composer with autocomplete (`role=combobox`, as in HuggingChat) is still a composer |
| **AES-256-GCM encryption** | The key lives in the recipient URL fragment — never sent to the SecNote server during note retrieval |
| **One-time view** | The original unmodified SecNote server software deletes the note on first successful retrieval; configurable TTL (12 h or 24 h) |
| **Ed25519 response verification** | Every response must carry an `x-secnote-sig-v2` signature bound to the request (method, path, fresh request id, body hash); TOFU trust model; optional pubkey pinning in every link |
| **Proof-of-Work** | Memory-hard Argon2id proof-of-work (`argon2id-leading-zero-bits`, ≈1 s on a desktop at the server defaults) solved in the tab the note is made from (the service worker only if the tab cannot be reached) before note creation; it stops when you press Cancel, and after 60 seconds at the latest |
| **Custom sites** | Right-click a message field on any HTTPS site (or localhost) → **Protect messages on this site (SMP)**: the site is guarded at once, no reload |
| **Encrypt selected text** | Select any text in a message field, right-click → **Encrypt selected text (SMP)**: it becomes a `{SC:0001}` placeholder and a SecNote link in place, also text the detector does not flag and on sites SMP does not guard (the click's `activeTab` grant); every copy of that text in the field is replaced |
| **Ready to use** | The project's SecNote server `https://notes.pwn-all.com` is the default, its signing key pinned in the extension: no setup needed. Any other SecNote server can be set in Settings |
| **Auto-replace mode** | Skip the confirmation dialog and replace silently on every send of yours; an Enter that the app takes for a new line stays one and sends nothing; a send made up by a page's script, and a failure, still open the dialog |

---

## Supported Platforms

| Platform | URL |
|---|---|
| Slack | `https://app.slack.com/*` (here and in the next four, Ctrl/Cmd+Enter counts as Send like Enter: some of them can be set to send with it) |
| Discord | `https://discord.com/*` |
| Telegram Web | `https://web.telegram.org/*` |
| Microsoft Teams (web) | `https://teams.live.com/*` |
| WhatsApp Web | `https://web.whatsapp.com/*` |
| Gmail | `https://mail.google.com/*` (Ctrl/Cmd+Enter or Send sends a mail; Enter starts a new line) |
| Google Chat | `https://chat.google.com/*` (also the Chat panes inside Gmail) |
| LinkedIn messaging | `https://www.linkedin.com/*`, message composers only (with LinkedIn's default "Click Send", an Enter after a secret secures the text in place and Send sends it) |
| Proton Mail | `https://mail.proton.me/*` (Ctrl/Cmd+Enter or Send sends a mail) |
| Outlook Web App | `https://*/owa/*`, `https://*/*/owa/*` (Exchange on-premises; add `outlook.office.com`, `outlook.live.com` or `outlook.cloud.microsoft` as a custom site) |
| Custom sites | Added from a site's message field (right-click); each built-in or custom site can be switched off in Settings |

### What counts as sending

SMP asks before a message with a secret goes out, in the main composer, in a thread or reply and in the edit box of a sent message:

| Way to send | Where |
|---|---|
| Enter, Ctrl/Cmd+Enter, the Send button (mouse, touch, Enter or Space on it) | every service above; a mail goes out only with Ctrl/Cmd+Enter and Send. In the first five also Alt+Enter, on which Telegram sends |
| Alt+S (Option+S on a Mac) | Outlook on the web: `/owa/`, and its Microsoft addresses added as a custom site |
| Shift+Enter in a message with code | Slack, which can be set to send code with it |
| The menu next to Send ("Schedule send", "Schedule for later") | Slack, Gmail, Google Chat, Proton Mail, Outlook; anywhere else a menu button right after Send, whatever its label |
| Right-click or long press on Send ("Send Without Sound", "Schedule Message") | Telegram Web K and A, Teams; any other recognised Send button too |
| The button that saves an edited message, or forwards one with a note | Telegram Web A and K; elsewhere a button called Save, Save changes, Done, Update, Forward or Share (or the Russian words) near the field you typed in, when that has no Send button |

For a menu the question comes before it opens: the text is secured first, then you pick the time in the service's own menu. If you choose **Send as-is** there, that same text is not asked about again for five minutes.

A press SMP holds back is never silent: there is the dialog, the note "Encrypting secrets…" or a line that says what to press. If the text is still in the field some seconds after SMP repeated your press, it says so too.

The list was made from the services' public help pages and, for Telegram and Proton Mail, their published source code, and it is tested on models of those pages, not on the live services. Not covered:

- **An edit saved with a button in another language, or with an icon without a name.** Enter in the edit box is guarded there all the same. How Discord and LinkedIn name that button is not in their public help pages.
- **A shortcut or button a service adds later**, or one we did not find: SMP then does not notice the send.
- **What is not a message text:** files and their contents, polls, snippets, canvases, voice.
- **The desktop and mobile apps** of these services: SMP runs in the browser only.

---

## How It Works

### Send flow

```
User types secret → presses Enter / clicks Send
        │
        ▼
bridge.js  (isolated world)
  detects secrets in the composer (marks it data-secnote-sensitive)
  blocks the send key / click / form submit
  (interceptor.js in the MAIN world also blocks a marked composer
   and fires secnote-guard-send-blocked)
  shows confirmation modal
  user clicks "Secure & Send" (or Cancel, at any time until the text is replaced)
        │
        ▼  chrome.runtime.sendMessage
background.js  (service worker)
  encrypts text with AES-256-GCM
  solves the Argon2id proof-of-work
  POST /api/v1/notes  →  receives note ID
        │
        ▼
bridge.js
  arms the network fallback in interceptor.js
  replaces secrets with {SC:0001}, {SC:0002}, … in every field, in the editor's model
  appends SecNote URL to message
  compares them with what was typed: if the app dropped a part, all is put back and nothing is sent
  checks all fields again: something new or changed is not sent, the user is asked
  repeats the user's send in the same composer
        │
        ▼
interceptor.js  (fallback, for 30 s or while the placeholder is in the composer)
  looks into fetch / XHR / WebSocket / worker messages of the page
  replaces a secret still in them: plaintext → {SC:…} placeholder
        │
        ▼
App's servers receive no original plaintext secret strings
but they do receive the SecNote bearer URL until it is viewed or expires
```

### Architecture

```
┌─────────────────────────────────────────────┐
│  background.js  (service worker)            │
│  ─ AES-256-GCM encryption                  │
│  ─ Ed25519 response verification            │
│  ─ Argon2id PoW solver                      │
│  ─ chrome.storage.sync                      │
└──────────────────────┬──────────────────────┘
                       │ chrome.runtime.sendMessage
          ┌────────────┴───────────────┐
          │                            │
┌─────────┴─────────────┐   ┌──────────┴────────────┐
│  bridge.js            │   │  popup.js             │
│  (isolated world)     │   │  options.js           │
│  ─ secret detection   │   │  ─ status display     │
│  ─ Shadow DOM modal   │   │  ─ settings form      │
│  ─ editor patching    │   │  ─ trust management   │
│  ─ cross-frame comms  │   └───────────────────────┘
└─────────┬─────────────┘
          │ window.postMessage, DOM events
┌─────────┴─────────────────────────┐
│  interceptor.js  (MAIN world)     │
│  ─ fetch / XHR / WS / sendBeacon  │
│  ─ request-body secret patching   │
│  ─ WhatsApp Lexical editor API    │
└───────────────────────────────────┘
```

### The network fallback and its limits

Some editors keep their own copy of the text and send that instead of what is on screen. For 30 seconds after a replacement `interceptor.js` therefore looks for the replaced values in what the page sends, also JSON- and URL-encoded, and puts the placeholder there; while the placeholder is still in the composer, each Enter or click of yours starts the 30 seconds anew. Only strings that hold the value change: names in JSON, dates, longer numbers, a field that is nothing but the same digits (an id, an amount) and mail addresses that happen to contain the value stay.

Messages that are JSON behind a short word (`42["msg",…]` of Socket.IO, SockJS), several in a row (SignalR, JSON line by line) or carry their own length (STOMP, Socket.IO 2 by polling) are changed inside the JSON, and the length is corrected.

A plain word you encrypted by hand can also be the name of a recipient in the same request. Up to three ordinary words, an e-mail address or a phone number are therefore replaced only next to the words that stand beside them in the message (up to two on a side), or as a whole line where they were one. The price: if an editor keeps its own copy of the text *and* the app sends it in pieces cut right at that word (at bold text, for example), the word goes out as it was. Everything else you select counts wherever it stands.

The link with its key is added only to requests to the site the user is on: its host and the hosts below it, and the whole domain for the built-in apps (`files.slack.com` from `app.slack.com`). A request to any other host, such as an analytics service or an API of the site on another domain, gets the placeholder alone. Messages the page posts to its own workers and message ports get the link too: the page opened those channels itself, and the address at the other end of a port cannot be told, so a page that passes your message to a widget of another site through a port passes the link as well.

It is a second line behind the replacement in the editor: binary bodies (`Blob`, `ArrayBuffer`), a `Request` body over 5 MB or not complete within a second, what the page's workers send themselves, and form posts by navigation are not looked into, and a page can switch it off for itself. In a text of any other format, XML for example (XMPP), the secret is replaced but the link comes after the end, which a server may refuse: the message is then lost, not the secret. A recipient's *name* that contains a replaced number or password can still be changed in the request.

### Component summary

| File | World | Role |
|---|---|---|
| `background.js` | Service worker | Crypto, API client, settings, trust store |
| `bridge.js` | Isolated (content script) | UI modal, editor detection, send interception, cross-frame coordination |
| `interceptor.js` | MAIN (page context) | Network interception, request-body patching, Lexical editor integration |
| `dist/secretDetector.js` | Isolated | Secret-detection engine (40 patterns + entropy), plain JavaScript maintained in this file: there is no other source and no build. Chromium injects a content-script file once per frame, so it runs only next to `bridge.js`; `bridge.js` marks a composer that holds a secret with `data-secnote-sensitive="1"` for `interceptor.js` |
| `vendor/argon2.js` | Service worker, isolated | Argon2id in plain JavaScript, byte-identical copy of secure-notes `website/argon2.js` |
| `pow.js` | Service worker, isolated | The proof-of-work search. The service worker asks the guard's tab to run it: Chrome runs extension service workers at background priority (Efficiency mode on Windows), several times slower |
| `popup.html/js` | Extension popup | Says whether the current page, or only a frame in it, is protected (a trusted server is set and the guard runs there), quick-open settings, manual scan of the message field used last (it can secure the text, but sends nothing: you press Send yourself) |
| `options.html/js` | Extension options page | Server and its key, link lifetime, behavior, patterns, sites on/off |

---

## Installation

### From a release

1. Download `smp-extension-<version>.zip` from [Releases](https://github.com/pwn-all/smp-plugin/releases) and unzip it into a folder you keep (Chrome loads the extension from it).
2. Open `chrome://extensions`, turn on **Developer mode** (top right), click **Load unpacked** and select that folder (the one with `manifest.json`).

### From source

```sh
# 1. Clone the repository
git clone https://github.com/pwn-all/smp-plugin.git

# 2. Open Chrome and navigate to
chrome://extensions

# 3. Enable Developer mode (toggle, top-right)
# 4. Click "Load unpacked" and select the source/ directory
```

The SMP icon will appear in the toolbar.

**Updating.** Replace the folder's contents with the new version and press the reload button on the extension's card, or remove the old version first. Then reload tabs that were open before (chats, mail): a tab keeps running the previous version's script until it is reloaded, and that script can no longer reach the extension (its dialog reports "Extension was reloaded — please refresh this page").

### Configuration

SMP works out of the box with the project's server `https://notes.pwn-all.com`; its key `f-yi4ogR3hGaQZ3MlWoncdkpWvAzoEmsSiVRUDDFwjw` is pinned in the extension, so no trust step is needed. To use your own server:

1. Click the SMP icon → **Settings**
2. Enter your **SecNote server** and click **Test connection**
3. Check the server's public key and choose **Trust this server** (TOFU); the **!** next to the server shows the trusted key later
4. Pick the **link lifetime** (12h / 24h) and **Save settings**
5. To guard another site, right-click its message field and choose **Protect messages on this site (SMP)**. In **Sites**, a click on a site switches it off or on; a custom site's bin removes it
6. To turn any text into a secret by hand, select it in a message field, right-click and choose **Encrypt selected text (SMP)**

---

## Permissions

| Permission | Why |
|---|---|
| `storage` | Persist settings across sessions via `chrome.storage.sync` |
| `scripting` | Dynamically inject content scripts into custom user-defined sites |
| `contextMenus` | The **Encrypt selected text (SMP)** and **Protect messages on this site (SMP)** items on editable fields |
| `activeTab` | Replace the selection, or start guarding the tab where an item was chosen, without a reload, and show a short message there |
| `https://*/*` *(optional)* | Asked for one site at a time, when a custom site is added |
| `http://localhost/*` *(optional)* | The same for a custom site on your own machine |
| `http://127.0.0.1/*` *(optional)* | The same for a custom site on your own machine |

The SecNote server needs no permission: secure-notes answers any origin (CORS). A reverse proxy in front of your own server must leave those headers in place.

The extension never reads cookies or browsing history. On the sites it guards it reads the message fields, and after a replacement, for 30 seconds or while the placeholder is still in the composer, what the page sends, to look for the replaced values; all of that stays in the browser.

---

## Detection Patterns

<details>
<summary>Show all 40 built-in patterns</summary>

| Category | Patterns |
|---|---|
| AI / ML | OpenAI API key, Anthropic API key |
| Google | Google API key |
| Cloud — AWS | Access key ID, secret access key, session token |
| Cloud — Azure | Connection string, SAS token |
| Cloud — GCP | Service account JSON |
| Version control | GitHub token, GitLab token, npm token |
| Payments | Stripe secret key, Stripe webhook secret |
| Communication | Slack API token, Slack webhook, Telegram bot token, Discord bot token, Mailchimp API key, Docker Hub token |
| Auth | JWT, Bearer token, TOTP URI (`otpauth://`), TOTP / 2FA secret, magic link |
| Credentials | Inline SSH key, Git clone with credentials, connection string, passwords on command lines (`--password=`, mysql `-pVALUE`, `sshpass -p`, `redis-cli -a`, `curl -u user:pass`; not `-p` ports and paths) |
| Cryptography | PEM private key |
| Generic | Password (the word *password* in 20+ languages: `пароль от почты: …`, `Kennwort lautet …`, `密码：…`), PIN code, API key / secret, auth token, generic secret, credential pair, sensitive key/value, language-agnostic credential, license / product key (two forms), high-entropy token |


**How the generic tiers decide.** A *language-agnostic credential* is a `label value` or `label: value` line. Under any label the value must look like a typed password: letters and digits, three character classes including a lower-case letter, not words joined by separators. A PIN, a code or a weaker value counts only under a label that names a credential in some language (`Код: 482913`, `PIN: 4821`, `Код подтверждения: 739204`). The *high-entropy* tier needs 12+ characters of all four classes, or 8+ characters of letters and digits next to a credential word. Its entropy bar is 85% of the most a string of that length can have, 75% next to a credential word: Shannon entropy over a string's own characters cannot exceed log2(length), so a fixed 3.5-bit bar used to reject most random 12-character passwords. A password of letters only counts after a credential word if it holds 3.5 bits (some twelve letters, hardly one twice: `password: abcdefghijkl`), or, when shorter, if it reaches the 85% bar and has capitals inside (`Пароль: kjHgfdSaPo`); a short one of lower-case letters only cannot be told from a word. Quoted values are taken whole, spaces included (`password: "two words 7"`). No tier treats these as secrets: e-mail addresses, links, host names, paths, file names, versions, dates, @handles, wallet addresses, `sha512-…` digests, or words joined by separators (branch names, slugs, `COVID-19`). Sentence punctuation after a value (`…is Hunter2-Corp.`) and a closing quote or bracket are not part of the secret.

`tests/fixtures/detector-corpus.cjs` holds the labelled messages: more than 100 leaks and 130 ordinary messages in a dozen languages, with no false alarm and no miss allowed. `tests/detector.test.cjs` also generates passwords and ordinary identifiers from a fixed seed and checks recall and false alarms of the keyword-free tiers.

</details>

---

## Settings Reference

| Setting | Default | Description |
|---|---|---|
| API Endpoint | `https://notes.pwn-all.com` | SecNote server base URL; the default server's key is pinned in the extension (forgetting it in Settings is kept) |
| Link lifetime | 24 h | Maximum note lifetime before server auto-deletes; first successful view deletes earlier. A server may keep notes for less than that; the message field then says for how long |
| Pin pubkey | on | Embed server public key in every generated link so recipients can verify |
| Auto-replace | off | Skip the confirmation dialog; on Enter the text is replaced and the Enter repeated, so in an app where Enter is a new line nothing is sent |
| Statistical detection | on | Entropy-based detection for secrets without a named pattern |
| Sensitivity | medium | Entropy threshold — low: 4.0 bit, medium: 3.5 bit, high: 3.0 bit |
| Enabled patterns | all | Toggle individual detection rules |
| Sites | all built-in on | Click a site in Settings to switch it off or on, in open tabs too. |
| Custom sites | none | Up to 50 (fewer if the host names are very long: Chrome's storage is limited), added by right-clicking a message field: the rule covers every message field of that host (`*://host/**`), no selector, so a site redesign cannot silently turn it off. Rules saved by older versions keep their selector. On a custom site Enter and Ctrl/Cmd+Enter count as Send and Shift+Enter as a new line, in a `<textarea>` too; while the message holds a secret, a newline-only Enter opens the dialog as well. In a mail composer (a Subject field next to the body, also across the editor's iframe) Enter is a new line and only Ctrl/Cmd+Enter or Send sends. Buttons labelled Send (in some 40 languages), Submit, Post, Reply, Publish or Comment (in English) count as Send (for menus and edited messages see [What counts as sending](#what-counts-as-sending)), also `<a>` links styled as buttons (webmail toolbars), and so does submitting a form, whatever its button says. Another button with a different label, or only an icon, is not recognised; Enter and Ctrl/Cmd+Enter are guarded there all the same. Composers inside a web component's shadow root (chat widgets) are covered. Secrets are replaced in the editor's own model (what the site sends), not only on screen; a formatted mail body keeps its formatting, signature and quote; tested with Slate, Lexical, Quill (also Gemini's), ProseMirror, CKEditor 4 and 5, Draft.js, Trix, TinyMCE, RoosterJS 9 (also Proton Mail's, in a sandboxed iframe), Squire (SnappyMail), TinyMCE (Roundcube), Jodit, Element's Matrix Rich Text Editor, Nextcloud Talk's composer, chat widgets (Deep Chat, Bot Framework Web Chat) and plain `<textarea>` chats and forms (`npm run test:live`) |

---

## Browser Support

Chrome 137+ (Manifest V3 with service worker and WebCrypto Ed25519). Not tested on other Chromium-based browsers.

---

## Development and tests

The extension has no build step; `source/` is loaded as is. The tests need Node.js 22, a build of [secure-notes](https://github.com/pwn-all/secure-notes) (default `../secure-notes/target/release/secure_notes`, or `SECNOTE_BIN`) and, for the browser suite, Playwright's Chromium:

```sh
npm ci
npx playwright install chromium
npm test           # detector corpus, protocol rules, network fallback, Argon2id vector, live SecNote round trips, security checks (tests/security.test.cjs)
npm run test:e2e   # the extension in Chromium against a live SecNote server
npm run test:live  # opt-in, needs the network: public editor demos, logged-out AI chats, chat widgets, a webmail demo, test forms
docker compose -f tests/live/mail.compose.yml up -d  # optional: Roundcube + GreenMail on 127.0.0.1
ROUNDCUBE_URL=http://127.0.0.1:18000 npm run test:live  # adds Roundcube compose with real SMTP delivery
```

`npm run test:e2e` serves mock chat apps under the real hostnames (Slack, Discord with its message edit box and server search, Telegram Web K and A with their photo caption dialogs, Teams, WhatsApp Web, Google Chat (also in a Gmail frame), LinkedIn messaging with "Press Enter to Send" and with the default "Click Send" (where an Enter after a secret secures the text in place and only Send sends), Proton Mail's RoosterJS composer in a sandboxed `about:blank` iframe, Gmail's compose window whose buttons act on mouseup, Outlook `/owa/` with To and Subject), account and sign-in forms (Discord password change, Telegram 2FA password with "show password") and a settings form with e-mail, phone, password, API key, webhook secret and one-time-code fields, and as custom sites (Mattermost-style textarea, ProseMirror prompt, Lexical, a forum `<form>`, an iframe composer, a keystroke-model editor, a webmail compose in a modal `<dialog>` whose Send is an `<a>` link, VK Messenger's `<span>` composer next to its search box and a Send button that records voice while empty, a chat web component with its composer in a shadow root, an AI chat `<textarea role=combobox>`, a Quill prompt whose app handles paste itself). The same services check **Encrypt selected text**: a phrase the detector does not flag is selected with the keyboard in the middle of a line and encrypted from the menu handler, and the editor's model, what is sent and the note are checked; also on a site SMP does not guard. Mail composers are typed with a plain Enter between lines, as people type them, and must not open the dialog until Send. A separate case checks that bold text keeps its formatting. The other ways to send are modelled as well: the menus with scheduled sends, a right-click on Send, Alt+S and Alt+Enter, the buttons that save an edit. Further cases close the page's own window under the dialog, remove the frame it belongs to, put different secrets in Subject and body, type a private key over several lines, split a password by formatting, repeat a value, edit the text while the link is made, close the dialog meanwhile, and break the connection to the server at each step; the installed copy has no permission for the SecNote server, as after a fresh installation. Each one is built on the editor engine the real app uses (Quill, Slate, CKEditor 5, Lexical, RoosterJS, ProseMirror, React). The test captures what actually leaves the page (fetch, XHR, WebSocket, worker, form post) and checks that no raw secret is in it, that the app's own editor model holds none either (not only the network fallback hiding it), that the text is not duplicated, and that the SecNote link in it opens to the original secrets. `ONLY=<name>[,<name>]` runs a subset, `HEADED=1` shows the browser.

`npm run test:live` loads the extension the same way on public pages, each added as a custom site: editor demos (each with a Send button that reads the editor's model), Gemini, Duck.ai, HuggingChat and assistant-ui logged out, Deep Chat, Bot Framework Web Chat, Nextcloud Talk's composer, Element's Matrix Rich Text Editor demo, the SnappyMail webmail demo, and test forms. With `ROUNDCUBE_URL` set it also composes in Roundcube (plain text and HTML/TinyMCE), sends through the local GreenMail SMTP server of `tests/live/mail.compose.yml`, and reads each MIME part of the delivered mail back from GreenMail's API. Requests other than GET, GETs whose address holds the typed text, and WebSocket messages are answered in the browser, and the sites' service workers are blocked. This is a filter, not a guarantee (a site could encode typed text into the address of a GET, and the webmail demo's own sign-in passes), so the texts typed are made up; never put a real secret there. Public pages change; a `harness:` failure means the page needs a look.

---

## License

GPL-3.0-only. See [LICENSE](LICENSE).

---

<div align="center">

Built with ❤️ for people who accidentally paste secrets into Slack.

</div>
