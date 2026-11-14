<div align="center">

<img src="logo.png" alt="SMP Logo" width="220" />

# SMP - Secure Messages Plugin

**Automatically replaces raw secrets in chats with encrypted SecNote links.**

[![Version](https://img.shields.io/badge/version-2.0.0-blue?style=flat-square)](source/manifest.json)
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
| **Confirmation modal** | Intercepts the send action and shows a Shadow DOM dialog listing every detected secret before the original plaintext is transmitted; on Send every field of a mail composer (To, Subject, body) is checked, not only the focused one; the whole press on a Send button is held back, so apps that send on mousedown or mouseup (Gmail, Telegram Web A's attachment dialog) are covered too |
| **Leaves credential fields alone** | Password (also after "show password"), e-mail, phone, one-time-code and API key / token / secret inputs, and search boxes, are never scanned, so sign-in, settings and search work as usual |
| **AES-256-GCM encryption** | The key lives in the recipient URL fragment — never sent to the SecNote server during note retrieval |
| **One-time view** | The original unmodified SecNote server software deletes the note on first successful retrieval; configurable TTL (12 h or 24 h) |
| **Ed25519 response verification** | Every response must carry an `x-secnote-sig-v2` signature bound to the request (method, path, fresh request id, body hash); TOFU trust model; optional pubkey pinning in every link |
| **Proof-of-Work** | Memory-hard Argon2id proof-of-work (`argon2id-leading-zero-bits`, ≈1 s on a desktop at the server defaults) solved in the service worker before note creation |
| **Custom sites** | Extend coverage to any HTTPS site or localhost with a URL pattern and editor selector |
| **Auto-replace mode** | Skip the confirmation dialog and replace silently on every send |

---

## Supported Platforms

| Platform | URL |
|---|---|
| Slack | `https://app.slack.com/*` |
| Discord | `https://discord.com/*` |
| Telegram Web | `https://web.telegram.org/*` |
| Microsoft Teams (web) | `https://teams.live.com/*` |
| WhatsApp Web | `https://web.whatsapp.com/*` |
| Outlook Web App | `https://*/owa/*`, `https://*/*/owa/*` |
| Custom sites | Configurable in Settings |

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
  user clicks "Secure & Send"
        │
        ▼  chrome.runtime.sendMessage
background.js  (service worker)
  encrypts text with AES-256-GCM
  solves the Argon2id proof-of-work
  POST /api/v1/notes  →  receives note ID
        │
        ▼
bridge.js
  posts pending replacements to interceptor.js (network fallback armed)
  replaces secrets with {SC:0001}, {SC:0002}, … in the editor's model
  appends SecNote URL to message
        │
        ▼
interceptor.js
  intercepts the real fetch / XHR / WebSocket send
  patches request body: plaintext → {SC:…} placeholder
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
          │ window.postMessage
┌─────────┴─────────────────────────┐
│  interceptor.js  (MAIN world)     │
│  ─ fetch / XHR / WS / sendBeacon  │
│  ─ request-body secret patching   │
│  ─ WhatsApp Lexical editor API    │
└───────────────────────────────────┘
```

### Component summary

| File | World | Role |
|---|---|---|
| `background.js` | Service worker | Crypto, API client, settings, trust store |
| `bridge.js` | Isolated (content script) | UI modal, editor detection, send interception, cross-frame coordination |
| `interceptor.js` | MAIN (page context) | Network interception, request-body patching, Lexical editor integration |
| `dist/secretDetector.js` | Isolated | Compiled secret-detection engine (40 patterns + entropy). Chromium injects a content-script file once per frame, so it runs only next to `bridge.js`; `bridge.js` marks a composer that holds a secret with `data-secnote-sensitive="1"` for `interceptor.js` |
| `vendor/argon2.js` | Service worker | Argon2id in plain JavaScript, byte-identical copy of secure-notes `website/argon2.js` |
| `popup.html/js` | Extension popup | Status display, quick-open settings, manual scan |
| `options.html/js` | Extension options page | Full settings, custom rules, trust management |

---

## Installation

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

### Configuration

1. Click the SMP icon → **Settings**
2. Enter your **SecNote API endpoint** and click **Test connection**
3. Accept the server public key fingerprint (TOFU)
4. Choose **TTL**, enable/disable detection patterns, and optionally add custom sites

---

## Permissions

| Permission | Why |
|---|---|
| `storage` | Persist settings across sessions via `chrome.storage.sync` |
| `scripting` | Dynamically inject content scripts into custom user-defined sites |
| `https://*/*` *(optional)* | Required only when a custom site is added |
| `http://localhost/*` *(optional)* | Testing against a local SecNote server |
| `http://127.0.0.1/*` *(optional)* | Testing against a local SecNote server |

The extension never reads cookies, browsing history, or any content beyond the text fields it protects.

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
| Credentials | Inline SSH key, Git clone with credentials, CLI password flag, connection string |
| Cryptography | PEM private key |
| Generic | Password, API key / secret, auth token, generic secret, credential pair, sensitive key/value, language-agnostic credential (`label: value` in any language), license / product key (two forms), high-entropy token |

</details>

---

## Settings Reference

| Setting | Default | Description |
|---|---|---|
| API Endpoint | — | SecNote server base URL |
| TTL | 24 h | Maximum note lifetime before server auto-deletes; first successful view deletes earlier |
| Pin pubkey | on | Embed server public key in every generated link so recipients can verify |
| Auto-replace | off | Skip the confirmation dialog |
| Statistical detection | on | Entropy-based detection for secrets without a named pattern |
| Sensitivity | medium | Entropy threshold — low: 4.0 bit, medium: 3.5 bit, high: 3.0 bit |
| Enabled patterns | all | Toggle individual detection rules |
| Custom sites | none | URL glob + CSS selector for additional sites. On a custom site Enter and Ctrl/Cmd+Enter count as Send and Shift+Enter as a new line, in a `<textarea>` too; while the message holds a secret, a newline-only Enter opens the dialog as well. Buttons labelled Send, Submit, Post, Reply, Publish or Comment count as Send. Secrets are replaced in the editor's own model (what the site sends), not only on screen; tested with Slate, Lexical, Quill, ProseMirror, CKEditor 5, Draft.js, Trix, TinyMCE and plain `<textarea>` forms (`npm run test:live`) |

---

## Browser Support

Chrome 137+ (Manifest V3 with service worker and WebCrypto Ed25519). Not tested on other Chromium-based browsers.

---

## Development and tests

The extension has no build step; `source/` is loaded as is. The tests need Node.js 22, a build of [secure-notes](https://github.com/pwn-all/secure-notes) (default `../secure-notes/target/release/secure_notes`, or `SECNOTE_BIN`) and, for the browser suite, Playwright's Chromium:

```sh
npm install
npx playwright install chromium
npm test           # detector corpus, protocol rules, Argon2id vector, live SecNote round trips
npm run test:e2e   # the extension in Chromium against a live SecNote server
npm run test:live  # opt-in, needs the network: public editor demos and test forms
```

`npm run test:e2e` serves mock chat apps under the real hostnames (Slack, Discord with its message edit box and server search, Telegram Web K and A with their photo caption dialogs, Teams, WhatsApp Web, Outlook `/owa/` with To and Subject), account and sign-in forms (Discord password change, Telegram 2FA password with "show password") and a settings form with e-mail, phone, password, API key, webhook secret and one-time-code fields, and as custom sites (Mattermost-style textarea, ProseMirror prompt, Lexical, a Gmail compose window under `mail.google.com` whose buttons act on mouseup, a forum `<form>`, an iframe composer, a keystroke-model editor). Each one is built on the editor engine the real app uses (Quill, Slate, CKEditor 5, Lexical, RoosterJS, ProseMirror, React). The test captures what actually leaves the page (fetch, XHR, WebSocket, worker, form post) and checks that no raw secret is in it, that the app's own editor model holds none either (not only the network fallback hiding it), that the text is not duplicated, and that the SecNote link in it opens to the original secrets. `ONLY=<name>` runs a subset, `HEADED=1` shows the browser.

---

## License

GPL-3.0-only. See [LICENSE](LICENSE).

---

<div align="center">

Built with ❤️ for people who accidentally paste secrets into Slack.

</div>
