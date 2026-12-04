# Privacy Policy — Secure Messages Plugin

**Extension ID:** jemiilpiknbpngahejaoiangkjenajjb  
**Last updated:** 2026-12-04

---

## 1. Overview

Secure Messages Plugin (SMP) is a Chrome extension that detects passwords, API keys, tokens, and other secrets in web-based messaging apps and replaces them with end-to-end encrypted [SecNote](https://github.com/pwn-all/secure-notes) links before sending. Source code is available at [github.com/pwn-all/smp-plugin](https://github.com/pwn-all/smp-plugin).

The developer of this extension **does not collect any user data and does not receive any telemetry or analytics** from the extension. The developer operates one SecNote server, `https://notes.pwn-all.com`, which the extension uses by default (section 2.2); it receives only encrypted notes it cannot decrypt.

---

## 2. Data the Extension Processes

### 2.1 Message content (processed locally, never sent to the developer)

When a user types in a supported messaging application (Slack, Discord, Telegram Web, Microsoft Teams, WhatsApp Web, Gmail, Google Chat, LinkedIn messaging, Proton Mail, Outlook Web App, or custom sites configured by the user), the extension scans the message text for secrets using local pattern matching.

- All scanning is performed **entirely inside the user's browser**.
- Message content is **never sent to any server controlled by the developer**.
- Message content is **never logged, stored, or transmitted** beyond what is described in section 2.2.

### 2.2 Encrypted secret — sent to the user's own SecNote server

When the user chooses to protect a detected secret, or selects text and chooses **Encrypt selected text (SMP)**, the extension:

1. **Encrypts the secret locally** using AES-256-GCM with a randomly generated key.
2. Sends only the **encrypted ciphertext** (blob) to the SecNote server set in the extension settings: by default `https://notes.pwn-all.com`, operated by the developer, or any server the user sets instead.
3. The **decryption key is never sent to the server** — it is embedded only in the URL fragment (`#key`), which browsers never include in HTTP requests.

Whichever server is used, it stores only ciphertext and never receives the decryption key, so neither the developer nor the server operator can read the protected text. The SecNote server software deletes a note on its first successful view, or when its lifetime (12 h or 24 h) ends. Like any web server, the server sees the network address of the browser that connects to it. A server the user sets instead of the default one is under the control of its own operator; users should review that operator's privacy policy.

The extension uses `credentials: 'omit'` and `referrerPolicy: 'no-referrer'` for all network requests, so no cookies or referrer headers are sent.

### 2.3 Extension settings — stored locally via Chrome sync storage

The following configuration data is stored in `chrome.storage.sync`:

| Setting | Purpose |
|---|---|
| API endpoint URL | Address of the SecNote server (default `https://notes.pwn-all.com`) |
| Default TTL | Note expiry preference (12 h or 24 h) |
| Enabled detection patterns | Which secret types to scan for |
| Custom site rules | User-defined messaging sites and input selectors |
| Trusted server public keys | Ed25519 keys used to verify server responses |

This data is synced across the user's Chrome installations via their own Google account (standard Chrome sync). It is **not accessible to the developer** of this extension.

---

## 3. Data the Extension Does NOT Collect

- No personal identifiers (name, email, IP address, user ID).
- No browsing history or page URLs.
- No message content beyond the in-memory scan described above.
- No analytics or usage statistics.
- No crash reports or error telemetry.
- No cookies or tracking pixels.

---

## 4. Third-Party Services

The extension communicates **only** with the SecNote server set in its settings (by default `https://notes.pwn-all.com`). No data is sent to any third-party analytics, advertising, or tracking service.

---

## 5. Permissions Used

| Permission | Why it is needed |
|---|---|
| `storage` | Save user settings via `chrome.storage.sync` |
| `scripting` | Inject content scripts into user-configured custom sites |
| `contextMenus` | Show **Encrypt selected text (SMP)** and **Protect messages on this site (SMP)** when the user right-clicks a text field |
| `activeTab` | After such a click only: replace the selected text with a SecNote link, or start protecting the current tab without a reload, and show a short message in it |
| `optional_host_permissions` (all https, localhost) | Allow the user to add custom messaging sites at runtime |

Built-in content scripts run only on the explicitly listed messaging platforms (Slack, Discord, Telegram Web, Teams, WhatsApp Web, Gmail, Google Chat, LinkedIn messaging, Proton Mail, Outlook Web App).

---

## 6. Children's Privacy

This extension is not directed at children under 13 and does not knowingly collect any information from children.

---

## 7. Changes to This Policy

If this policy is updated, the **Last updated** date at the top of this document will be revised. Changes will be reflected in the GitHub repository at [github.com/pwn-all/smp-plugin](https://github.com/pwn-all/smp-plugin).

---

## 8. Contact

For questions about this privacy policy, open an issue at [github.com/pwn-all/smp-plugin/issues](https://github.com/pwn-all/smp-plugin/issues).
