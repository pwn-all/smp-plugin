# Security Policy

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Email the maintainers at the address in the repository's contact info. Include:

- A clear description of the vulnerability
- Steps to reproduce (proof-of-concept preferred)
- Affected version and browser version
- Your assessment of severity and exploitability

You can expect an initial response within 48 hours and a fix or mitigation plan within 14 days for critical issues.

---

## Security Model

The threat model, the controls and the tests that check them (mapped to MITRE ATT&CK, CWE and CAPEC) are in [docs/security-review.md](docs/security-review.md).

SMP operates on a **detect-then-encrypt** model. Its security properties rest on two guarantees:

1. **Detected raw secret strings are replaced before supported send actions continue.** The message body sent to the chat app should contain `{SC:...}` placeholders and a SecNote URL instead of the original password, token, or key text. Send actions are Enter, the shortcuts and the Send button, and also scheduled sends, the menu on a right-click on Send and saving an edited message; the README lists them per service, with [what is not covered](README.md#what-counts-as-sending). All fields of a composer are secured together and checked once more before the send is repeated (a recipient field changes only for what was found in it itself); when something fails (the server cannot be reached, the text changed meanwhile, the text cannot be checked), nothing is sent and the user is asked.

2. **The SecNote server cannot read notes.** The AES-256-GCM key is embedded in the SecNote URL fragment. URL fragments are not sent to the SecNote server in HTTP requests, so the SecNote server stores only ciphertext. The page that opens a link comes from the same server and does read the key: like any web page that decrypts, it has to be trusted to be the published one.

The generated SecNote URL is a bearer secret until first successful view or expiry. When the extension posts that URL into a chat, the messaging platform receives and stores the full message text, including the URL fragment key. SMP therefore protects against posting the original raw secret value, but it does not hide the generated SecNote link from the messaging platform. With the original unmodified SecNote server software, a viewed note is deleted; forwarding the same URL after that point should not reveal the note again.

### What SMP protects against

- Accidental posting of raw credential strings into supported chat composers
- SecNote server operators reading note plaintext
- Backend scanners and logs ingesting the original token/password format rather than a SecNote bearer URL

### What SMP does not protect against

- Messaging platform operators, compromised chat backends, link scanners, or anyone else who can read and redeem the generated SecNote URL before the intended recipient
- An attacker with code execution in the browser (malicious extension, XSS, compromised OS)
- A compromised SecNote server that returns a malicious URL, serves the recipient a page that passes the key on, or tampers with the view-count (one-time view is server-enforced, not cryptographically enforced)
- Recipients forwarding the SecNote URL before first view, or copying/re-posting the revealed plaintext after viewing
- Side-channel attacks against the editor DOM before the extension intercepts the send action
- Drafts saved while typing: mail clients and some messengers store the composer's text on their server before Send (draft autosave, cloud drafts); SMP acts on Send

---

## Cryptographic Design

### Note encryption

| Primitive | Parameter | Purpose |
|---|---|---|
| AES-GCM | 256-bit key, 96-bit random IV | Symmetric encryption of note plaintext |
| SHA-256 | — | View token: `SHA-256(encryptionKey)` sent to server as a deletion proof |
| Ed25519 | Server keypair | Server signs every API response; the extension sends a fresh 16-byte `x-secnote-request-id` and accepts only `x-secnote-sig-v2`, which binds the body to the method, path and query, request id, request body hash and status. The body-only legacy `x-secnote-sig` is never accepted, so a recorded response cannot be replayed for another request |

The key derivation is direct random generation (`crypto.getRandomValues`). There is no password-based KDF; until first successful view or expiry, the link itself is the secret.

### Proof-of-Work

SecNote's `argon2id-leading-zero-bits` scheme ([secure-notes docs/pow-spec.md](https://github.com/pwn-all/secure-notes/blob/main/docs/pow-spec.md)). Before creating a note the client must find `rounds` distinct 8-byte nonces such that

```
salt = SHA-256("secnote-pow-argon2id-v1" ‖ challenge ‖ SHA-256(ttl_be64 ‖ blob))
Argon2id(password = nonce, salt, m, t, p, 32-byte tag)[0..bits] === 0…0
```

The server sets the parameters per request; the extension refuses any other scheme and anything outside the specification's client ranges (bits 1–12, rounds 1–16, memory up to 64 MiB, t 1–8, p 1–4). At the server defaults (4 MiB, 4 bits × 4 rounds) a note costs about 64 Argon2id evaluations, about one second. The service worker sends the salt and parameters to the content script of the tab the note is made from, which solves it (Chrome runs extension service workers at background priority, several times slower), and solves it itself if the tab cannot be reached; the server checks the answer either way. The search stops when the user cancels, and after 60 seconds in all (the tab's time and the service worker's together), whatever the server asks for. Argon2id comes from `vendor/argon2.js`, a byte-identical copy of the SecNote frontend's implementation, checked against SecNote's interoperability vector in `tests/`.

### Trust On First Use (TOFU)

On first connection to a new SecNote endpoint the extension:

1. Receives the server's Ed25519 public key in the API response.
2. Displays the key fingerprint to the user for manual verification.
3. Stores the accepted key in `chrome.storage.sync` under the endpoint URL.
4. On all subsequent requests, rejects responses signed by a different key.

To revoke trust, open Settings, press the **!** next to the server and choose **Forget key**; **Test connection** then offers the server's key again.

The storage of the trusted keys and the other settings is open only to the extension's own pages and its service worker (`chrome.storage` access level `TRUSTED_CONTEXTS`). The content scripts, which run next to web pages, can change nothing there; they ask the worker for the settings they work by (the server address, lifetime, patterns and sites) and never get the trusted keys.

The default server, `https://notes.pwn-all.com`, skips the first use: its key `f-yi4ogR3hGaQZ3MlWoncdkpWvAzoEmsSiVRUDDFwjw` ships in `background.js` as the trusted key of a user who has not trusted any server yet. A key the user forgets in Settings stays forgotten; a user who trusted other servers before adds this one by TOFU.

### Optional pubkey pinning in links

When **Pin pubkey** is enabled, the server's Ed25519 public key is embedded in every generated SecNote URL. A receiving client can verify that the ciphertext was served by the expected key, detecting a server substitution attack.

---

## Isolation Architecture

The extension uses two distinct JavaScript execution contexts per tab:

### MAIN world (`interceptor.js`)

Runs with direct access to the page's JavaScript environment. Required to intercept `fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, worker and port messages, and Lexical editors' internal state (WhatsApp Web, and Lexical composers on custom sites). It runs no secret detection: Chromium injects a content-script file once per frame, into the first world that lists it, so the detector lives in the isolated world and `bridge.js` marks a composer that holds a secret with `data-secnote-sensitive="1"`. The request-body patching is armed by `bridge.js` only after the user chose Secure & Send (or auto-replace ran), right before the composer is edited, ends after 30 seconds (which start anew with the user's Enter or click while the placeholder is still in the composer), and works on every site the script runs on, including custom sites. For a value the user then sends as it is (**Send as-is**, or left unticked) it ends at once; other values replaced lately stay replaced. It adds the link only to requests to the same site (this host and those below it; the whole domain for the built-in apps) and to messages over workers and ports the page opened itself; requests elsewhere get the placeholder alone. Because it runs in the page context it shares the same trust level as page scripts.

**Attack surface**: A page-level XSS, compromised page script, or malicious extension with DOM access can read secrets directly from the composer before SMP acts. SMP cannot protect against that class of attacker. The MAIN-world interceptor may briefly receive plaintext replacement values, but this does not materially increase exposure beyond the fact that the page already controls the editor. SMP limits blast radius by keeping encryption keys and SecNote API calls in the service worker, validating message origins, and keeping replacement state temporary.

### Isolated world (`bridge.js`)

Runs in Chrome's content script sandbox. Has access to the DOM but not to page JavaScript. Holds no encryption keys (those are computed in the background service worker). Communicates with the MAIN-world script only via `window.postMessage` and DOM events.

All `postMessage` communication between the two worlds uses the `__secnote` namespace prefix and is guarded by `event.source === window` or `event.origin === window.origin` checks so that cross-origin frames cannot inject commands.

### Service worker (`background.js`)

Isolated from all page content. Holds the settings store and performs all cryptographic operations. Content scripts communicate with it only through `chrome.runtime.sendMessage`, which Chrome brokers — page scripts cannot send messages to the service worker directly.

---

## postMessage Security

All cross-world and cross-frame `postMessage` calls in the extension follow these rules:

| Direction | Guard |
|---|---|
| MAIN ← isolated | `event.source === window` check before handling any `__secnote` message |
| Isolated ← MAIN | `event.origin === window.origin` (the document's origin, also right in an `about:blank` composer frame) at the top of the listener, before dispatching to any pending handler |
| Isolated → MAIN | Target origin explicitly set to `window.origin`; never `'*'` |
| Parent ↔ iframe | `e.origin` checked against known origin; `e.source` used for reply targeting |

Two DOM events of the same window go between the worlds: `secnote-guard-send-blocked` (interceptor → bridge: a marked composer's send was held; it carries no findings, the bridge scans the text itself) and `secnote-fallback` (bridge → interceptor: the values replaced lately and their links, delivered before the editor changes). A page can fire both; the first only opens the dialog or shows a line of text, the second changes only the page's own requests.

Failure to enforce these checks would allow a cross-origin frame (ad iframe, embedded widget) to resolve pending replacement handles with arbitrary data or inject text into the editor.

---

## Content Security Considerations

### Secret detector scope

`dist/secretDetector.js` runs in the isolated world and scans editor text. It deliberately skips:

- Credential and personal-info fields, where a secret is typed on purpose: `type="password"` (also after a "show password" toggle turns it into `type="text"`), `email`/`tel` inputs, `inputmode` tel/email/numeric/decimal (Telegram's phone field, one-time codes), one-time-code and credit-card `autocomplete`, and inputs whose name, id, label (also a `<label>` element) or placeholder names a password, secret, token or API/access/private key, or an e-mail, phone, login or address
- Search boxes: `role=searchbox` editors, `role=combobox` editors labelled as a search (Discord's server search), and inputs named or labelled search (Telegram's `#telegram-search-input`). A combobox composer with autocomplete (HuggingChat) is scanned
- `{SC:…}` placeholders themselves (no re-encryption loops); the text next to one is scanned like any other
- SecNote footer lines (`One-time view of secrets: <url>`) whose address has the form of a note link; any other address behind these words, and text typed after such a line, is still scanned
- Bare URLs (`see https://…`); URLs with embedded credentials or token parameters are still detected
- Strings matching common test/example/placeholder patterns (reduces false positives)

### Data never sent to the SecNote server

- The plaintext note content in unencrypted form
- The AES-256-GCM encryption key
- Browser cookies or session tokens
- Any content outside the protected editor field

### Data sent to the SecNote server

- AES-256-GCM ciphertext of the note
- `SHA-256(encryptionKey)` as a view token (cannot be reversed to recover the key)
- The PoW solution for the server-issued challenge
- A random 16-byte request id per request (response-signature freshness; not linked to the user)
- A TTL preference

### Data sent to the messaging platform

- `{SC:...}` placeholders replacing the original secret values
- The generated SecNote URL, including the fragment key
- Any non-secret text the user typed in the same composer

---

## Known Limitations

1. **One-time view is not cryptographically enforced.** The server is trusted to delete the note after the first successful retrieval. With the original unmodified SecNote server software, forwarding a URL after it has been viewed should only forward an already-consumed link. A malicious, modified, or compromised server could serve the ciphertext multiple times instead. Pubkey pinning provides partial mitigation by verifying server identity.[^self-host]

2. **The generated SecNote link is visible to the chat platform.** The URL grants access to the encrypted note until it is viewed or expires. A chat operator, logged transcript, link scanner, or compromised backend can consume the one-time note before the recipient. After a successful view on the original unmodified server software, re-posting the URL should not reveal the note again; copying or re-posting the revealed plaintext remains outside SMP's control.

3. **WhatsApp Lexical integration requires MAIN-world access.** The WhatsApp Web editor uses a React-backed Lexical state that rejects synthetic DOM writes. The extension must access the internal Lexical node tree directly, which requires page-context execution. This is an intentional trade-off for correctness.

4. **Auto-replace mode disables the confirmation step.** When enabled, secrets are replaced without user review when the user sends; a send started by a page's script still opens the dialog, and so does a failure. This is convenient but removes the last human checkpoint before transmission. Recommended only in controlled environments.

5. **Custom site content scripts are injected dynamically.** When a user adds a custom site, the extension requests optional host permission for that origin and injects content scripts. The user is prompted by Chrome's permission system before this happens.

6. **The secret detector runs client-side.** Secrets are never sent for remote analysis. This also means detection accuracy depends entirely on the bundled pattern set and entropy thresholds — novel secret formats may not be detected. A secret that is only in a link's address and not in its text is not detected in formatted messages, because the shown text is what is scanned.

7. **A way to send that SMP does not know is not held.** The services change their pages, and not every button is described in public; what is known and what is not is listed in the [README](README.md#what-counts-as-sending).

[^self-host]: For higher-assurance deployments, organizations should operate their own SecNote server under their existing access-control, logging, retention, and incident-response policies. Self-hosting reduces reliance on a third-party server operator, but one-time deletion remains server-enforced rather than cryptographically enforced.

---

## Supported Versions

| Version | Supported |
|---|---|
| 2.x (current) | Yes |
| < 2.0 | No |
