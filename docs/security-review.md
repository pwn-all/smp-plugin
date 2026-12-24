# Security review — Secure Messages Plugin 2.0

Review of the extension in `source/` before the 2.0 release (November 2026). Threats are mapped to [MITRE ATT&CK](https://attack.mitre.org/), [CWE](https://cwe.mitre.org/) and [CAPEC](https://capec.mitre.org/); each control names the test that checks it. Method: threat model of the extension's trust boundaries, an independent code review of the release diff, automated tests written for each threat, and static analysis (Semgrep, `npm audit`). Google's [extension security guidance](https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure) and OWASP ASVS 4 (V5 input validation, V6 cryptography, V9 communications, V14 configuration) were the checklists.

## Trust boundaries

| Party | Trusted? | Reaches the extension through |
|---|---|---|
| The user | yes | the toolbar popup, Settings, the confirmation dialog, the right-click menu |
| Web pages (chat apps, any `/owa/` path, custom sites) | **no** | DOM events and `window` messages seen by the content scripts; the open shadow root of the dialog |
| The page's own JavaScript in the MAIN world | **no** | it shares a realm with `interceptor.js` |
| The SecNote server | partly: trusted to store ciphertext and enforce one-time reads, not with plaintext | HTTPS responses, each Ed25519-signed and bound to the request |
| The network | **no** | — |
| Other extensions | **no** | nothing: no `externally_connectable`, no web-accessible resources |

## Threats, controls and tests

| # | Threat | MITRE | Control | Test |
|---|---|---|---|---|
| 1 | A credential pasted into a chat or mail is stored by the platform | ATT&CK T1552.008 (Unsecured Credentials: Chat Messages) | Detection before send, replacement in the editor's model, network fallback in the page | `tests/detector.test.cjs` (corpus of 97 leaks and 129 ordinary messages, seeded passwords); e2e on 41 composer mocks, among them Ctrl/Cmd+Enter, a localized and a keyboard-operated Send, secrets in Subject and body, keys over several lines; `npm run test:live` on public editors and Roundcube with SMTP delivery |
| 2 | A page makes the extension create notes without the user (and learns the user's server and key from the link) | CWE-346 Origin Validation Error, CWE-940, CWE-1021 Improper Restriction of Rendered UI Layers, CAPEC-103 Clickjacking | Notes are created only from the dialog's **Secure & Send**, which ignores clicks that are not the user's (`isTrusted`), and so does **Send as-is**; with **Replace secrets without asking** on, only from a send of the user's own (a trusted event, or a built-in app's re-dispatched key while the user is active), anything else opens the dialog. The cross-frame scan request that let a framed page ask for an automatic replacement was removed: the parent reads same-origin frames directly. | e2e `security: … a page script cannot press Secure & Send or Send as-is`, `security: CWE-352 …`, `security: … a page posting a scan request to its frame gets nothing secured` |
| 3 | A content script in a hostile page (or a compromised renderer) changes the trusted server key, adds sites, or makes the worker fetch an arbitrary address | CWE-284 Improper Access Control, CWE-346, ATT&CK T1176 (Browser Extensions) | The worker accepts `trustPubkey`, `removeTrustedKey`, `getTrustedKeys`, `testEndpoint`, `addCustomSite`, `refreshContentScripts` only from the extension's own pages; content scripts can only secure text and read settings. The storage behind them is closed to content scripts too (`TRUSTED_CONTEXTS`); changes reach open tabs as a message from the worker | unit `CWE-346 / CWE-940: privileged actions are refused from content scripts and other extensions`; e2e `security: CWE-732 …` |
| 4 | Markup in a message runs in the dialog | CWE-79, CAPEC-63 | Secret types and masked values go through `escHtml`; Settings use `textContent`; the four HTML sinks are pinned | e2e `security: CWE-79 …`; unit `CWE-79 / CAPEC-63: HTML sinks are pinned` |
| 5 | A pasted log freezes the tab (the scan runs on every key press) | CWE-1333 ReDoS, CAPEC-492, ATT&CK T1499 | Every pattern is linear or bounded; two quadratic patterns found in this review (a glued-label rule, the `curl`/`redis-cli` rules) and later an exponential one (the host of a Git clone address) were bounded; long texts are scanned in overlapping parts of 250 000 characters | unit `CWE-1333 / CAPEC-492` (58 hostile inputs of 200 000 characters, each under 1.5 s; the old code took 20.8 s on one) |
| 6 | The replaced range is off by a character and part of a secret stays in the message | CWE-20, CWE-130 | Offsets come from the match; trailing punctuation and closing quotes are trimmed from the value | unit `CWE-20 … (seeded fuzz)` (2 000 random messages); corpus asserts exact values |
| 7 | Someone between the browser and the server reads or changes notes | ATT&CK T1557 Adversary-in-the-Middle, CAPEC-94, CWE-319, CWE-345, CWE-347 | HTTPS only (HTTP only to localhost); every response carries `x-secnote-sig-v2` bound to method, path, a fresh request id and the body hash, checked against the key trusted on first use or pinned in the link; redirects are refused; responses are size-limited | unit live tests: replayed, unsigned and wrongly signed responses are rejected |
| 8 | The server (or its logs) sees the plaintext or the note key | CWE-311, CWE-319, CWE-200 | AES-256-GCM in the browser with a fresh 256-bit key and IV per note; the key travels only in the URL fragment; the server gets ciphertext and SHA-256 of the key | unit live `CWE-311 / CWE-319: the text and the note key never leave the browser; each note gets a fresh key` (all requests captured) |
| 9 | Weak randomness makes keys guessable | CWE-330, CWE-338 | `crypto.getRandomValues` for keys, IVs and request ids | test 8 checks two notes of the same text get different keys and ciphertexts |
| 10 | The extension runs code it did not ship, or a dependency is swapped | ATT&CK T1195.002 (Supply Chain), CWE-94, CWE-829 | MV3 default CSP, no `eval`/`new Function`, no remote scripts, no runtime dependencies; `vendor/argon2.js` is byte-identical to secure-notes and pinned by SHA-256; release archives carry their SHA-256 | unit `CWE-94 / CWE-829 / ATT&CK T1195.002` |
| 11 | More privilege than needed | CWE-250, CWE-272 | `storage`, `scripting`, `contextMenus`, `activeTab`; hosts are optional and asked for per site; content scripts only on the built-in sites | unit `CWE-250 / CWE-272: the manifest asks for the least privilege` |
| 12 | A site switched off, removed or added stays half-active (registration gap, wrong port) | CWE-362 Race Condition, CWE-697 Incorrect Comparison | Content-script registrations are updated in place, never unregistered and re-registered; a rule added by right-click also matches the host's other ports; refreshes are serialized | unit registration tests; e2e right-click test on port 8443; e2e Settings tests |
| 13 | A secret typed after **Secure & Send** goes out on the user's re-send | CWE-367 (check/use gap) | The one-time re-send pass holds only for exactly the text that was secured (or that the user chose to send as typed), on Enter and on the Send button; before the extension repeats a send itself it checks all fields again and does not send a text that changed while the link was made | e2e `security: a secret added after Secure & Send is checked again on the Send button`, `security: a different message after Secure & Send …`, `… text typed while the link is made is secured but not sent`, `… a secret changed while the link is made stops the send`, `… closing the dialog while the link is made …` |
| 14 | The guard blocks buttons it should not (availability) | CWE-400 | A Send button with no composer behind it, and frames of other origins, are not held | e2e `security: a Send button with no composer behind it works on a page with frames` |
| 15 | **Encrypt selected text** (2.1) is started by a page, or leaves a copy of the chosen text in the message | CWE-346, CWE-1021, CWE-20 | Runs only on the user's click on the browser's context menu, which pages cannot forge; the content-script action is reachable only through `chrome.tabs.sendMessage` from the worker; on a site that is not guarded the guard enters only the clicked tab, under that click's `activeTab` grant, and stays idle there; every copy of the chosen text in the field is replaced, and the network fallback is armed with it | unit `right-click "Encrypt selected text" …`; e2e `encrypt selection: …` (every editor engine, and a site SMP does not guard) |

| 16 | A failure lets the message through: the detector throws, the text is longer than one scan, the server cannot be reached | CWE-636 Not Failing Securely | A scan that throws counts as a finding (the send is held, the user decides); long texts are scanned to the end; an error keeps the text and the dialog, and nothing is sent | e2e `security: text that cannot be checked is held, not sent`, `Custom: the connection breaks at …` |
| 17 | The network fallback hands the link, or changed data, to somebody else | CWE-200, CWE-201 | The link goes only to the site itself; only strings holding the value change; a number alone in a field stays; it ends after 30 seconds | unit `fallback: …` |
| 18 | A server makes the tab compute for hours | CWE-400 | Parameters in range, 60 seconds at most, Cancel stops it | unit `proof-of-work: …` |

## Findings fixed in this review

| Severity | Finding | Fix |
|---|---|---|
| High | A framed page on a matching path (any `/owa/` URL) could post a scan request with `autoReplace: true` and have a note created on the user's server without any click, learning the server address and key (a cross-site identifier) and burning server resources. | Request removed; no note without a trusted click (threats 2) |
| High | A site added by right-click on a non-default port (`chat.corp.example:8443`, `localhost:3000`) was reported as protected but never guarded. | Port-less rules also match the host's other ports (threat 12) |
| Medium | After **Secure & Send** on WhatsApp/Discord-style apps, the Send button let any text through for 15 s, including a newly typed secret. | Text check on the button path too (threat 13) |
| Medium | Two detector patterns were quadratic (20.8 s for 200 000 capital letters; 2.4 s for a repeated `curl`). | Bounded (threat 5) |
| Medium | Send buttons with no composer (LinkedIn's "Send without a note", Gmail's "Send feedback") were held on any page with an iframe, then reported "Message not sent". | Frames read directly; no composer, no hold (threat 14) |
| Low | Any content script could ask the worker to change the trusted key or fetch an address. | Sender check (threat 3) |
| Low | A page script could click the dialog's Secure button through the open shadow root. | `isTrusted` (threat 2) |

## Tool results

- **Semgrep 1.185** with `p/javascript`, `p/xss`, `p/owasp-top-ten`, `p/secrets` on `source/`: 0 findings. `p/secrets` on the whole repository: 0 findings (the test fixtures' tokens are made up and do not match provider formats exactly).
- **npm audit**: the extension has no runtime dependencies. The test harness has one low-severity advisory (Quill's HTML export, used only to build an e2e mock); not shipped.
- **Unit, e2e and live suites**: see the release notes for the counts of the release build.

## Residual risks

- **The link is a bearer secret.** The chat platform stores the SecNote URL with its key until the note is opened (see SECURITY.md).
- **Hostile pages under a matching path.** The built-in Outlook rule runs on any `https://*/owa/*` page, and custom sites run where the user chose. Such a page can make the dialog appear (by synthesizing a send with text it wrote itself) but cannot create a note without the user's click, or with **Replace secrets without asking** on without the user's own send. On a built-in app's address, whose scripts re-send keys themselves, a page can use the few seconds after a click of the user.
- **The MAIN-world interceptor shares the page's realm**, so a page can disable it for its own requests. It is a fallback behind the editor-model replacement, not a boundary.
- **The open shadow root** lets the page read the dialog, which shows only masked values of text the page already has.
- **Editing during the dialog.** The values are looked up again in the current text when the link is ready; a changed secret stops the replacement, and a text changed otherwise is secured but not sent.
- **A page's own workers and binary bodies** are outside the network fallback.
- **Detector limits** (see README): a short password with no keyword and no label, product names shaped like passwords after a label.
