# SMP promo film (56 s)

The video is not kept in git: `node promo/render.mjs` makes `out/smp-promo-en.mp4` (1920×1080, 30 fps, H.264 + AAC 48 kHz,
loudness −14 LUFS, 56 s).

The HTML in this folder is the master. The film is a pure function of time (`P.seek(T)` sets every scene for
second T), so the browser preview, scrubbing and the frame-by-frame render show the same picture. Music and sound
effects are synthesised in the page from the scenes' own cues, so they stay in sync after any change.

## Story

| time | scene | what the viewer learns |
|---|---|---|
| 0–8 | hook | a password pasted into a team chat is copied into the history, search, devices, backups, notifications |
| 8–12 | reveal | pixels assemble the lock: **Secure Messages Plugin**, a Chrome extension that keeps secrets out of chats |
| 12–22 | 1 catch | secrets are detected while typing; Enter is held back; the real dialog; **Secure & Send** |
| 22–30 | 2 encrypt | AES-256-GCM in the browser; the server gets ciphertext and returns a note ID; the key stays after `#` |
| 30–36 | 3 sent | the chat stores `{SC:0001}` placeholders and a one-time link; history/search/backups keep a link that opens only once |
| 36–44 | 4 read once | the recipient opens it, the note burns on the server, the same link opened again finds nothing |
| 44–50 | sites | ten built-in sites; any other site via right-click → *Protect messages on this site (SMP)* |
| 50–56 | outro | name, promise, free and open source, own SecNote server, GitHub address |

## Preview

Open `index.html` in Chrome (file:// is fine). Space plays/pauses, ←/→ steps one frame, Shift+←/→ one second.
`index.html?t=24.5` opens at a time, `?lang=de` uses `i18n/de.js`. Sound starts after "♪ sound ready".

## Translate

1. Copy `i18n/en.js` to `i18n/<code>.js` and change `PROMO_I18N.en` to `PROMO_I18N.<code>`.
2. Translate the values. Keys you leave out stay English. Headlines and chips shrink to fit, typing speeds follow the text length.
3. `ui.*` are strings of the real extension and SecNote screens. The extension is English-only today, so keep them unless the product is localised.
4. Check it with `index.html?lang=<code>`, then render (below) with `--lang <code>`.

The bundled fonts (Manrope, Roboto Mono, OFL) cover Latin, Latin Extended and Cyrillic. For CJK, Arabic, Hebrew or Indic scripts add a
font to `fonts/` and `fonts/fonts.css`, otherwise the system font is used. Right-to-left layout is not mirrored.

## Render

Needs `npm install` in the repo root (Playwright in the version pinned in `package.json`, its Chromium) and `ffmpeg` on PATH.

```
node promo/render.mjs                      # → promo/out/smp-promo-en.mp4 (about 10 min on 8 cores)
node promo/render.mjs --lang de --fps 60   # other language, 60 fps
node promo/render.mjs --from 12 --to 22    # one part only
node promo/render.mjs --shots 9,17.5,40    # PNG frames → promo/out/shots/ for a quick look
```

Options: `--crf` (quality, default 20), `--workers` (parallel browser pages, default 4), `--out`.

## Files

| file | contents |
|---|---|
| `index.html` | stage, player controls, language loading |
| `engine.js` | time math, easing, transform helpers, typing, pointer, background pixels, pixel wipes |
| `scenes.js` | the eight scenes (layout, choreography, sound cues) |
| `audio.js` | music (120 BPM, A minor → C major) and effects, rendered with `OfflineAudioContext` |
| `style.css` | all styling; the extension dialog copies `source/bridge.js` tokens at 1.5× |
| `i18n/en.js` | every word of the film |
| `render.mjs` | headless Chromium → ffmpeg, loudness normalisation |

## Fact base

Every claim was checked against this repo and secure-notes: 40 detection patterns + entropy (README), AES-256-GCM with the key in the
URL fragment (background.js), one-time view and the 12/24 h lifetime (dialog TTL, SecNote server), the built-in sites
(`BUILTIN_CONTENT_SCRIPT_MATCHES`), the context-menu item, and the dialog strings (`source/bridge.js`), the recipient
screens (`secure-notes/website/langs/en.json`). The film does not claim the link is safe to forward: it shows a one-time link,
which matches the README's note that a SecNote URL is a bearer secret until it is opened or expires.
