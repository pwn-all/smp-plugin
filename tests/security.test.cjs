'use strict';
// Release security checks, named after the MITRE CWE / CAPEC / ATT&CK entries they cover.
// docs/security-review.md maps each threat to its control and to the test that checks it
// (the in-browser attacks from a page are in tests/e2e/run.cjs, "security:" tests).
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const crypto = require('node:crypto');
const { readFileSync, readdirSync, statSync } = require('node:fs');
const { join, relative } = require('node:path');

const SOURCE = join(__dirname, '..', 'source');
const read = file => readFileSync(join(SOURCE, file), 'utf8');
const walk = dir => readdirSync(dir).flatMap(name => {
  const path = join(dir, name);
  return statSync(path).isDirectory() ? walk(path) : [relative(SOURCE, path)];
});
const FILES = walk(SOURCE);
const JS = FILES.filter(f => f.endsWith('.js'));
const HTML = FILES.filter(f => f.endsWith('.html'));

const ctx = { atob, btoa };
vm.createContext(ctx);
vm.runInContext(`${read('dist/secretDetector.js')};this.D = SecNoteSecretDetector;`, ctx);
const findSecrets = text => [...ctx.D.findSecrets(text)];

test('CWE-1333 / CAPEC-492: no detector pattern backtracks super-linearly on hostile input (ReDoS)', () => {
  // The scan runs on every key press in chat composers: a pasted log must not freeze the tab.
  const units = ['a', 'A', '1', '-', '_', '.', '@', ':', '=', '/', ' ', '\n', 'Я', '密', 'Ab1!', 'A_9',
    'password ', 'pass: ', 'pwd=x ', 'пароль ', 'Пароль от ', 'PIN ', 'Код: ', 'key ', 'token: ', 'secret=',
    'curl -u a:', 'redis-cli ', 'sshpass -p ', 'mysql -p', '--password ', 'Bearer ', '2fa: ', 'license key: AAAA-',
    'eyJ', 'eyJa.', 'https://a.b/?token=', 'http://a:b@', 'postgres://a:', 'https://aaaaaaaa@', 'a@b.', 'root@1.2.3.4:',
    'xo\x78b-', 'sk-pr\x6Fj-', 'glp\x61t-', 'AI\x7Aa', 'AK\x49A', 'gh\x70_', '-----BEGIN PRIV\x41TE KEY-----', 'otpauth://totp/x?',
    'sv=2026-01-01&', 'Label value\n', 'Код подтверждения: ', '{SC:0001}', 'DB_PASSWORD=', '#tag ', 'v1.2.3-'];
  for (const unit of units) {
    const input = unit.repeat(Math.ceil(200000 / unit.length));
    const started = process.hrtime.bigint();
    findSecrets(input);
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(ms < 1500, `${JSON.stringify(unit)} × ${input.length} chars took ${ms.toFixed(0)} ms`);
  }
  // Exponential in the host labels before: 40 of them never finished.
  const started = process.hrtime.bigint();
  findSecrets(`https://aaaaaaaa@${'a.'.repeat(40)}`);
  assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 200, 'a credential URL with 40 host labels');
});

test('CWE-20: every finding points exactly at its value, in order, never overlapping (seeded fuzz)', () => {
  let seed = 20261114;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32);
  const pick = a => a[Math.floor(rnd() * a.length)];
  const pieces = ['hello', 'привет', 'meeting at 10:30', '👍🏽', '🔑', 'see https://docs.corp.io/a?b=1', 'office@domain.com',
    'password: Kx9-mQ2vLp7zT', 'пароль от почты: Zx8!Lq3vT9', 'gh\x70_R7tY2uIo9pAs4dFg6hJk8lZx3cVb5nMq1wEe', 'Код: 482913',
    'db postgres://app:S3cr3tPa55w0rd@db.internal:5432/app', 'sk-pr\x6Fj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'PIN: 4821',
    '(password: Tr0ub4dor&3x)', 'token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop', '{SC:0001}', 'Gu3st-N3t-2026.'];
  const seps = [' ', '\n', '\r\n', ', ', '. ', '\t', ' — ', ''];
  for (let i = 0; i < 2000; i++) {
    let text = '';
    for (let k = 2 + Math.floor(rnd() * 12); k > 0; k--) text += pick(pieces) + pick(seps);
    const found = findSecrets(text);
    for (const [j, f] of found.entries()) {
      assert.ok(f.value.length > 0 && f.end > f.start, JSON.stringify(text));
      assert.equal(text.slice(f.start, f.end), f.value, JSON.stringify(text));
      if (j) assert.ok(found[j - 1].end <= f.start, `overlap in ${JSON.stringify(text)}`);
    }
  }
});

test('CWE-250 / CWE-272: the manifest asks for the least privilege', () => {
  const m = JSON.parse(read('manifest.json'));
  assert.equal(m.manifest_version, 3);
  // Native Ed25519 in WebCrypto, without which no answer of a server can be checked.
  assert.ok(Number(m.minimum_chrome_version) >= 137, 'minimum_chrome_version');
  assert.deepEqual([...m.permissions].sort(), ['activeTab', 'contextMenus', 'scripting', 'storage']);
  assert.equal(m.host_permissions, undefined, 'sites are asked for one by one (optional_host_permissions)');
  assert.deepEqual(m.optional_host_permissions, ['https://*/*', 'http://localhost/*', 'http://127.0.0.1/*']);
  // No page or other extension can reach the extension: nothing web-accessible, no external
  // messaging, the default MV3 content security policy (no remote or eval'd code).
  for (const key of ['web_accessible_resources', 'externally_connectable', 'content_security_policy', 'update_url', 'oauth2']) {
    assert.equal(m[key], undefined, key);
  }
  const builtIn = ['https://app.slack.com/*', 'https://discord.com/*', 'https://web.telegram.org/*', 'https://teams.live.com/*',
    'https://web.whatsapp.com/*', 'https://mail.google.com/*', 'https://chat.google.com/*', 'https://www.linkedin.com/*',
    'https://mail.proton.me/*', 'https://*/owa/*', 'https://*/*/owa/*'];
  const matches = [...new Set(m.content_scripts.flatMap(c => c.matches))].sort();
  assert.deepEqual(matches, [...builtIn].sort(), 'content scripts run only on the built-in sites');
  for (const c of m.content_scripts) assert.ok(!c.matches.includes('<all_urls>'));
});

test('CWE-94 / CWE-829 / ATT&CK T1195.002: no dynamic or remote code; the vendored Argon2id is pinned', () => {
  for (const file of JS) {
    const src = read(file);
    assert.doesNotMatch(src, /\beval\s*\(|new\s+Function\s*\(|set(?:Timeout|Interval)\s*\(\s*['"`]|document\.write\s*\(/, file);
    assert.doesNotMatch(src, /importScripts\s*\(\s*['"`]https?:|import\s*\(\s*['"`]https?:/, file);
  }
  for (const file of HTML) {
    const src = read(file);
    for (const m of src.matchAll(/<script\b([^>]*)>/g)) {
      assert.match(m[1], /\bsrc="[\w./-]+\.js"/, `${file}: only packaged scripts (${m[0]})`);
    }
    assert.doesNotMatch(src, /<(?:link|img|iframe)\b[^>]+(?:href|src)="https?:/, `${file}: no remote resources`);
  }
  // Byte-identical to secure-notes website/argon2.js: a changed copy must be reviewed and re-pinned.
  const argon2 = crypto.createHash('sha256').update(readFileSync(join(SOURCE, 'vendor/argon2.js'))).digest('hex');
  assert.equal(argon2, 'c2ea1ef6f4e2d39608a748ef3d1a7f2cd554ea3b5cd8aaff4ba4d3db6e38ad0c');
});

test('CWE-346 / CWE-940: window messages are sent to an origin and checked on receipt', () => {
  for (const file of JS) {
    const src = read(file);
    assert.doesNotMatch(src, /postMessage\([\s\S]{0,400}?,\s*['"`]\*['"`]\s*\)/, `${file}: postMessage to "*"`);
    assert.doesNotMatch(src, /onMessageExternal|onConnectExternal/, `${file}: external messaging`);
    for (const m of src.matchAll(/addEventListener\(\s*['"]message['"]\s*,[^{]*\{([\s\S]{0,240})/g)) {
      assert.match(m[1], /\b(?:e|event)\.(?:origin|source)\s*!==/, `${file}: a message listener must check the sender first`);
    }
  }
});

test('CWE-79 / CAPEC-63: HTML sinks are pinned (a new one must be reviewed and added here)', () => {
  const sinks = Object.fromEntries(JS.map(f => [f, (read(f).match(/\.innerHTML\s*=|insertAdjacentHTML\(|outerHTML\s*=/g) || []).length]).filter(([, n]) => n));
  // bridge.js: the dialog (secret types and masked values through escHtml), the progress pill and
  // the hint (message through escHtml); options.js: the bin icon, a constant SVG.
  assert.deepEqual(sinks, { 'bridge.js': 3, 'options.js': 1 });
  const bridge = read('bridge.js');
  for (const name of ['buildModalHTML', 'showManualSendHint']) {
    const body = bridge.slice(bridge.indexOf(`function ${name}`), bridge.indexOf('\n}\n', bridge.indexOf(`function ${name}`)));
    const html = body.split('\n').filter(line => !/\.style\.\w+\s*=/.test(line)).join('\n'); // style values are not HTML
    for (const [, expr] of html.matchAll(/\$\{([^}]*)\}/g)) {
      assert.match(expr, /^(?:escHtml\(.*|items|ttlOpts|n|n > 1 \? 's' : ''|v|l|v === defaultTtl \? ' checked' : ''|kept\.has\(findingKey\(s\)\) \? '' : ' checked'|i|LOCK_SVG|CLOSE_SVG|UI_TOKENS)$/, `${name}: unescaped \${${expr}}`);
    }
  }
});
