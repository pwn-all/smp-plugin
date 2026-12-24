'use strict';
// source/interceptor.js, the page-world script: what the network fallback does to an app's requests
// after "Secure & Send" when the app sends the raw text all the same.
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');

const read = file => readFileSync(join(__dirname, '../source', file), 'utf8');
const bridge = read('bridge.js');
const interceptor = read('interceptor.js');

// The functions of bridge.js that say what to replace.
const { buildBundle } = vm.runInNewContext(
  `${bridge.slice(bridge.indexOf('const AS_HTML'), bridge.indexOf('function placeholderFor'))}; ({ buildBundle })`);
const LINK = `https://notes.example/?p=${'A'.repeat(22)}#${'B'.repeat(43)}`;

// The script on a page of app.chat.test; `out` collects what leaves it.
function page(...values) {
  const out = [];
  const listeners = {};
  class XMLHttpRequest { open() {} send(body) { out.push(body); } }
  class Port { postMessage(message) { out.push(message); } }
  class WebSocket { constructor(url) { this.url = url; } send(data) { out.push(data); } }
  const window = {
    crypto, URL, URLSearchParams, FormData, File, Request, Map, Array, Object, XMLHttpRequest, WebSocket,
    Node: class {}, Window: class {}, Worker: Port, MessagePort: class extends Port {}, BroadcastChannel: class extends Port {},
    location: { hostname: 'app.chat.test' }, document: { baseURI: 'https://app.chat.test/room', addEventListener() {} },
    navigator: { sendBeacon(url, data) { out.push(data); } },
    addEventListener: (type, fn) => (listeners[type] ||= []).push(fn),
    fetch: async (input, init) => { out.push(init?.body ?? (input instanceof Request ? await input.text() : undefined)); },
  };
  window.window = window;
  vm.runInNewContext(interceptor, window);
  const arm = (list, extra) => {
    const { pattern, placeholders } = buildBundle(list.map(value => ({ value, type: 'Password' })), '');
    listeners['secnote-fallback'][0]({ detail: JSON.stringify({ pattern: pattern.source, placeholders, url: LINK, ...extra }) });
  };
  if (values.length) arm(values);
  const post = (body, url = '/api/send') => window.fetch(url, { method: 'POST', body }).then(() => out.at(-1));
  return { window, out, arm, post, off: () => listeners['secnote-fallback'][0]({ detail: 'null' }) };
}

test('fallback: the secret is found however the app writes its message', async () => {
  const key = '-----BEGIN KEY-----\nab/c+d "e" <f> & g\n-----END KEY-----';
  const { window, out, post } = page(key);
  const secured = `key: {SC:0001}\nOne-time view of secrets: ${LINK}`;
  assert.deepEqual(JSON.parse(await post(JSON.stringify({ text: `key: ${key}` }))), { text: secured });
  // JSON in a JSON string (Slack's blocks, Google Chat's batchexecute).
  assert.deepEqual(JSON.parse(JSON.parse(await post(JSON.stringify([JSON.stringify({ t: `key: ${key}` })])))[0]), { t: secured });
  assert.equal(await post(`key: ${key}`), secured);
  assert.equal((await post(new URLSearchParams({ to: 'a b', text: `key: ${key}` }))).toString(), new URLSearchParams({ to: 'a b', text: secured }).toString());
  assert.equal(new URLSearchParams(await post(new URLSearchParams({ to: 'a b', text: `key: ${key}` }).toString())).get('text'), secured);
  const form = new FormData();
  form.append('text', `key: ${key}`);
  form.append('file', new File(['x'], 'x.txt'));
  assert.deepEqual([(await post(form)).get('text'), out.at(-1).get('file').name], [secured, 'x.txt']);
  // An HTML body: other line breaks, entities.
  const html = `<p>key: ${key.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\n/g, '</p><p>')}</p>`;
  assert.equal(await post(html), `<p>key: {SC:0001}</p>\nOne-time view of secrets: ${LINK}`);
  // fetch(Request): the body is in the request, and the app's own copy stays usable.
  const request = new Request('https://app.chat.test/api/send', { method: 'POST', body: JSON.stringify({ text: `key: ${key}` }), headers: { 'content-type': 'application/json' } });
  await window.fetch(request);
  assert.deepEqual(JSON.parse(out.at(-1)), { text: secured });
  // XHR, WebSocket, beacon, worker.
  const xhr = new window.XMLHttpRequest();
  xhr.open('POST', '/api/send');
  xhr.send(`key: ${key}`);
  new window.WebSocket('wss://ws.chat.test/').send(`key: ${key}`);
  window.navigator.sendBeacon('/api/send', `key: ${key}`);
  assert.deepEqual(out.slice(-3), [secured, secured, secured]);
  const message = { peer: 7, parts: [`key: ${key}`], bytes: new Uint8Array(2) };
  new window.Worker().postMessage(message);
  assert.deepEqual([out.at(-1).parts[0], out.at(-1).bytes === message.bytes, message.parts[0]], [secured, true, `key: ${key}`]);
});

test('fallback: only the text with the secret changes, the rest of a request keeps its bytes', async () => {
  const { post } = page('4821', '482193');
  const footer = `\\nOne-time view of secrets: ${LINK}`;
  assert.equal(await post('{"id": 1234567890123456789, "pin":4821,"order":"4821", "text":"PIN: 4821 or 482193, not 148213"}'),
    `{"id": 1234567890123456789, "pin":4821,"order":"4821", "text":"PIN: {SC:0001} or {SC:0002}, not 148213${footer}"}`);
  assert.equal(await post('a=%7e&order=4821&text=PIN%3a+4821'), `a=%7e&order=4821&text=${encodeURIComponent(`PIN: {SC:0001}\nOne-time view of secrets: ${LINK}`).replace(/%20/g, '+')}`);
  for (const same of ['{"a": "b\\u0020c"}', 'a=%7e&b', 'plain', '']) assert.equal(await post(same), same);
  const params = new URLSearchParams({ order: '4821' });
  assert.equal(await post(params), params, 'an untouched body is passed on as it is');
});

test('fallback: the link goes to the site itself only, once, also next to an older one', async () => {
  const { post, window, out } = page('Kx9-mQ2vLp7zT');
  const text = 'password: Kx9-mQ2vLp7zT';
  assert.equal(await post(text, 'https://metrics.example/collect'), 'password: {SC:0001}', 'another site must not get the link');
  new window.WebSocket('wss://log.example/').send(text);
  assert.equal(out.at(-1), 'password: {SC:0001}');
  assert.ok((await post(text, 'https://api.chat.test/send')).endsWith(LINK));
  assert.equal(await post('password: {SC:0001}'), 'password: {SC:0001}', 'text the editor secured itself needs nothing');
  assert.equal((await post(`${text}\nOne-time view of secrets: ${LINK}`)).split(LINK).length, 2);
  const older = `One-time view of secrets: https://notes.example/?p=${'C'.repeat(22)}#${'D'.repeat(43)}`;
  assert.equal(await post(`${older}\n${text}`), `${older}\npassword: {SC:0001}\nOne-time view of secrets: ${LINK}`);
});

test('fallback: stays on for the send after a draft save, takes a second message, and goes off', async () => {
  const { post, arm, off } = page('Kx9-mQ2vLp7zT');
  await post('draft Kx9-mQ2vLp7zT');
  arm(['S3cr3tPa55w0rd']);
  assert.match(await post('a Kx9-mQ2vLp7zT'), /^a \{SC:0001\}\n/);
  assert.match(await post('b S3cr3tPa55w0rd'), /^b \{SC:0001\}\n/);
  off(); // the replacement failed, or the user sends as typed
  assert.equal(await post('b S3cr3tPa55w0rd'), 'b S3cr3tPa55w0rd');
  const selected = page();
  selected.arm(['4821'], { chosen: true });
  assert.match(await selected.post('4821'), /^\{SC:0001\}\n/, 'the user selected that very text');
});

test('send labels: the interface languages of the apps, in both scripts alike', () => {
  const line = src => src.match(/const SEND_LABEL = (\/.*\/u);/)[1];
  assert.equal(line(interceptor), line(bridge));
  const re = vm.runInNewContext(line(bridge));
  for (const label of ['Envoyer ‪(⌘Enter)‬', 'Senden', 'Nachricht senden', 'Enviar', 'Invia', 'Verzenden', 'Wyślij', 'Skicka', 'Gönder', 'Надіслати', 'Отправить сообщение',
    'إرسال', 'שליחה', '送信', 'メッセージを送信', '发送', '傳送訊息', '보내기', 'ส่งข้อความ', 'Gửi', 'Kirim', '➤ Senden']) assert.match(label.toLowerCase(), re, label);
  for (const label of ['Absender', 'Envoyés', 'Planifier', 'Speichern', 'Gesendet', 'Черновик', '下書き']) assert.doesNotMatch(label.toLowerCase(), re, label);
});
