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

const between = (from, to) => bridge.slice(bridge.indexOf(from), bridge.indexOf(to));
const LINK = `https://notes.example/?p=${'A'.repeat(22)}#${'B'.repeat(43)}`;
const LINK2 = `https://notes.example/?p=${'E'.repeat(22)}#${'F'.repeat(43)}`;
const footer = (link = LINK) => `\nOne-time view of secrets: ${link}`;

// The script on a page of app.chat.test, with the part of bridge.js that tells it what to replace;
// `out` collects what leaves the page.
function page(values = [], { host = 'app.chat.test', ms = 30_000 } = {}) {
  const out = [];
  const listeners = {};
  const types = new Map();
  class XMLHttpRequest { open() {} setRequestHeader(name, value) { types.set(name, value); } send(body) { out.push(body); } }
  class Port { postMessage(message) { out.push(message); } }
  class WebSocket { constructor(url) { this.url = url; } send(data) { out.push(data); } }
  const window = {
    crypto, URL, URLSearchParams, FormData, File, Blob, Request, Headers, Map, Array, Object, XMLHttpRequest, WebSocket, clearTimeout,
    setTimeout: (fn, ms) => (ms > 5000 ? setTimeout(fn, ms).unref() : setTimeout(fn, ms)),
    Node: class {}, Window: class {}, Worker: Port, ServiceWorker: class { postMessage(message) { out.push(message); } }, MessagePort: class extends Port {}, BroadcastChannel: class extends Port {},
    location: { hostname: host }, document: { baseURI: `https://${host}/room`, addEventListener() {} },
    navigator: { sendBeacon(url, data) { out.push(data); } },
    addEventListener: (type, fn) => (listeners[type] ||= []).push(fn),
    fetch: async (input, init) => { out.push(init?.body ?? (input instanceof Request ? input : undefined)); },
  };
  window.window = window;
  vm.runInNewContext(interceptor, window);
  const armed = []; // what the page world was told, each time
  const { buildBundle, armFallback } = vm.runInNewContext(`${between('const FOOTER_RE', 'function maskSecNoteFooter')}${between('const AS_HTML', 'function textToHtml')}
    ${between('const FALLBACK_MS', 'function disarmFallback').replace('30_000', ms)}; ({ buildBundle, armFallback })`, {
    window: { dispatchEvent: e => { armed.push(JSON.parse(e.detail)); listeners['secnote-fallback'][0](e); } },
    CustomEvent: class { constructor(type, { detail }) { this.detail = detail; } },
    getEditorText: field => field.text,
  });
  // As after Secure & Send of a message `text`, in which the user left `kept` as it is.
  const arm = (list, { text = list.join(' '), kept = [], url = LINK, chosen = false, fields = [] } = {}) => {
    const bundle = buildBundle(list.map(value => ({ value, type: 'Password', chosen })), text, kept);
    armFallback(Object.assign(bundle, { url, fields }));
  };
  if (values.length) arm(values);
  const post = (body, url = '/api/send', headers = {}) => window.fetch(url, { method: 'POST', body, headers }).then(() => out.at(-1));
  return { window, out, arm, post, armed, renew: () => armFallback() };
}
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

test('fallback: the secret is found however the app writes its message', async () => {
  const key = '-----BEGIN KEY-----\nab/c+d "e" <f> & g\n-----END KEY-----';
  const { window, out, post } = page([key]);
  const secured = `key: {SC:0001}${footer()}`;
  assert.deepEqual(JSON.parse(await post(JSON.stringify({ text: `key: ${key}` }))), { text: secured });
  // JSON in a JSON string (Slack's blocks, Google Chat's batchexecute).
  assert.deepEqual(JSON.parse(JSON.parse(await post(JSON.stringify([JSON.stringify({ t: `key: ${key}` })])))[0]), { t: secured });
  assert.equal(await post(`key: ${key}`), secured);
  assert.equal((await post(new URLSearchParams({ to: 'a b', text: `key: ${key}` }))).toString(), new URLSearchParams({ to: 'a b', text: secured }).toString());
  assert.equal(new URLSearchParams(await post(new URLSearchParams({ to: 'a b', text: `key: ${key}` }).toString(), '/api/send', FORM)).get('text'), secured);
  assert.equal(new URLSearchParams(await post(new URLSearchParams({ to: 'a b', text: `key: ${key}` }).toString())).get('text'), secured, 'a form without its type');
  const form = new FormData();
  form.append('text', `key: ${key}`);
  form.append('file', new File(['x'], 'x.txt'));
  assert.deepEqual([(await post(form)).get('text'), out.at(-1).get('file').name], [secured, 'x.txt']);
  // An HTML body: other line breaks, entities.
  const html = `<p>key: ${key.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\n/g, '</p><p>')}</p>`;
  assert.equal(await post(html), `<p>key: {SC:0001}</p>${footer()}`);
  // fetch(Request): the body is in the request, and the app's own copy stays usable.
  const request = new Request('https://app.chat.test/api/send', { method: 'POST', body: JSON.stringify({ text: `key: ${key}` }), headers: { 'content-type': 'application/json' } });
  await window.fetch(request);
  assert.deepEqual(await out.at(-1).json(), { text: secured });
  // XHR, WebSocket, beacon, worker.
  const xhr = new window.XMLHttpRequest();
  xhr.open('POST', '/api/send');
  xhr.send(`key: ${key}`);
  new window.WebSocket('wss://ws.app.chat.test/').send(`key: ${key}`);
  window.navigator.sendBeacon('/api/send', `key: ${key}`);
  assert.deepEqual(out.slice(-3), [secured, secured, secured]);
  const message = { peer: 7, parts: [`key: ${key}`], bytes: new Uint8Array(2) };
  new window.Worker().postMessage(message);
  assert.deepEqual([out.at(-1).parts[0], out.at(-1).bytes === message.bytes, message.parts[0]], [secured, true, `key: ${key}`]);
  new window.ServiceWorker().postMessage(message);
  assert.equal(out.at(-1).parts[0], secured);
});

test('fallback: only the text with the secret changes, the rest of a request keeps its bytes', async () => {
  const { post, window, out, arm } = page();
  arm(['4821', '482193'], { text: 'PIN: 4821 or 482193' });
  assert.equal(await post('{"id": 1234567890123456789, "pin":4821,"order":"4821", "text":"PIN: 4821 or 482193, not 148213"}'),
    `{"id": 1234567890123456789, "pin":4821,"order":"4821", "text":"PIN: {SC:0001} or {SC:0002}, not 148213${footer().replace('\n', '\\n')}"}`);
  assert.equal(await post('a=%7e&order=4821&text=PIN%3a+4821', '/api/send', FORM),
    `a=%7e&order=4821&text=${encodeURIComponent(`PIN: {SC:0001}${footer()}`).replace(/%20/g, '+')}`);
  // A form in which nothing changes is not looked at as text once more.
  assert.equal(await post('order=4821', '/api/send', FORM), 'order=4821');
  const xhr = new window.XMLHttpRequest();
  xhr.open('POST', '/api/send');
  xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded; charset=UTF-8');
  xhr.send('order=4821');
  assert.equal(out.at(-1), 'order=4821');
  // Dates, ids and paths are no codes.
  for (const same of ['{"a": "b\\u0020c"}', 'a=%7e&b', 'plain', '', '{"at":"4821-12-24T10:00:00Z","id":"ab-4821","v":"1.4821","url":"/2026/4821/x"}']) {
    assert.equal(await post(same), same);
  }
  const params = new URLSearchParams({ order: '4821' });
  assert.equal(await post(params), params, 'an untouched body is passed on as it is');
});

test('fallback: a KEY=value message stays readable; the names in the app\'s own JSON are not text', async () => {
  const { post } = page(['Kx9-mQ2vLp7zT']);
  assert.deepEqual(JSON.parse(await post('{"content":"DB_PASSWORD=Kx9-mQ2vLp7zT"}')), { content: `DB_PASSWORD={SC:0001}${footer()}` });
  const form = new FormData();
  form.append('text', 'DB_PASSWORD=Kx9-mQ2vLp7zT');
  assert.equal((await post(form)).get('text'), `DB_PASSWORD={SC:0001}${footer()}`);
});

test('fallback: a selected ordinary word counts in the message only, not in the other data of a request', async () => {
  const inJson = footer().replace('\n', '\\n');
  const select = (value, text, fields) => { const p = page(); p.arm([value], { chosen: true, text, fields }); return p; };
  // Selected, the message, what must stay as it is, how the raw message leaves the page after all.
  for (const [value, text, others, raw, secured] of [
    ['Anna', 'please call Anna about the release', ['Anna Schmidt', 'Anna', 'Hanna', 'call Anna'],
      'please call Anna about the release', 'please call {SC:0001} about the release'],
    ['Anna', 'Anna, please call me', ['Anna Schmidt', 'Anna'], 'Anna, please call me', '{SC:0001}, please call me'],
    ['Anna', 'Hi all,\nask Anna now\nthanks', ['Anna Schmidt', 'ask Anna Schmidt'], 'ask Anna now', 'ask {SC:0001} now'],
    ['message', 'the message', ['message', 'message 7'], 'the message', 'the {SC:0001}'],
    ['swordfish', 'the password is\nswordfish\nbye', ['swordfish 7', 'a swordfish'], '<p>the password is</p><p>swordfish</p>', '<p>the password is</p><p>{SC:0001}</p>'],
    ['Anna', 'Anna', ['Anna Schmidt', 'to Anna'], 'Anna', '{SC:0001}'],
    ['Anna Schmidt', 'ask Dr Anna Schmidt', ['Anna Schmidt <anna@corp.example>'], '<p>ask <b>Dr</b>&nbsp;Anna Schmidt</p>', '<p>ask <b>Dr</b>&nbsp;{SC:0001}</p>'],
    ['anna@corp.example', 'her new address: anna@corp.example', ['anna@corp.example'], 'her new address: anna@corp.example', 'her new address: {SC:0001}'],
  ]) {
    const { post } = select(value, text);
    const same = JSON.stringify({ [value]: 1, to: others });
    assert.equal(await post(same), same, text);
    assert.equal(await post(JSON.stringify({ to: others[0], body: raw })), `{"to":${JSON.stringify(others[0])},"body":"${secured}${inJson}"}`, text);
  }
  // An app that sends each line by itself.
  assert.equal(await select('swordfish', 'the password is\nswordfish').post('{"lines":["the password is","swordfish"]}'), `{"lines":["the password is","{SC:0001}${inJson}"]}`);
  // An editor that keeps its own text takes what is typed after the replacement: the neighbours are new.
  const field = { isConnected: true, text: `{SC:0001}\nOne-time view of secrets: ${LINK}` };
  const typed = select('swordfish', 'swordfish', [field]);
  field.text += ' is the password';
  typed.renew(); // the press that sends
  assert.equal(await typed.post('swordfish is the password'), `{SC:0001} is the password${footer()}`);
  // What looks like a secret counts wherever it stands, as before.
  assert.equal(await select('hunter2-Kx', 'use hunter2-Kx today').post('{"runs":["hunter2-Kx"]}'), `{"runs":["{SC:0001}${inJson}"]}`);
});

test('fallback: a selected number counts on its own only, a code with a dash before it still counts', async () => {
  const selected = page();
  selected.arm(['4821'], { chosen: true, text: 'order 4821' });
  assert.match(await selected.post('4821'), /^\{SC:0001\}\n/, 'the user selected that very text');
  for (const same of ['order 48210', '{"id":"x-4821"}']) assert.equal(await selected.post(same), same);
  const dash = page();
  dash.arm(['4821'], { text: 'PIN-4821 please' });
  assert.equal(await dash.post('PIN-4821 please'), `PIN-{SC:0001} please${footer()}`);
  const part = page();
  part.arm(['821'], { chosen: true, text: 'order 48210' });
  assert.equal(await part.post('order 48210'), `order 4{SC:0001}0${footer()}`, 'the user marked a part of a number');
});

test('fallback: whom a message is for is no copy of a secret', async () => {
  const send = async (secret, text, to, message) => {
    const p = page();
    p.arm([secret], { text });
    return JSON.parse(await p.post(JSON.stringify({ to, message })));
  };
  for (const [secret, to] of [['4821', ['anna.4821@corp.example', '4821@corp.example', 'team4821@corp.example', 'x@4821.example']],
    ['sunshine26', ['sunshine26@corp.example', 'Ann <ann.sunshine26@corp.example>', 'ann+sunshine26@corp.example']]]) {
    const message = `password: ${secret}`;
    assert.deepEqual(await send(secret, message, to, message), { to, message: `password: {SC:0001}${footer()}` });
  }
  // A password in front of a host is no address: in the message itself, or in a link behind other words.
  const url = 'postgres://app:sunshine26@db.corp.example/app';
  assert.equal((await send('sunshine26', url, '', url)).message, `postgres://app:{SC:0001}@db.corp.example/app${footer()}`);
  assert.equal((await send('sunshine26', 'password: sunshine26', '', `<a href="${url}">here</a>`)).message,
    `<a href="postgres://app:{SC:0001}@db.corp.example/app">here</a>${footer()}`);
  assert.equal((await send('sunshine26', 'sunshine26@corp.example', '', 'sunshine26@corp.example')).message, `{SC:0001}@corp.example${footer()}`);
});

test('fallback: JSON behind a short word, or one after the other, stays readable for the server', async () => {
  const key = '-----BEGIN KEY-----\na"b\\c+d\n-----END KEY-----';
  const { window, out, post, arm } = page();
  const send = text => { new window.WebSocket('wss://ws.app.chat.test/').send(text); return out.at(-1); };
  for (const [secret, count] of [['Kx9-mQ2vLp7zT', 1], [key, 2]]) {
    arm([secret]);
    const message = JSON.stringify({ text: `key: ${secret}`, n: 1 });
    const secured = JSON.stringify({ text: `key: {SC:0001}${footer()}`, n: 1 });
    const inString = text => JSON.stringify([text]);
    for (const [name, frame, want] of [
      ['Socket.IO', `42["msg",${message}]`, `42["msg",${secured}]`],
      ['Socket.IO, a namespace and an answer wanted', `42/admin,17["msg",${message}]`, `42/admin,17["msg",${secured}]`],
      ['Socket.IO, a file with it', `451-["msg",${message},{"_placeholder":true,"num":0}]`, `451-["msg",${secured},{"_placeholder":true,"num":0}]`],
      ['Socket.IO, two packets', `42["typing"]\x1e42["msg",${message}]`, `42["typing"]\x1e42["msg",${secured}]`],
      ['SockJS', `a${inString(message)}`, `a${inString(secured)}`],
      ['SignalR', `{"type":6}\x1e${message}\x1e`, `{"type":6}\x1e${secured}\x1e`],
      ['line by line', `{"type":6}\n${message}\n`, `{"type":6}\n${secured}\n`],
    ]) {
      assert.equal(send(frame), want, `${name}, ${count}`);
      assert.equal(await post(frame), want, `${name} in a request`);
    }
  }
});

test('fallback: a frame that says how long it is says so again; what the user wrote is no frame', () => {
  const { window, out } = page(['Kx9-mQ2vLp7zT']);
  const send = text => { new window.WebSocket('wss://ws.app.chat.test/').send(text); return out.at(-1); };
  const packet = secret => `42["msg","café",{"text":"${secret}"}]`;
  const secured = packet(`{SC:0001}${footer().replace('\n', '\\n')}`);
  const count = text => `${text.length}:${text}`;
  assert.equal(send(count(packet('Kx9-mQ2vLp7zT'))), count(secured), 'Socket.IO 2');
  assert.equal(send(`1:2${count(packet('Kx9-mQ2vLp7zT'))}1:3`), `1:2${count(secured)}1:3`, 'three packets');
  const stomp = text => `SEND\ndestination:/app/chat\ncontent-length:${Buffer.byteLength(text)}\n\n${text}\0`;
  for (const [raw, want] of [
    ['{"text":"café Kx9-mQ2vLp7zT"}', `{"text":"café {SC:0001}${footer().replace('\n', '\\n')}"}`],
    ['café Kx9-mQ2vLp7zT', `café {SC:0001}${footer()}`],
  ]) {
    assert.equal(send(stomp(raw)), stomp(want), 'STOMP');
    assert.equal(send(JSON.stringify([stomp(raw)])), JSON.stringify([stomp(want)]), 'STOMP over SockJS');
  }
  for (const [text, want] of [
    ['12:30 Kx9-mQ2vLp7zT', '12:30 {SC:0001}'],
    ['99:30 Kx9-mQ2vLp7zT', '99:30 {SC:0001}'],
    ['Kx9-mQ2vLp7zT[1]', '{SC:0001}[1]'],
    ['use this:\n{"password":"Kx9-mQ2vLp7zT"}', 'use this:\n{"password":"{SC:0001}"}'],
    ['config = {"password":"Kx9-mQ2vLp7zT"}', 'config = {"password":"{SC:0001}"}'],
  ]) assert.equal(send(text), want + footer());
  // A message that is a string in JSON: the link goes under it, whatever it looks like.
  for (const text of ['config={"password":"Kx9-mQ2vLp7zT"}', '{"a":1}\n{"password":"Kx9-mQ2vLp7zT"}']) {
    assert.deepEqual(JSON.parse(send(JSON.stringify({ text }))), { text: text.replace('Kx9-mQ2vLp7zT', '{SC:0001}') + footer() });
  }
});

test('fallback: the link goes to the site itself only, once, also next to an older one', async () => {
  const { post, window, out } = page(['Kx9-mQ2vLp7zT']);
  const text = 'password: Kx9-mQ2vLp7zT';
  for (const other of ['https://metrics.example/collect', 'https://api.chat.test/send', 'https://notapp.chat.test/']) {
    assert.equal(await post(text, other), 'password: {SC:0001}', `${other} must not get the link`);
  }
  new window.WebSocket('wss://log.example/').send(text);
  assert.equal(out.at(-1), 'password: {SC:0001}');
  assert.ok((await post(text, 'https://api.app.chat.test/send')).endsWith(LINK));
  assert.equal(await post('password: {SC:0001}'), 'password: {SC:0001}', 'text the editor secured itself needs nothing');
  assert.equal((await post(`${text}\nOne-time view of secrets: ${LINK}`)).split(LINK).length, 2);
  const older = `One-time view of secrets: https://notes.example/?p=${'C'.repeat(22)}#${'D'.repeat(43)}`;
  assert.equal(await post(`${older}\n${text}`), `${older}\npassword: {SC:0001}${footer()}`);
  // Two organisations under co.uk are two sites; the hosts of an app we know are one.
  assert.equal(await page(['Kx9-mQ2vLp7zT'], { host: 'chat.co.uk' }).post(text, 'https://other.co.uk/'), 'password: {SC:0001}');
  assert.ok((await page(['Kx9-mQ2vLp7zT'], { host: 'app.slack.com' }).post(text, 'https://edgeapi.slack.com/')).endsWith(LINK));
});

test('fallback: stays on for the send after a draft save, takes a second message, the newest decision counts', async () => {
  const { post, arm } = page(['Kx9-mQ2vLp7zT']);
  await post('draft Kx9-mQ2vLp7zT');
  arm(['S3cr3tPa55w0rd'], { url: LINK2 });
  assert.equal(await post('a Kx9-mQ2vLp7zT'), `a {SC:0001}${footer()}`);
  assert.equal(await post('b S3cr3tPa55w0rd'), `b {SC:0001}${footer(LINK2)}`);
  arm(['Kx9-mQ2vLp7zT', 'Tr0ub4dor&3x'], { url: LINK2 });
  assert.equal(await post('Kx9-mQ2vLp7zT Tr0ub4dor&3x'), `{SC:0001} {SC:0002}${footer(LINK2)}`, 'the link of an earlier message');
  arm([], { text: 'c Kx9-mQ2vLp7zT', kept: ['Kx9-mQ2vLp7zT'], url: '' }); // the user sends as typed
  assert.equal(await post('c Kx9-mQ2vLp7zT Tr0ub4dor&3x'), `c Kx9-mQ2vLp7zT {SC:0002}${footer(LINK2)}`);
});

test('fallback: a longer value the user leaves as it is keeps the shorter one inside it', async () => {
  const { post, arm } = page();
  arm(['Kx9-mQ2vLp7zT'], { text: 'old Kx9-mQ2vLp7zT, new Kx9-mQ2vLp7zTX9', kept: ['Kx9-mQ2vLp7zTX9'] });
  assert.equal(await post('old Kx9-mQ2vLp7zT, new Kx9-mQ2vLp7zTX9'), `old {SC:0001}, new Kx9-mQ2vLp7zTX9${footer()}`);
});

test('fallback: ends by itself, is renewed while the placeholder is in the composer, and is bounded', async () => {
  const field = { isConnected: true, text: 'password: {SC:0001}' };
  const { post, arm, renew, armed } = page([], { ms: 60 });
  arm(['Kx9-mQ2vLp7zT'], { fields: [field] });
  arm(['S3cr3tPa55w0rd']);
  await new Promise(r => setTimeout(r, 90));
  assert.equal(await post('Kx9-mQ2vLp7zT'), 'Kx9-mQ2vLp7zT');
  renew(); // the user's next press
  assert.deepEqual(armed.at(-1).map(i => i.value), ['Kx9-mQ2vLp7zT']);
  assert.match(await post('Kx9-mQ2vLp7zT'), /^\{SC:0001\}\n/, 'an app that kept the old text sends it now');
  field.text = '';
  await new Promise(r => setTimeout(r, 90));
  renew();
  assert.deepEqual(armed.at(-1), [], 'nothing is kept for ever');
  for (let i = 0; i < 25; i++) arm([`S3cr3tPa55w0rd${i}`]);
  assert.ok(armed.at(-1).length <= 20);
});

test('fallback: a request whose body is still being written, or is huge, does not wait for it', async () => {
  const { window, out } = page(['Kx9-mQ2vLp7zT']);
  const headers = { 'content-type': 'text/plain' };
  const open = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('first line\n')); } });
  const started = Date.now();
  await window.fetch(new Request('https://app.chat.test/api/log', { method: 'POST', body: open, duplex: 'half', headers }));
  assert.ok(Date.now() - started < 3000 && out.at(-1) instanceof Request);
  const huge = new Request('https://app.chat.test/api/log', { method: 'POST', body: 'x'.repeat(6_000_000), headers });
  await window.fetch(huge);
  assert.equal(out.at(-1), huge);
});

test('send labels: the interface languages of the apps, in both scripts alike', () => {
  const line = src => src.match(/const SEND_LABEL = (\/.*\/u);/)[1];
  assert.equal(line(interceptor), line(bridge));
  const re = vm.runInNewContext(line(bridge));
  for (const label of ['Envoyer ‪(⌘Enter)‬', 'Senden', 'Nachricht senden', 'Enviar', 'Invia', 'Verzenden', 'Wyślij', 'Skicka', 'Gönder', 'Надіслати', 'Отправить сообщение',
    'إرسال', 'שליחה', '送信', 'メッセージを送信', '发送', '傳送訊息', '보내기', 'ส่งข้อความ', 'Gửi', 'Kirim', '➤ Senden']) assert.match(label.toLowerCase(), re, label);
  for (const label of ['Absender', 'Envoyés', 'Planifier', 'Speichern', 'Gesendet', 'Черновик', '下書き']) assert.doesNotMatch(label.toLowerCase(), re, label);
});
