'use strict';
// dist/secretDetector.js on message text as people actually write it in chats and mail
// (tests/fixtures/detector-corpus.cjs), plus generated passwords and ordinary identifiers that
// measure the keyword-free tiers. A dialog on every e-mail address or ticket number trains people
// to click through it, so the negatives matter as much as the positives.
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { POSITIVE, NEGATIVE } = require('./fixtures/detector-corpus.cjs');

const ctx = { atob, btoa };
vm.createContext(ctx);
vm.runInContext(`${readFileSync(join(__dirname, '../source/dist/secretDetector.js'), 'utf8')};this.D = SecNoteSecretDetector;`, ctx);
const { maskSecret } = ctx.D;
const findSecrets = text => [...ctx.D.findSecrets(text)]; // results from the vm realm
const show = found => JSON.stringify(found.map(f => [f.id, f.value]));

test('detects secrets the way people paste them, and replaces exactly the secret', () => {
  for (const [message, value, id] of POSITIVE) {
    const found = findSecrets(message);
    const hit = found.find(f => f.value === value);
    assert.ok(hit, `${JSON.stringify(message)}: expected ${JSON.stringify(value)}, got ${show(found)}`);
    if (id) assert.equal(hit.id, id, JSON.stringify(message));
    for (const f of found) assert.equal(message.slice(f.start, f.end), f.value, 'offsets must point at the value');
  }
});

test('stays quiet on ordinary messages: addresses, links, files, ids, numbers, placeholders', () => {
  for (const message of NEGATIVE) {
    assert.deepEqual(findSecrets(message).map(f => [f.id, f.value]), [], JSON.stringify(message));
  }
});

test('several secrets in one message are reported once each, in order', () => {
  const message = 'staging access for the release:\npassword: Kx9-mQ2vLp7zT\n' +
    'token gh\x70_R7tY2uIo9pAs4dFg6hJk8lZx3cVb5nMq1wEe\ndb postgres://app:S3cr3tPa55w0rd@db.internal:5432/app';
  assert.deepEqual(findSecrets(message).map(f => f.id), ['password', 'github_token', 'connection_string']);
});

test('GCP service account: the private key is the finding, not the JSON around it', () => {
  const key = '-----BEGIN PRIV\x41TE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\\n-----END PRIV\x41TE KEY-----\\n';
  const json = `{"type": "service_account", "project_id": "corp", "private_key_id": "0a1b2c", "private_key": "${key}", "client_email": "x@corp.example"}`;
  const only = [...ctx.D.findSecrets(json, { enabledIds: ['gcp_service_account'] })];
  assert.deepEqual(only.map(f => [f.id, f.value]), [['gcp_service_account', key]]);
  const all = findSecrets(json);
  assert.deepEqual(all.map(f => f.id), ['private_key']);
  assert.ok(key.startsWith(all[0].value));
});

test('a pattern switched off does not hide the enabled patterns that match the same text', () => {
  const message = 'password: gT7#kQ9!xZ2m';
  const ids = off => [...ctx.D.findSecrets(message, { enabledIds: ['password', 'generic_kv', 'high_entropy_token'].filter(id => !off.includes(id)) })].map(f => [f.id, f.value]);
  assert.deepEqual(ids([]), [['password', 'gT7#kQ9!xZ2m']]);
  assert.deepEqual(ids(['password']), [['high_entropy_token', 'gT7#kQ9!xZ2m']]);
  assert.deepEqual(ids(['password', 'high_entropy_token']), [['generic_kv', 'gT7#kQ9!xZ2m']]);
  // A token in a link's query belongs to the high-entropy switch.
  const link = 'https://api.corp.io/export?format=csv&api_key=Zk3mQ9xL2pV7rT4wN8sB';
  assert.deepEqual([...ctx.D.findSecrets(link, { enabledIds: ['high_entropy_token'] })].map(f => f.id), ['inline_credential']);
});

test('secured text is not flagged again; a secret typed next to a placeholder is', () => {
  for (const [message] of POSITIVE) {
    let text = message;
    findSecrets(message).reverse().forEach((f, i) => { text = `${text.slice(0, f.start)}{SC:000${i + 1}}${text.slice(f.end)}`; });
    assert.deepEqual(findSecrets(text).map(f => [f.id, f.value]), [], JSON.stringify(text));
  }
  assert.equal(findSecrets('password: {SC:0001}Kx9-mQ2vLp7zT').length, 1);
});

// Seeded generator: the same strings on every run.
function generator(seed) {
  const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32);
  const pick = s => s[Math.floor(rnd() * s.length)];
  const U = 'ABCDEFGHJKLMNPQRSTUVWXYZ', L = 'abcdefghijkmnopqrstuvwxyz', D = '23456789', S = '!@#$%^&*-_+=?';
  const password = (n, sets) => {
    let s = sets.map(pick).join('');
    while (s.length < n) s += pick(sets.join(''));
    return [...s].sort(() => rnd() - 0.5).join('');
  };
  const W = ['report', 'final', 'release', 'hotfix', 'login', 'feature', 'backup', 'config', 'server', 'client', 'gateway', 'invoice', 'budget', 'summary', 'draft', 'sales', 'alpha', 'data', 'admin', 'prod', 'stage', 'build', 'update', 'export'];
  const cap = w => w[0].toUpperCase() + w.slice(1);
  const n = k => Math.floor(rnd() * k);
  const ordinary = [
    () => `${pick(W)}.${pick(W)}${n(99)}@${pick(W)}-${pick(W)}.com`,
    () => `${pick(W)}/${pick(['SMP', 'JIRA', 'OPS', 'CORE'])}-${n(9999)}-${pick(W)}`,
    () => `${cap(pick(W))}_${cap(pick(W))}_${2020 + n(7)}-v${1 + n(9)}.${pick(['pdf', 'xlsx', 'docx', 'png'])}`,
    () => `${pick(W)}-${pick(W)}-0${n(9)}.${pick(W)}.${pick(['local', 'internal', 'io', 'net'])}`,
    () => `v${n(9)}.${n(20)}.${n(30)}-${cap(pick(['beta', 'rc', 'alpha']))}${n(9)}`,
    () => `/home/${pick(W)}/${pick(W)}_${n(99)}/${cap(pick(W))}.log`,
    () => `${pick(W)}${cap(pick(W))}${cap(pick(W))}_${n(9)}`,
  ];
  return { password, ordinary, sets: { U, L, D, S } };
}

function rate(items, wrap, wantValue) {
  let hits = 0;
  for (const v of items) {
    const found = findSecrets(wrap(v));
    if (wantValue ? found.some(f => f.value === v) : found.length) hits++;
  }
  return hits / items.length;
}

test('keyword-free tiers find generated passwords and leave generated identifiers alone', () => {
  const g = generator(42);
  const { U, L, D, S } = g.sets;
  const many = (k, f) => Array.from({ length: k }, f);
  // A typed password of 12+ characters from all four classes, in a sentence without a keyword.
  for (const len of [12, 16, 20]) {
    const r = rate(many(300, () => g.password(len, [U, L, D, S])), v => `use ${v} for staging`, true);
    assert.ok(r >= 0.9, `4-class length ${len} without a keyword: ${(r * 100).toFixed(1)}%`);
  }
  // Letters and digits only, 8+ characters, next to a credential word.
  for (const len of [8, 12, 20]) {
    const r = rate(many(300, () => g.password(len, [U, L, D])), v => `the key is ${v}`, true);
    assert.ok(r >= 0.9, `3-class length ${len} after "the key is": ${(r * 100).toFixed(1)}%`);
  }
  // Addresses, branch names, file names, hosts, versions, paths, identifiers: no false alarm, in
  // a sentence or as a "Label: value" line.
  for (const [i, make] of g.ordinary.entries()) {
    const items = many(200, make);
    assert.equal(rate(items, v => `see ${v} please`, false), 0, `ordinary shape #${i} (${items[0]}) in a sentence`);
    assert.equal(rate(items, v => `Info: ${v}`, false), 0, `ordinary shape #${i} (${items[0]}) as a label line`);
  }
});

test('masked values never show more than the prefix and four characters', () => {
  assert.equal(maskSecret('gh\x70_R7tY2uIo9pAs4dFg6hJk8lZx3cVb5nMq1wEe'), 'gh\x70_****1wEe');
  assert.equal(maskSecret('Hunter2-Corp!'), 'Hun••••••p!');
});

test('large and adversarial input is bounded', () => {
  for (const input of [
    `${'word '.repeat(60000)}password: Kx9-mQ2vLp7zT`,
    'Пароль '.repeat(40000),
    'Label value\n'.repeat(25000),
    `password ${'x'.repeat(300000)}`,
    'Ab1!'.repeat(60000),
    'PIN 4821\n'.repeat(25000),
    `token=${')'.repeat(4000)}\n`.repeat(50),
  ]) {
    const started = Date.now();
    findSecrets(input);
    assert.ok(Date.now() - started < 1000, `scan of ${input.length} chars took too long`);
  }
});
