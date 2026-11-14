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
  ]) {
    const started = Date.now();
    findSecrets(input);
    assert.ok(Date.now() - started < 2000, `scan of ${input.length} chars took too long`);
  }
});
