'use strict';
// dist/secretDetector.js on message text as people actually write it in chats, plus messages
// that must stay quiet (a dialog on every link or ticket number trains users to click through).
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');

const ctx = { atob, btoa };
vm.createContext(ctx);
vm.runInContext(`${readFileSync(join(__dirname, '../source/dist/secretDetector.js'), 'utf8')};this.D = SecNoteSecretDetector;`, ctx);
const { maskSecret } = ctx.D;
const findSecrets = text => [...ctx.D.findSecrets(text)]; // results from the vm realm

// [message, expected rule id, expected secret value]
const POSITIVE = [
  ['password: Hunter2-Corp!', 'password', 'Hunter2-Corp!'],
  ['wifi password is Gu3stN3t-2026', 'password', 'Gu3stN3t-2026'],
  ['login: admin\npassword: Hunter2-Corp!', 'password', 'Hunter2-Corp!'],
  ['mysql -u root -pS3cureDbPass! -h 10.0.0.5', 'cli_password_flag', 'S3cureDbPass!'],
  ['ssh deploy@10.20.30.40:Tr0ub4dor&3x', 'ssh_inline_cred', 'Tr0ub4dor&3x'],
  ['git clone https://glp\x61t-xY7zQ2mN9vB4kL1pR8sT@gitlab.corp.io/team/app.git', 'gitlab_token', 'glp\x61t-xY7zQ2mN9vB4kL1pR8sT'],
  ['DATABASE_URL=mongodb+srv://svc:Mz8!pQ2xLw@cluster0.ab1cd.mongodb.net/prod', 'connection_string',
    'mongodb+srv://svc:Mz8!pQ2xLw@cluster0.ab1cd.mongodb.net/prod'],
  ['REDIS_URL=redis://:R3disPassw0rdX@cache.internal:6379/0', 'connection_string', 'redis://:R3disPassw0rdX@cache.internal:6379/0'],
  ['AWS_ACCESS_KEY_ID=AK\x49AQ3EGRV7B2TNA4XYZ', 'aws_key', 'AK\x49AQ3EGRV7B2TNA4XYZ'],
  ['aws_secret_\x61ccess_key = wJalrXUtnFEMI\x2FK7MDENG\x2FbPxRfiCYzEXAMPLEKY', 'aws_secret', 'wJalrXUtnFEMI\x2FK7MDENG\x2FbPxRfiCYzEXAMPLEKY'],
  ['export OPENAI_API_KEY=sk-pr\x6Fj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'openai_key', 'sk-pr\x6Fj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z'],
  ['anthropic: sk-\x61nt-api03-Zx8Cv7Bn6Mm5Ll4Kk3Jj2Hh1Gg0Ff9Dd8Ss7Aa6', 'anthropic_key', 'sk-\x61nt-api03-Zx8Cv7Bn6Mm5Ll4Kk3Jj2Hh1Gg0Ff9Dd8Ss7Aa6'],
  ['token gh\x70_R7tY2uIo9pAs4dFg6hJk8lZx3cVb5nMq1wEe', 'github_token', 'gh\x70_R7tY2uIo9pAs4dFg6hJk8lZx3cVb5nMq1wEe'],
  ['here is the bot token 7712345678:\x41AHk3jXq9LmN2pRs5tUv8wXy1zAb4cDe6fG', 'telegram_token', '7712345678:\x41AHk3jXq9LmN2pRs5tUv8wXy1zAb4cDe6fG'],
  ['Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
    'jwt', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'],
  ['otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXP&issuer=Corp', 'totp_uri', 'otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXP&issuer=Corp'],
  ['sk_l\x69ve_51HxQ2bLkW9pZ3rT7yV4nM8cD2fG6hJ0kL', 'stripe_key', 'sk_l\x69ve_51HxQ2bLkW9pZ3rT7yV4nM8cD2fG6hJ0kL'],
  ['Webhook: https://hooks.sl\x61ck.com/services/T0ABCDEF1/B0ABCDEF2/xY7zQ2mN9vB4kL1pR8sTuVwX', 'slack_webhook',
    'https://hooks.sl\x61ck.com/services/T0ABCDEF1/B0ABCDEF2/xY7zQ2mN9vB4kL1pR8sTuVwX'],
  ['xo\x78b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx', 'slack_token', 'xo\x78b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx'],
  ['key=AI\x7AaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY', 'google_api_key', 'AI\x7AaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY'],
  ['пароль от стейджа: Qw3rty!Zx9_42', 'high_entropy_token', 'Qw3rty!Zx9_42'],
  ['mot de passe : Bonjour2026!x', 'high_entropy_token', 'Bonjour2026!x'],
  ['гостевой Wi-Fi\nключ: Gu3st-N3t-2026', 'language_agnostic_credential', 'Gu3st-N3t-2026'],
];

const NEGATIVE = [
  "Let's meet at 10:30 tomorrow, build 4f2a9c1 passed on main",
  'ticket 0b8f6d5e-3c1a-4e2b-9f7d-2a6c8e4b1d03 and commit 9fceb02d0ae598e95dc970b74767f19372d61af8',
  'password: ********',
  'password: changeme',
  'token: <YOUR_TOKEN>',
  'api_key=${API_KEY}',
  'see https://github.com/pwn-all/smp-plugin/pull/12?tab=files',
  'PR: https://gitlab.corp.io/team/app/-/merge_requests/481',
  'docs https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview',
  'Use {SC:0001} from the link',
  'the order number is 123456789, call +1 415 555 0100',
  'postgres://app@db.internal:5432/app',
];

test('detects secrets in the way people paste them into chats', () => {
  for (const [message, id, value] of POSITIVE) {
    const found = findSecrets(message);
    assert.ok(found.some(f => f.id === id && f.value === value),
      `${JSON.stringify(message)}: expected ${id}=${value}, got ${JSON.stringify(found.map(f => [f.id, f.value]))}`);
    for (const f of found) assert.equal(message.slice(f.start, f.end), f.value, 'offsets must point at the value');
  }
});

test('stays quiet on ordinary messages, links, ids and placeholders', () => {
  for (const message of NEGATIVE) {
    assert.deepEqual(findSecrets(message).map(f => [f.id, f.value]), [], JSON.stringify(message));
  }
});

test('several secrets in one message are reported once each, in order', () => {
  const message = 'staging access for the release:\npassword: Kx9-mQ2vLp7zT\n' +
    'token gh\x70_R7tY2uIo9pAs4dFg6hJk8lZx3cVb5nMq1wEe\ndb postgres://app:S3cr3tPa55w0rd@db.internal:5432/app';
  assert.deepEqual(findSecrets(message).map(f => f.id), ['password', 'github_token', 'connection_string']);
});

test('masked values never show more than the prefix and four characters', () => {
  assert.equal(maskSecret('gh\x70_R7tY2uIo9pAs4dFg6hJk8lZx3cVb5nMq1wEe'), 'gh\x70_****1wEe');
  assert.equal(maskSecret('Hunter2-Corp!'), 'Hun••••••p!');
});

test('large input is bounded', () => {
  const started = Date.now();
  findSecrets(`${'word '.repeat(60000)}password: Kx9-mQ2vLp7zT`);
  assert.ok(Date.now() - started < 2000, 'scan of 300 kB took too long');
});
