'use strict';

const ALL_PATTERNS = [
  { id: 'private_key',         label: 'PEM Private Key'            },
  { id: 'gcp_service_account', label: 'GCP Service Account'        },
  { id: 'totp_uri',            label: 'TOTP Setup URI'             },
  { id: 'azure_conn_string',   label: 'Azure Connection'           },
  { id: 'azure_sas',           label: 'Azure SAS Token'            },
  { id: 'slack_webhook',       label: 'Slack Webhook'              },
  { id: 'aws_key',             label: 'AWS Access Key ID'          },
  { id: 'aws_secret',          label: 'AWS Secret Key'             },
  { id: 'aws_session_token',   label: 'AWS Session Token'          },
  { id: 'openai_key',          label: 'OpenAI API Key'             },
  { id: 'anthropic_key',       label: 'Anthropic API Key'          },
  { id: 'google_api_key',      label: 'Google API Key'             },
  { id: 'stripe_key',          label: 'Stripe Secret Key'          },
  { id: 'stripe_webhook',      label: 'Stripe Webhook Secret'      },
  { id: 'github_token',        label: 'GitHub Token'               },
  { id: 'gitlab_token',        label: 'GitLab Token'               },
  { id: 'npm_token',           label: 'npm Token'                  },
  { id: 'docker_token',        label: 'Docker Hub Token'           },
  { id: 'mailchimp_key',       label: 'Mailchimp API Key'          },
  { id: 'totp_secret',         label: 'TOTP / 2FA Secret'         },
  { id: 'slack_token',         label: 'Slack Token'                },
  { id: 'telegram_token',      label: 'Telegram Bot Token'         },
  { id: 'discord_token',       label: 'Discord Bot Token'          },
  { id: 'magic_link',          label: 'Magic Login Link'           },
  { id: 'jwt',                 label: 'JWT Token'                  },
  { id: 'bearer',              label: 'Bearer Token'               },
  { id: 'connection_string',   label: 'Connection String'          },
  { id: 'git_clone_cred',      label: 'Git Clone Credential'       },
  { id: 'ssh_inline_cred',     label: 'SSH Inline Credential'      },
  { id: 'cli_password_flag',   label: 'CLI Password Flag'          },
  { id: 'license_key',         label: 'License / Product Key'      },
  { id: 'license_key_pattern', label: 'Product Key (5×5 pattern)'  },
  { id: 'password',            label: 'Password'                   },
  { id: 'api_key',             label: 'API Key / Secret'           },
  { id: 'token',               label: 'Auth Token'                 },
  { id: 'secret_generic',      label: 'Generic Secret'             },
  { id: 'credential_pair',     label: 'Credential Pair'            },
  { id: 'generic_kv',          label: 'Sensitive Key/Value'        },
  { id: 'language_agnostic_credential', label: 'Language-Agnostic Credential' },
  { id: 'high_entropy_token',           label: 'High-Entropy Token (Prose)'   },
];

const ALL_PATTERN_IDS = ALL_PATTERNS.map(p => p.id);
// Settings saved before these two patterns existed lack them (background.js has the same rule).
const PATTERNS_VERSION = 2;
const AUTO_ENABLE_NEW_PATTERN_IDS = ['language_agnostic_credential', 'high_entropy_token'];
const LEGACY_DEFAULT_PATTERN_IDS = ALL_PATTERN_IDS.filter(id => !AUTO_ENABLE_NEW_PATTERN_IDS.includes(id));

const DEFAULTS = {
  apiEndpoint:     'https://notes.pwn-all.com', // background.js DEFAULT_API_ENDPOINT
  ttl:             86400,
  enabledPatterns: ALL_PATTERN_IDS,
  patternsVersion: 0,
  customRules:     [],
  pinPubkey:       true,
  autoReplace:     false,
  statEnabled:     true,
  statSensitivity: 'medium',
  disabledBuiltins: [],
};

function normalizeEnabledPatterns(enabled, version) {
  if (!Array.isArray(enabled)) return ALL_PATTERN_IDS;
  const valid = enabled.filter(id => ALL_PATTERN_IDS.includes(id));
  const hadAllLegacyDefaults = LEGACY_DEFAULT_PATTERN_IDS.every(id => valid.includes(id));
  if (hadAllLegacyDefaults && !(version >= PATTERNS_VERSION)) {
    for (const id of AUTO_ENABLE_NEW_PATTERN_IDS) {
      if (!valid.includes(id)) valid.push(id);
    }
  }
  return [...new Set(valid)];
}

function isLoopbackHostname(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  return host === 'localhost' || host === '127.0.0.1';
}

function normalizeApiEndpoint(raw) {
  let value = String(raw || '').trim();
  if (!value) throw new Error('Please enter an API endpoint URL first.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = `https://${value}`;

  const url = new URL(value);
  if (url.username || url.password) throw new Error('API endpoint must not include credentials.');
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackHostname(url.hostname))) {
    throw new Error('API endpoint must be HTTPS, or HTTP on localhost/127.0.0.1.');
  }
  url.pathname = '/';
  url.search = '';
  url.hash = '';
  return url.origin.replace(/\/+$/, '');
}

function normalizeRuleMatchHost(rawHost) {
  let host = String(rawHost || '').trim().toLowerCase();
  if (!host || host.includes('@') || host.startsWith('[')) return null;
  host = host.replace(/:\d+$/, '');
  if (!host || host === '*') return null;

  if (host.startsWith('*.')) {
    const suffix = host.slice(2);
    if (!suffix || suffix.startsWith('.') || suffix.endsWith('.') || suffix.includes('..') || !/^[a-z0-9.-]+$/.test(suffix)) return null;
    return `*.${suffix}`;
  }

  if (host.includes('*') || host.startsWith('.') || host.endsWith('.') || host.includes('..') || !/^[a-z0-9.-]+$/.test(host)) return null;
  return host;
}

function isLoopbackRuleHost(host) {
  return host === 'localhost' || host === '127.0.0.1';
}

function customRuleInjectionMatches(pattern) {
  const value = String(pattern || '').trim();
  const match = value.match(/^(\*|https?):\/\/([^/]+)(?:\/.*)?$/i);
  if (!match) return [];

  const scheme = match[1].toLowerCase();
  const host = normalizeRuleMatchHost(match[2]);
  if (!host) return [];

  if (scheme === 'https') return [`https://${host}/*`];
  if (scheme === 'http') return isLoopbackRuleHost(host) ? [`http://${host}/*`] : [];

  const matches = [`https://${host}/*`];
  if (isLoopbackRuleHost(host)) matches.push(`http://${host}/*`);
  return matches;
}

function uniqueOrigins(origins) {
  return [...new Set(origins.filter(Boolean))].sort();
}

function requestOrigins(origins) {
  const unique = uniqueOrigins(origins);
  if (unique.length === 0) return Promise.resolve(true);
  return new Promise((resolve, reject) => {
    if (!chrome.permissions?.request) {
      reject(new Error('Host permission API is unavailable.'));
      return;
    }
    chrome.permissions.request({ origins: unique }, granted => {
      const err = chrome.runtime.lastError;
      if (err) reject(new Error(err.message));
      else resolve(granted === true);
    });
  });
}

function sendMessage(message) {
  return new Promise(resolve => chrome.runtime.sendMessage(message, resolve));
}

// Built-in sites; ids match background.js BUILTIN_SITES and bridge.js PLATFORM_RULES.
const BUILTIN_SITES = [
  { id: 'slack',    label: 'Slack',           where: 'app.slack.com' },
  { id: 'discord',  label: 'Discord',         where: 'discord.com' },
  { id: 'telegram', label: 'Telegram Web',    where: 'web.telegram.org' },
  { id: 'teams',    label: 'Microsoft Teams', where: 'teams.live.com' },
  { id: 'whatsapp', label: 'WhatsApp Web',    where: 'web.whatsapp.com' },
  { id: 'gchat',    label: 'Google Chat',     where: 'chat.google.com, also inside Gmail' },
  { id: 'linkedin', label: 'LinkedIn messages', where: 'www.linkedin.com, message fields only' },
  { id: 'gmail',    label: 'Gmail',           where: 'mail.google.com' },
  { id: 'proton',   label: 'Proton Mail',     where: 'mail.proton.me' },
  { id: 'owa',      label: 'Outlook Web App', where: 'any site under /owa/' },
];

const $ = id => document.getElementById(id);

// ─── Status line ──────────────────────────────────────────────────────────────

let statusTimer = null;
function showSaveStatus(text, isError = false) {
  const msg = $('saveMsg');
  msg.textContent = text;
  msg.classList.toggle('err', isError);
  msg.classList.add('visible');
  clearTimeout(statusTimer);
  statusTimer = setTimeout(() => msg.classList.remove('visible'), isError ? 5000 : 2000);
}

function storageGet(keys) {
  return new Promise((resolve, reject) => chrome.storage.sync.get(keys, values => {
    const err = chrome.runtime.lastError;
    if (err) reject(new Error(err.message)); else resolve(values);
  }));
}

function storageSet(values) {
  return new Promise((resolve, reject) => chrome.storage.sync.set(values, () => {
    const err = chrome.runtime.lastError;
    if (err) reject(new Error(err.message)); else resolve();
  }));
}

// One change at a time, also with the service worker, which takes the same lock: two that start from
// the same old value would undo each other. Returns the new value.
function updateStored(key, change) {
  return navigator.locks.request('smp-settings', async () => {
    const value = change((await storageGet({ [key]: [] }))[key]);
    await storageSet({ [key]: value });
    return value;
  });
}

function normalizeApiEndpointSafe(raw) {
  try { return normalizeApiEndpoint(String(raw || '').split('#')[0]); } catch { return ''; }
}

// ─── Pattern checkboxes ───────────────────────────────────────────────────────

const grid = $('patternsGrid');
ALL_PATTERNS.forEach(({ id, label }) => {
  const item = document.createElement('label');
  item.className = 'pattern-item';
  const checkbox = document.createElement('input');
  checkbox.type = 'checkbox';
  checkbox.dataset.id = id;
  checkbox.checked = true;
  const text = document.createElement('span');
  text.textContent = label;
  item.append(checkbox, text);
  grid.appendChild(item);
});

function getCheckedPatterns() {
  return [...grid.querySelectorAll('input[type=checkbox]')].filter(cb => cb.checked).map(cb => cb.dataset.id);
}

function setCheckedPatterns(enabled) {
  grid.querySelectorAll('input[type=checkbox]').forEach(cb => { cb.checked = enabled.includes(cb.dataset.id); });
}

// ─── TTL ──────────────────────────────────────────────────────────────────────

function getTtl() {
  return parseInt(document.querySelector('input[name=ttl]:checked')?.value || String(DEFAULTS.ttl), 10);
}

function setTtl(ttl) {
  const radio = document.querySelector(`input[name=ttl][value="${Number(ttl) === 43200 ? 43200 : 86400}"]`);
  if (radio) radio.checked = true;
}

// ─── Server key (!) ───────────────────────────────────────────────────────────

let trustedKeys = [];

async function loadTrustedKeys() {
  const resp = await sendMessage({ action: 'getTrustedKeys' });
  if (!resp?.success) showSaveStatus(`The trusted keys were not read: ${resp?.error || 'no answer from the extension'}`, true);
  trustedKeys = resp?.keys ?? trustedKeys;
  renderKeyBadge();
}

function renderKeyBadge() {
  const endpoint = normalizeApiEndpointSafe($('apiEndpoint').value);
  const pubkey = trustedKeys.find(k => k.endpoint === endpoint)?.pubkey || null;
  const badge = $('keyBadge');
  badge.dataset.state = pubkey ? 'trusted' : endpoint ? 'untrusted' : 'none';
  badge.setAttribute('aria-label', pubkey ? 'Server key: trusted' : endpoint ? 'Server key: not verified' : 'Server key');
  $('keyPopTitle').textContent = pubkey ? 'Trusted server key' : 'Server key not verified';
  $('keyPopText').textContent = pubkey
    ? `Responses from ${endpoint} must be signed with this key. Fingerprint ${pubkey.slice(0, 8)}…${pubkey.slice(-4)}.`
    : endpoint
      ? 'Press Test connection, compare the key with your server admin and choose Trust this server.'
      : 'Enter your SecNote server first.';
  $('keyPopKey').textContent = pubkey || '';
  $('keyPopKey').hidden = !pubkey;
  $('keyPopActions').hidden = !pubkey;
}

// What a test said, and the key it offers to trust, are about the server that was in the field then.
let testRun = 0;
function endpointChanged() {
  testRun++;
  hideTofuPanel();
  $('testResult').textContent = '';
  $('testResult').className = '';
  renderKeyBadge();
}
$('apiEndpoint').addEventListener('input', endpointChanged);

$('keyCopyBtn').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText($('keyPopKey').textContent);
    $('keyCopyBtn').textContent = 'Copied';
    setTimeout(() => { $('keyCopyBtn').textContent = 'Copy key'; }, 1500);
  } catch {}
});

$('keyForgetBtn').addEventListener('click', async () => {
  const endpoint = normalizeApiEndpointSafe($('apiEndpoint').value);
  if (!endpoint) return;
  const resp = await sendMessage({ action: 'removeTrustedKey', endpoint });
  $('keyPop').hidePopover();
  await loadTrustedKeys();
  if (resp?.success) showSaveStatus('Key forgotten: test the connection to trust the server again.');
  else showSaveStatus(`The key is still trusted: ${resp?.error || 'no answer from the extension'}`, true);
});

// ─── TOFU panel ───────────────────────────────────────────────────────────────

let pendingTofu = null;

function showTofuPanel(endpoint, pubkey, mismatchMsg) {
  pendingTofu = { endpoint, pubkey };
  $('tofuEndpoint').textContent = endpoint;
  $('tofuFullKey').textContent = pubkey;
  $('tofuFingerprint').textContent = `${pubkey.slice(0, 8)}…${pubkey.slice(-4)}`;
  const mismatchEl = $('tofuMismatch');
  mismatchEl.textContent = mismatchMsg || '';
  mismatchEl.style.display = mismatchMsg ? '' : 'none';
  $('tofuPanel').classList.add('visible');
}

function hideTofuPanel() {
  $('tofuPanel').classList.remove('visible');
  pendingTofu = null;
}

$('tofuDismissBtn').addEventListener('click', hideTofuPanel);

$('tofuTrustBtn').addEventListener('click', async () => {
  if (!pendingTofu) return;
  const trustBtn = $('tofuTrustBtn');
  const run = testRun;
  trustBtn.disabled = true;
  const resp = await sendMessage({ action: 'trustPubkey', ...pendingTofu });
  trustBtn.disabled = false;
  if (resp?.success) await loadTrustedKeys();
  if (run !== testRun) return; // another server is in the field by now
  if (resp?.success) {
    hideTofuPanel();
    $('testResult').textContent = '✓ Server trusted — key pinned';
    $('testResult').className = 'ok';
  } else {
    $('testResult').textContent = `✗ ${resp?.error || 'The key was not saved.'}`;
    $('testResult').className = 'err';
  }
});

// ─── Test connection ──────────────────────────────────────────────────────────

$('testBtn').addEventListener('click', async () => {
  const endpointInput = $('apiEndpoint');
  const testBtn = $('testBtn');
  const result = $('testResult');
  result.className = '';
  hideTofuPanel();

  // An optional #fragment is a key to check the server against.
  const rawValue = endpointInput.value.trim();
  const hashIdx = rawValue.indexOf('#');
  const pinnedKey = hashIdx !== -1 ? rawValue.slice(hashIdx + 1) || null : null;

  let endpoint;
  try {
    endpoint = normalizeApiEndpoint(hashIdx !== -1 ? rawValue.slice(0, hashIdx) : rawValue);
    endpointInput.value = endpoint;
    endpointInput.classList.remove('error');
    renderKeyBadge();
  } catch (err) {
    result.textContent = `✗ ${err.message}`;
    result.className = 'err';
    return;
  }

  const run = ++testRun;
  testBtn.disabled = true;
  testBtn.textContent = 'Testing…';
  result.textContent = 'Testing…';
  result.className = 'loading';
  try {
    const resp = await sendMessage({ action: 'testEndpoint', endpoint, pinnedKey });
    if (run !== testRun) return; // another server is in the field by now
    result.textContent = '';
    if (resp?.success) {
      const lead = document.createElement('span');
      lead.textContent = resp.isTrusted ? '✓ Connected — key verified' : resp.keyChanged ? '⚠ Server key changed' : '✓ Reachable — trust pending';
      result.appendChild(lead);
      if (resp.pubkey) {
        const fp = document.createElement('span');
        fp.className = 'key-fp';
        fp.title = resp.pubkey;
        fp.textContent = `(${resp.pubkey.slice(0, 8)}…${resp.pubkey.slice(-4)})`;
        result.appendChild(fp);
      }
      const parts = [];
      if (Array.isArray(resp.ttls) && resp.ttls.length) parts.push('TTLs ' + resp.ttls.map(v => `${Math.round(v / 3600)}h`).join(' / '));
      if (typeof resp.bits === 'number') parts.push(`PoW Argon2id ${resp.bits} bits × ${resp.rounds}`);
      if (parts.length) result.append(' · ' + parts.join(' · '));
      result.className = 'ok';
      if (!resp.isTrusted || resp.pinMatch === 'mismatch') {
        showTofuPanel(resp.endpoint, resp.pubkey, resp.pinMatch === 'mismatch'
          ? '⚠ The key in the URL does not match the server\'s public key. Do not trust it unless your server admin confirms the change.'
          : resp.keyChanged
            ? '⚠ The server\'s signing key changed since you trusted it. Do not trust the new key unless your server admin confirms the change.'
            : null);
      }
    } else {
      result.textContent = `✗ ${resp?.error || 'Connection failed'}`;
      result.className = 'err';
    }
  } catch (err) {
    result.textContent = `✗ ${err.message}`;
    result.className = 'err';
  } finally {
    testBtn.disabled = false;
    testBtn.textContent = 'Test connection';
  }
});

// ─── Sites: built-in and custom pills (saved at once) ─────────────────────────

let customRules = [];
let disabledBuiltins = [];

function ruleHost(rule) {
  return String(rule?.pattern || '').match(/^(?:\*|https?):\/\/([^/]+)/i)?.[1] || rule?.pattern || '';
}

async function refreshCustomScripts() {
  const refreshed = await sendMessage({ action: 'refreshContentScripts' }).catch(() => null);
  if (refreshed?.success === false) {
    showSaveStatus(`Saved, but custom sites are inactive: ${refreshed.error}`, true);
    return false;
  }
  return true;
}

function renderBuiltinPills() {
  const wrap = $('builtinPills');
  wrap.replaceChildren(...BUILTIN_SITES.map(site => {
    const on = !disabledBuiltins.includes(site.id);
    const pill = document.createElement('button');
    pill.type = 'button';
    pill.className = 'pill';
    pill.dataset.site = site.id;
    pill.textContent = site.label;
    pill.title = `${site.where} — ${on ? 'on' : 'off'}`;
    pill.setAttribute('aria-pressed', String(on));
    pill.addEventListener('click', async () => {
      const change = off => (on ? [...off.filter(id => id !== site.id), site.id] : off.filter(id => id !== site.id));
      try {
        disabledBuiltins = await updateStored('disabledBuiltins', change);
        renderBuiltinPills();
        wrap.querySelector(`[data-site="${site.id}"]`)?.focus();
        showSaveStatus(`✓ ${site.label} ${on ? 'off' : 'on'}`);
      } catch (err) {
        showSaveStatus(err.message, true);
      }
    });
    return pill;
  }));
}

const TRASH_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6M10 11v6M14 11v6"/></svg>';

// Access withdrawn in Chrome's own settings leaves a rule that guards nothing: shown as off, and
// switching it on asks for the access again.
function hasAccess(rule) {
  return new Promise(resolve => chrome.permissions.contains({ origins: customRuleInjectionMatches(rule.pattern) }, resolve));
}

async function renderCustomPills() {
  const rules = customRules;
  const active = await Promise.all(rules.map(async r => r.enabled !== false && await hasAccess(r)));
  if (rules !== customRules) return; // the list changed meanwhile and is drawn anew
  const wrap = $('customPills');
  $('customEmpty').hidden = customRules.length > 0;
  wrap.hidden = customRules.length === 0;
  wrap.replaceChildren(...customRules.map((rule, i) => {
    const host = ruleHost(rule);
    const on = active[i];
    const group = document.createElement('span');
    group.className = 'pill-group';
    group.dataset.rule = rule.id;

    const pill = document.createElement('button');
    pill.type = 'button';
    pill.className = 'pill pill-main';
    pill.textContent = host;
    pill.title = `${rule.pattern}${rule.inputSelector ? ` · ${rule.inputSelector}` : ''} — ${on ? 'on' : rule.enabled === false ? 'off' : 'off, Chrome gives no access to this site'}`;
    pill.setAttribute('aria-pressed', String(on));
    pill.addEventListener('click', () => toggleCustomRule(rule.id, !on));

    const sep = document.createElement('span');
    sep.className = 'pill-sep';
    sep.setAttribute('aria-hidden', 'true');
    sep.textContent = '|';

    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'pill-del';
    del.setAttribute('aria-label', `Remove ${host}`);
    del.title = `Remove ${host}`;
    del.innerHTML = TRASH_SVG;
    del.addEventListener('click', () => confirmRemoveRule(rule.id));

    group.append(pill, sep, del);
    return group;
  }));
}

async function toggleCustomRule(id, enable) {
  const rule = customRules.find(r => r.id === id);
  if (!rule) return;
  try {
    // Switching a site back on may need its access again (it is dropped when a site is removed).
    if (enable && !(await requestOrigins(customRuleInjectionMatches(rule.pattern)))) {
      showSaveStatus('Permission denied', true);
      return;
    }
    customRules = await updateStored('customRules', rules => rules.map(r => (r.id === id ? { ...r, enabled: enable } : r)));
    await renderCustomPills();
    $('customPills').querySelector(`[data-rule="${id}"] .pill-main`)?.focus();
    if (await refreshCustomScripts()) showSaveStatus(`✓ ${ruleHost(rule)} ${enable ? 'on' : 'off'}`);
  } catch (err) {
    showSaveStatus(err.message || 'Failed to save', true);
  }
}

function confirmRemoveRule(id) {
  const rule = customRules.find(r => r.id === id);
  if (!rule) return;
  const dlg = $('confirmDlg');
  $('confirmTitle').textContent = `Remove ${ruleHost(rule)}?`;
  $('confirmText').textContent = 'SMP stops checking messages on this site and gives up its access to it. You can add it again from the site\'s message field.';
  dlg.returnValue = '';
  dlg.onclose = () => { if (dlg.returnValue === 'ok') removeRule(id); };
  dlg.showModal();
}

async function removeRule(id) {
  const rule = customRules.find(r => r.id === id);
  if (!rule) return;
  try {
    customRules = await updateStored('customRules', rules => rules.filter(r => r.id !== id));
    await renderCustomPills();
    // Give the site's access back unless another rule still needs it.
    const kept = new Set(customRules.flatMap(r => customRuleInjectionMatches(r.pattern)));
    const drop = customRuleInjectionMatches(rule.pattern).filter(o => !kept.has(o));
    if (drop.length) chrome.permissions?.remove?.({ origins: drop }, () => void chrome.runtime.lastError);
    if (await refreshCustomScripts()) showSaveStatus(`✓ ${ruleHost(rule)} removed`);
  } catch (err) {
    showSaveStatus(err.message || 'Failed to remove', true);
  }
}

// Sites added from a page's context menu while this page is open.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'sync') return;
  if (changes.customRules) {
    customRules = Array.isArray(changes.customRules.newValue) ? changes.customRules.newValue : [];
    renderCustomPills();
  }
  if (changes.disabledBuiltins) {
    disabledBuiltins = Array.isArray(changes.disabledBuiltins.newValue) ? changes.disabledBuiltins.newValue : [];
    renderBuiltinPills();
  }
});

for (const event of [chrome.permissions.onAdded, chrome.permissions.onRemoved]) event.addListener(() => renderCustomPills());

// ─── Add a site asked for by the context menu (when Chrome could not ask there) ─

async function handleAddSiteRequest() {
  const params = new URLSearchParams(location.hash.slice(1));
  const host = params.get('add-site');
  if (!host) return;
  history.replaceState(null, '', location.pathname);
  const number = name => (/^\d+$/.test(params.get(name) || '') ? Number(params.get(name)) : undefined);
  const [tabId, frameId] = [number('tab'), number('frame')];
  const origins = customRuleInjectionMatches(`*://${host}/**`);
  if (!origins.length) return;
  const dlg = $('addSiteDlg');
  $('addSiteHost').textContent = host;
  dlg.returnValue = '';
  dlg.onclose = async () => {
    if (dlg.returnValue !== 'ok') return;
    try {
      if (!(await requestOrigins(origins))) { showSaveStatus('Permission denied', true); return; }
      const resp = await sendMessage({ action: 'addCustomSite', host, tabId, frameId });
      if (resp?.success) showSaveStatus(`✓ ${host} added`);
      else showSaveStatus(resp?.error || 'Failed to add the site', true);
    } catch (err) {
      showSaveStatus(err.message, true);
    }
  };
  dlg.showModal();
}

// ─── Load ─────────────────────────────────────────────────────────────────────

function applyForm(settings) {
  $('apiEndpoint').value = settings.apiEndpoint || '';
  setTtl(settings.ttl ?? DEFAULTS.ttl);
  $('pinPubkeyCb').checked = settings.pinPubkey !== false;
  $('autoReplaceCb').checked = settings.autoReplace === true;
  $('statEnabledCb').checked = settings.statEnabled !== false;
  $('statSensitivitySel').value = settings.statSensitivity ?? 'medium';
  setCheckedPatterns(normalizeEnabledPatterns(settings.enabledPatterns, settings.patternsVersion));
}

// Until the settings are read, the form shows none of them, and saving it would overwrite them.
async function load() {
  $('saveBtn').disabled = $('resetBtn').disabled = true;
  let settings;
  try {
    settings = await storageGet(DEFAULTS);
  } catch (err) {
    showSaveStatus(`Your settings were not read: ${err.message}. Trying again…`, true);
    setTimeout(load, 3000);
    return;
  }
  $('saveBtn').disabled = $('resetBtn').disabled = false;
  applyForm(settings);
  customRules = Array.isArray(settings.customRules) ? settings.customRules : [];
  disabledBuiltins = Array.isArray(settings.disabledBuiltins) ? settings.disabledBuiltins : [];
  renderBuiltinPills();
  renderCustomPills();
  loadTrustedKeys();
  handleAddSiteRequest();
}
load();

// ─── Save (server, behavior, patterns; sites save on click) ───────────────────

$('saveBtn').addEventListener('click', async () => {
  const endpointInput = $('apiEndpoint');
  let endpoint = '';
  if (endpointInput.value.trim()) {
    try {
      endpoint = normalizeApiEndpoint(endpointInput.value.split('#')[0]);
      endpointInput.value = endpoint;
      endpointInput.classList.remove('error');
    } catch (err) {
      endpointInput.classList.add('error');
      endpointInput.focus();
      showSaveStatus(err?.message || 'Invalid API endpoint', true);
      return;
    }
  }
  try {
    await storageSet({
      apiEndpoint: endpoint,
      ttl: getTtl(),
      enabledPatterns: getCheckedPatterns(),
      patternsVersion: PATTERNS_VERSION,
      pinPubkey: $('pinPubkeyCb').checked,
      autoReplace: $('autoReplaceCb').checked,
      statEnabled: $('statEnabledCb').checked,
      statSensitivity: $('statSensitivitySel').value,
    });
    renderKeyBadge();
    showSaveStatus('✓ Saved');
  } catch (err) {
    showSaveStatus(err.message || 'Failed to save settings', true);
  }
});

// ─── Reset (the form only; sites keep their own state) ────────────────────────

$('resetBtn').addEventListener('click', () => {
  applyForm(DEFAULTS);
  endpointChanged();
  showSaveStatus('Defaults restored — press Save settings to keep them');
});
