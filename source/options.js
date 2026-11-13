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
const AUTO_ENABLE_NEW_PATTERN_IDS = ['language_agnostic_credential', 'high_entropy_token'];
const LEGACY_DEFAULT_PATTERN_IDS = ALL_PATTERN_IDS.filter(id => !AUTO_ENABLE_NEW_PATTERN_IDS.includes(id));

const DEFAULTS = {
  apiEndpoint:     '',
  ttl:             86400,
  enabledPatterns: ALL_PATTERN_IDS,
  customRules:     [],
  pinPubkey:       true,
  autoReplace:     false,
  statEnabled:     true,
  statSensitivity: 'medium',
};

function normalizeEnabledPatterns(enabled) {
  if (!Array.isArray(enabled)) return ALL_PATTERN_IDS;
  const valid = enabled.filter(id => ALL_PATTERN_IDS.includes(id));
  const hadAllLegacyDefaults = LEGACY_DEFAULT_PATTERN_IDS.every(id => valid.includes(id));
  if (hadAllLegacyDefaults) {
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

function endpointPermissionOrigin(endpoint) {
  const url = new URL(endpoint);
  return `${url.protocol}//${url.host}/*`;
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

// ─── Pattern checkboxes ───────────────────────────────────────────────────────

const grid = document.getElementById('patternsGrid');
ALL_PATTERNS.forEach(({ id, label }) => {
  const item = document.createElement('label');
  item.className = 'pattern-item';
  const checkbox = document.createElement('input');
  checkbox.type = 'checkbox';
  checkbox.dataset.id = id;
  checkbox.checked = true;
  const text = document.createElement('span');
  text.className = 'pattern-label';
  text.textContent = label;
  item.append(checkbox, text);
  grid.appendChild(item);
});

function getCheckedPatterns() {
  return [...grid.querySelectorAll('input[type=checkbox]')]
    .filter(cb => cb.checked)
    .map(cb => cb.dataset.id);
}

function setCheckedPatterns(enabled) {
  grid.querySelectorAll('input[type=checkbox]').forEach(cb => {
    cb.checked = enabled.includes(cb.dataset.id);
  });
}

// ─── Custom rules ─────────────────────────────────────────────────────────────

/** In-memory rule list — serialised to storage on Save. */
let customRules = [];

function newRuleId() {
  return 'rule_' + Math.random().toString(36).slice(2, 10);
}

/**
 * Test whether a glob pattern string can be turned into a valid RegExp.
 * Mirrors the matchUrlPattern logic in bridge.js.
 */
function isValidPattern(pattern) {
  if (!pattern.trim()) return false;
  if (customRuleInjectionMatches(pattern).length === 0) return false;
  try {
    let reStr = '';
    for (let i = 0; i < pattern.length; i++) {
      const ch = pattern[i];
      if (ch === '*' && pattern[i + 1] === '*') { reStr += '.*'; i++; }
      else if (ch === '*') { reStr += '[^/]*'; }
      else if (ch === '?') { reStr += '.'; }
      else { reStr += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&'); }
    }
    new RegExp('^' + reStr + '$', 'i');
    return true;
  } catch {
    return false;
  }
}

function renderCustomRules() {
  const list = document.getElementById('rulesList');
  list.innerHTML = '';

  if (customRules.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'rules-empty';
    empty.textContent = 'No custom sites yet. Click "+ Add site" to add one.';
    list.appendChild(empty);
    return;
  }

  for (const rule of customRules) {
    const item = document.createElement('div');
    item.className = 'rule-item';
    item.dataset.id = rule.id;

    // ── Enable toggle ──────────────────────────────────────────────────────────
    const enLabel = document.createElement('label');
    enLabel.className = 'rule-en-label';
    enLabel.title = 'Enable / disable';
    const enCb = document.createElement('input');
    enCb.type = 'checkbox';
    enCb.className = 'rule-en';
    enCb.checked = rule.enabled !== false;
    enCb.addEventListener('change', () => {
      const r = customRules.find(x => x.id === rule.id);
      if (r) r.enabled = enCb.checked;
    });
    enLabel.appendChild(enCb);

    // ── Pattern input (row 1) ──────────────────────────────────────────────────
    const patInput = document.createElement('input');
    patInput.type = 'text';
    patInput.className = 'rule-pattern';
    patInput.placeholder = '*://chat.yourcompany.com/**';
    patInput.value = rule.pattern || '';
    patInput.spellcheck = false;

    const validatePattern = () => {
      const valid = isValidPattern(patInput.value);
      patInput.classList.toggle('invalid', !valid && patInput.value.trim() !== '');
    };
    patInput.addEventListener('input', () => {
      const r = customRules.find(x => x.id === rule.id);
      if (r) r.pattern = patInput.value.trim();
      validatePattern();
    });
    validatePattern();

    // ── Delete button (row 1) ──────────────────────────────────────────────────
    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'rule-del';
    delBtn.title = 'Remove this site';
    delBtn.textContent = '✕';
    delBtn.addEventListener('click', () => {
      customRules = customRules.filter(x => x.id !== rule.id);
      renderCustomRules();
    });

    // ── Input type + CSS selector (row 2) ─────────────────────────────────────
    const selectorRow = document.createElement('div');
    selectorRow.className = 'rule-selectors';

    const typeSelect = document.createElement('select');
    typeSelect.className = 'rule-input-type';
    typeSelect.title = 'Element type of the message input';
    [
      { value: 'div',      label: 'div (contenteditable)' },
      { value: 'textarea', label: 'textarea' },
      { value: 'input',    label: 'input[type=text]' },
    ].forEach(({ value, label }) => {
      const opt = document.createElement('option');
      opt.value = value;
      opt.textContent = label;
      typeSelect.appendChild(opt);
    });
    typeSelect.value = ['div', 'textarea', 'input'].includes(rule.inputType) ? rule.inputType : 'div';
    typeSelect.addEventListener('change', () => {
      const r = customRules.find(x => x.id === rule.id);
      if (r) r.inputType = typeSelect.value;
    });

    const selectorInput = document.createElement('input');
    selectorInput.type = 'text';
    selectorInput.className = 'rule-selector';
    selectorInput.placeholder = '.class-name or #element-id (optional)';
    selectorInput.value = rule.inputSelector || '';
    selectorInput.spellcheck = false;
    selectorInput.title = 'CSS class (.foo) or ID (#bar) to target only the message input, not all fields on the page';
    selectorInput.addEventListener('input', () => {
      const r = customRules.find(x => x.id === rule.id);
      if (r) r.inputSelector = selectorInput.value.trim();
    });

    selectorRow.append(typeSelect, selectorInput);

    // ── Optional label (row 3) ────────────────────────────────────────────────
    const labelInput = document.createElement('input');
    labelInput.type = 'text';
    labelInput.className = 'rule-label';
    labelInput.placeholder = 'Label (optional)';
    labelInput.value = rule.label || '';
    labelInput.addEventListener('input', () => {
      const r = customRules.find(x => x.id === rule.id);
      if (r) r.label = labelInput.value.trim();
    });

    item.append(enLabel, patInput, delBtn, selectorRow, labelInput);
    list.appendChild(item);
  }
}

document.getElementById('addRuleBtn').addEventListener('click', () => {
  customRules.push({ id: newRuleId(), pattern: '', label: '', enabled: true, inputType: 'div', inputSelector: '' });
  renderCustomRules();
  // Focus the new pattern input
  const inputs = document.querySelectorAll('#rulesList .rule-pattern');
  inputs[inputs.length - 1]?.focus();
});

// ─── Load saved settings ──────────────────────────────────────────────────────

chrome.storage.sync.get(DEFAULTS, settings => {
  const storageError = chrome.runtime.lastError;
  if (storageError) {
    console.warn('Failed to load settings from chrome.storage.sync:', storageError.message || storageError);
  }
  document.getElementById('apiEndpoint').value = settings.apiEndpoint || '';
  document.getElementById('ttlSel').value      = String(settings.ttl ?? 86400);
  document.getElementById('pinPubkeyCb').checked  = settings.pinPubkey !== false;
  document.getElementById('autoReplaceCb').checked = settings.autoReplace === true;
  document.getElementById('statEnabledCb').checked  = settings.statEnabled !== false;
  document.getElementById('statSensitivitySel').value = settings.statSensitivity ?? 'medium';
  setCheckedPatterns(normalizeEnabledPatterns(settings.enabledPatterns));
  customRules = Array.isArray(settings.customRules) ? settings.customRules : [];
  renderCustomRules();
  loadTrustedServersTable();
});

// ─── Trusted servers table ────────────────────────────────────────────────────

async function loadTrustedServersTable() {
  const wrap = document.getElementById('trustedServersWrap');
  const resp = await sendMessage({ action: 'getTrustedKeys' });
  const keys = resp?.keys ?? [];

  wrap.innerHTML = '';

  if (keys.length === 0) {
    const p = document.createElement('p');
    p.className = 'trusted-empty';
    p.textContent = 'No trusted servers yet. Test a connection to add one.';
    wrap.appendChild(p);
    return;
  }

  // Read current configured endpoint to mark "Using"
  const currentEndpoint = normalizeApiEndpointSafe(document.getElementById('apiEndpoint').value);

  const table = document.createElement('table');
  table.className = 'trusted-table';
  table.innerHTML = '<thead><tr>' +
    '<th class="trusted-col-using">Using</th>' +
    '<th>Server</th>' +
    '<th class="trusted-col-pubkey">Pub key</th>' +
    '<th class="trusted-col-del"></th>' +
    '</tr></thead>';
  const tbody = document.createElement('tbody');

  for (const { endpoint, pubkey } of keys) {
    const tr = document.createElement('tr');

    const tdUsing = document.createElement('td');
    tdUsing.className = 'trusted-col-using';
    if (endpoint === currentEndpoint) {
      const dot = document.createElement('span');
      dot.className = 'trusted-using-dot';
      dot.title = 'Currently configured';
      tdUsing.appendChild(dot);
    }

    const tdServer = document.createElement('td');
    const serverSpan = document.createElement('span');
    serverSpan.className = 'trusted-server';
    serverSpan.textContent = endpoint;
    tdServer.appendChild(serverSpan);

    const tdKey = document.createElement('td');
    tdKey.className = 'trusted-col-pubkey';
    const fpSpan = document.createElement('span');
    fpSpan.className = 'trusted-fp';
    fpSpan.title = pubkey;
    fpSpan.textContent = `${pubkey.slice(0, 8)}…${pubkey.slice(-4)}`;
    tdKey.appendChild(fpSpan);

    const tdDel = document.createElement('td');
    tdDel.className = 'trusted-col-del';
    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'trusted-del';
    delBtn.title = 'Remove trust for this server';
    delBtn.textContent = '✕';
    delBtn.addEventListener('click', async () => {
      await sendMessage({ action: 'removeTrustedKey', endpoint });
      loadTrustedServersTable();
    });
    tdDel.appendChild(delBtn);

    tr.append(tdUsing, tdServer, tdKey, tdDel);
    tbody.appendChild(tr);
  }

  table.appendChild(tbody);
  wrap.appendChild(table);
}

function normalizeApiEndpointSafe(raw) {
  try { return normalizeApiEndpoint(raw); } catch { return ''; }
}

// ─── TOFU panel ───────────────────────────────────────────────────────────────

let _pendingTofuEndpoint = null;
let _pendingTofuPubkey   = null;

function showTofuPanel(endpoint, pubkey, mismatchMsg) {
  _pendingTofuEndpoint = endpoint;
  _pendingTofuPubkey   = pubkey;

  document.getElementById('tofuFullKey').textContent = pubkey;
  document.getElementById('tofuFingerprint').textContent =
    `${pubkey.slice(0, 8)}…${pubkey.slice(-4)}`;

  const mismatchEl = document.getElementById('tofuMismatch');
  if (mismatchMsg) {
    mismatchEl.textContent = mismatchMsg;
    mismatchEl.style.display = '';
  } else {
    mismatchEl.style.display = 'none';
  }

  document.getElementById('tofuPanel').classList.add('visible');
}

function hideTofuPanel() {
  document.getElementById('tofuPanel').classList.remove('visible');
  _pendingTofuEndpoint = null;
  _pendingTofuPubkey   = null;
}

document.getElementById('tofuDismissBtn').addEventListener('click', hideTofuPanel);

document.getElementById('tofuTrustBtn').addEventListener('click', async () => {
  if (!_pendingTofuEndpoint || !_pendingTofuPubkey) return;
  const trustBtn = document.getElementById('tofuTrustBtn');
  trustBtn.disabled = true;
  const resp = await sendMessage({
    action: 'trustPubkey',
    endpoint: _pendingTofuEndpoint,
    pubkey:   _pendingTofuPubkey,
  });
  trustBtn.disabled = false;
  if (resp?.success) {
    hideTofuPanel();
    loadTrustedServersTable();
    // Update the test result banner to reflect trusted state
    const result = document.getElementById('testResult');
    result.textContent = '✓ Server trusted — key pinned';
    result.className = 'ok';
  }
});

// ─── Test connection ──────────────────────────────────────────────────────────

document.getElementById('testBtn').addEventListener('click', async () => {
  const endpointInput = document.getElementById('apiEndpoint');
  const testBtn = document.getElementById('testBtn');
  const result  = document.getElementById('testResult');

  result.style.cssText = '';
  result.className = '';
  hideTofuPanel();

  // Extract optional #fragment as pinned key before normalizing
  const rawValue = endpointInput.value.trim();
  let pinnedKey = null;
  let rawForNormalize = rawValue;
  try {
    const hashIdx = rawValue.indexOf('#');
    if (hashIdx !== -1) {
      pinnedKey      = rawValue.slice(hashIdx + 1) || null;
      rawForNormalize = rawValue.slice(0, hashIdx);
    }
  } catch {}

  let endpoint;
  try {
    endpoint = normalizeApiEndpoint(rawForNormalize);
    endpointInput.value = endpoint;
    endpointInput.classList.remove('error');
  } catch (err) {
    result.textContent = `✗ ${err.message}`;
    result.className = 'err';
    return;
  }

  try {
    const granted = await requestOrigins([endpointPermissionOrigin(endpoint)]);
    if (!granted) {
      result.textContent = '✗ Permission denied for this server.';
      result.className = 'err';
      return;
    }
  } catch (err) {
    result.textContent = `✗ ${err.message}`;
    result.className = 'err';
    return;
  }

  testBtn.disabled = true;
  const origLabel = testBtn.textContent;
  testBtn.textContent = 'Testing…';
  result.textContent = 'Testing…';
  result.className = 'loading';

  try {
    const resp = await sendMessage({ action: 'testEndpoint', endpoint, pinnedKey });
    result.textContent = '';

    if (resp?.success) {
      const lead = document.createElement('span');
      lead.textContent = resp.isTrusted
        ? '✓ Connected — key verified'
        : '✓ Reachable — trust pending';
      result.appendChild(lead);

      if (resp.pubkey) {
        const fp = document.createElement('span');
        fp.className = 'key-fp';
        fp.title = resp.pubkey;
        fp.textContent = `(${resp.pubkey.slice(0, 8)}…${resp.pubkey.slice(-4)})`;
        result.appendChild(fp);
      }

      const parts = [];
      if (Array.isArray(resp.ttls) && resp.ttls.length) {
        parts.push('TTLs ' + resp.ttls.map(v => `${Math.round(v / 3600)}h`).join(' / '));
      }
      if (typeof resp.bits === 'number') parts.push(`PoW Argon2id ${resp.bits} bits × ${resp.rounds}`);
      if (parts.length) result.append(' · ' + parts.join(' · '));

      result.className = 'ok';

      // Show TOFU panel for new servers, with optional mismatch warning
      if (!resp.isTrusted || resp.pinMatch === 'mismatch') {
        const mismatch = resp.pinMatch === 'mismatch'
          ? '⚠ Key in URL does not match the server\'s actual public key. Do not trust unless you can verify this with your server admin.'
          : null;
        showTofuPanel(resp.endpoint, resp.pubkey, mismatch);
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
    testBtn.textContent = origLabel;
  }
});

// ─── Save ─────────────────────────────────────────────────────────────────────

function showSaveStatus(text, isError = false) {
  const msg = document.getElementById('saveMsg');
  msg.textContent = text;
  msg.style.color = isError ? '#fca5a5' : '';
  msg.classList.add('visible');
  setTimeout(() => msg.classList.remove('visible'), isError ? 3500 : 2000);
}

document.getElementById('saveBtn').addEventListener('click', async () => {
  const endpointInput = document.getElementById('apiEndpoint');
  let endpoint = '';
  if (endpointInput.value.trim()) {
    try {
      endpoint = normalizeApiEndpoint(endpointInput.value);
      endpointInput.value = endpoint;
      endpointInput.classList.remove('error');
    } catch (err) {
      endpointInput.classList.add('error');
      endpointInput.focus();
      showSaveStatus(err?.message || 'Invalid API endpoint', true);
      return;
    }
  }
  const ttl              = parseInt(document.getElementById('ttlSel').value, 10);
  const enabled          = getCheckedPatterns();
  const pinPubkey        = document.getElementById('pinPubkeyCb').checked;
  const autoReplace      = document.getElementById('autoReplaceCb').checked;
  const statEnabled      = document.getElementById('statEnabledCb').checked;
  const statSensitivity  = document.getElementById('statSensitivitySel').value;

  // Strip rules with empty patterns before saving
  const rulesToSave = customRules
    .filter(r => r.pattern && r.pattern.trim())
    .filter(r => isValidPattern(r.pattern))
    .map(r => ({
      id:            String(r.id || newRuleId()).slice(0, 80),
      pattern:       r.pattern.trim().slice(0, 512),
      label:         String(r.label || '').trim().slice(0, 120),
      enabled:       r.enabled !== false,
      inputType:     ['div', 'textarea', 'input'].includes(r.inputType) ? r.inputType : 'div',
      inputSelector: String(r.inputSelector || '').trim().slice(0, 256),
    }));

  const requiredOrigins = endpoint ? [endpointPermissionOrigin(endpoint)] : [];
  for (const rule of rulesToSave) {
    requiredOrigins.push(...customRuleInjectionMatches(rule.pattern));
  }

  try {
    const granted = await requestOrigins(requiredOrigins);
    if (!granted) {
      showSaveStatus('Permission denied', true);
      return;
    }
  } catch (err) {
    showSaveStatus(err.message || 'Permission request failed', true);
    return;
  }

  chrome.storage.sync.set(
    { apiEndpoint: endpoint, ttl, enabledPatterns: enabled, customRules: rulesToSave, pinPubkey, autoReplace, statEnabled, statSensitivity },
    async () => {
      if (chrome.runtime.lastError) {
        showSaveStatus(chrome.runtime.lastError.message || 'Failed to save settings', true);
        return;
      }
      const refreshed = await sendMessage({ action: 'refreshContentScripts' }).catch(() => null);
      if (refreshed?.success === false) {
        showSaveStatus(`Saved, but custom sites are inactive: ${refreshed.error}`, true);
        return;
      }
      showSaveStatus('✓ Saved');
    },
  );
});

// ─── Reset ────────────────────────────────────────────────────────────────────

document.getElementById('resetBtn').addEventListener('click', () => {
  document.getElementById('apiEndpoint').value  = '';
  document.getElementById('ttlSel').value       = String(DEFAULTS.ttl);
  document.getElementById('pinPubkeyCb').checked   = DEFAULTS.pinPubkey;
  document.getElementById('autoReplaceCb').checked  = DEFAULTS.autoReplace;
  document.getElementById('statEnabledCb').checked   = DEFAULTS.statEnabled;
  document.getElementById('statSensitivitySel').value = DEFAULTS.statSensitivity;
  setCheckedPatterns(DEFAULTS.enabledPatterns);
  customRules = [];
  renderCustomRules();
  hideTofuPanel();
});
