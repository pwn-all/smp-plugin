'use strict';

const TTL_LABELS = {
  43200: '12h',
  86400: '24h',
};

const ask = message => new Promise(resolve => chrome.runtime.sendMessage(message, resolve));
// The guard in the tab; undefined when none runs there or it has nothing to say.
const askTab = async action => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab?.id ? chrome.tabs.sendMessage(tab.id, { action }).catch(() => undefined) : undefined;
};

(async () => {
  const manifest = chrome.runtime.getManifest();
  document.getElementById('versionText').textContent = `v${manifest.version}`;

  const settings = await ask({ action: 'getSettings' }) || {}; // service worker not ready: render "not configured" instead of throwing
  const trusted = (await ask({ action: 'getTrustedKeys' }))?.keys?.some(k => k.endpoint === settings.apiEndpoint);
  const guard = await askTab('guardStatus');

  const dot        = document.getElementById('dot');
  const statusText = document.getElementById('statusText');

  const problem = !settings.apiEndpoint ? 'No server yet — open Settings'
    : !trusted ? 'Server key not trusted — open Settings'
      : !guard?.active ? 'This page is not protected'
        : null;
  dot.classList.toggle('warn', !!problem);
  statusText.textContent = problem || 'Protection is on for this page';

  let endpointHost = 'Not set';
  if (settings.apiEndpoint) {
    try {
      endpointHost = new URL(settings.apiEndpoint).hostname;
    } catch {
      endpointHost = 'Invalid';
    }
  }
  document.getElementById('infoEndpoint').textContent = endpointHost;
  document.getElementById('infoTtl').textContent =
    TTL_LABELS[settings.ttl] ?? `${settings.ttl}s`;
  const totalPatterns = Number.isInteger(settings.totalPatterns)
    ? settings.totalPatterns
    : (settings.enabledPatterns || []).length;
  document.getElementById('infoPatterns').textContent =
    `${(settings.enabledPatterns || []).length} / ${totalPatterns}`;

  document.getElementById('optionsBtn').addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });

  document.getElementById('scanBtn').addEventListener('click', async () => {
    const result = await askTab('manualScan');
    if (result?.found) { window.close(); return; } // the dialog is open on the page
    dot.classList.toggle('warn', !result);
    statusText.textContent = result ? 'No secrets found in the message field' : 'No message field found on this page';
  });
})();
