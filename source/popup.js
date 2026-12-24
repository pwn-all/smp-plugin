'use strict';

const TTL_LABELS = {
  43200: '12h',
  86400: '24h',
};

const ask = message => new Promise(resolve => chrome.runtime.sendMessage(message, resolve));
// The guard in the tab, or in one frame of it; undefined when none runs there or it has nothing to say.
const askTab = async (action, options = {}) => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab?.id ? chrome.tabs.sendMessage(tab.id, { action }, options).catch(() => undefined) : undefined;
};

// The frame to scan: of all that have a message field, the one the user was in last, else the page
// itself. Frames of other sites (Google Chat in Gmail) answer for themselves.
async function frameToScan() {
  const fields = [];
  const collect = (msg, sender) => { if (msg?.action === 'messageField') fields.push({ frameId: sender.frameId, at: msg.at }); };
  chrome.runtime.onMessage.addListener(collect);
  await askTab('findField');
  await new Promise(resolve => setTimeout(resolve, 200));
  chrome.runtime.onMessage.removeListener(collect);
  return fields.sort((a, b) => b.at - a.at || a.frameId - b.frameId)[0]?.frameId;
}

(async () => {
  const manifest = chrome.runtime.getManifest();
  document.getElementById('versionText').textContent = `v${manifest.version}`;

  const stored = await ask({ action: 'getSettings' });
  const settings = stored || {};
  const trusted = (await ask({ action: 'getTrustedKeys' }))?.keys?.some(k => k.endpoint === settings.apiEndpoint);
  const page = await askTab('guardStatus', { frameId: 0 });
  const part = page || await askTab('guardStatus');

  const dot        = document.getElementById('dot');
  const statusText = document.getElementById('statusText');

  const problem = !stored ? 'The settings were not read — open this window again'
    : !settings.apiEndpoint ? 'No server yet — open Settings'
    : !trusted ? 'Server key not trusted — open Settings'
      : !part?.active ? 'This page is not protected'
        : !page?.active ? 'Protection is on for a part of this page only'
          : null;
  dot.classList.toggle('warn', !!problem);
  statusText.textContent = problem || 'Protection is on for this page';

  let endpointHost = stored ? 'Not set' : '—';
  if (settings.apiEndpoint) {
    try {
      endpointHost = new URL(settings.apiEndpoint).hostname;
    } catch {
      endpointHost = 'Invalid';
    }
  }
  document.getElementById('infoEndpoint').textContent = endpointHost;
  document.getElementById('infoTtl').textContent =
    stored ? TTL_LABELS[settings.ttl] ?? `${settings.ttl}s` : '—';
  const totalPatterns = Number.isInteger(settings.totalPatterns)
    ? settings.totalPatterns
    : (settings.enabledPatterns || []).length;
  document.getElementById('infoPatterns').textContent =
    stored ? `${(settings.enabledPatterns || []).length} / ${totalPatterns}` : '—';

  document.getElementById('optionsBtn').addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });

  document.getElementById('scanBtn').addEventListener('click', async () => {
    const frameId = await frameToScan();
    const result = frameId === undefined ? undefined : await askTab('manualScan', { frameId });
    if (result?.found) { window.close(); return; } // the dialog is open on the page
    dot.classList.toggle('warn', !result);
    statusText.textContent = result ? 'No secrets found in the message field'
      : part?.active ? 'No message field found on this page' : 'Not scanned: SMP does not run on this page';
  });
})();
