'use strict';

const TTL_LABELS = {
  43200:   '12 hours',
  86400:   '24 hours',
};

(async () => {
  const manifest = chrome.runtime.getManifest();
  document.getElementById('versionText').textContent = `v${manifest.version}`;

  const settings = await new Promise(r =>
    chrome.runtime.sendMessage({ action: 'getSettings' }, r)
  ) || {}; // service worker not ready: render "not configured" instead of throwing

  const dot        = document.getElementById('dot');
  const statusText = document.getElementById('statusText');

  if (!settings.apiEndpoint) {
    dot.classList.add('warn');
    statusText.textContent = 'No API endpoint configured';
  } else {
    dot.classList.remove('warn', 'err');
    statusText.textContent = 'Active — monitoring messaging apps';
  }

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

  document.getElementById('scanBtn').addEventListener('click', () => {
    chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
      if (tab?.id) {
        chrome.tabs.sendMessage(tab.id, { action: 'manualScan' });
        window.close();
      }
    });
  });
})();
