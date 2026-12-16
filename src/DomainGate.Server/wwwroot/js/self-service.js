'use strict';

(() => {
  const banner = document.getElementById('ssBanner');
  const loginPanel = document.getElementById('ssLoginPanel');
  const portalPanel = document.getElementById('ssPortalPanel');
  const accountTitle = document.getElementById('ssAccountTitle');
  const summary = document.getElementById('ssSummary');
  const resultBox = document.getElementById('ssResultBox');

  function el(tag, className, text) {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showBanner(msg, isError) {
    banner.textContent = msg;
    banner.className = 'banner ' + (isError ? 'banner-err' : 'banner-ok');
  }

  async function ssFetch(url, opts = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json', 'X-DomainGate-Csrf': '1' }, opts.headers || {});
    const res = await fetch(url, Object.assign({ credentials: 'same-origin', headers }, opts));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || data.detail || data.message || `Request failed (${res.status})`);
    return data;
  }

  async function loadMe() {
    const me = await ssFetch('/api/v1/self-service/me', { method: 'GET' });
    loginPanel.classList.add('hidden');
    portalPanel.classList.remove('hidden');
    accountTitle.textContent = `${me.domain}\\${me.username}`;
    summary.textContent = `TOTP factors: ${me.totpCount} | Paired phones: ${me.pushDeviceCount} | Unused recovery codes: ${me.unusedRecoveryCodes} | Active trusted machines: ${me.trustedMachines.length}`;
  }

  document.getElementById('ssLoginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await ssFetch('/api/v1/self-service/authenticate', {
        method: 'POST',
        body: JSON.stringify({
          domain: document.getElementById('ssDomain').value.trim(),
          username: document.getElementById('ssUsername').value.trim(),
          password: document.getElementById('ssPassword').value,
          code: document.getElementById('ssCode').value.trim()
        })
      });
      document.getElementById('ssPassword').value = '';
      document.getElementById('ssCode').value = '';
      showBanner('Verified. Session active for 10 minutes.', false);
      await loadMe();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('ssLogoutBtn').addEventListener('click', async () => {
    await ssFetch('/api/v1/self-service/logout', { method: 'POST' }).catch(() => {});
    portalPanel.classList.add('hidden');
    loginPanel.classList.remove('hidden');
    resultBox.classList.add('hidden');
    showBanner('Signed out.', false);
  });

  document.getElementById('ssGenRecoveryBtn').addEventListener('click', async () => {
    try {
      const res = await ssFetch('/api/v1/self-service/recovery-codes', { method: 'POST' });
      clearChildren(resultBox);
      resultBox.classList.remove('hidden');
      resultBox.appendChild(el('div', 'panel-title', 'New single-use recovery codes (shown once)'));
      const grid = el('div', 'code-grid');
      for (const c of res.codes) grid.appendChild(el('div', 'code-cell', c));
      resultBox.appendChild(grid);
      await loadMe();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('ssGenPhonePairBtn').addEventListener('click', async () => {
    try {
      const res = await ssFetch('/api/v1/self-service/phone-pairing-code', { method: 'POST' });
      clearChildren(resultBox);
      resultBox.classList.remove('hidden');
      resultBox.appendChild(el('div', 'panel-title', 'One-time phone pairing code'));
      resultBox.appendChild(el('div', 'mono', `Code: ${res.pairingCode}`));
      resultBox.appendChild(el('div', 'stat-meta', `Open /companion.html on your new phone and enter Domain (${res.domain}), Username (${res.username}), and this code.`));
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('ssRevokeTrustedBtn').addEventListener('click', async () => {
    try {
      await ssFetch('/api/v1/self-service/trusted-machines', { method: 'DELETE' });
      showBanner('All trusted-machine sessions revoked.', false);
      await loadMe();
    } catch (err) {
      showBanner(err.message, true);
    }
  });
})();
