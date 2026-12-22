'use strict';

(() => {
  const DB_NAME = 'DomainGateCompanionV1';
  const STORE = 'keys';
  let pollTimer = null;
  let activeBinding = null;

  const banner = document.getElementById('companionBanner');
  const enrollPanel = document.getElementById('enrollPanel');
  const activeDevicePanel = document.getElementById('activeDevicePanel');
  const pairedDeviceLabel = document.getElementById('pairedDeviceLabel');
  const pairedDeviceId = document.getElementById('pairedDeviceId');
  const challengesContainer = document.getElementById('challengesContainer');

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showBanner(msg, isError) {
    banner.textContent = msg;
    banner.className = 'banner ' + (isError ? 'banner-err' : 'banner-ok');
  }

  function openDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function saveBinding(record) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      tx.objectStore(STORE).put(record, 'binding');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async function loadBinding() {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readonly');
      const req = tx.objectStore(STORE).get('binding');
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  }

  async function clearBinding() {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      tx.objectStore(STORE).delete('binding');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  function arrayBufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  async function exportPublicKeySpkiPem(publicKey) {
    const spki = await crypto.subtle.exportKey('spki', publicKey);
    const b64 = arrayBufferToBase64(spki);
    const lines = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----`;
  }

  async function signPushDecision(privateKey, challengeId, challengeNonce, matchNumber, approved) {
    const cleanId = challengeId.replace(/-/g, '').toLowerCase();
    const decision = approved ? 'APPROVE' : 'DENY';
    const canonical = `DomainGate:PushApproval:v1|${cleanId}|${challengeNonce}|${matchNumber.trim()}|${decision}`;
    const encoded = new TextEncoder().encode(canonical);
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: { name: 'SHA-256' } }, privateKey, encoded);
    return arrayBufferToBase64(sig);
  }

  async function respondToChallenge(challenge, approved, matchNumber) {
    if (!activeBinding) return;
    if (approved && !/^\d{2}$/.test(matchNumber)) {
      showBanner('Enter the 2-digit number shown on the Windows logon screen', true);
      return;
    }

    try {
      const signatureBase64 = await signPushDecision(
        activeBinding.privateKey,
        challenge.challengeId,
        challenge.challengeNonce,
        approved ? matchNumber : '00',
        approved
      );

      const res = await fetch(`/api/v1/mobile/challenges/${challenge.challengeId}/respond`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-DomainGate-Device-Id': activeBinding.deviceId,
          'Authorization': `Bearer ${activeBinding.deviceToken}`
        },
        body: JSON.stringify({
          approved,
          matchNumber: approved ? matchNumber : '00',
          signatureBase64
        })
      });

      const data = await res.json();
      if (!res.ok) {
        showBanner(data.message || 'Verification rejected', true);
      } else {
        showBanner(approved ? 'Windows logon approved' : 'Windows logon denied', false);
      }
      await pollChallenges();
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function pollChallenges() {
    if (!activeBinding) return;
    try {
      const res = await fetch('/api/v1/mobile/challenges/pending', {
        headers: {
          'X-DomainGate-Device-Id': activeBinding.deviceId,
          'Authorization': `Bearer ${activeBinding.deviceToken}`
        }
      });

      if (res.status === 401) {
        showBanner('Device authorization expired or revoked', true);
        return;
      }

      const data = await res.json();
      pairedDeviceLabel.textContent = `${data.deviceName} (${data.user})`;
      renderChallenges(data.challenges || []);
    } catch {
      // Transient network error while polling
    }
  }

  function renderChallenges(list) {
    clearChildren(challengesContainer);
    if (!list.length) {
      const panel = el('div', 'panel');
      panel.appendChild(el('div', 'empty-state', 'No pending Windows login requests'));
      challengesContainer.appendChild(panel);
      return;
    }

    for (const ch of list) {
      const isSelfService = (ch.machineName || '').toUpperCase() === 'SELF-SERVICE';
      const card = el('div', 'challenge-card');
      card.appendChild(el('div', 'panel-title', isSelfService
        ? `Self-service: add a factor, requested from IP ${ch.clientIp || 'unknown'}`
        : 'Approve Windows sign-in'));

      if (isSelfService) {
        const warn = el('div', 'banner banner-error',
          `Security check: Someone at IP ${ch.clientIp || 'unknown'} is requesting to add or modify MFA factors in the Self-Service Portal. Deny if you did not initiate this.`);
        card.appendChild(warn);
      }

      const meta = el('div', 'challenge-meta');
      const m1 = el('div');
      m1.appendChild(el('div', 'stat-label', 'Workstation'));
      m1.appendChild(el('div', 'mono', ch.machineName));
      meta.appendChild(m1);

      const m2 = el('div');
      m2.appendChild(el('div', 'stat-label', 'Scenario'));
      m2.appendChild(el('div', '', isSelfService ? 'Self-Service Factor Change' : ch.scenario));
      meta.appendChild(m2);

      const m3 = el('div');
      m3.appendChild(el('div', 'stat-label', 'Source IP'));
      m3.appendChild(el('div', 'mono', ch.clientIp));
      meta.appendChild(m3);

      const m4 = el('div');
      m4.appendChild(el('div', 'stat-label', 'Expires'));
      m4.appendChild(el('div', 'mono', new Date(ch.expiresAtUtc).toLocaleTimeString()));
      meta.appendChild(m4);
      card.appendChild(meta);

      const field = el('div', 'field');
      const lbl = el('label', '', isSelfService
        ? 'Enter the 2-digit number shown in the Self-Service Portal'
        : 'Enter the 2-digit number shown on your Windows screen');
      const input = el('input', 'match-input');
      input.type = 'text';
      input.inputMode = 'numeric';
      input.maxLength = 2;
      input.placeholder = '00';
      field.appendChild(lbl);
      field.appendChild(input);
      card.appendChild(field);

      const actions = el('div', 'action-pair');
      const denyBtn = el('button', 'btn btn-danger', 'Deny');
      denyBtn.type = 'button';
      denyBtn.addEventListener('click', () => respondToChallenge(ch, false, '00'));

      const approveBtn = el('button', 'btn btn-primary', 'Approve');
      approveBtn.type = 'button';
      approveBtn.addEventListener('click', () => respondToChallenge(ch, true, input.value.trim()));

      actions.appendChild(denyBtn);
      actions.appendChild(approveBtn);
      card.appendChild(actions);

      challengesContainer.appendChild(card);
    }
  }

  function startPairedMode(binding) {
    activeBinding = binding;
    enrollPanel.classList.add('hidden');
    activeDevicePanel.classList.remove('hidden');
    pairedDeviceId.textContent = `Device ID: ${binding.deviceId}`;
    pollChallenges();
    if (pollTimer) window.clearInterval(pollTimer);
    pollTimer = window.setInterval(pollChallenges, 2500);
  }

  document.getElementById('pairForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const domain = document.getElementById('pairDomain').value.trim();
      const username = document.getElementById('pairUsername').value.trim();
      const pairingCode = document.getElementById('pairCode').value.trim();
      const deviceName = document.getElementById('pairDeviceName').value.trim();

      const keyPair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        false, // Private key is non-extractable inside IndexedDB/WebCrypto
        ['sign', 'verify']
      );

      const spkiPem = await exportPublicKeySpkiPem(keyPair.publicKey);

      const res = await fetch('/api/v1/mobile/pair', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          domain,
          username,
          pairingCode,
          deviceName,
          publicKeySpkiPem: spkiPem
        })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.message || data.error || 'Pairing failed. Check your domain, username, and one-time pairing code.');
      }

      const binding = {
        deviceId: data.deviceId,
        deviceName: data.deviceName,
        deviceToken: data.deviceBearerToken,
        privateKey: keyPair.privateKey
      };
      await saveBinding(binding);
      document.getElementById('pairCode').value = '';
      showBanner('Device paired with non-extractable ECDSA P-256 key', false);
      startPairedMode(binding);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('pollNowBtn').addEventListener('click', pollChallenges);
  document.getElementById('unpairBtn').addEventListener('click', async () => {
    if (pollTimer) window.clearInterval(pollTimer);
    await clearBinding();
    activeBinding = null;
    clearChildren(challengesContainer);
    activeDevicePanel.classList.add('hidden');
    enrollPanel.classList.remove('hidden');
    showBanner('Local device key cleared', false);
  });

  loadBinding().then(binding => {
    if (binding) startPairedMode(binding);
  });
})();
