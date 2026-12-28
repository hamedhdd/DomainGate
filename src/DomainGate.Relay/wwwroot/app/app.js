/* DomainGate Authenticator PWA — Strict Standalone + Mandatory Biometrics Controller */
(function () {
  'use strict';

  const C = window.DGCrypto;
  const Store = window.DGStore;

  const state = {
    config: { tenantId: 'default', vapidPublicKey: '', version: '2.9.0', relayApiBaseUrl: '' },
    accounts: [],
    activeTab: 'accounts',
    mode: 'install-gate', // install-gate | biometric-gate | main | pair | approval | result
    parsedQr: null,
    pendingInitialPairUri: '',
    pendingInitialChallengeId: '',
    activeChallenge: null,
    pendingRemoval: null,
    isBusy: false,
    pollTimer: null,
    countdownTimer: null,
    lastAutoOpenedChallengeId: null,
    cameraStream: null,
    cameraRafId: null,
    swRegistration: null,
    webPushSubscribed: false,
    deferredInstallPrompt: null,
    biometricsSupported: false,
    biometricsEnrolled: false,
    webauthnCredId: null
  };

  const $ = (id) => document.getElementById(id);

  // Capture beforeinstallprompt immediately at script load so early browser install prompts are never missed
  window.addEventListener('beforeinstallprompt', (ev) => {
    ev.preventDefault();
    state.deferredInstallPrompt = ev;
    if (document.readyState !== 'loading' && !isStandaloneMode()) {
      renderInstallGate();
    }
  });

  function isIosDevice() {
    const ua = navigator.userAgent || '';
    return /iPad|iPhone|iPod/i.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  }

  function isStandaloneMode() {
    return window.matchMedia('(display-mode: standalone)').matches ||
      window.matchMedia('(display-mode: fullscreen)').matches ||
      window.navigator.standalone === true;
  }

  function isAppUnlockedAndReady() {
    return isStandaloneMode() && state.biometricsSupported && state.biometricsEnrolled && state.webauthnCredId != null;
  }

  function defaultDeviceLabel() {
    const ua = navigator.userAgent || '';
    if (/iPhone/i.test(ua)) return 'iPhone (PWA)';
    if (/iPad/i.test(ua)) return 'iPad (PWA)';
    if (/Android/i.test(ua)) return 'Android (PWA)';
    return 'Installed Authenticator (PWA)';
  }

  function formatScenario(scenario) {
    switch (scenario) {
      case 'RemoteDesktop': return 'Remote Desktop (RDP)';
      case 'InteractiveLogon': return 'Windows Logon';
      case 'WorkstationUnlock': return 'Workstation Unlock';
      case 'UacElevation': return 'UAC Elevation';
      default: return scenario || 'Windows Sign-in';
    }
  }

  // ---- View Switching & Mandatory Gate Enforcement ----
  function setMode(requestedMode) {
    let nextMode = requestedMode;

    // Hard security gate 1: browser tab mode is never allowed to access authenticator functionality.
    if (!isStandaloneMode()) {
      nextMode = 'install-gate';
    } else if (!isAppUnlockedAndReady()) {
      // Hard security gate 2: installed app cannot run without platform biometrics enrolled.
      nextMode = 'biometric-gate';
    }

    state.mode = nextMode;
    stopCamera();
    if (nextMode !== 'approval') clearCountdown();

    const shell = $('appShell');
    const nav = $('bottomNav');
    $('viewInstallGate').classList.toggle('hidden', nextMode !== 'install-gate');
    $('viewBiometricGate').classList.toggle('hidden', nextMode !== 'biometric-gate');
    $('viewAccounts').classList.toggle('hidden', !(nextMode === 'main' && state.activeTab === 'accounts'));
    $('viewDiagnostics').classList.toggle('hidden', !(nextMode === 'main' && state.activeTab === 'diagnostics'));
    $('viewPair').classList.toggle('hidden', nextMode !== 'pair');
    $('viewApproval').classList.toggle('hidden', nextMode !== 'approval');
    $('viewResult').classList.toggle('hidden', nextMode !== 'result');

    const showNav = nextMode === 'main';
    nav.classList.toggle('hidden', !showNav);
    shell.classList.toggle('shell-fullscreen', !showNav);

    $('navAccounts').classList.toggle('active', state.activeTab === 'accounts');
    $('navDiagnostics').classList.toggle('active', state.activeTab === 'diagnostics');
    $('navAccounts').setAttribute('aria-current', state.activeTab === 'accounts' ? 'page' : 'false');
    $('navDiagnostics').setAttribute('aria-current', state.activeTab === 'diagnostics' ? 'page' : 'false');
  }

  // ---- Gate 1: Install Gate UI ----
  function renderInstallGate() {
    const ios = isIosDevice();
    const hasNativePrompt = Boolean(state.deferredInstallPrompt);

    $('installNativeCard').classList.toggle('hidden', !hasNativePrompt);
    $('installIosCard').classList.toggle('hidden', !ios);
    $('installManualCard').classList.toggle('hidden', ios || hasNativePrompt);

    if (state.pendingInitialPairUri) {
      $('installPendingPairCard').classList.remove('hidden');
    } else {
      $('installPendingPairCard').classList.add('hidden');
    }

    setMode('install-gate');
  }

  async function triggerNativeInstallPrompt() {
    const promptEv = state.deferredInstallPrompt;
    if (!promptEv) {
      $('installNativeCard').classList.add('hidden');
      $('installManualCard').classList.remove('hidden');
      return;
    }

    const btn = $('btnTriggerInstall');
    const status = $('installNativeStatus');
    btn.disabled = true;
    try {
      await promptEv.prompt();
      const choice = await promptEv.userChoice;
      if (choice && choice.outcome === 'accepted') {
        state.deferredInstallPrompt = null;
        btn.textContent = 'Installing…';
        status.textContent = 'App installed. Close this browser tab and open DomainGate from your Home Screen icon.';
        status.classList.remove('hidden');
      } else {
        btn.disabled = false;
        status.textContent = 'Installation is required before DomainGate Authenticator can be used.';
        status.classList.remove('hidden');
      }
    } catch {
      btn.disabled = false;
      $('installManualCard').classList.remove('hidden');
    }
  }

  // ---- Gate 2: Mandatory WebAuthn Platform Biometrics ----
  async function checkPlatformBiometricsSupport() {
    if (!window.PublicKeyCredential || !navigator.credentials || typeof navigator.credentials.create !== 'function') {
      return { apiPresent: false, uvpaReady: false };
    }
    if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAsync === 'function') {
      try {
        const uvpaReady = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAsync();
        return { apiPresent: true, uvpaReady: Boolean(uvpaReady) };
      } catch {
        return { apiPresent: true, uvpaReady: false };
      }
    }
    return { apiPresent: true, uvpaReady: true };
  }

  async function refreshBiometricGateState() {
    const bio = await checkPlatformBiometricsSupport();
    state.biometricsSupported = bio.apiPresent;
    const savedCredId = await Store.getSetting('webauthnCredId');
    state.webauthnCredId = savedCredId instanceof Uint8Array && savedCredId.length > 0 ? savedCredId : null;
    state.biometricsEnrolled = Boolean(bio.apiPresent && state.webauthnCredId);

    const errEl = $('bioGateError');
    errEl.classList.add('hidden');

    if (!bio.apiPresent) {
      $('bioGateTitle').textContent = 'Device biometrics unavailable';
      $('bioGateDesc').textContent = 'DomainGate Authenticator requires a browser and device that support WebAuthn Face ID, Touch ID, or fingerprint verification.';
      $('bioGateCardTitle').textContent = 'Biometrics not supported here';
      $('bioGateCardCopy').textContent = 'Open DomainGate in Safari on iOS 16.4+ or Chrome on Android with screen lock and biometrics enabled.';
      $('btnEnableMandatoryBio').classList.add('hidden');
      $('btnRecheckBio').classList.remove('hidden');
      $('diagBiometric').textContent = 'Unavailable (blocked)';
    } else if (!state.biometricsEnrolled) {
      $('bioGateTitle').textContent = 'Biometrics required';
      $('bioGateDesc').textContent = 'DomainGate Authenticator requires Face ID, Touch ID, or device fingerprint verification before pairing or approving Windows sign-ins.';
      $('bioGateCardTitle').textContent = 'Set up device biometric lock';
      $('bioGateCardCopy').textContent = bio.uvpaReady
        ? 'Tap below to bind your device\'s built-in biometric authenticator. Every sign-in approval and account pairing will require a live biometric check.'
        : 'Enable Face ID, Touch ID, or fingerprint screen lock in your phone Settings, then tap below to activate biometric protection.';
      $('btnEnableMandatoryBio').classList.remove('hidden');
      $('btnRecheckBio').classList.toggle('hidden', bio.uvpaReady);
      $('diagBiometric').textContent = 'Setup required';
    } else {
      $('diagBiometric').textContent = 'Required and active';
    }
  }

  async function enrollMandatoryBiometricGate() {
    const bio = await checkPlatformBiometricsSupport();
    if (!bio.apiPresent) {
      state.biometricsSupported = false;
      state.biometricsEnrolled = false;
      await refreshBiometricGateState();
      setMode('biometric-gate');
      throw new Error('Platform biometrics are not supported on this device.');
    }

    const challenge = new Uint8Array(32);
    const userId = new Uint8Array(16);
    crypto.getRandomValues(challenge);
    crypto.getRandomValues(userId);

    const cred = await navigator.credentials.create({
      publicKey: {
        rp: { name: 'DomainGate Authenticator', id: window.location.hostname },
        user: { id: userId, name: 'domaingate-biometric-lock', displayName: 'DomainGate Biometric Lock' },
        challenge,
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'discouraged'
        },
        timeout: 60000
      }
    });

    if (!cred || !cred.rawId) {
      throw new Error('Biometric setup did not complete.');
    }

    const rawId = new Uint8Array(cred.rawId);
    await Store.setSetting('webauthnCredId', rawId);
    await Store.setSetting('biometricEnabled', true);
    state.webauthnCredId = rawId;
    state.biometricsSupported = true;
    state.biometricsEnrolled = true;
    $('diagBiometric').textContent = 'Required and active';
  }

  async function requireMandatoryBiometricVerification() {
    if (!isStandaloneMode()) {
      setMode('install-gate');
      throw new Error('Install DomainGate Authenticator to your Home Screen first.');
    }
    if (!state.biometricsSupported || !state.biometricsEnrolled || !state.webauthnCredId) {
      await refreshBiometricGateState();
      setMode('biometric-gate');
      throw new Error('Biometric setup is required before continuing.');
    }

    const challenge = new Uint8Array(32);
    crypto.getRandomValues(challenge);
    const assertion = await navigator.credentials.get({
      publicKey: {
        rpId: window.location.hostname,
        challenge,
        allowCredentials: [{ type: 'public-key', id: state.webauthnCredId }],
        userVerification: 'required',
        timeout: 60000
      }
    });
    if (!assertion) {
      throw new Error('Biometric verification failed.');
    }
    return true;
  }

  // ---- Banner & Result Views ----
  function showAccountsBanner(msg, isError) {
    const el = $('accountsBanner');
    if (!msg) {
      el.classList.add('hidden');
      el.textContent = '';
      return;
    }
    el.className = isError ? 'notice notice-danger' : 'notice';
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  function showResult(kind, title, subtitle) {
    const iconWrap = $('resultIconWrap');
    iconWrap.className = `result-icon result-${kind}`;
    iconWrap.replaceChildren();

    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('width', '28');
    svg.setAttribute('height', '28');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');

    if (kind === 'ok') {
      const poly = document.createElementNS(svgNS, 'polyline');
      poly.setAttribute('points', '20 6 9 17 4 12');
      svg.appendChild(poly);
    } else if (kind === 'danger') {
      const l1 = document.createElementNS(svgNS, 'line');
      l1.setAttribute('x1', '18'); l1.setAttribute('y1', '6'); l1.setAttribute('x2', '6'); l1.setAttribute('y2', '18');
      const l2 = document.createElementNS(svgNS, 'line');
      l2.setAttribute('x1', '6'); l2.setAttribute('y1', '6'); l2.setAttribute('x2', '18'); l2.setAttribute('y2', '18');
      svg.appendChild(l1);
      svg.appendChild(l2);
    } else {
      const circle = document.createElementNS(svgNS, 'circle');
      circle.setAttribute('cx', '12'); circle.setAttribute('cy', '12'); circle.setAttribute('r', '9');
      const l1 = document.createElementNS(svgNS, 'line');
      l1.setAttribute('x1', '12'); l1.setAttribute('y1', '8'); l1.setAttribute('x2', '12'); l1.setAttribute('y2', '12');
      const l2 = document.createElementNS(svgNS, 'line');
      l2.setAttribute('x1', '12'); l2.setAttribute('y1', '16'); l2.setAttribute('x2', '12.01'); l2.setAttribute('y2', '16');
      svg.appendChild(circle);
      svg.appendChild(l1);
      svg.appendChild(l2);
    }
    iconWrap.appendChild(svg);

    $('resultTitle').textContent = title;
    $('resultSub').textContent = subtitle || '';
    state.activeChallenge = null;
    setMode('result');
  }

  // ---- Relay DGv2 Signed RPC Client ----
  async function sendSignedRpc(relayBaseUrl, tenantId, action, deviceId, bearerToken, bodyObj, pinnedSpkiDerBytes, explicitClientNonce) {
    const clientNonce = explicitClientNonce || C.randomClientNonceHex();
    const base = String(relayBaseUrl || window.location.origin).trim().replace(/\/+$/, '');
    const url = `${base}/v1/t/${encodeURIComponent(tenantId)}/rpc`;
    const bodyJson = JSON.stringify(bodyObj || {});

    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action,
        deviceId: deviceId || null,
        bearerToken: bearerToken || null,
        bodyJson,
        clientNonce
      })
    });

    if (resp.status === 503) throw new Error('Your organization authentication server is currently unreachable.');
    if (resp.status === 504) throw new Error('Your organization authentication server timed out.');
    if (!resp.ok) throw new Error(`Relay returned HTTP ${resp.status}.`);

    const rpcResp = await resp.json();
    if (!rpcResp || !rpcResp.serverSignatureBase64 || !rpcResp.clientNonce) {
      throw new Error('Missing server signature or clientNonce — refusing untrusted Relay reply.');
    }
    if (rpcResp.clientNonce !== clientNonce) {
      throw new Error('Server response clientNonce mismatch — possible Relay replay.');
    }

    const canonical = await C.buildServerResponseCanonical(
      tenantId,
      clientNonce,
      action,
      deviceId || '',
      rpcResp.statusCode,
      rpcResp.bodyJson
    );
    const sigOk = await C.verifyServerResponseSignature(pinnedSpkiDerBytes, canonical, rpcResp.serverSignatureBase64);
    if (!sigOk) {
      throw new Error('Server response signature verification failed.');
    }
    return rpcResp;
  }

  async function fetchPendingForAccount(acct) {
    const pinnedSpki = C.base64ToBytes(acct.serverSignPubKeyB64);
    const rpcResp = await sendSignedRpc(
      acct.relayUrl,
      acct.tenantId,
      'pending',
      acct.deviceId,
      acct.deviceBearerToken,
      {},
      pinnedSpki
    );
    if (rpcResp.statusCode === 401 && acct.approvalStatus === 'Pending') {
      return [];
    }
    if (rpcResp.statusCode === 403) {
      let msg = '';
      try { msg = JSON.parse(rpcResp.bodyJson || '{}').message || ''; } catch {}
      if (/administrator approval/i.test(msg)) {
        acct.approvalStatus = 'Pending';
        await Store.upsertAccount(acct);
        renderAccounts();
        return [];
      }
      throw new Error(msg || 'Unable to fetch sign-in requests (HTTP 403).');
    }
    if (rpcResp.statusCode !== 200) {
      throw new Error(`Unable to fetch sign-in requests (HTTP ${rpcResp.statusCode}).`);
    }
    if (acct.approvalStatus === 'Pending') {
      acct.approvalStatus = 'Approved';
      await Store.upsertAccount(acct);
      renderAccounts();
    }
    const pending = JSON.parse(rpcResp.bodyJson);
    const results = [];
    for (const item of (pending.challenges || [])) {
      if (!item.encryptedDetails) {
        throw new Error('Refusing unencrypted challenge payload.');
      }
      const aad = `${acct.tenantId}|${C.normalizeGuidNoHyphens(item.challengeId)}`;
      const plainJson = await C.eciesDecrypt(acct.encryptionPrivateKey, acct.encryptionSpkiDer, item.encryptedDetails, aad);
      const details = JSON.parse(plainJson);
      results.push({ account: acct, details });
    }
    return results;
  }

  async function submitSignedDecision(challengeUi, approved, matchNumber, fraudReported) {
    const acct = challengeUi.account;
    const d = challengeUi.details;
    if (!(acct.webAuthnCredentialIdBytes instanceof Uint8Array) || acct.webAuthnCredentialIdBytes.length === 0) {
      throw new Error('This account was paired before DC-verified WebAuthn (v2.7.0). Remove it and re-pair from your Admin Console.');
    }

    const pinnedSpki = C.base64ToBytes(acct.serverSignPubKeyB64);
    const canonical = C.buildApprovalPayloadV2(
      acct.tenantId,
      d.challengeId,
      d.challengeNonce,
      matchNumber,
      approved,
      fraudReported
    );
    const challengeHash = await C.sha256Bytes(canonical);

    const assertion = await navigator.credentials.get({
      publicKey: {
        rpId: acct.webAuthnRpId || window.location.hostname,
        challenge: challengeHash,
        allowCredentials: [{ type: 'public-key', id: acct.webAuthnCredentialIdBytes }],
        userVerification: 'required',
        timeout: 60000
      }
    });

    if (!assertion || !assertion.response) {
      throw new Error('Hardware biometric verification was cancelled or failed.');
    }

    const authDataB64 = C.bytesToBase64(new Uint8Array(assertion.response.authenticatorData));
    const clientDataB64 = C.bytesToBase64(new Uint8Array(assertion.response.clientDataJSON));
    const signatureBase64 = C.bytesToBase64(new Uint8Array(assertion.response.signature));

    const rpcResp = await sendSignedRpc(
      acct.relayUrl,
      acct.tenantId,
      'respond',
      acct.deviceId,
      acct.deviceBearerToken,
      {
        challengeId: d.challengeId,
        approved,
        matchNumber,
        signatureBase64,
        fraudReported,
        webAuthnAuthenticatorDataBase64: authDataB64,
        webAuthnClientDataJsonBase64: clientDataB64
      },
      pinnedSpki
    );

    const parsed = JSON.parse(rpcResp.bodyJson || '{}');
    if (rpcResp.statusCode === 403 && /administrator approval/i.test(parsed.message || '')) {
      acct.approvalStatus = 'Pending';
      await Store.upsertAccount(acct);
      renderAccounts();
      throw new Error(parsed.message || 'This device needs administrator approval.');
    }
    if (rpcResp.statusCode !== 200 && rpcResp.statusCode !== 400) {
      throw new Error(parsed.message || `Server returned HTTP ${rpcResp.statusCode}.`);
    }
    return parsed;
  }

  // ---- Web Push (W3C VAPID — iOS 16.4+ & Android) ----
  function pushSupportedInCurrentContext() {
    return isStandaloneMode() &&
      ('serviceWorker' in navigator) &&
      ('PushManager' in window) &&
      ('Notification' in window);
  }

  async function registerServiceWorker() {
    if (!('serviceWorker' in navigator)) return null;
    try {
      const swPath = window.location.pathname.startsWith('/app') ? '/app/sw.js' : './sw.js';
      const swScope = window.location.pathname.startsWith('/app') ? '/app/' : './';
      const reg = await navigator.serviceWorker.register(swPath, { scope: swScope });
      state.swRegistration = reg;
      return reg;
    } catch {
      return null;
    }
  }

  async function getVapidKeyForAccount(acct) {
    const base = String(acct.relayUrl || window.location.origin).trim().replace(/\/+$/, '');
    if (base === window.location.origin && state.config.vapidPublicKey && acct.tenantId === state.config.tenantId) {
      return state.config.vapidPublicKey;
    }
    const resp = await fetch(`${base}/v1/t/${encodeURIComponent(acct.tenantId)}/vapid-public-key`);
    if (!resp.ok) throw new Error('Relay did not return a VAPID public key.');
    const data = await resp.json();
    return data.vapidPublicKey;
  }

  async function registerWebPushForAccounts(promptPermission) {
    if (!pushSupportedInCurrentContext() || state.accounts.length === 0) {
      updatePushUiState();
      return false;
    }

    const reg = state.swRegistration || await registerServiceWorker();
    if (!reg) {
      updatePushUiState();
      return false;
    }

    let perm = Notification.permission;
    if (perm === 'default' && promptPermission) {
      perm = await Notification.requestPermission();
    }
    if (perm !== 'granted') {
      state.webPushSubscribed = false;
      updatePushUiState();
      return false;
    }

    let allRegistered = true;
    for (const acct of state.accounts) {
      try {
        const vapidB64Url = await getVapidKeyForAccount(acct);
        if (!vapidB64Url) { allRegistered = false; continue; }

        let sub = await reg.pushManager.getSubscription();
        if (!sub) {
          sub = await reg.pushManager.subscribe({
            userVisibleOnly: true,
            applicationServerKey: C.base64UrlToBytes(vapidB64Url)
          });
        }
        const subJson = sub.toJSON();
        const pushTokenJson = JSON.stringify({
          endpoint: sub.endpoint,
          p256dh: subJson.keys && subJson.keys.p256dh ? subJson.keys.p256dh : '',
          auth: subJson.keys && subJson.keys.auth ? subJson.keys.auth : ''
        });

        const base = String(acct.relayUrl || window.location.origin).trim().replace(/\/+$/, '');
        const resp = await fetch(`${base}/v1/t/${encodeURIComponent(acct.tenantId)}/push-token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            deviceRoutingId: acct.deviceRoutingId,
            routingSecret: acct.routingSecret,
            platform: 'webpush',
            pushToken: pushTokenJson
          })
        });
        if (!resp.ok) allRegistered = false;
      } catch {
        allRegistered = false;
      }
    }

    state.webPushSubscribed = allRegistered;
    updatePushUiState();
    return allRegistered;
  }

  function updatePushUiState() {
    const hasAccounts = state.accounts.length > 0;
    const perm = 'Notification' in window ? Notification.permission : 'unsupported';
    const needsEnable = hasAccounts && pushSupportedInCurrentContext() && !state.webPushSubscribed;

    $('pushEnableNotice').classList.toggle('hidden', !needsEnable);
    if (perm === 'denied') {
      $('pushEnableDesc').textContent = 'Notifications are blocked in device settings. Re-enable notifications for DomainGate to receive lock-screen alerts.';
      $('btnEnablePush').classList.add('hidden');
    } else {
      $('pushEnableDesc').textContent = 'Enable Web Push so sign-in alerts arrive while your phone is locked.';
      $('btnEnablePush').classList.remove('hidden');
    }

    $('diagStandalone').textContent = 'Installed Home Screen app';
    $('diagNotifPerm').textContent = perm === 'granted' ? 'Granted' : (perm === 'denied' ? 'Blocked in settings' : (perm === 'default' ? 'Not requested yet' : 'Unsupported'));
    if (!hasAccounts) {
      $('diagPushState').textContent = 'Idle (pair an account first)';
    } else if (state.webPushSubscribed) {
      $('diagPushState').textContent = 'Web Push (VAPID) active';
    } else if (perm === 'denied') {
      $('diagPushState').textContent = 'Blocked (enable in device settings)';
    } else {
      $('diagPushState').textContent = 'Not subscribed — tap Enable below';
    }
    $('btnDiagEnablePush').classList.toggle('hidden', !(hasAccounts && pushSupportedInCurrentContext() && !state.webPushSubscribed && perm !== 'denied'));
  }

  // ---- Accounts Rendering ----
  function renderAccounts() {
    const list = $('accountList');
    list.replaceChildren();
    const hasAccounts = state.accounts.length > 0;
    $('emptyAccountsCard').classList.toggle('hidden', hasAccounts);
    $('btnCheckNow').classList.toggle('hidden', !hasAccounts);

    for (const acct of state.accounts) {
      const card = document.createElement('article');
      card.className = 'card';

      const head = document.createElement('div');
      head.className = 'account-head';

      const userSpan = document.createElement('span');
      userSpan.className = 'account-user mono';
      userSpan.textContent = acct.userDisplay;

      const hasWebAuthnKey = acct.webAuthnCredentialIdBytes instanceof Uint8Array && acct.webAuthnCredentialIdBytes.length > 0;
      const isPendingApproval = String(acct.approvalStatus || '').toLowerCase() === 'pending';
      const badge = document.createElement('span');
      badge.className = 'tag-muted';
      badge.textContent = isPendingApproval
        ? 'Pending approval'
        : (hasWebAuthnKey ? 'WebAuthn hardware' : 'Re-pair required');

      head.appendChild(userSpan);
      head.appendChild(badge);

      const relayLine = document.createElement('p');
      relayLine.className = 'account-meta';
      relayLine.textContent = `Relay: ${acct.relayUrl} (${acct.tenantId})`;

      const fpLine = document.createElement('p');
      fpLine.className = 'account-fp mono';
      fpLine.textContent = isPendingApproval && acct.signingKeyFingerprint
        ? `Your key fingerprint: ${acct.signingKeyFingerprint}`
        : `Pinned key: ${acct.serverKeyFingerprint}`;

      const foot = document.createElement('div');
      foot.className = 'account-foot';

      const status = document.createElement('span');
      status.className = 'status-inline';
      const dot = document.createElement('span');
      dot.className = isPendingApproval
        ? 'status-dot dot-warn'
        : (state.webPushSubscribed ? 'status-dot dot-ok' : 'status-dot dot-warn');
      const statusText = document.createElement('span');
      statusText.textContent = isPendingApproval
        ? 'Waiting for administrator approval'
        : (state.webPushSubscribed ? 'Web Push ready' : 'Foreground polling');
      status.appendChild(dot);
      status.appendChild(statusText);

      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'icon-btn-danger';
      removeBtn.setAttribute('aria-label', `Remove ${acct.userDisplay}`);
      removeBtn.title = `Remove ${acct.userDisplay}`;
      removeBtn.innerHTML = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>';
      removeBtn.addEventListener('click', () => openRemoveDialog(acct));

      foot.appendChild(status);
      foot.appendChild(removeBtn);

      card.appendChild(head);
      card.appendChild(relayLine);
      card.appendChild(fpLine);
      card.appendChild(foot);
      list.appendChild(card);
    }

    updatePushUiState();
  }

  function openRemoveDialog(acct) {
    state.pendingRemoval = acct;
    $('removeDialogTitle').textContent = `Remove ${acct.userDisplay}`;
    $('removeDialogCopy').textContent = 'This removes the local non-extractable keys from this app. You will need a new pairing QR code to enroll again.';
    $('removeDialog').classList.remove('hidden');
  }

  // ---- Pairing Flow & Camera QR Scanner ----
  function openPairScreen(initialUri) {
    if (!isAppUnlockedAndReady()) {
      setMode('main');
      return;
    }
    state.parsedQr = null;
    $('pairParseError').classList.add('hidden');
    $('pairSubmitError').classList.add('hidden');
    $('pairConfirmSection').classList.add('hidden');
    $('pairInputSection').classList.remove('hidden');
    $('inputDeviceLabel').value = defaultDeviceLabel();
    $('inputPairUri').value = initialUri || '';

    if (initialUri) {
      const decoded = C.decodePairingQrUri(initialUri);
      if (decoded) {
        showPairConfirm(decoded);
      } else {
        selectPairTab('paste');
        $('pairParseError').textContent = 'Unrecognized pairing link or QR payload.';
        $('pairParseError').classList.remove('hidden');
      }
    } else {
      selectPairTab('scan');
    }
    setMode('pair');
  }

  function selectPairTab(which) {
    const isScan = which === 'scan';
    $('tabScanQr').classList.toggle('chip-active', isScan);
    $('tabPasteUri').classList.toggle('chip-active', !isScan);
    $('tabScanQr').setAttribute('aria-selected', String(isScan));
    $('tabPasteUri').setAttribute('aria-selected', String(!isScan));
    $('pairScanPanel').classList.toggle('hidden', !isScan);
    $('pairPastePanel').classList.toggle('hidden', isScan);
    $('pairParseError').classList.add('hidden');
    if (!isScan) stopCamera();
  }

  function showPairConfirm(qr) {
    stopCamera();
    state.parsedQr = qr;
    $('pairInputSection').classList.add('hidden');
    $('pairConfirmSection').classList.remove('hidden');
    $('pairAccount').textContent = `${qr.domain}\\${qr.username}`;
    $('pairTenant').textContent = qr.tenantId;
    $('pairRelay').textContent = qr.relayUrl;
    $('pairFingerprint').textContent = qr.serverKeyFingerprint;
    $('pairSubmitError').classList.add('hidden');
  }

  async function startCameraScanner() {
    $('pairParseError').classList.add('hidden');
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      $('pairParseError').textContent = 'Camera access is not available in this browser. Switch to Paste URI.';
      $('pairParseError').classList.remove('hidden');
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' } },
        audio: false
      });
      state.cameraStream = stream;
      const video = $('qrVideo');
      video.srcObject = stream;
      await video.play();
      $('qrStage').classList.remove('hidden');
      $('btnStartCamera').classList.add('hidden');

      const barcodeDetector = ('BarcodeDetector' in window)
        ? new window.BarcodeDetector({ formats: ['qr_code'] })
        : null;
      const canvas = $('qrCanvas');
      const ctx = canvas.getContext('2d', { willReadFrequently: true });

      const scanFrame = async () => {
        if (!state.cameraStream || state.mode !== 'pair') return;
        if (video.readyState >= 2 && video.videoWidth > 0) {
          let rawText = null;
          if (barcodeDetector) {
            try {
              const codes = await barcodeDetector.detect(video);
              if (codes && codes.length > 0) rawText = codes[0].rawValue;
            } catch {}
          }
          if (!rawText && typeof window.jsQR === 'function') {
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
            ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
            const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const found = window.jsQR(imgData.data, imgData.width, imgData.height, { inversionAttempts: 'dontInvert' });
            if (found && found.data) rawText = found.data;
          }

          if (rawText) {
            const decoded = C.decodePairingQrUri(rawText);
            if (decoded) {
              showPairConfirm(decoded);
              return;
            }
            $('pairParseError').textContent = 'Scanned QR is not a DomainGate pairing code.';
            $('pairParseError').classList.remove('hidden');
          }
        }
        state.cameraRafId = requestAnimationFrame(scanFrame);
      };
      state.cameraRafId = requestAnimationFrame(scanFrame);
    } catch (err) {
      $('pairParseError').textContent = `Camera permission declined or unavailable (${err.message || 'switch to Paste URI'}).`;
      $('pairParseError').classList.remove('hidden');
    }
  }

  function stopCamera() {
    if (state.cameraRafId) {
      cancelAnimationFrame(state.cameraRafId);
      state.cameraRafId = null;
    }
    if (state.cameraStream) {
      state.cameraStream.getTracks().forEach((t) => t.stop());
      state.cameraStream = null;
    }
    const video = $('qrVideo');
    if (video) video.srcObject = null;
    $('qrStage').classList.add('hidden');
    $('btnStartCamera').classList.remove('hidden');
  }

  async function confirmPairDevice() {
    if (!state.parsedQr || state.isBusy || !isAppUnlockedAndReady()) return;
    const qr = state.parsedQr;
    const deviceLabel = ($('inputDeviceLabel').value || defaultDeviceLabel()).trim();

    state.isBusy = true;
    const btn = $('btnConfirmPair');
    btn.disabled = true;
    btn.textContent = 'Verifying biometrics and pairing…';
    $('pairSubmitError').classList.add('hidden');

    try {
      const pinnedSpki = C.base64ToBytes(qr.serverSignPubKeyB64);
      const computedFp = await C.computePublicKeyFingerprint(pinnedSpki);
      if (computedFp.toUpperCase() !== String(qr.serverKeyFingerprint).trim().toUpperCase()) {
        throw new Error('Server key fingerprint mismatch in QR code.');
      }

      if (!qr.serverEncryptionPublicKeySpkiB64) {
        throw new Error('Pairing QR code is missing the server encryption key (requires DomainGate Server v2.8.0+).');
      }
      const serverPairEncSpki = C.base64ToBytes(qr.serverEncryptionPublicKeySpkiB64);

      // Provision a per-account hardware-backed WebAuthn signing credential verified directly by the Domain Controller.
      // Challenge is bound to the normalized pairing code; attestationObject + clientDataJSON are sent so the DC
      // verifies type=="webauthn.create", origin, rpIdHash, UV, and extracts the COSE public key authoritatively.
      const normPairCode = String(qr.pairingCode || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
      const pairChallenge = await C.sha256Bytes(`DGv2|PAIR|${String(qr.tenantId).trim()}|${normPairCode}`);
      const userIdBytes = new Uint8Array(16);
      crypto.getRandomValues(userIdBytes);
      const webAuthnCred = await navigator.credentials.create({
        publicKey: {
          rp: { name: 'DomainGate Authenticator', id: window.location.hostname },
          user: {
            id: userIdBytes,
            name: `${qr.domain}\\${qr.username}`,
            displayName: `${qr.domain}\\${qr.username}`
          },
          challenge: pairChallenge,
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            userVerification: 'required',
            residentKey: 'discouraged'
          },
          attestation: 'none',
          timeout: 60000
        }
      });

      if (!webAuthnCred || !webAuthnCred.rawId || !webAuthnCred.response ||
          !webAuthnCred.response.attestationObject || !webAuthnCred.response.clientDataJSON) {
        throw new Error('Hardware biometric credential setup did not complete.');
      }

      let signingPublicKeySpkiPem = '';
      let localSignFp = '';
      if (typeof webAuthnCred.response.getPublicKey === 'function') {
        try {
          const spkiBuf = webAuthnCred.response.getPublicKey();
          if (spkiBuf && spkiBuf.byteLength > 0) {
            const spkiBytes = new Uint8Array(spkiBuf);
            signingPublicKeySpkiPem = C.spkiDerToPem(spkiBytes);
            localSignFp = await C.computePublicKeyFingerprint(spkiBytes);
          }
        } catch {}
      }
      const webAuthnCredentialIdBytes = new Uint8Array(webAuthnCred.rawId);
      const webAuthnCredentialId = C.bytesToBase64Url(webAuthnCredentialIdBytes);
      const webAuthnAttestationObjectBase64 = C.bytesToBase64(new Uint8Array(webAuthnCred.response.attestationObject));
      const webAuthnClientDataJsonBase64 = C.bytesToBase64(new Uint8Array(webAuthnCred.response.clientDataJSON));

      const encKeys = await C.generateNonExtractableEncryptionKey();
      const localEncFp = await C.computePublicKeyFingerprint(encKeys.encryptionPublicKeySpkiDer);

      const pairPayloadObj = {
        domain: qr.domain,
        username: qr.username,
        pairingCode: qr.pairingCode,
        deviceName: deviceLabel,
        signingPublicKeySpkiPem,
        encryptionPublicKeySpkiB64: encKeys.encryptionPublicKeySpkiB64,
        devicePlatform: 'pwa',
        webAuthnCredentialId,
        webAuthnOrigin: window.location.origin,
        webAuthnAttestationObjectBase64,
        webAuthnClientDataJsonBase64
      };

      const clientNonce = C.randomClientNonceHex();
      const pairAad = C.buildPairingRequestAad(qr.tenantId, clientNonce);
      const encryptedPairEnvelope = await C.eciesEncrypt(serverPairEncSpki, JSON.stringify(pairPayloadObj), pairAad);

      const rpcResp = await sendSignedRpc(
        qr.relayUrl,
        qr.tenantId,
        'pair',
        null,
        null,
        { encryptedPairEnvelope },
        pinnedSpki,
        clientNonce
      );

      if (rpcResp.statusCode !== 200) {
        let msg = `Pairing rejected (HTTP ${rpcResp.statusCode}).`;
        try {
          const errObj = JSON.parse(rpcResp.bodyJson);
          if (errObj && errObj.message) msg = errObj.message;
        } catch {}
        throw new Error(msg);
      }

      const pairData = JSON.parse(rpcResp.bodyJson);
      if (!C.verifyRegisteredPairKeyFingerprints(
        pairData.registeredSigningKeyFingerprint,
        pairData.registeredEncryptionKeyFingerprint,
        localSignFp,
        localEncFp
      )) {
        throw new Error('Server registered different device keys than this device generated — refusing pairing.');
      }

      let deviceBearerToken = pairData.deviceBearerToken || '';
      if (pairData.encryptedDeviceBearerToken) {
        const bearerAad = C.buildPairingResponseBearerAad(pairData.tenantId, pairData.deviceId, clientNonce);
        deviceBearerToken = await C.eciesDecrypt(
          encKeys.encryptionPrivateKey,
          encKeys.encryptionPublicKeySpkiDer,
          pairData.encryptedDeviceBearerToken,
          bearerAad
        );
      }
      if (!deviceBearerToken) {
        throw new Error('Server response did not include a valid device bearer token.');
      }

      const accountRecord = {
        id: crypto.randomUUID ? crypto.randomUUID() : C.randomClientNonceHex(),
        relayUrl: String(qr.relayUrl).trim().replace(/\/+$/, ''),
        tenantId: pairData.tenantId,
        domain: qr.domain,
        username: qr.username,
        userDisplay: pairData.user,
        deviceId: pairData.deviceId,
        deviceName: pairData.deviceName,
        deviceBearerToken,
        deviceRoutingId: pairData.deviceRoutingId,
        routingSecret: pairData.routingSecret,
        serverSignPubKeyB64: pairData.serverSignPubKeyB64,
        serverKeyFingerprint: pairData.serverKeyFingerprint,
        signingKeyFingerprint: pairData.registeredSigningKeyFingerprint || localSignFp || '',
        approvalStatus: pairData.approvalStatus || 'Approved',
        devicePlatform: 'pwa',
        webAuthnCredentialId,
        webAuthnCredentialIdBytes,
        webAuthnRpId: window.location.hostname,
        webAuthnOrigin: window.location.origin,
        encryptionPrivateKey: encKeys.encryptionPrivateKey,
        encryptionSpkiDer: encKeys.encryptionPublicKeySpkiDer,
        pairedAtEpochMs: Date.now()
      };

      await Store.upsertAccount(accountRecord);
      await Store.requestPersistentStorage();
      state.accounts = await Store.listAccounts();

      const pushOk = await registerWebPushForAccounts(true);
      renderAccounts();
      setMode('main');
      if (String(accountRecord.approvalStatus).toLowerCase() === 'pending') {
        showAccountsBanner(
          `Waiting for administrator approval. Compare your signing-key fingerprint (${accountRecord.signingKeyFingerprint}) with a second SuperAdmin.`,
          false
        );
      } else {
        showAccountsBanner(
          pushOk
            ? `Paired ${accountRecord.userDisplay} — Web Push notifications active.`
            : `Paired ${accountRecord.userDisplay}. Enable Web Push notifications to receive lock-screen alerts.`,
          false
        );
      }
    } catch (err) {
      $('pairSubmitError').textContent = err.message || 'Pairing failed.';
      $('pairSubmitError').classList.remove('hidden');
    } finally {
      state.isBusy = false;
      btn.disabled = false;
      btn.textContent = 'Verify biometrics and pair';
    }
  }

  // ---- Approval Flow ----
  function clearCountdown() {
    if (state.countdownTimer) {
      clearInterval(state.countdownTimer);
      state.countdownTimer = null;
    }
  }

  function openApprovalScreen(challengeUi) {
    if (!isAppUnlockedAndReady()) {
      setMode('main');
      return;
    }
    state.activeChallenge = challengeUi;
    const d = challengeUi.details;
    const badge = $('approvalBadge');
    badge.textContent = d.isSelfService ? 'Self-service factor change' : 'Windows sign-in request';
    badge.classList.toggle('pill-warn', Boolean(d.isSelfService));

    $('approvalHeading').textContent = d.isSelfService
      ? 'Approve adding a new MFA factor?'
      : 'Approve this Windows sign-in?';

    $('apAccount').textContent = d.user || '';
    $('apMachine').textContent = d.machineName || '';
    $('apScenario').textContent = formatScenario(d.scenario);
    $('apClientIp').textContent = d.clientIp ? d.clientIp : 'Local console';
    $('approvalError').classList.add('hidden');
    $('inputMatchNumber').value = '';

    const choices = Array.isArray(d.matchNumberChoices) ? d.matchNumberChoices : [];
    const hasChoices = Boolean(d.requireNumberMatch && choices.length >= 3);

    $('choicesCard').classList.toggle('hidden', !hasChoices);
    $('manualMatchCard').classList.toggle('hidden', !(d.requireNumberMatch && !hasChoices));
    $('btnApproveFallback').classList.toggle('hidden', hasChoices);

    const grid = $('choicesGrid');
    grid.replaceChildren();
    if (hasChoices) {
      for (const num of choices) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'choice-btn';
        btn.textContent = String(num);
        btn.addEventListener('click', () => handleDecision(true, String(num), false));
        grid.appendChild(btn);
      }
    }

    setApprovalControlsEnabled(true);
    setMode('approval');

    const expiresMs = Date.parse(d.expiresAtUtc) || (Date.now() + 60000);
    const tick = () => {
      const sec = Math.max(0, Math.ceil((expiresMs - Date.now()) / 1000));
      const pct = Math.max(0, Math.min(1, sec / 60));
      const cd = $('approvalCountdown');
      const fill = $('approvalProgressFill');
      cd.textContent = sec <= 0 ? 'Expired' : `${sec}s left`;
      cd.classList.toggle('urgent', sec <= 15);
      fill.classList.toggle('urgent', sec <= 15);
      fill.style.transform = `scaleX(${pct.toFixed(4)})`;
      if (sec <= 0) {
        clearCountdown();
        setApprovalControlsEnabled(false);
      }
    };
    clearCountdown();
    tick();
    state.countdownTimer = setInterval(tick, 500);
  }

  function setApprovalControlsEnabled(enabled) {
    $('btnDeny').disabled = !enabled;
    $('btnFraud').disabled = !enabled;
    $('btnApproveFallback').disabled = !enabled;
    $('choicesGrid').querySelectorAll('button').forEach((b) => { b.disabled = !enabled; });
  }

  async function handleDecision(approved, matchNumber, fraudReported) {
    if (!state.activeChallenge || state.isBusy || !isAppUnlockedAndReady()) return;
    const challengeUi = state.activeChallenge;
    const d = challengeUi.details;

    if (approved && d.requireNumberMatch && !/^\d{2}$/.test(String(matchNumber || '').trim())) {
      $('approvalError').textContent = 'Enter the 2-digit number shown on your Windows screen.';
      $('approvalError').classList.remove('hidden');
      return;
    }

    state.isBusy = true;
    setApprovalControlsEnabled(false);
    $('approvalError').classList.add('hidden');

    try {
      // Live hardware WebAuthn assertion (UV=1) signed over SHA-256(canonical DGv2 payload)
      // and verified authoritatively by the Domain Controller.
      const resp = await submitSignedDecision(challengeUi, approved, String(matchNumber || '').trim(), fraudReported);

      if (navigator.serviceWorker && navigator.serviceWorker.controller) {
        navigator.serviceWorker.controller.postMessage({
          type: 'DG_CLEAR_NOTIFICATION',
          challengeId: d.challengeId
        });
      }

      if (resp.accepted) {
        showResult(
          approved ? 'ok' : 'neutral',
          resp.message || (approved ? 'Sign-in approved.' : (fraudReported ? 'Fraud reported and sign-in blocked.' : 'Sign-in denied.')),
          approved ? 'Windows will complete sign-in automatically.' : 'This sign-in attempt has been blocked.'
        );
      } else {
        showResult(
          'danger',
          resp.message || 'Wrong number — sign-in blocked. Try again on Windows.',
          'Start a new sign-in request on Windows if you are trying to log in.'
        );
      }
    } catch (err) {
      $('approvalError').textContent = err.message || 'Biometric verification or decision submission failed.';
      $('approvalError').classList.remove('hidden');
      setApprovalControlsEnabled(true);
    } finally {
      state.isBusy = false;
    }
  }

  // ---- Polling & Notification Launch ----
  async function loadSpecificOrPendingChallenge(targetChallengeId, interactive) {
    if (!isAppUnlockedAndReady()) return;
    if (state.accounts.length === 0) {
      if (targetChallengeId) {
        showResult('neutral', 'No paired account on this device.', 'Pair your organization account first to review sign-in requests.');
      }
      return;
    }

    const normTarget = targetChallengeId ? C.normalizeGuidNoHyphens(targetChallengeId) : '';
    let matched = null;
    let firstPending = null;
    let lastError = null;

    if (interactive) {
      $('btnCheckNow').disabled = true;
      $('btnCheckNowLabel').textContent = 'Checking for sign-in requests…';
      showAccountsBanner(null, false);
    }

    for (const acct of state.accounts) {
      try {
        const list = await fetchPendingForAccount(acct);
        if (!firstPending && list.length > 0) firstPending = list[0];
        if (normTarget && !matched) {
          matched = list.find((c) => C.normalizeGuidNoHyphens(c.details.challengeId) === normTarget) || null;
        }
      } catch (err) {
        lastError = err.message || 'Unable to reach Relay.';
      }
    }

    if (interactive) {
      $('btnCheckNow').disabled = false;
      $('btnCheckNowLabel').textContent = 'Check for pending sign-in requests';
    }

    if (normTarget) {
      if (matched) {
        state.lastAutoOpenedChallengeId = matched.details.challengeId;
        openApprovalScreen(matched);
      } else if (lastError) {
        showResult('danger', 'Unable to load sign-in request.', lastError);
      } else {
        showResult('neutral', 'This sign-in request has expired or was already handled.', 'No action is needed.');
      }
      return;
    }

    if (firstPending) {
      if (interactive || firstPending.details.challengeId !== state.lastAutoOpenedChallengeId) {
        state.lastAutoOpenedChallengeId = firstPending.details.challengeId;
        openApprovalScreen(firstPending);
      }
    } else if (interactive) {
      showAccountsBanner(lastError || 'No pending sign-in requests right now.', Boolean(lastError));
    }
  }

  function startForegroundPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(() => {
      if (document.visibilityState === 'visible' &&
          isAppUnlockedAndReady() &&
          state.mode === 'main' &&
          !state.isBusy &&
          state.accounts.length > 0) {
        loadSpecificOrPendingChallenge('', false);
      }
    }, 3500);
  }

  // ---- Diagnostics ----
  async function runDiagnostics() {
    if (!isAppUnlockedAndReady()) return;
    const container = $('diagRelayResults');
    container.replaceChildren();
    const persisted = await Store.isStoragePersisted();
    $('diagStorage').textContent = persisted ? 'Protected (persistent)' : 'Standard browser storage';
    updatePushUiState();

    const defaultRelay = state.config.relayApiBaseUrl ? [state.config.relayApiBaseUrl] : [window.location.origin];
    const urls = [...new Set([...defaultRelay, ...state.accounts.map((a) => a.relayUrl)])];
    const btn = $('btnRunDiag');
    btn.disabled = true;
    btn.textContent = 'Testing Relay reachability…';

    for (const base of urls) {
      const row = document.createElement('div');
      row.className = 'detail-row';
      const k = document.createElement('span');
      k.className = 'detail-k mono';
      k.textContent = base.replace(/^https?:\/\//, '');
      const v = document.createElement('span');
      v.className = 'detail-v';
      try {
        const r = await fetch(`${base.replace(/\/+$/, '')}/health`, { cache: 'no-store' });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const data = await r.json();
        v.textContent = data.status === 'healthy' ? 'Reachable (healthy)' : 'Reachable';
      } catch (err) {
        v.textContent = `Unreachable (${err.message || 'network error'})`;
      }
      row.appendChild(k);
      row.appendChild(v);
      container.appendChild(row);
    }

    btn.disabled = false;
    btn.textContent = 'Test Relay reachability';
  }

  async function finishUnlockedBootstrap() {
    state.accounts = await Store.listAccounts();
    renderAccounts();
    if (state.accounts.length > 0) {
      registerWebPushForAccounts(false);
    }

    if (state.pendingInitialPairUri) {
      const uri = state.pendingInitialPairUri;
      state.pendingInitialPairUri = '';
      openPairScreen(uri);
    } else if (state.pendingInitialChallengeId) {
      const cid = state.pendingInitialChallengeId;
      state.pendingInitialChallengeId = '';
      await loadSpecificOrPendingChallenge(cid, false);
    } else {
      setMode('main');
    }
    startForegroundPolling();
  }

  // ---- Event Wiring ----
  function wireEvents() {
    window.addEventListener('appinstalled', () => {
      state.deferredInstallPrompt = null;
      const status = $('installNativeStatus');
      status.textContent = 'Installed. Open DomainGate from your Home Screen icon to continue.';
      status.classList.remove('hidden');
    });

    $('btnTriggerInstall').addEventListener('click', () => triggerNativeInstallPrompt());
    $('btnCopyPendingPair').addEventListener('click', async () => {
      if (!state.pendingInitialPairUri) return;
      try {
        await navigator.clipboard.writeText(state.pendingInitialPairUri);
        $('btnCopyPendingPair').textContent = 'Pairing URI copied';
      } catch {
        $('btnCopyPendingPair').textContent = 'Copy unavailable — scan QR after install';
      }
    });

    // Mandatory Biometric Gate actions
    $('btnEnableMandatoryBio').addEventListener('click', async () => {
      const btn = $('btnEnableMandatoryBio');
      const err = $('bioGateError');
      err.classList.add('hidden');
      btn.disabled = true;
      btn.textContent = 'Waiting for Face ID / Fingerprint…';
      try {
        await enrollMandatoryBiometricGate();
        await finishUnlockedBootstrap();
      } catch (ex) {
        err.textContent = ex.message || 'Biometric setup was cancelled or unavailable. Biometrics are required to use DomainGate.';
        err.classList.remove('hidden');
      } finally {
        btn.disabled = false;
        btn.textContent = 'Enable Face ID / Fingerprint';
      }
    });

    $('btnRecheckBio').addEventListener('click', async () => {
      await refreshBiometricGateState();
      if (isAppUnlockedAndReady()) {
        await finishUnlockedBootstrap();
      } else {
        setMode('biometric-gate');
      }
    });

    $('btnReenrollBio').addEventListener('click', async () => {
      const status = $('biometricStatus');
      status.classList.add('hidden');
      try {
        await enrollMandatoryBiometricGate();
        showAccountsBanner('Biometric lock re-verified and active.', false);
      } catch (ex) {
        status.textContent = ex.message || 'Biometric re-verification was cancelled.';
        status.classList.remove('hidden');
      }
    });

    $('btnAddAccount').addEventListener('click', () => openPairScreen(''));
    $('btnCheckNow').addEventListener('click', () => loadSpecificOrPendingChallenge('', true));
    $('btnEnablePush').addEventListener('click', () => registerWebPushForAccounts(true));
    $('btnDiagEnablePush').addEventListener('click', () => registerWebPushForAccounts(true));
    $('btnRunDiag').addEventListener('click', () => runDiagnostics());

    $('navAccounts').addEventListener('click', () => {
      state.activeTab = 'accounts';
      setMode('main');
    });
    $('navDiagnostics').addEventListener('click', () => {
      state.activeTab = 'diagnostics';
      setMode('main');
      runDiagnostics();
    });

    $('tabScanQr').addEventListener('click', () => selectPairTab('scan'));
    $('tabPasteUri').addEventListener('click', () => selectPairTab('paste'));
    $('btnStartCamera').addEventListener('click', () => startCameraScanner());
    $('btnDecodeUri').addEventListener('click', () => {
      const decoded = C.decodePairingQrUri($('inputPairUri').value);
      if (decoded) {
        showPairConfirm(decoded);
      } else {
        $('pairParseError').textContent = 'Invalid pairing URI format (expected domaingate://pair?d=...).';
        $('pairParseError').classList.remove('hidden');
      }
    });
    $('btnConfirmPair').addEventListener('click', () => confirmPairDevice());
    $('btnCancelPair').addEventListener('click', () => setMode('main'));

    $('btnApproveFallback').addEventListener('click', () => {
      const d = state.activeChallenge && state.activeChallenge.details;
      const code = d && d.requireNumberMatch ? $('inputMatchNumber').value.trim() : '';
      handleDecision(true, code, false);
    });
    $('btnDeny').addEventListener('click', () => handleDecision(false, '', false));
    $('btnFraud').addEventListener('click', () => handleDecision(false, '', true));
    $('btnResultDone').addEventListener('click', () => {
      setMode('main');
      renderAccounts();
    });

    $('btnRemoveCancel').addEventListener('click', () => {
      state.pendingRemoval = null;
      $('removeDialog').classList.add('hidden');
    });
    $('btnRemoveConfirm').addEventListener('click', async () => {
      const target = state.pendingRemoval;
      state.pendingRemoval = null;
      $('removeDialog').classList.add('hidden');
      if (!target) return;
      try {
        await requireMandatoryBiometricVerification();
        await Store.removeAccount(target.id);
        state.accounts = await Store.listAccounts();
        renderAccounts();
        showAccountsBanner(`Removed ${target.userDisplay}.`, false);
      } catch (ex) {
        showAccountsBanner(ex.message || 'Biometric verification is required to remove an account.', true);
      }
    });

    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.addEventListener('message', (event) => {
        const msg = event.data;
        if (msg && msg.type === 'DG_OPEN_CHALLENGE' && isAppUnlockedAndReady()) {
          loadSpecificOrPendingChallenge(msg.challengeId || '', false);
        }
      });
    }

    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible' && isAppUnlockedAndReady() && state.mode === 'main' && state.accounts.length > 0) {
        loadSpecificOrPendingChallenge('', false);
      }
    });
  }

  async function init() {
    wireEvents();

    // Capture and immediately scrub deep-link pairing fragment or notification challenge param
    if (window.location.hash && window.location.hash.startsWith('#pair=')) {
      const decoded = C.decodePairingQrUri(window.location.hash);
      state.pendingInitialPairUri = decoded
        ? decodeURIComponent(window.location.hash.slice(6))
        : '';
      history.replaceState(null, '', '/app/');
    } else {
      const params = new URLSearchParams(window.location.search);
      const cid = params.get('challenge');
      if (cid) {
        state.pendingInitialChallengeId = cid;
        history.replaceState(null, '', '/app/');
      }
    }

    try {
      const cfgPath = window.location.pathname.startsWith('/app') ? '/app/config.json' : './config.json';
      const cfgResp = await fetch(cfgPath, { cache: 'no-store' });
      if (cfgResp.ok) {
        state.config = await cfgResp.json();
        $('diagVersionSubtitle').textContent = `DomainGate Authenticator PWA v${state.config.version || '2.9.0'}`;
      }
    } catch {}

    // Always register Service Worker first so browsers recognize installability and fire beforeinstallprompt immediately
    await registerServiceWorker();

    // Gate 1: Strict Home Screen / Standalone installation requirement — browser tab mode is blocked
    if (!isStandaloneMode()) {
      renderInstallGate();
      return;
    }

    // Gate 2: Mandatory platform biometric enrollment requirement
    await refreshBiometricGateState();
    if (!isAppUnlockedAndReady()) {
      setMode('biometric-gate');
      return;
    }

    await finishUnlockedBootstrap();
  }

  document.addEventListener('DOMContentLoaded', init);
})();
