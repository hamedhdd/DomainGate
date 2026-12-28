'use strict';

(() => {
  const els = {
    loginView: document.getElementById('loginView'),
    loginForm: document.getElementById('loginForm'),
    loginUsername: document.getElementById('loginUsername'),
    loginPassword: document.getElementById('loginPassword'),
    loginPasswordStep: document.getElementById('loginPasswordStep'),
    loginMfaStep: document.getElementById('loginMfaStep'),
    adminMfaEnrollBox: document.getElementById('adminMfaEnrollBox'),
    adminMfaQr: document.getElementById('adminMfaQr'),
    adminMfaSecret: document.getElementById('adminMfaSecret'),
    loginMfaCode: document.getElementById('loginMfaCode'),
    loginMfaVerifyBtn: document.getElementById('loginMfaVerifyBtn'),
    loginError: document.getElementById('loginError'),
    appShell: document.getElementById('appShell'),
    adminIdentityText: document.getElementById('adminIdentityText'),
    consoleVersionText: document.getElementById('consoleVersionText'),
    navAdminAccounts: document.getElementById('navAdminAccounts'),
    changePasswordBtn: document.getElementById('changePasswordBtn'),
    logoutBtn: document.getElementById('logoutBtn'),
    globalBanner: document.getElementById('globalBanner'),
    refreshDashboardBtn: document.getElementById('refreshDashboardBtn'),
    enrollmentResult: document.getElementById('enrollmentResult'),
    // User detail drawer
    userDrawerBackdrop: document.getElementById('userDrawerBackdrop'),
    drawerUserTitle: document.getElementById('drawerUserTitle'),
    drawerUserSubtitle: document.getElementById('drawerUserSubtitle'),
    drawerBody: document.getElementById('drawerBody'),
    drawerCloseBtn: document.getElementById('drawerCloseBtn'),
    // Reusable confirmation modal
    confirmModalBackdrop: document.getElementById('confirmModalBackdrop'),
    confirmModalForm: document.getElementById('confirmModalForm'),
    confirmModalTitle: document.getElementById('confirmModalTitle'),
    confirmModalDesc: document.getElementById('confirmModalDesc'),
    confirmTypedGroup: document.getElementById('confirmTypedGroup'),
    confirmTypedLabel: document.getElementById('confirmTypedLabel'),
    confirmTypedInput: document.getElementById('confirmTypedInput'),
    confirmReasonGroup: document.getElementById('confirmReasonGroup'),
    confirmReasonLabel: document.getElementById('confirmReasonLabel'),
    confirmReasonInput: document.getElementById('confirmReasonInput'),
    confirmModalError: document.getElementById('confirmModalError'),
    confirmCancelBtn: document.getElementById('confirmCancelBtn'),
    confirmSubmitBtn: document.getElementById('confirmSubmitBtn'),
    // One-time secret reveal modal
    secretModalBackdrop: document.getElementById('secretModalBackdrop'),
    secretModalTitle: document.getElementById('secretModalTitle'),
    secretModalSubtitle: document.getElementById('secretModalSubtitle'),
    secretModalCountdown: document.getElementById('secretModalCountdown'),
    secretModalQrWrap: document.getElementById('secretModalQrWrap'),
    secretModalQrImg: document.getElementById('secretModalQrImg'),
    secretModalText: document.getElementById('secretModalText'),
    secretModalConfirmRow: document.getElementById('secretModalConfirmRow'),
    secretModalConfirmCode: document.getElementById('secretModalConfirmCode'),
    secretModalConfirmBtn: document.getElementById('secretModalConfirmBtn'),
    secretModalCopyBtn: document.getElementById('secretModalCopyBtn'),
    secretModalDoneBtn: document.getElementById('secretModalDoneBtn'),
    // Change password modal
    changePasswordBackdrop: document.getElementById('changePasswordBackdrop'),
    changePasswordForm: document.getElementById('changePasswordForm'),
    changePasswordTitle: document.getElementById('changePasswordTitle'),
    changePasswordSubtitle: document.getElementById('changePasswordSubtitle'),
    changePasswordError: document.getElementById('changePasswordError'),
    cpCurrentPassword: document.getElementById('cpCurrentPassword'),
    cpNewPassword: document.getElementById('cpNewPassword'),
    cpConfirmPassword: document.getElementById('cpConfirmPassword'),
    cpCancelBtn: document.getElementById('cpCancelBtn')
  };

  let currentAdmin = { username: '', role: 'Auditor', authSource: 'Local', mustChangePassword: false };
  let activeDrawerUserId = null;
  let pendingMfaEnroll = false;
  let activeTab = 'overview';
  let lastActivityMs = Date.now();
  let usersPage = 1;
  let machinesPage = 1;
  let auditPage = 1;
  const pageSize = 25;
  const auditPageSize = 50;

  function isSuperAdmin() {
    return currentAdmin && String(currentAdmin.role).toLowerCase() === 'superadmin';
  }

  function canWrite() {
    const r = String(currentAdmin?.role || '').toLowerCase();
    return r === 'superadmin' || r === 'operator';
  }

  function applyRoleGate(btn, requiredRole) {
    if (requiredRole === 'SuperAdmin' && !isSuperAdmin()) {
      btn.disabled = true;
      btn.title = 'SuperAdmin only';
    } else if (requiredRole === 'Operator' && !canWrite()) {
      btn.disabled = true;
      btn.title = 'Read-only Auditor role';
    }
    return btn;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearChildren(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function formatUtc(iso) {
    if (!iso) return '-';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '-';
    return d.toISOString().replace('T', ' ').slice(0, 19);
  }

  function showBanner(msg, isError) {
    els.globalBanner.textContent = msg;
    els.globalBanner.className = 'banner ' + (isError ? 'banner-err' : 'banner-ok');
    window.setTimeout(() => {
      els.globalBanner.className = 'banner hidden';
    }, 5000);
  }

  async function apiFetchWithMeta(url, options = {}) {
    lastActivityMs = Date.now();
    const expBanner = document.getElementById('sessionExpiryBanner');
    if (expBanner) expBanner.classList.add('hidden');
    const headers = Object.assign({ 'Accept': 'application/json' }, options.headers || {});
    const method = (options.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
      headers['X-DomainGate-Csrf'] = '1';
      if (options.body && !headers['Content-Type']) {
        headers['Content-Type'] = 'application/json';
      }
    }
    const res = await fetch(url, { ...options, method, headers, credentials: 'same-origin' });
    if (res.status === 401 && url !== '/api/v1/admin/login') {
      closeAllOverlays();
      showLogin();
      throw new Error('Authentication required');
    }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    if (!res.ok) {
      throw new Error((data && (data.error || data.message || data.detail)) || `Request failed (${res.status})`);
    }
    const totalHeader = res.headers.get('X-Total-Count');
    return { data, totalCount: totalHeader ? parseInt(totalHeader, 10) : null };
  }

  async function apiFetch(url, options = {}) {
    const { data } = await apiFetchWithMeta(url, options);
    return data;
  }

  // ---------- Reusable Confirmation Modal (zero window.confirm) ----------
  let confirmResolver = null;
  let confirmConfig = null;

  function openConfirmModal(cfg) {
    return new Promise((resolve) => {
      confirmResolver = resolve;
      confirmConfig = cfg;
      els.confirmModalTitle.textContent = cfg.title || 'Confirm action';
      els.confirmModalDesc.textContent = cfg.description || '';
      els.confirmSubmitBtn.textContent = cfg.confirmLabel || 'Confirm';
      els.confirmSubmitBtn.className = cfg.danger === false ? 'btn btn-primary' : 'btn btn-danger';
      els.confirmModalError.classList.add('hidden');
      els.confirmModalError.textContent = '';

      if (cfg.requireTypedMatch) {
        els.confirmTypedGroup.classList.remove('hidden');
        els.confirmTypedLabel.textContent = `Type "${cfg.requireTypedMatch}" to confirm`;
        els.confirmTypedInput.value = '';
        els.confirmTypedInput.placeholder = cfg.requireTypedMatch;
      } else {
        els.confirmTypedGroup.classList.add('hidden');
        els.confirmTypedInput.value = '';
      }

      if (cfg.requireReason) {
        els.confirmReasonGroup.classList.remove('hidden');
        els.confirmReasonLabel.textContent = cfg.reasonLabel || 'Reason / ticket number (required for audit log)';
        els.confirmReasonInput.value = '';
      } else {
        els.confirmReasonGroup.classList.add('hidden');
        els.confirmReasonInput.value = '';
      }

      els.confirmModalBackdrop.classList.remove('hidden');
      if (cfg.requireTypedMatch) els.confirmTypedInput.focus();
      else if (cfg.requireReason) els.confirmReasonInput.focus();
      else els.confirmSubmitBtn.focus();
    });
  }

  function closeConfirmModal(result) {
    els.confirmModalBackdrop.classList.add('hidden');
    const r = confirmResolver;
    confirmResolver = null;
    confirmConfig = null;
    if (r) r(result);
  }

  els.confirmCancelBtn.addEventListener('click', () => closeConfirmModal(null));
  els.confirmModalForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    if (!confirmConfig) return;
    if (confirmConfig.requireTypedMatch) {
      const typed = els.confirmTypedInput.value.trim();
      if (typed.toLowerCase() !== String(confirmConfig.requireTypedMatch).trim().toLowerCase()) {
        els.confirmModalError.textContent = `Please type "${confirmConfig.requireTypedMatch}" exactly to proceed.`;
        els.confirmModalError.classList.remove('hidden');
        return;
      }
    }
    const reason = els.confirmReasonInput.value.trim();
    if (confirmConfig.requireReason && !reason) {
      els.confirmModalError.textContent = 'A reason or ticket number is required.';
      els.confirmModalError.classList.remove('hidden');
      return;
    }
    closeConfirmModal({ confirmed: true, reason });
  });

  // ---------- One-Time Secret Reveal Modal (auto-clears on tab switch or 2-min timeout) ----------
  let secretTimerId = null;
  let secretConfirmHandler = null;

  function clearSecretModal() {
    if (secretTimerId !== null) {
      window.clearInterval(secretTimerId);
      secretTimerId = null;
    }
    secretConfirmHandler = null;
    els.secretModalTitle.textContent = 'One-time secret';
    els.secretModalSubtitle.textContent = '';
    els.secretModalText.textContent = '';
    els.secretModalQrImg.removeAttribute('src');
    els.secretModalQrWrap.classList.add('hidden');
    els.secretModalConfirmCode.value = '';
    els.secretModalConfirmRow.classList.add('hidden');
    els.secretModalBackdrop.classList.add('hidden');
  }

  function openSecretModal({ title, subtitle, secretText, qrDataUri, confirmTotpHandler }) {
    clearSecretModal();
    els.secretModalTitle.textContent = title || 'One-time secret';
    els.secretModalSubtitle.textContent = subtitle || 'Copy and store this value now. It clears automatically in 2 minutes or when you leave this tab.';
    els.secretModalText.textContent = secretText || '';

    if (qrDataUri) {
      els.secretModalQrImg.src = qrDataUri;
      els.secretModalQrWrap.classList.remove('hidden');
    }
    if (typeof confirmTotpHandler === 'function') {
      secretConfirmHandler = confirmTotpHandler;
      els.secretModalConfirmRow.classList.remove('hidden');
    }

    let remainingSec = 120;
    const renderTimer = () => {
      const m = String(Math.floor(remainingSec / 60)).padStart(2, '0');
      const s = String(remainingSec % 60).padStart(2, '0');
      els.secretModalCountdown.textContent = `${m}:${s}`;
    };
    renderTimer();
    secretTimerId = window.setInterval(() => {
      remainingSec--;
      if (remainingSec <= 0) {
        clearSecretModal();
        showBanner('Secret display cleared automatically after 2 minutes.', false);
      } else {
        renderTimer();
      }
    }, 1000);

    els.secretModalBackdrop.classList.remove('hidden');
  }

  els.secretModalCopyBtn.addEventListener('click', async () => {
    const text = els.secretModalText.textContent || '';
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showBanner('Copied to clipboard.', false);
    } catch {
      showBanner('Clipboard copy unavailable; select and copy manually.', true);
    }
  });
  els.secretModalDoneBtn.addEventListener('click', () => clearSecretModal());
  els.secretModalConfirmBtn.addEventListener('click', async () => {
    if (!secretConfirmHandler) return;
    const code = els.secretModalConfirmCode.value.trim();
    if (!code) return;
    try {
      await secretConfirmHandler(code);
      clearSecretModal();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  // ---------- Change My Password Modal ----------
  let changePasswordMandatory = false;

  function openChangePasswordModal(mandatory) {
    changePasswordMandatory = !!mandatory;
    els.changePasswordTitle.textContent = mandatory ? 'Change initial bootstrap password' : 'Change console password';
    els.changePasswordSubtitle.textContent = mandatory
      ? 'You signed in with the generated bootstrap password. Set a new password (minimum 12 characters) before continuing.'
      : 'Set a new console password of at least 12 characters.';
    els.changePasswordError.classList.add('hidden');
    els.changePasswordError.textContent = '';
    els.cpCurrentPassword.value = '';
    els.cpNewPassword.value = '';
    els.cpConfirmPassword.value = '';
    els.cpCancelBtn.classList.toggle('hidden', mandatory);
    els.changePasswordBackdrop.classList.remove('hidden');
    els.cpCurrentPassword.focus();
  }

  els.cpCancelBtn.addEventListener('click', () => {
    if (!changePasswordMandatory) els.changePasswordBackdrop.classList.add('hidden');
  });

  els.changePasswordBtn.addEventListener('click', () => openChangePasswordModal(false));

  els.changePasswordForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    els.changePasswordError.classList.add('hidden');
    const cur = els.cpCurrentPassword.value;
    const nw = els.cpNewPassword.value;
    const conf = els.cpConfirmPassword.value;
    if (nw.length < 12) {
      els.changePasswordError.textContent = 'New password must be at least 12 characters.';
      els.changePasswordError.classList.remove('hidden');
      return;
    }
    if (nw !== conf) {
      els.changePasswordError.textContent = 'New password and confirmation do not match.';
      els.changePasswordError.classList.remove('hidden');
      return;
    }
    try {
      await apiFetch('/api/v1/admin/me/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword: cur, newPassword: nw })
      });
      currentAdmin.mustChangePassword = false;
      changePasswordMandatory = false;
      els.changePasswordBackdrop.classList.add('hidden');
      showBanner('Console password updated.', false);
    } catch (err) {
      els.changePasswordError.textContent = err.message;
      els.changePasswordError.classList.remove('hidden');
    }
  });

  function closeAllOverlays() {
    clearSecretModal();
    closeConfirmModal(null);
    closeUserDrawer();
    els.changePasswordBackdrop.classList.add('hidden');
  }

  // ---------- Auth & Shell ----------
  function showLogin() {
    els.appShell.classList.add('hidden');
    els.loginView.classList.remove('hidden');
    els.loginPasswordStep.classList.remove('hidden');
    els.loginMfaStep.classList.add('hidden');
    els.adminMfaEnrollBox.classList.add('hidden');
    els.loginMfaCode.value = '';
    pendingMfaEnroll = false;
  }

  async function enterAdminMfaStep(needsEnrollment) {
    pendingMfaEnroll = needsEnrollment;
    els.loginPasswordStep.classList.add('hidden');
    els.loginMfaStep.classList.remove('hidden');
    if (needsEnrollment) {
      const prov = await apiFetch('/api/v1/admin/mfa/enroll', { method: 'POST' });
      els.adminMfaQr.src = prov.qrDataUri;
      els.adminMfaSecret.textContent = `Secret: ${prov.base32Secret}`;
      els.adminMfaEnrollBox.classList.remove('hidden');
    } else {
      els.adminMfaEnrollBox.classList.add('hidden');
    }
    els.loginMfaCode.focus();
  }

  function applyDefaultDomain(defaultDomain, dnsDomainName) {
    if (!defaultDomain) return;
    const userDom = document.getElementById('newUserDomain');
    const machDom = document.getElementById('machDomain');
    const adDom = document.getElementById('adDomainReadonly');
    const adBadge = document.getElementById('adDirectoryBadge');
    if (userDom) userDom.value = defaultDomain;
    if (machDom) machDom.value = defaultDomain;
    if (adDom) adDom.value = dnsDomainName ? `${defaultDomain} (${dnsDomainName})` : defaultDomain;
    if (adBadge) adBadge.textContent = dnsDomainName ? `${defaultDomain} / ${dnsDomainName}` : defaultDomain;
  }

  function applyRoleVisibility() {
    els.navAdminAccounts.classList.toggle('hidden', !isSuperAdmin());
    els.changePasswordBtn.classList.toggle('hidden', String(currentAdmin.authSource || 'Local').toLowerCase() !== 'local');

    const bgCheckbox = document.getElementById('newUserBreakGlass');
    if (bgCheckbox) {
      bgCheckbox.disabled = !isSuperAdmin();
      bgCheckbox.title = isSuperAdmin() ? '' : 'SuperAdmin only';
    }
    const createUserSubmit = document.querySelector('#createUserForm button[type="submit"]');
    if (createUserSubmit) applyRoleGate(createUserSubmit, 'Operator');
    const bulkSubmit = document.querySelector('#bulkOnboardForm button[type="submit"]');
    if (bulkSubmit) applyRoleGate(bulkSubmit, 'Operator');
    const policySubmit = document.querySelector('#createPolicyForm button[type="submit"]');
    if (policySubmit) applyRoleGate(policySubmit, 'SuperAdmin');
    const regMachSubmit = document.getElementById('registerMachineSubmitBtn');
    if (regMachSubmit) applyRoleGate(regMachSubmit, 'Operator');
    const revokeWebAppsBtn = document.getElementById('btnRevokeAllWebApps');
    if (revokeWebAppsBtn) applyRoleGate(revokeWebAppsBtn, 'SuperAdmin');
  }

  function showApp(user) {
    currentAdmin = user;
    els.loginView.classList.add('hidden');
    els.appShell.classList.remove('hidden');
    els.adminIdentityText.textContent = `${user.username} (${user.role})`;
    if (els.consoleVersionText && user.serverVersion) {
      els.consoleVersionText.textContent = `DomainGate v${user.serverVersion}`;
    }
    if (user.defaultDomain) applyDefaultDomain(user.defaultDomain, user.dnsDomainName);
    applyRoleVisibility();
    if (user.mustChangePassword) {
      openChangePasswordModal(true);
    }
  }

  function outcomeTag(outcome) {
    const okSet = new Set(['Succeeded', 'Approved', 'Confirmed', 'BypassBreakGlass']);
    const warnSet = new Set(['Pending', 'EnrollRequired', 'GraceBypass', 'RequireMfa']);
    const cls = okSet.has(outcome) ? 'tag tag-ok' : warnSet.has(outcome) ? 'tag tag-warn' : 'tag tag-err';
    return el('span', cls, outcome);
  }

  function switchTab(tabName) {
    activeTab = tabName;
    clearSecretModal();
    if (els.enrollmentResult) {
      clearChildren(els.enrollmentResult);
      els.enrollmentResult.classList.add('hidden');
    }
    const bulkRes = document.getElementById('bulkOnboardResult');
    if (bulkRes) {
      clearChildren(bulkRes);
      bulkRes.classList.add('hidden');
    }
    document.querySelectorAll('.nav-item[data-tab]').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.tab === tabName);
    });
    document.querySelectorAll('.tab-view').forEach(sec => {
      sec.classList.toggle('hidden', sec.id !== `tab-${tabName}`);
    });
    if (tabName === 'overview') loadDashboard();
    if (tabName === 'users') { loadAdUsers(); loadUsers(); }
    if (tabName === 'policies') loadPolicies();
    if (tabName === 'machines') loadMachines();
    if (tabName === 'audit') loadAudit();
    if (tabName === 'admins' && isSuperAdmin()) loadAdmins();
  }

  // ---------- Overview ----------
  async function loadDashboard() {
    try {
      const data = await apiFetch('/api/v1/admin/dashboard');
      if (data.directory && data.directory.defaultDomain) {
        applyDefaultDomain(data.directory.defaultDomain, data.directory.dnsDomainName);
      }
      if (data.systemHealth) {
        const sh = data.systemHealth;
        const sv = document.getElementById('healthServerVer');
        const db = document.getElementById('healthDbSchema');
        const ad = document.getElementById('healthAdMode');
        const ag = document.getElementById('healthAgents');
        if (sv) sv.textContent = `v${sh.serverVersion} · ${formatUtc(sh.serverUtc)} UTC`;
        if (db) db.textContent = `${sh.databaseProvider} (${sh.schemaStatus})`;
        if (ad) ad.textContent = `${sh.adMode} · ${sh.adDomain}`;
        if (ag) {
          ag.textContent = sh.outdatedMachinesCount > 0
            ? `${sh.outdatedMachinesCount} outdated (expect v${sh.expectedAgentVersion})`
            : `All current (v${sh.expectedAgentVersion})`;
        }
      }
      const rlEl = document.getElementById('healthRelay');
      if (rlEl && data.relay) {
        const r = data.relay;
        if (!r.configured) {
          rlEl.textContent = 'Not configured';
        } else if (r.connected) {
          const hb = r.lastHeartbeatAtUtc ? formatUtc(r.lastHeartbeatAtUtc) : 'live';
          rlEl.textContent = `Connected · ${hb}`;
        } else {
          rlEl.textContent = 'Reconnecting…';
        }
        rlEl.title = `Tenant: ${r.tenantId || 'default'} | Fingerprint: ${r.serverSigningKeyFingerprint || '-'}${r.lastError ? ' | Error: ' + r.lastError : ''}`;
      }
      const m = data.metrics;
      document.getElementById('metricEnrolled').textContent = String(m.enrolledUsers);
      document.getElementById('metricTotalUsers').textContent = `${m.totalUsers} tracked, ${m.breakGlassUsers} break-glass`;
      document.getElementById('metricAuthTotal').textContent = String(m.authTotal24h);
      document.getElementById('metricAuthSplit').textContent = `${m.authSucceeded24h} succeeded, ${m.authFailed24h} failed`;
      document.getElementById('metricMachines').textContent = String(m.activeMachines);
      document.getElementById('metricPolicies').textContent = `${m.enabledPolicies} enabled policies`;
      document.getElementById('metricPkinitMode').textContent = m.pkinitEnabled ? 'Phase 2' : 'Phase 1';
      document.getElementById('metricPkinitMeta').textContent = m.pkinitEnabled ? 'PKINIT passwordless active' : 'Password + 2FA active';

      const enrollSum = document.getElementById('metricEnrollmentSummary');
      const enrollPct = Math.max(0, Math.min(100, Number(m.enrollmentPercent ?? 0)));
      if (enrollSum) enrollSum.textContent = `${enrollPct}% enrolled`;
      const enrollBar = document.getElementById('metricEnrollBarFill');
      if (enrollBar) enrollBar.style.width = `${enrollPct}%`;

      const authTotal = Number(m.authTotal24h ?? 0);
      const authOkPct = authTotal > 0 ? Math.min(100, Math.round((Number(m.authSucceeded24h ?? 0) / authTotal) * 100)) : 0;
      const authFailPct = authTotal > 0 ? Math.min(100 - authOkPct, Math.round((Number(m.authFailed24h ?? 0) / authTotal) * 100)) : 0;
      const authOkBar = document.getElementById('metricAuthOkBar');
      const authFailBar = document.getElementById('metricAuthFailBar');
      if (authOkBar) authOkBar.style.width = `${authOkPct}%`;
      if (authFailBar) authFailBar.style.width = `${authFailPct}%`;
      const pendingMach = document.getElementById('metricPendingMachines');
      if (pendingMach) {
        const totalPending = Number(m.pendingMachineApprovals ?? 0) + Number(m.pendingPushDeviceApprovals ?? 0);
        pendingMach.textContent = `${totalPending} pending approvals`;
      }

      const pendingPwaPanel = document.getElementById('pendingPwaApprovalsPanel');
      const pendingPwaBody = document.getElementById('overviewPendingPwaBody');
      const pendingPwas = data.pendingPushDeviceApprovals || [];
      if (pendingPwaPanel && pendingPwaBody) {
        clearChildren(pendingPwaBody);
        pendingPwaPanel.classList.toggle('hidden', pendingPwas.length === 0);
        for (const dev of pendingPwas) {
          const tr = el('tr');
          tr.appendChild(el('td', 'mono', dev.account));
          tr.appendChild(el('td', '', dev.deviceName));
          tr.appendChild(el('td', 'mono', dev.signingKeyFingerprint || '-'));
          tr.appendChild(el('td', 'mono', formatUtc(dev.createdAtUtc)));
          const tdAct = el('td');
          const wrap = el('div', 'row-actions');
          const btnApp = applyRoleGate(el('button', 'btn btn-sm btn-primary', 'Approve'), 'SuperAdmin');
          btnApp.type = 'button';
          btnApp.addEventListener('click', async () => {
            const c = await openConfirmModal({
              title: `Approve privileged web-app device for ${dev.account}`,
              description: `Call ${dev.account} out-of-band and verify their phone displays this exact signing-key fingerprint before approving:\n\n${dev.signingKeyFingerprint || '-'}\n\nSelf-approval is blocked by policy.`,
              confirmLabel: 'Approve device',
              danger: false
            });
            if (!c) return;
            try {
              await apiFetch(`/api/v1/admin/push-devices/${dev.id}/approve`, { method: 'POST', body: JSON.stringify({}) });
              showBanner(`Approved privileged web-app device "${dev.deviceName}" for ${dev.account}.`, false);
              await Promise.all([loadDashboard(), loadUsers()]);
            } catch (err) { showBanner(err.message, true); }
          });
          const btnRej = applyRoleGate(el('button', 'btn btn-sm btn-danger', 'Reject'), 'SuperAdmin');
          btnRej.type = 'button';
          btnRej.addEventListener('click', async () => {
            const c = await openConfirmModal({
              title: `Reject privileged web-app device for ${dev.account}`,
              description: `Reject pending device "${dev.deviceName}" (${dev.signingKeyFingerprint || '-'})?`,
              confirmLabel: 'Reject device',
              danger: true
            });
            if (!c) return;
            try {
              await apiFetch(`/api/v1/admin/push-devices/${dev.id}/reject`, { method: 'POST', body: JSON.stringify({}) });
              showBanner(`Rejected pending web-app device "${dev.deviceName}" for ${dev.account}.`, false);
              await Promise.all([loadDashboard(), loadUsers()]);
            } catch (err) { showBanner(err.message, true); }
          });
          wrap.appendChild(btnApp);
          wrap.appendChild(btnRej);
          tdAct.appendChild(wrap);
          tr.appendChild(tdAct);
          pendingPwaBody.appendChild(tr);
        }
      }

      const silentBody = document.getElementById('overviewSilentMachinesBody');
      if (silentBody) {
        clearChildren(silentBody);
        const list = data.silentMachines || [];
        if (!list.length) {
          const tr = el('tr');
          const td = el('td', 'empty-state', 'All active endpoints checked in within the last 24 hours.');
          td.colSpan = 2;
          tr.appendChild(td);
          silentBody.appendChild(tr);
        } else {
          for (const sm of list) {
            const tr = el('tr');
            tr.appendChild(el('td', 'mono', `${sm.domain}\\${sm.machineName}`));
            tr.appendChild(el('td', 'mono', sm.lastSeenAtUtc ? formatUtc(sm.lastSeenAtUtc) : 'Never'));
            silentBody.appendChild(tr);
          }
        }
      }

      const lockBody = document.getElementById('overviewLockoutsBody');
      if (lockBody) {
        clearChildren(lockBody);
        const list = data.lockedAccounts || [];
        if (!list.length) {
          const tr = el('tr');
          const td = el('td', 'empty-state', 'No active account lockouts.');
          td.colSpan = 4;
          tr.appendChild(td);
          lockBody.appendChild(tr);
        } else {
          for (const lk of list) {
            const kind = lk.kind || '';
            const remMin = Math.max(1, Math.ceil((lk.remainingSeconds ?? 0) / 60));
            const tr = el('tr');
            tr.appendChild(el('td', 'mono', lk.account));
            tr.appendChild(el('td', '', kind || '-'));
            tr.appendChild(el('td', 'mono', `${remMin} min`));
            const tdAct = el('td');
            if (kind === 'User') {
              const btn = applyRoleGate(el('button', 'btn btn-sm', 'Unlock'), 'Operator');
              btn.type = 'button';
              btn.addEventListener('click', async () => {
                const c = await openConfirmModal({
                  title: `Unlock ${lk.account}`,
                  description: 'Clear failed login counter and remove the active MFA lockout for this user?',
                  confirmLabel: 'Unlock user',
                  danger: false
                });
                if (!c) return;
                try {
                  await apiFetch(`/api/v1/admin/users/${lk.id}`, {
                    method: 'PATCH',
                    body: JSON.stringify({ unlockAccount: true, reason: 'Unlocked from overview' })
                  });
                  showBanner(`Unlocked ${lk.account}`, false);
                  loadDashboard();
                } catch (err) { showBanner(err.message, true); }
              });
              tdAct.appendChild(btn);
            } else {
              tdAct.appendChild(el('span', 'stat-meta', 'Manage in Admin accounts'));
            }
            tr.appendChild(tdAct);
            lockBody.appendChild(tr);
          }
        }
      }

      const auditBody = document.getElementById('overviewAuditBody');
      const recentAudit = data.recentAudit || [];
      clearChildren(auditBody);
      if (!recentAudit.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No authentication events recorded yet.');
        td.colSpan = 6;
        tr.appendChild(td);
        auditBody.appendChild(tr);
      } else {
        for (const ev of recentAudit) {
          const tr = el('tr');
          tr.appendChild(el('td', 'mono', formatUtc(ev.timestampUtc)));
          tr.appendChild(el('td', 'mono', `${ev.domain}\\${ev.username}`));
          tr.appendChild(el('td', 'mono', ev.machineName));
          tr.appendChild(el('td', '', ev.scenario));
          tr.appendChild(el('td', '', ev.factorUsed || '-'));
          const tdOut = el('td');
          tdOut.appendChild(outcomeTag(ev.outcome));
          tr.appendChild(tdOut);
          auditBody.appendChild(tr);
        }
      }

      const pushBody = document.getElementById('overviewPushBody');
      const recentChallenges = data.recentChallenges || [];
      clearChildren(pushBody);
      if (!recentChallenges.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No push challenges recorded yet.');
        td.colSpan = 3;
        tr.appendChild(td);
        pushBody.appendChild(tr);
      } else {
        for (const p of recentChallenges) {
          const tr = el('tr');
          tr.appendChild(el('td', 'mono', p.user));
          tr.appendChild(el('td', 'mono', p.machineName));
          const tdSt = el('td');
          tdSt.appendChild(outcomeTag(p.status));
          tr.appendChild(tdSt);
          pushBody.appendChild(tr);
        }
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  // ---------- AD User Search ----------
  async function loadAdUsers() {
    const body = document.getElementById('adSearchResultsBody');
    if (!body) return;
    try {
      const q = (document.getElementById('adUserSearchInput')?.value || '').trim();
      const params = new URLSearchParams();
      if (q) params.set('q', q);
      const data = await apiFetch('/api/v1/admin/ad/users' + (params.toString() ? '?' + params.toString() : ''));
      if (data.domain) applyDefaultDomain(data.domain, data.dnsDomainName);

      clearChildren(body);
      if (!data.users || !data.users.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No matching Active Directory accounts found.');
        td.colSpan = 4;
        tr.appendChild(td);
        body.appendChild(tr);
        return;
      }

      for (const u of data.users) {
        const tr = el('tr');
        tr.appendChild(el('td', 'mono', `${u.domain}\\${u.samAccountName}`));
        tr.appendChild(el('td', '', u.displayName || '-'));
        const tdSt = el('td');
        tdSt.appendChild(el('span', u.isEnabled ? 'tag tag-ok' : 'tag tag-err', u.isEnabled ? 'Enabled' : 'Disabled'));
        if (u.alreadyTracked) {
          tdSt.appendChild(document.createTextNode(' '));
          tdSt.appendChild(el('span', 'tag tag-accent', u.totpCount > 0 ? '2FA enrolled' : 'Tracked'));
        }
        tr.appendChild(tdSt);

        const tdAct = el('td');
        const btn = applyRoleGate(el('button', 'btn btn-sm', u.alreadyTracked ? 'Select' : 'Select for 2FA'), 'Operator');
        btn.type = 'button';
        btn.addEventListener('click', () => {
          document.getElementById('newUserDomain').value = u.domain;
          document.getElementById('newUserSam').value = u.samAccountName;
          document.getElementById('newUserDisplay').value = u.displayName || '';
          document.getElementById('newUserBreakGlass').checked = !!u.isBreakGlass;
          showBanner(`Selected ${u.domain}\\${u.samAccountName}. Click "Enable 2FA for user" to add/update.`, false);
        });
        tdAct.appendChild(btn);
        tr.appendChild(tdAct);
        body.appendChild(tr);
      }
    } catch (err) {
      clearChildren(body);
      const tr = el('tr');
      const td = el('td', 'empty-state', err.message);
      td.colSpan = 4;
      tr.appendChild(td);
      body.appendChild(tr);
    }
  }

  // ---------- Users Table (U1 + U2 search, quick filters & server-side paging) ----------
  async function loadUsers() {
    try {
      const q = (document.getElementById('usersSearchInput')?.value || '').trim();
      const filter = document.getElementById('usersQuickFilter')?.value || '';
      const params = new URLSearchParams({ page: String(usersPage), pageSize: String(pageSize) });
      if (q) params.set('q', q);
      if (filter) params.set('filter', filter);
      const { data: users, totalCount } = await apiFetchWithMeta('/api/v1/admin/users?' + params.toString());
      const total = totalCount ?? users.length;
      const maxPage = Math.max(1, Math.ceil(total / pageSize));
      if (usersPage > maxPage) { usersPage = maxPage; return loadUsers(); }
      const cntEl = document.getElementById('usersCountMeta');
      const pgEl = document.getElementById('usersPageInfo');
      const prevBtn = document.getElementById('usersPrevBtn');
      const nextBtn = document.getElementById('usersNextBtn');
      if (cntEl) cntEl.textContent = `${total} user(s)`;
      if (pgEl) pgEl.textContent = `Page ${usersPage} of ${maxPage}`;
      if (prevBtn) prevBtn.disabled = usersPage <= 1;
      if (nextBtn) nextBtn.disabled = usersPage >= maxPage;

      const body = document.getElementById('usersTableBody');
      clearChildren(body);
      if (!users.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No matching users.');
        td.colSpan = 4;
        tr.appendChild(td);
        return;
      }

      for (const u of users) {
        const tr = el('tr', 'row-clickable');
        tr.tabIndex = 0;
        tr.addEventListener('click', () => openUserDrawer(u.id));
        tr.addEventListener('keydown', (ev) => {
          if (ev.key === 'Enter' || ev.key === ' ') {
            ev.preventDefault();
            openUserDrawer(u.id);
          }
        });

        const tdAcct = el('td');
        tdAcct.appendChild(el('div', 'mono', `${u.domain}\\${u.samAccountName}`));
        tdAcct.appendChild(el('div', 'stat-meta', u.displayName || '-'));
        tr.appendChild(tdAcct);

        const tdFac = el('td');
        const parts = [];
        if (u.totpCount > 0) parts.push(`${u.totpCount} TOTP`);
        if (u.pushDeviceCount > 0) parts.push(`${u.pushDeviceCount} Push`);
        if (u.unusedRecoveryCodes > 0) parts.push(`${u.unusedRecoveryCodes} Recovery`);
        tdFac.appendChild(el('span', parts.length ? 'tag tag-ok' : 'tag tag-warn', parts.length ? parts.join(' / ') : 'Not enrolled'));
        if (u.hasActiveLoginInvite) {
          tdFac.appendChild(document.createTextNode(' '));
          tdFac.appendChild(el('span', 'tag tag-accent', 'QR invite active'));
        }
        if (u.hasActiveTemporaryBypass) {
          tdFac.appendChild(document.createTextNode(' '));
          tdFac.appendChild(el('span', 'tag tag-warn', 'Bypass active'));
        }
        tr.appendChild(tdFac);

        const tdStatus = el('td');
        if (u.isBreakGlass) {
          tdStatus.appendChild(el('span', 'tag tag-warn', 'Break-glass'));
        } else if (u.isDisabled) {
          tdStatus.appendChild(el('span', 'tag tag-err', 'Disabled'));
        } else if (u.lockoutUntilUtc && new Date(u.lockoutUntilUtc) > new Date()) {
          tdStatus.appendChild(el('span', 'tag tag-err', 'Locked out'));
        } else {
          tdStatus.appendChild(el('span', 'tag tag-ok', 'Active'));
        }
        tr.appendChild(tdStatus);

        tr.appendChild(el('td', 'mono', formatUtc(u.lastAuthenticatedAtUtc)));
        body.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  // ---------- User Detail Drawer (U1 + C2 + C4 + U4) ----------
  function closeUserDrawer() {
    activeDrawerUserId = null;
    els.userDrawerBackdrop.classList.add('hidden');
    clearChildren(els.drawerBody);
  }

  els.drawerCloseBtn.addEventListener('click', closeUserDrawer);
  els.userDrawerBackdrop.addEventListener('click', (ev) => {
    if (ev.target === els.userDrawerBackdrop) closeUserDrawer();
  });

  async function openUserDrawer(userId) {
    activeDrawerUserId = userId;
    els.userDrawerBackdrop.classList.remove('hidden');
    clearChildren(els.drawerBody);
    els.drawerBody.appendChild(el('div', 'empty-state', 'Loading account details...'));

    try {
      const u = await apiFetch(`/api/v1/admin/users/${userId}`);
      if (activeDrawerUserId !== userId) return;
      renderUserDrawer(u);
    } catch (err) {
      clearChildren(els.drawerBody);
      els.drawerBody.appendChild(el('div', 'banner banner-err', err.message));
    }
  }

  function renderUserDrawer(u) {
    const fullAccount = `${u.domain}\\${u.samAccountName}`;
    els.drawerUserTitle.textContent = fullAccount;
    els.drawerUserSubtitle.textContent = `${u.displayName || '-'} · Last sign-in: ${formatUtc(u.lastAuthenticatedAtUtc)}`;
    clearChildren(els.drawerBody);

    // 1. Factors section (C2: revoke TOTP, revoke Push device, regenerate recovery codes)
    const secFactors = el('section', 'drawer-section');
    const facHdr = el('div', 'drawer-section-header');
    facHdr.appendChild(el('h3', 'drawer-section-title', 'Enrolled factors'));
    const btnRec = applyRoleGate(el('button', 'btn btn-sm', `Regenerate recovery codes (${u.unusedRecoveryCodes} left)`), 'Operator');
    btnRec.type = 'button';
    btnRec.addEventListener('click', async () => {
      const c = await openConfirmModal({
        title: `Regenerate recovery codes for ${fullAccount}`,
        description: 'Any existing unused recovery codes for this user will be invalidated and replaced with 10 new single-use codes.',
        confirmLabel: 'Generate 10 codes',
        danger: false
      });
      if (!c) return;
      try {
        const res = await apiFetch(`/api/v1/admin/users/${u.id}/recovery-codes`, { method: 'POST' });
        openSecretModal({
          title: `Recovery codes for ${fullAccount}`,
          subtitle: 'Only Argon2id hashes are stored by the server. Store these offline now.',
          secretText: res.codes.join('\n')
        });
        await Promise.all([loadUsers(), openUserDrawer(u.id)]);
      } catch (err) { showBanner(err.message, true); }
    });
    facHdr.appendChild(btnRec);
    secFactors.appendChild(facHdr);

    if (!u.totpEnrollments.length && !u.pushDevices.length) {
      secFactors.appendChild(el('div', 'stat-meta', 'No active TOTP authenticators or push devices enrolled.'));
    }

    for (const t of u.totpEnrollments) {
      const row = el('div', 'factor-row');
      const info = el('div');
      info.appendChild(el('div', '', `TOTP: ${t.label} (${t.isConfirmed ? 'Confirmed' : 'Pending confirmation'})`));
      info.appendChild(el('div', 'stat-meta mono', `Added ${formatUtc(t.createdAtUtc)}`));
      row.appendChild(info);
      const btnRev = applyRoleGate(el('button', 'btn btn-sm btn-danger', 'Revoke'), 'SuperAdmin');
      btnRev.type = 'button';
      btnRev.addEventListener('click', async () => {
        const c = await openConfirmModal({
          title: `Revoke TOTP authenticator for ${fullAccount}`,
          description: `Deactivate "${t.label}"? The user will no longer be able to sign in with codes from this authenticator.`,
          confirmLabel: 'Revoke TOTP',
          danger: true
        });
        if (!c) return;
        try {
          await apiFetch(`/api/v1/admin/users/${u.id}/totp/${t.id}`, { method: 'DELETE' });
          showBanner(`Revoked TOTP "${t.label}" for ${fullAccount}`, false);
          await Promise.all([loadUsers(), openUserDrawer(u.id)]);
        } catch (err) { showBanner(err.message, true); }
      });
      row.appendChild(btnRev);
      secFactors.appendChild(row);
    }

    for (const d of u.pushDevices) {
      const row = el('div', 'factor-row');
      const info = el('div');
      const titleLine = el('div', 'row-actions');
      titleLine.appendChild(el('span', '', `Push device: ${d.deviceName}`));
      const isPwa = String(d.platform || '').toLowerCase() === 'pwa';
      const isPending = String(d.approvalStatus || '').toLowerCase() === 'pending';
      titleLine.appendChild(el('span', isPwa ? 'tag tag-warn' : 'tag tag-ok', isPwa ? 'Web App (WebAuthn)' : 'Native Android'));
      if (isPending) {
        titleLine.appendChild(el('span', 'tag tag-warn', 'Pending admin approval'));
      }
      info.appendChild(titleLine);
      if (d.signingKeyFingerprint && d.signingKeyFingerprint !== '-') {
        info.appendChild(el('div', 'stat-meta mono', `Key: ${d.signingKeyFingerprint}`));
      }
      info.appendChild(el('div', 'stat-meta mono', isPending ? `Requested ${formatUtc(d.createdAtUtc)}` : `Last seen ${formatUtc(d.lastSeenAtUtc)}`));
      row.appendChild(info);

      const actWrap = el('div', 'row-actions');
      if (isPending) {
        const btnApp = applyRoleGate(el('button', 'btn btn-sm btn-primary', 'Approve'), 'SuperAdmin');
        btnApp.type = 'button';
        btnApp.addEventListener('click', async () => {
          const c = await openConfirmModal({
            title: `Approve privileged web-app device for ${fullAccount}`,
            description: `Compare this signing-key fingerprint with ${fullAccount} out-of-band before approving:\n\n${d.signingKeyFingerprint || '-'}\n\nSelf-approval is blocked.`,
            confirmLabel: 'Approve device',
            danger: false
          });
          if (!c) return;
          try {
            await apiFetch(`/api/v1/admin/push-devices/${d.id}/approve`, { method: 'POST', body: JSON.stringify({}) });
            showBanner(`Approved push device "${d.deviceName}" for ${fullAccount}`, false);
            await Promise.all([loadDashboard(), loadUsers(), openUserDrawer(u.id)]);
          } catch (err) { showBanner(err.message, true); }
        });
        const btnRej = applyRoleGate(el('button', 'btn btn-sm btn-danger', 'Reject'), 'SuperAdmin');
        btnRej.type = 'button';
        btnRej.addEventListener('click', async () => {
          const c = await openConfirmModal({
            title: `Reject pending web-app device for ${fullAccount}`,
            description: `Reject "${d.deviceName}" (${d.signingKeyFingerprint || '-'})?`,
            confirmLabel: 'Reject device',
            danger: true
          });
          if (!c) return;
          try {
            await apiFetch(`/api/v1/admin/push-devices/${d.id}/reject`, { method: 'POST', body: JSON.stringify({}) });
            showBanner(`Rejected pending push device "${d.deviceName}" for ${fullAccount}`, false);
            await Promise.all([loadDashboard(), loadUsers(), openUserDrawer(u.id)]);
          } catch (err) { showBanner(err.message, true); }
        });
        actWrap.appendChild(btnApp);
        actWrap.appendChild(btnRej);
      } else {
        const btnRev = applyRoleGate(el('button', 'btn btn-sm btn-danger', 'Revoke'), 'SuperAdmin');
        btnRev.type = 'button';
        btnRev.addEventListener('click', async () => {
          const c = await openConfirmModal({
            title: `Remove push device for ${fullAccount}`,
            description: `Revoke "${d.deviceName}"? Push approvals from this phone will be rejected immediately.`,
            confirmLabel: 'Remove device',
            danger: true
          });
          if (!c) return;
          try {
            await apiFetch(`/api/v1/admin/users/${u.id}/push-devices/${d.id}`, { method: 'DELETE' });
            showBanner(`Removed push device "${d.deviceName}" for ${fullAccount}`, false);
            await Promise.all([loadUsers(), openUserDrawer(u.id)]);
          } catch (err) { showBanner(err.message, true); }
        });
        actWrap.appendChild(btnRev);
      }
      row.appendChild(actWrap);
      secFactors.appendChild(row);
    }
    els.drawerBody.appendChild(secFactors);

    // 2. Invites & Codes section (default: Login QR Invite & Push Pairing; Advanced: Admin-provisioned TOTP)
    const secInv = el('section', 'drawer-section');
    secInv.appendChild(el('h3', 'drawer-section-title', 'Invites & enrollment'));

    const invRow = el('div', 'row-actions');
    const btnInvite = applyRoleGate(el('button', 'btn btn-sm btn-primary', 'Issue login-screen QR invite (24h)'), 'Operator');
    btnInvite.type = 'button';
    btnInvite.addEventListener('click', async () => {
      try {
        const res = await apiFetch(`/api/v1/admin/users/${u.id}/login-enrollment-invite`, {
          method: 'POST',
          body: JSON.stringify({ ttlHours: 24 })
        });
        const warn = res.anyPolicyAllowsLoginEnrollment === false
          ? '\n\nWarning: No enabled policy currently allows login-screen QR enrollment.'
          : '';
        openSecretModal({
          title: `One-time login QR invite for ${fullAccount}`,
          subtitle: `Expires UTC: ${formatUtc(res.expiresAtUtc)}. User enters this code on the Windows/RDP sign-in screen to enroll their own phone without exposing the TOTP secret to admins.`,
          secretText: `Invite code: ${res.inviteCode}${warn}`
        });
        await Promise.all([loadUsers(), openUserDrawer(u.id)]);
      } catch (err) { showBanner(err.message, true); }
    });
    invRow.appendChild(btnInvite);

    if (u.hasActiveLoginInvite) {
      const btnCancelInv = applyRoleGate(el('button', 'btn btn-sm btn-danger', 'Cancel login invite'), 'Operator');
      btnCancelInv.type = 'button';
      btnCancelInv.addEventListener('click', async () => {
        const c = await openConfirmModal({
          title: `Cancel login QR invite for ${fullAccount}`,
          description: 'Invalidate the active one-time login-screen enrollment invite code?',
          confirmLabel: 'Cancel invite',
          danger: true
        });
        if (!c) return;
        try {
          await apiFetch(`/api/v1/admin/users/${u.id}/login-enrollment-invite`, { method: 'DELETE' });
          showBanner(`Cancelled login invite for ${fullAccount}`, false);
          await Promise.all([loadUsers(), openUserDrawer(u.id)]);
        } catch (err) { showBanner(err.message, true); }
      });
      invRow.appendChild(btnCancelInv);
    }

    const btnPair = applyRoleGate(el('button', 'btn btn-sm', 'Issue phone pairing code (15m)'), 'Operator');
    btnPair.type = 'button';
    btnPair.addEventListener('click', async () => {
      try {
        const res = await apiFetch(`/api/v1/admin/users/${u.id}/push-pairing-code`, {
          method: 'POST',
          body: JSON.stringify({ validMinutes: 15 })
        });
        const pwaLine = res.pwaPairingUrl
          ? `\niPhone / Android PWA Link: ${res.pwaPairingUrl}`
          : '\nWeb-app (PWA) pairing: Disabled by policy for this account (use Native Android app or TOTP).';
        openSecretModal({
          title: `Mobile Authenticator pairing QR for ${fullAccount}`,
          subtitle: `Expires UTC: ${formatUtc(res.expiresAtUtc)}. Scan this QR code in the DomainGate Authenticator app (Server key fingerprint: ${res.serverKeyFingerprint || '-'}).`,
          qrDataUri: res.pairingQrDataUri || null,
          secretText: `Domain: ${res.domain}\nUsername: ${res.username}\nPairing code: ${res.pairingCode}\nRelay URL: ${res.relayUrl || '(configure DomainGate:Relay:Url)'}\nTenant ID: ${res.tenantId || 'default'}\nServer key fingerprint: ${res.serverKeyFingerprint || '-'}\nPairing URI: ${res.pairingQrUri || ''}${pwaLine}`
        });
        await Promise.all([loadUsers(), openUserDrawer(u.id)]);
      } catch (err) { showBanner(err.message, true); }
    });
    invRow.appendChild(btnPair);

    if (u.hasActivePushPairingCode) {
      const btnCancelPair = applyRoleGate(el('button', 'btn btn-sm btn-danger', 'Cancel pairing code'), 'Operator');
      btnCancelPair.type = 'button';
      btnCancelPair.addEventListener('click', async () => {
        const c = await openConfirmModal({
          title: `Cancel phone pairing code for ${fullAccount}`,
          description: 'Invalidate the active Companion Push pairing code?',
          confirmLabel: 'Cancel pairing code',
          danger: true
        });
        if (!c) return;
        try {
          await apiFetch(`/api/v1/admin/users/${u.id}/push-pairing-code`, { method: 'DELETE' });
          showBanner(`Cancelled pairing code for ${fullAccount}`, false);
          await Promise.all([loadUsers(), openUserDrawer(u.id)]);
        } catch (err) { showBanner(err.message, true); }
      });
      invRow.appendChild(btnCancelPair);
    }
    secInv.appendChild(invRow);

    if (u.hasActiveLoginInvite) {
      secInv.appendChild(el('div', 'stat-meta mono', `Active login invite expires UTC: ${formatUtc(u.loginInviteExpiresAtUtc)}`));
    }
    if (u.hasActivePushPairingCode) {
      secInv.appendChild(el('div', 'stat-meta mono', `Active push pairing code expires UTC: ${formatUtc(u.pushPairingCodeExpiresAtUtc)}`));
    }

    // C4: Admin-provisioned TOTP behind Advanced disclosure
    const advTotp = el('details', 'advanced-details');
    advTotp.appendChild(el('summary', '', 'Advanced: admin-provisioned TOTP (secret visible to admin)'));
    advTotp.appendChild(el('p', 'stat-meta', 'Prefer login-screen QR invites so only the user sees the TOTP seed. Admin-provisioned enrollments are recorded separately in the audit log.'));
    const btnAdminTotp = applyRoleGate(el('button', 'btn btn-sm', 'Provision TOTP in console'), 'Operator');
    btnAdminTotp.type = 'button';
    btnAdminTotp.addEventListener('click', async () => {
      try {
        const res = await apiFetch(`/api/v1/admin/users/${u.id}/totp`, {
          method: 'POST',
          body: JSON.stringify({ label: 'Authenticator' })
        });
        openSecretModal({
          title: `Admin-provisioned TOTP for ${fullAccount}`,
          subtitle: 'Scan the QR code and enter the 6-digit code below to activate. This event is audited as TotpAdminProvisioned.',
          secretText: `Base32 secret: ${res.base32Secret}\nURI: ${res.otpAuthUri}`,
          qrDataUri: res.qrDataUri,
          confirmTotpHandler: async (code) => {
            await apiFetch(`/api/v1/admin/users/${u.id}/totp/${res.enrollmentId}/confirm`, {
              method: 'POST',
              body: JSON.stringify({ code })
            });
            showBanner(`TOTP confirmed for ${fullAccount}`, false);
            await Promise.all([loadUsers(), openUserDrawer(u.id)]);
          }
        });
      } catch (err) { showBanner(err.message, true); }
    });
    advTotp.appendChild(btnAdminTotp);
    secInv.appendChild(advTotp);
    els.drawerBody.appendChild(secInv);

    // 3. Temporary Bypass section (U4: real inline form, zero window.prompt; C2: revoke bypass)
    const secBypass = el('section', 'drawer-section');
    const byHdr = el('div', 'drawer-section-header');
    byHdr.appendChild(el('h3', 'drawer-section-title', 'Temporary MFA bypass'));
    if (u.hasActiveTemporaryBypass) {
      const btnRevBypass = applyRoleGate(el('button', 'btn btn-sm btn-danger', 'Revoke active bypass'), 'Operator');
      btnRevBypass.type = 'button';
      btnRevBypass.addEventListener('click', async () => {
        const c = await openConfirmModal({
          title: `Revoke temporary bypass for ${fullAccount}`,
          description: 'End the active temporary MFA exemption immediately?',
          confirmLabel: 'Revoke bypass',
          danger: true
        });
        if (!c) return;
        try {
          await apiFetch(`/api/v1/admin/users/${u.id}/temporary-bypass`, { method: 'DELETE' });
          showBanner(`Revoked temporary bypass for ${fullAccount}`, false);
          await Promise.all([loadUsers(), openUserDrawer(u.id)]);
        } catch (err) { showBanner(err.message, true); }
      });
      byHdr.appendChild(btnRevBypass);
    }
    secBypass.appendChild(byHdr);

    if (u.hasActiveTemporaryBypass) {
      secBypass.appendChild(el('div', 'banner banner-ok',
        `Active until ${formatUtc(u.temporaryBypassUntilUtc)} UTC · Uses remaining: ${u.temporaryBypassRemainingUses ?? 'Unlimited'} · Granted by ${u.temporaryBypassGrantedBy || '-'} (${u.temporaryBypassReason || '-'})`));
    }

    const bypassForm = el('form', 'form-grid');
    const fDur = el('div', 'field');
    fDur.appendChild(el('label', '', isSuperAdmin() ? 'Duration (5–1440 min)' : 'Duration (5–60 min)'));
    const inpDur = el('input', 'input tabular');
    inpDur.type = 'number';
    inpDur.min = '5';
    inpDur.max = isSuperAdmin() ? '1440' : '60';
    inpDur.value = '30';
    inpDur.required = true;
    fDur.appendChild(inpDur);

    const fUses = el('div', 'field');
    fUses.appendChild(el('label', '', 'Max sign-ins (blank = unlimited)'));
    const inpUses = el('input', 'input tabular');
    inpUses.type = 'number';
    inpUses.min = '1';
    inpUses.max = '50';
    inpUses.value = '1';
    fUses.appendChild(inpUses);

    const fReason = el('div', 'field');
    fReason.appendChild(el('label', '', 'Ticket / reason (required)'));
    const inpReason = el('input', 'input');
    inpReason.type = 'text';
    inpReason.placeholder = 'e.g. INC-48210 phone lost';
    inpReason.required = true;
    fReason.appendChild(inpReason);

    const btnGrant = applyRoleGate(el('button', 'btn btn-sm btn-primary', 'Grant bypass'), 'Operator');
    btnGrant.type = 'submit';

    bypassForm.appendChild(fDur);
    bypassForm.appendChild(fUses);
    bypassForm.appendChild(fReason);
    bypassForm.appendChild(btnGrant);
    bypassForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const durationMinutes = parseInt(inpDur.value, 10);
      const maxUses = inpUses.value.trim() === '' ? null : parseInt(inpUses.value, 10);
      const reason = inpReason.value.trim();
      if (!reason) return;
      try {
        await apiFetch(`/api/v1/admin/users/${u.id}/temporary-bypass`, {
          method: 'POST',
          body: JSON.stringify({ durationMinutes, maxUses, reason })
        });
        showBanner(`Temporary bypass granted for ${fullAccount}`, false);
        await Promise.all([loadUsers(), openUserDrawer(u.id)]);
      } catch (err) { showBanner(err.message, true); }
    });
    secBypass.appendChild(bypassForm);
    els.drawerBody.appendChild(secBypass);

    // 4. Account & Break-Glass controls (C1: typed confirmation + audit reason)
    const secAcct = el('section', 'drawer-section');
    secAcct.appendChild(el('h3', 'drawer-section-title', 'Account status & break-glass'));
    const acctRow = el('div', 'row-actions');

    const btnUnlock = applyRoleGate(el('button', 'btn btn-sm', 'Unlock account'), 'Operator');
    btnUnlock.type = 'button';
    btnUnlock.addEventListener('click', async () => {
      const c = await openConfirmModal({
        title: `Unlock ${fullAccount}`,
        description: 'Reset failed attempt counter and clear any active MFA lockout for this user?',
        confirmLabel: 'Unlock',
        danger: false,
        requireReason: true,
        reasonLabel: 'Reason / ticket number'
      });
      if (!c) return;
      try {
        await apiFetch(`/api/v1/admin/users/${u.id}`, {
          method: 'PATCH',
          body: JSON.stringify({ unlockAccount: true, reason: c.reason })
        });
        showBanner(`Unlocked ${fullAccount}`, false);
        await Promise.all([loadUsers(), openUserDrawer(u.id)]);
      } catch (err) { showBanner(err.message, true); }
    });
    acctRow.appendChild(btnUnlock);

    const btnDisable = applyRoleGate(el('button', 'btn btn-sm', u.isDisabled ? 'Enable account' : 'Disable account'), 'Operator');
    btnDisable.type = 'button';
    btnDisable.addEventListener('click', async () => {
      const nextDisabled = !u.isDisabled;
      const c = await openConfirmModal({
        title: `${nextDisabled ? 'Disable' : 'Enable'} ${fullAccount}`,
        description: nextDisabled
          ? 'Disabling this user blocks all DomainGate MFA sign-ins immediately.'
          : 'Re-enable this user for DomainGate MFA sign-ins?',
        confirmLabel: nextDisabled ? 'Disable user' : 'Enable user',
        danger: nextDisabled,
        requireReason: true,
        reasonLabel: 'Reason / ticket number'
      });
      if (!c) return;
      try {
        await apiFetch(`/api/v1/admin/users/${u.id}`, {
          method: 'PATCH',
          body: JSON.stringify({ isDisabled: nextDisabled, reason: c.reason })
        });
        showBanner(`${nextDisabled ? 'Disabled' : 'Enabled'} ${fullAccount}`, false);
        await Promise.all([loadUsers(), openUserDrawer(u.id)]);
      } catch (err) { showBanner(err.message, true); }
    });
    acctRow.appendChild(btnDisable);

    const btnBg = applyRoleGate(el('button', u.isBreakGlass ? 'btn btn-sm' : 'btn btn-sm btn-danger', u.isBreakGlass ? 'Remove break-glass' : 'Set break-glass'), 'SuperAdmin');
    btnBg.type = 'button';
    btnBg.addEventListener('click', async () => {
      const enabling = !u.isBreakGlass;
      const c = await openConfirmModal({
        title: enabling ? `Enable break-glass MFA exemption for ${fullAccount}` : `Remove break-glass exemption for ${fullAccount}`,
        description: enabling
          ? 'WARNING: Break-glass accounts bypass 2FA completely on policy rules with BypassBreakGlass enabled. Confirm the account name and enter a justification.'
          : 'Re-require 2FA for this account on subsequent logons?',
        confirmLabel: enabling ? 'Enable break-glass' : 'Remove break-glass',
        danger: enabling,
        requireTypedMatch: enabling ? fullAccount : null,
        requireReason: true,
        reasonLabel: 'Justification / change ticket (required)'
      });
      if (!c) return;
      try {
        await apiFetch(`/api/v1/admin/users/${u.id}`, {
          method: 'PATCH',
          body: JSON.stringify({ isBreakGlass: enabling, reason: c.reason })
        });
        showBanner(`Updated break-glass state for ${fullAccount}`, false);
        await Promise.all([loadUsers(), openUserDrawer(u.id)]);
      } catch (err) { showBanner(err.message, true); }
    });
    acctRow.appendChild(btnBg);
    secAcct.appendChild(acctRow);
    els.drawerBody.appendChild(secAcct);

    // 5. Recent Activity (last 20 audit events for this user)
    const secAct = el('section', 'drawer-section');
    secAct.appendChild(el('h3', 'drawer-section-title', 'Recent activity (last 20 events)'));
    const actList = u.recentActivity || [];
    if (!actList.length) {
      secAct.appendChild(el('div', 'stat-meta', 'No audit events recorded for this user yet.'));
    } else {
      const wrap = el('div', 'table-wrap');
      const tbl = el('table');
      const thead = el('thead');
      const htr = el('tr');
      ['Time (UTC)', 'Event', 'Endpoint', 'Outcome'].forEach(h => htr.appendChild(el('th', '', h)));
      thead.appendChild(htr);
      tbl.appendChild(thead);
      const tb = el('tbody');
      for (const ev of actList) {
        const tr = el('tr');
        tr.appendChild(el('td', 'mono', formatUtc(ev.timestampUtc)));
        tr.appendChild(el('td', '', ev.eventType));
        tr.appendChild(el('td', 'mono', ev.machineName));
        const tdOut = el('td');
        tdOut.appendChild(outcomeTag(ev.outcome));
        tr.appendChild(tdOut);
        tb.appendChild(tr);
      }
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
      secAct.appendChild(wrap);
    }
    els.drawerBody.appendChild(secAct);
  }

  // ---------- Policies (F2: full edit, priority reorder, soft-delete, test policy) ----------
  function populatePolicyForm(p) {
    document.getElementById('polEditId').value = p.id;
    document.getElementById('policyFormTitle').textContent = `Edit policy rule: ${p.name}`;
    document.getElementById('polSubmitBtn').textContent = 'Update policy';
    document.getElementById('cancelPolicyEditBtn').classList.remove('hidden');
    document.getElementById('polName').value = p.name;
    document.getElementById('polPriority').value = String(p.priority);
    document.getElementById('polGroup').value = p.targetAdGroup;
    document.getElementById('polOu').value = p.targetOuDn || '';
    document.getElementById('polFailBehavior').value = p.failBehavior || 'FailClosed';
    document.getElementById('polTrustedWindow').value = String(p.trustedMachineWindowMinutes || 0);
    document.getElementById('polLogon').checked = !!p.requireForLogon;
    document.getElementById('polUnlock').checked = !!p.requireForUnlock;
    document.getElementById('polRdp').checked = !!p.requireForRdp;
    document.getElementById('polUac').checked = !!p.requireForUac;
    document.getElementById('polGrace').checked = !!p.allowUnenrolledGrace;
    document.getElementById('polBypassBreakGlass').checked = !!p.bypassBreakGlass;
    document.getElementById('polTrustedLogon').checked = !!p.trustedWindowIncludeLogon;
    document.getElementById('polLoginEnroll').checked = !!p.allowLoginScreenEnrollment;
    document.getElementById('polRequirePushNumberMatch').checked = !!p.requirePushNumberMatching;
    document.getElementById('polAllowWebAppAuth').checked = !!p.allowWebAppAuthenticators;
    document.getElementById('polAllowPrivilegedWebAppAuth').checked = !!p.allowPrivilegedWebAppAuthenticators;
    document.getElementById('polEnabled').checked = !!p.isEnabled;
    document.getElementById('polName').focus();
  }

  function resetPolicyForm() {
    document.getElementById('polEditId').value = '';
    document.getElementById('policyFormTitle').textContent = 'Create policy rule';
    document.getElementById('polSubmitBtn').textContent = 'Save policy';
    document.getElementById('cancelPolicyEditBtn').classList.add('hidden');
    document.getElementById('polName').value = '';
    document.getElementById('polPriority').value = '50';
    document.getElementById('polGroup').value = '*';
    document.getElementById('polOu').value = '';
    document.getElementById('polFailBehavior').value = 'FailClosed';
    document.getElementById('polTrustedWindow').value = '0';
    document.getElementById('polLogon').checked = true;
    document.getElementById('polUnlock').checked = true;
    document.getElementById('polRdp').checked = true;
    document.getElementById('polUac').checked = true;
    document.getElementById('polGrace').checked = false;
    document.getElementById('polBypassBreakGlass').checked = true;
    document.getElementById('polTrustedLogon').checked = false;
    document.getElementById('polLoginEnroll').checked = false;
    document.getElementById('polRequirePushNumberMatch').checked = true;
    document.getElementById('polAllowWebAppAuth').checked = false;
    document.getElementById('polAllowPrivilegedWebAppAuth').checked = false;
    document.getElementById('polEnabled').checked = true;
  }

  function policyToUpsertPayload(p, overrides = {}) {
    return Object.assign({
      name: p.name,
      priority: p.priority,
      targetAdGroup: p.targetAdGroup,
      targetOuDn: p.targetOuDn || null,
      requireForLogon: p.requireForLogon,
      requireForUnlock: p.requireForUnlock,
      requireForRdp: p.requireForRdp,
      requireForUac: p.requireForUac,
      allowUnenrolledGrace: p.allowUnenrolledGrace,
      allowLoginScreenEnrollment: p.allowLoginScreenEnrollment,
      trustedMachineWindowMinutes: p.trustedMachineWindowMinutes || 0,
      trustedWindowIncludeLogon: !!p.trustedWindowIncludeLogon,
      requirePushNumberMatching: !!p.requirePushNumberMatching,
      allowWebAppAuthenticators: !!p.allowWebAppAuthenticators,
      allowPrivilegedWebAppAuthenticators: !!p.allowPrivilegedWebAppAuthenticators,
      bypassBreakGlass: p.bypassBreakGlass,
      failBehavior: p.failBehavior,
      isEnabled: p.isEnabled
    }, overrides);
  }

  async function loadPolicies() {
    try {
      const policies = await apiFetch('/api/v1/admin/policies');
      const body = document.getElementById('policiesTableBody');
      clearChildren(body);
      for (let i = 0; i < policies.length; i++) {
        const p = policies[i];
        const tr = el('tr');
        tr.appendChild(el('td', 'num-col mono', String(p.priority)));
        tr.appendChild(el('td', '', p.name));
        tr.appendChild(el('td', 'mono', p.targetOuDn ? `${p.targetAdGroup} (${p.targetOuDn})` : p.targetAdGroup));

        const sc = [];
        if (p.requireForLogon) sc.push('Logon');
        if (p.requireForUnlock) sc.push('Unlock');
        if (p.requireForRdp) sc.push('RDP');
        if (p.requireForUac) sc.push('UAC');
        tr.appendChild(el('td', '', sc.join(', ') || 'None'));

        const tdQr = el('td');
        tdQr.appendChild(el('span', p.allowLoginScreenEnrollment ? 'tag tag-accent' : 'tag', p.allowLoginScreenEnrollment ? 'Allowed' : 'Off'));
        tr.appendChild(tdQr);

        const tdWeb = el('td');
        const webLabel = !p.allowWebAppAuthenticators
          ? 'Off'
          : (p.allowPrivilegedWebAppAuthenticators ? 'Standard + Privileged' : 'Standard');
        tdWeb.appendChild(el('span', p.allowWebAppAuthenticators ? 'tag tag-warn' : 'tag', webLabel));
        tr.appendChild(tdWeb);

        tr.appendChild(el('td', 'mono', p.trustedMachineWindowMinutes > 0 ? `${p.trustedMachineWindowMinutes}m${p.trustedWindowIncludeLogon ? ' (+Logon)' : ' (RDP/Unlock)'}` : 'Off'));
        tr.appendChild(el('td', '', p.failBehavior));
        const tdState = el('td');
        tdState.appendChild(el('span', p.isEnabled ? 'tag tag-ok' : 'tag', p.isEnabled ? 'Enabled' : 'Disabled'));
        tr.appendChild(tdState);

        const tdAct = el('td');
        const actWrap = el('div', 'row-actions');

        const btnEdit = applyRoleGate(el('button', 'btn btn-sm', 'Edit'), 'SuperAdmin');
        btnEdit.type = 'button';
        btnEdit.addEventListener('click', () => populatePolicyForm(p));
        actWrap.appendChild(btnEdit);

        if (i > 0) {
          const btnUp = applyRoleGate(el('button', 'btn btn-sm', 'Up'), 'SuperAdmin');
          btnUp.type = 'button';
          btnUp.addEventListener('click', async () => {
            const prev = policies[i - 1];
            const newPrio = prev.priority === p.priority ? Math.max(1, p.priority - 1) : prev.priority;
            try {
              await apiFetch(`/api/v1/admin/policies/${p.id}`, { method: 'PUT', body: JSON.stringify(policyToUpsertPayload(p, { priority: newPrio })) });
              await apiFetch(`/api/v1/admin/policies/${prev.id}`, { method: 'PUT', body: JSON.stringify(policyToUpsertPayload(prev, { priority: p.priority })) });
              loadPolicies();
            } catch (err) { showBanner(err.message, true); }
          });
          actWrap.appendChild(btnUp);
        }

        if (i < policies.length - 1) {
          const btnDn = applyRoleGate(el('button', 'btn btn-sm', 'Down'), 'SuperAdmin');
          btnDn.type = 'button';
          btnDn.addEventListener('click', async () => {
            const next = policies[i + 1];
            const newPrio = next.priority === p.priority ? p.priority + 1 : next.priority;
            try {
              await apiFetch(`/api/v1/admin/policies/${p.id}`, { method: 'PUT', body: JSON.stringify(policyToUpsertPayload(p, { priority: newPrio })) });
              await apiFetch(`/api/v1/admin/policies/${next.id}`, { method: 'PUT', body: JSON.stringify(policyToUpsertPayload(next, { priority: p.priority })) });
              loadPolicies();
            } catch (err) { showBanner(err.message, true); }
          });
          actWrap.appendChild(btnDn);
        }

        if (p.isEnabled) {
          const btnDel = applyRoleGate(el('button', 'btn btn-sm btn-danger', 'Delete'), 'SuperAdmin');
          btnDel.type = 'button';
          btnDel.addEventListener('click', async () => {
            const c = await openConfirmModal({
              title: `Disable (soft-delete) policy "${p.name}"`,
              description: 'Soft-deleting sets this rule to disabled and records an audit event. Ensure another enabled rule still covers affected users.',
              confirmLabel: 'Disable rule',
              danger: true
            });
            if (!c) return;
            try {
              await apiFetch(`/api/v1/admin/policies/${p.id}`, { method: 'DELETE' });
              showBanner(`Soft-deleted policy "${p.name}"`, false);
              loadPolicies();
            } catch (err) { showBanner(err.message, true); }
          });
          actWrap.appendChild(btnDel);
        }

        tdAct.appendChild(actWrap);
        tr.appendChild(tdAct);
        body.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  // ---------- Machines (C1 typed confirmation; C3 secret modal; U2 search/filter/paging; U6 outdated agent flag) ----------
  async function loadMachines() {
    try {
      const q = (document.getElementById('machinesSearchInput')?.value || '').trim();
      const filter = document.getElementById('machinesQuickFilter')?.value || '';
      const params = new URLSearchParams({ page: String(machinesPage), pageSize: String(pageSize) });
      if (q) params.set('q', q);
      if (filter) params.set('filter', filter);
      const { data: machines, totalCount } = await apiFetchWithMeta('/api/v1/admin/machines?' + params.toString());
      const total = totalCount ?? machines.length;
      const maxPage = Math.max(1, Math.ceil(total / pageSize));
      if (machinesPage > maxPage) { machinesPage = maxPage; return loadMachines(); }
      const cntEl = document.getElementById('machinesCountMeta');
      const pgEl = document.getElementById('machinesPageInfo');
      const prevBtn = document.getElementById('machinesPrevBtn');
      const nextBtn = document.getElementById('machinesNextBtn');
      if (cntEl) cntEl.textContent = `${total} endpoint(s)`;
      if (pgEl) pgEl.textContent = `Page ${machinesPage} of ${maxPage}`;
      if (prevBtn) prevBtn.disabled = machinesPage <= 1;
      if (nextBtn) nextBtn.disabled = machinesPage >= maxPage;

      const body = document.getElementById('machinesTableBody');
      clearChildren(body);
      if (!machines.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No matching endpoints.');
        td.colSpan = 6;
        tr.appendChild(td);
        return;
      }

      for (const m of machines) {
        const tr = el('tr');
        const tdName = el('td');
        tdName.appendChild(el('div', 'mono', `${m.domain}\\${m.machineName}`));
        if (m.enrollmentRequestedFromIp) {
          tdName.appendChild(el('div', 'stat-meta mono', `Req IP: ${m.enrollmentRequestedFromIp}`));
        }
        tr.appendChild(tdName);
        tr.appendChild(el('td', 'mono', m.apiKeyPrefix || '-'));

        const tdAgent = el('td');
        tdAgent.appendChild(el('span', 'mono', m.agentVersion || '-'));
        if (m.isAgentOutdated) {
          tdAgent.appendChild(document.createTextNode(' '));
          tdAgent.appendChild(el('span', 'tag tag-warn', 'Outdated'));
        }
        tr.appendChild(tdAgent);

        tr.appendChild(el('td', 'mono', formatUtc(m.lastSeenAtUtc)));

        const tdSt = el('td');
        const isQuarantined = !m.isActive && m.approvalStatus === 'Approved' && !!m.quarantinedAtUtc;
        if (m.approvalStatus === 'Pending') {
          tdSt.appendChild(el('span', 'tag tag-warn', 'Pending approval'));
        } else if (m.approvalStatus === 'Rejected') {
          tdSt.appendChild(el('span', 'tag tag-err', 'Rejected'));
        } else if (isQuarantined) {
          tdSt.appendChild(el('span', 'tag tag-err', 'Quarantined'));
        } else if (m.isActive) {
          tdSt.appendChild(el('span', 'tag tag-ok', 'Active'));
        } else {
          tdSt.appendChild(el('span', 'tag', 'Revoked'));
        }
        tr.appendChild(tdSt);

        const tdAct = el('td');
        const actWrap = el('div', 'row-actions');
        if (m.approvalStatus === 'Pending') {
          const btnApp = applyRoleGate(el('button', 'btn btn-sm btn-primary', 'Approve'), 'SuperAdmin');
          btnApp.type = 'button';
          btnApp.addEventListener('click', async () => {
            const c = await openConfirmModal({
              title: `Approve ${m.domain}\\${m.machineName}`,
              description: `Issue workstation API & HMAC keys to this pending auto-enrollment request (requester IP: ${m.enrollmentRequestedFromIp || 'unknown'})?`,
              confirmLabel: 'Approve endpoint',
              danger: false
            });
            if (!c) return;
            try {
              await apiFetch(`/api/v1/admin/machines/${m.id}/approve`, { method: 'POST' });
              showBanner(`Approved ${m.machineName}`, false);
              loadMachines();
            } catch (err) { showBanner(err.message, true); }
          });
          actWrap.appendChild(btnApp);

          const btnRej = applyRoleGate(el('button', 'btn btn-sm btn-danger', 'Reject'), 'SuperAdmin');
          btnRej.type = 'button';
          btnRej.addEventListener('click', async () => {
            const c = await openConfirmModal({
              title: `Reject ${m.domain}\\${m.machineName}`,
              description: 'Reject this pending auto-enrollment request?',
              confirmLabel: 'Reject request',
              danger: true
            });
            if (!c) return;
            try {
              await apiFetch(`/api/v1/admin/machines/${m.id}/reject`, { method: 'POST' });
              showBanner(`Rejected ${m.machineName}`, false);
              loadMachines();
            } catch (err) { showBanner(err.message, true); }
          });
          actWrap.appendChild(btnRej);
        } else if (isQuarantined) {
          const btnRe = applyRoleGate(el('button', 'btn btn-sm btn-primary', 'Reactivate'), 'SuperAdmin');
          btnRe.type = 'button';
          btnRe.addEventListener('click', async () => {
            const c = await openConfirmModal({
              title: `Reactivate quarantined endpoint ${m.machineName}`,
              description: `Clear spray quarantine (${m.quarantineReason || 'spray threshold'}) and allow ${m.machineName} to authenticate again?`,
              confirmLabel: 'Reactivate',
              danger: false
            });
            if (!c) return;
            try {
              await apiFetch(`/api/v1/admin/machines/${m.id}/reactivate`, { method: 'POST' });
              showBanner(`Reactivated ${m.machineName}`, false);
              loadMachines();
            } catch (err) { showBanner(err.message, true); }
          });
          actWrap.appendChild(btnRe);
        } else if (m.isActive) {
          const btnRev = applyRoleGate(el('button', 'btn btn-sm btn-danger', 'Revoke'), 'SuperAdmin');
          btnRev.type = 'button';
          btnRev.addEventListener('click', async () => {
            const c = await openConfirmModal({
              title: `Revoke workstation ${m.domain}\\${m.machineName}`,
              description: 'Revoking immediately invalidates this workstation\'s API key and HMAC key. With fail-closed policy, users will not be able to sign in on this machine until it is re-registered.',
              confirmLabel: 'Revoke workstation',
              danger: true,
              requireTypedMatch: m.machineName,
              requireReason: true,
              reasonLabel: 'Reason / ticket number (required)'
            });
            if (!c) return;
            try {
              const q = c.reason ? `?reason=${encodeURIComponent(c.reason)}` : '';
              await apiFetch(`/api/v1/admin/machines/${m.id}${q}`, { method: 'DELETE' });
              showBanner(`Revoked ${m.machineName}`, false);
              loadMachines();
            } catch (err) { showBanner(err.message, true); }
          });
          actWrap.appendChild(btnRev);
        } else {
          actWrap.appendChild(el('span', 'stat-meta', '-'));
        }
        tdAct.appendChild(actWrap);
        tr.appendChild(tdAct);
        body.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  // ---------- Admin Accounts Tab (F1: SuperAdmin only) ----------
  async function loadAdmins() {
    if (!isSuperAdmin()) return;
    try {
      const list = await apiFetch('/api/v1/admin/accounts');
      const body = document.getElementById('adminsTableBody');
      clearChildren(body);
      for (const a of list) {
        const tr = el('tr');
        tr.appendChild(el('td', 'mono', a.username));
        tr.appendChild(el('td', '', a.authSource || 'Local'));

        const tdRole = el('td');
        const sel = el('select', 'select');
        sel.style.height = '30px';
        sel.style.minWidth = '120px';
        ['SuperAdmin', 'Operator', 'Auditor'].forEach(r => {
          const opt = document.createElement('option');
          opt.value = r;
          opt.textContent = r;
          if (a.role === r) opt.selected = true;
          sel.appendChild(opt);
        });
        if (a.username === currentAdmin.username) {
          sel.disabled = true;
          sel.title = 'Cannot change your own role';
        }
        sel.addEventListener('change', async () => {
          const newRole = sel.value;
          const c = await openConfirmModal({
            title: `Change role for ${a.username}`,
            description: `Change console role from ${a.role} to ${newRole}? Existing sessions for this admin will be revoked.`,
            confirmLabel: 'Change role',
            danger: newRole === 'SuperAdmin'
          });
          if (!c) { sel.value = a.role; return; }
          try {
            await apiFetch(`/api/v1/admin/accounts/${a.id}`, {
              method: 'PATCH',
              body: JSON.stringify({ role: newRole })
            });
            showBanner(`Updated role for ${a.username} to ${newRole}`, false);
            loadAdmins();
          } catch (err) {
            sel.value = a.role;
            showBanner(err.message, true);
          }
        });
        tdRole.appendChild(sel);
        tr.appendChild(tdRole);

        const tdMfa = el('td');
        tdMfa.appendChild(el('span', a.isMfaEnrolled ? 'tag tag-ok' : 'tag tag-warn', a.isMfaEnrolled ? 'Enrolled' : 'Pending'));
        tr.appendChild(tdMfa);

        const tdSt = el('td');
        if (!a.isActive) tdSt.appendChild(el('span', 'tag tag-err', 'Disabled'));
        else if (a.lockoutUntilUtc && new Date(a.lockoutUntilUtc) > new Date()) tdSt.appendChild(el('span', 'tag tag-err', 'Locked'));
        else if (a.mustChangePassword) tdSt.appendChild(el('span', 'tag tag-warn', 'Must change pw'));
        else tdSt.appendChild(el('span', 'tag tag-ok', 'Active'));
        tr.appendChild(tdSt);

        tr.appendChild(el('td', 'mono', formatUtc(a.lastLoginAtUtc)));

        const tdAct = el('td');
        const actWrap = el('div', 'row-actions');
        if (a.username !== currentAdmin.username) {
          const btnToggle = el('button', a.isActive ? 'btn btn-sm btn-danger' : 'btn btn-sm', a.isActive ? 'Disable' : 'Enable');
          btnToggle.type = 'button';
          btnToggle.addEventListener('click', async () => {
            const c = await openConfirmModal({
              title: `${a.isActive ? 'Disable' : 'Enable'} admin ${a.username}`,
              description: a.isActive
                ? 'Disabling immediately revokes all active console sessions for this administrator.'
                : 'Re-enable this administrator account?',
              confirmLabel: a.isActive ? 'Disable admin' : 'Enable admin',
              danger: a.isActive
            });
            if (!c) return;
            try {
              await apiFetch(`/api/v1/admin/accounts/${a.id}`, {
                method: 'PATCH',
                body: JSON.stringify({ isActive: !a.isActive })
              });
              showBanner(`${a.isActive ? 'Disabled' : 'Enabled'} ${a.username}`, false);
              loadAdmins();
            } catch (err) { showBanner(err.message, true); }
          });
          actWrap.appendChild(btnToggle);
        }

        if (a.lockoutUntilUtc && new Date(a.lockoutUntilUtc) > new Date()) {
          const btnUnl = el('button', 'btn btn-sm', 'Unlock');
          btnUnl.type = 'button';
          btnUnl.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/v1/admin/accounts/${a.id}`, {
                method: 'PATCH',
                body: JSON.stringify({ unlockAccount: true })
              });
              showBanner(`Unlocked admin ${a.username}`, false);
              loadAdmins();
            } catch (err) { showBanner(err.message, true); }
          });
          actWrap.appendChild(btnUnl);
        }

        if (a.isMfaEnrolled && a.username !== currentAdmin.username) {
          const btnRst = el('button', 'btn btn-sm', 'Reset MFA');
          btnRst.type = 'button';
          btnRst.addEventListener('click', async () => {
            const c = await openConfirmModal({
              title: `Reset MFA for admin ${a.username}`,
              description: 'Clear this administrator\'s TOTP secret and revoke their active sessions so they must re-enroll MFA at next login?',
              confirmLabel: 'Reset MFA',
              danger: true,
              requireTypedMatch: a.username
            });
            if (!c) return;
            try {
              await apiFetch(`/api/v1/admin/accounts/${a.id}/reset-mfa`, { method: 'POST' });
              showBanner(`Reset MFA for ${a.username}`, false);
              loadAdmins();
            } catch (err) { showBanner(err.message, true); }
          });
          actWrap.appendChild(btnRst);
        }

        tdAct.appendChild(actWrap);
        tr.appendChild(tdAct);
        body.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  // ---------- Audit Log (F3: date range, event type, security alerts, paging, CSV export) ----------
  function buildAuditParams(includePaging) {
    const params = new URLSearchParams();
    const u = document.getElementById('filterUser').value.trim();
    const m = document.getElementById('filterMachine').value.trim();
    const et = (document.getElementById('filterEventType')?.value || '').trim();
    const o = document.getElementById('filterOutcome').value;
    const f = document.getElementById('filterFrom')?.value || '';
    const t = document.getElementById('filterTo')?.value || '';
    const secOnly = document.getElementById('filterSecurityAlerts')?.checked;
    if (u) params.set('username', u);
    if (m) params.set('machineName', m);
    if (et) params.set('eventType', et);
    if (o) params.set('outcome', o);
    if (f) params.set('from', new Date(f + 'Z').toISOString());
    if (t) params.set('to', new Date(t + 'Z').toISOString());
    if (secOnly) params.set('securityAlertsOnly', 'true');
    if (includePaging) {
      params.set('page', String(auditPage));
      params.set('pageSize', String(auditPageSize));
    }
    return params;
  }

  async function loadAudit() {
    try {
      const params = buildAuditParams(true);
      const { data: events, totalCount } = await apiFetchWithMeta('/api/v1/admin/audit?' + params.toString());
      const total = totalCount ?? events.length;
      const maxPage = Math.max(1, Math.ceil(total / auditPageSize));
      const pgEl = document.getElementById('auditPageInfo');
      const prevBtn = document.getElementById('auditPrevBtn');
      const nextBtn = document.getElementById('auditNextBtn');
      if (pgEl) pgEl.textContent = `Page ${auditPage} of ${maxPage} (${total} events)`;
      if (prevBtn) prevBtn.disabled = auditPage <= 1;
      if (nextBtn) nextBtn.disabled = auditPage >= maxPage;

      const body = document.getElementById('auditTableBody');
      clearChildren(body);
      if (!events.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No matching audit events.');
        td.colSpan = 8;
        tr.appendChild(td);
        return;
      }

      for (const ev of events) {
        const isAlert = String(ev.eventType || '').startsWith('SecurityAlert_');
        const tr = el('tr', isAlert ? 'row-security-alert' : '');
        tr.appendChild(el('td', 'mono', formatUtc(ev.timestampUtc)));
        tr.appendChild(el('td', 'mono', ev.correlationId));
        const tdEv = el('td');
        tdEv.appendChild(el('span', isAlert ? 'tag tag-err' : '', ev.eventType));
        tr.appendChild(tdEv);
        tr.appendChild(el('td', 'mono', `${ev.domain}\\${ev.username}`));
        tr.appendChild(el('td', 'mono', ev.machineName));
        tr.appendChild(el('td', '', ev.scenario));
        const tdOut = el('td');
        tdOut.appendChild(outcomeTag(ev.outcome));
        tr.appendChild(tdOut);
        tr.appendChild(el('td', '', ev.detail));
        body.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  // ---------- Form Event Bindings ----------
  els.loginForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    els.loginError.classList.add('hidden');
    try {
      const res = await apiFetch('/api/v1/admin/login', {
        method: 'POST',
        body: JSON.stringify({
          username: els.loginUsername.value.trim(),
          password: els.loginPassword.value
        })
      });
      els.loginPassword.value = '';
      await enterAdminMfaStep(Boolean(res.mfaEnrollmentRequired));
    } catch (err) {
      els.loginError.textContent = err.message;
      els.loginError.classList.remove('hidden');
    }
  });

  async function submitAdminMfaCode() {
    els.loginError.classList.add('hidden');
    const code = els.loginMfaCode.value.trim();
    if (!code) return;
    try {
      const url = pendingMfaEnroll ? '/api/v1/admin/mfa/confirm' : '/api/v1/admin/login/mfa';
      await apiFetch(url, { method: 'POST', body: JSON.stringify({ code }) });
      els.loginMfaCode.value = '';
      const me = await apiFetch('/api/v1/admin/me');
      showApp(me);
      switchTab('overview');
    } catch (err) {
      els.loginError.textContent = err.message;
      els.loginError.classList.remove('hidden');
    }
  }

  els.loginMfaVerifyBtn.addEventListener('click', submitAdminMfaCode);
  els.loginMfaCode.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      submitAdminMfaCode();
    }
  });

  els.logoutBtn.addEventListener('click', async () => {
    try { await apiFetch('/api/v1/admin/logout', { method: 'POST' }); } catch {}
    closeAllOverlays();
    showLogin();
  });

  document.querySelectorAll('.nav-item[data-tab]').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  els.refreshDashboardBtn.addEventListener('click', loadDashboard);

  const adSearchForm = document.getElementById('adUserSearchForm');
  if (adSearchForm) {
    adSearchForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      loadAdUsers();
    });
  }

  document.getElementById('createUserForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const sam = document.getElementById('newUserSam').value.trim();
      if (!sam) {
        showBanner('Select a user from Active Directory search results first.', true);
        return;
      }
      const res = await apiFetch('/api/v1/admin/users', {
        method: 'POST',
        body: JSON.stringify({
          domain: document.getElementById('newUserDomain').value.trim(),
          samAccountName: sam,
          displayName: document.getElementById('newUserDisplay').value.trim(),
          isBreakGlass: document.getElementById('newUserBreakGlass').checked
        })
      });
      document.getElementById('newUserSam').value = '';
      document.getElementById('newUserDisplay').value = '';
      document.getElementById('newUserBreakGlass').checked = false;
      showBanner(`2FA enabled for ${res.domain}\\${res.samAccountName}. Opening account panel...`, false);
      await Promise.all([loadAdUsers(), loadUsers()]);
      openUserDrawer(res.id);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  const bulkForm = document.getElementById('bulkOnboardForm');
  if (bulkForm) {
    bulkForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiFetch('/api/v1/admin/users/bulk-onboard', {
          method: 'POST',
          body: JSON.stringify({
            groupNameOrDn: document.getElementById('bulkGroupInput').value.trim(),
            ttlHours: parseInt(document.getElementById('bulkTtlHours').value, 10) || 24
          })
        });
        const lines = (res.onboarded || []).map(o => `${o.domain}\\${o.samAccountName}\t${o.inviteCode}\t(expires ${formatUtc(o.expiresAtUtc)} UTC)`);
        if (lines.length) {
          openSecretModal({
            title: `Bulk onboarding invites (${lines.length} generated)`,
            subtitle: `${(res.skipped || []).length} skipped. Copy and distribute these one-time invite codes securely.`,
            secretText: lines.join('\n')
          });
        } else {
          showBanner(res.message || `No new invites generated (${(res.skipped || []).length} skipped).`, false);
        }
        loadUsers();
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  const revokeWebAppsBtn = document.getElementById('btnRevokeAllWebApps');
  if (revokeWebAppsBtn) {
    revokeWebAppsBtn.addEventListener('click', async () => {
      const c = await openConfirmModal({
        title: 'Revoke all web-app (PWA) devices',
        description: 'Immediately disables every active browser/PWA push authenticator across all users (native Android apps and TOTP are unaffected). Use this during incident response if the Relay or web-app host may have been compromised; users must re-pair after remediation.',
        confirmLabel: 'Revoke all web-app devices',
        danger: true,
        requireTypedMatch: 'REVOKE-ALL-PWA',
        requireReason: true,
        reasonLabel: 'Incident reference / reason (required for SIEM audit log)'
      });
      if (!c) return;
      try {
        const res = await apiFetch('/api/v1/admin/push-devices/revoke-web-apps', {
          method: 'POST',
          body: JSON.stringify({ reason: c.reason })
        });
        showBanner(`Revoked ${res.revokedCount} active web-app device(s) across ${res.affectedUsers} user(s).`, false);
        await Promise.all([loadUsers(), loadDashboard()]);
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  document.getElementById('cancelPolicyEditBtn')?.addEventListener('click', resetPolicyForm);

  document.getElementById('createPolicyForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const editId = (document.getElementById('polEditId')?.value || '').trim();
      const payload = {
        name: document.getElementById('polName').value.trim(),
        priority: parseInt(document.getElementById('polPriority').value, 10) || 100,
        targetAdGroup: document.getElementById('polGroup').value.trim() || '*',
        targetOuDn: document.getElementById('polOu').value.trim() || null,
        requireForLogon: document.getElementById('polLogon').checked,
        requireForUnlock: document.getElementById('polUnlock').checked,
        requireForRdp: document.getElementById('polRdp').checked,
        requireForUac: document.getElementById('polUac').checked,
        allowUnenrolledGrace: document.getElementById('polGrace').checked,
        allowLoginScreenEnrollment: document.getElementById('polLoginEnroll').checked,
        trustedMachineWindowMinutes: parseInt(document.getElementById('polTrustedWindow').value, 10) || 0,
        trustedWindowIncludeLogon: document.getElementById('polTrustedLogon').checked,
        requirePushNumberMatching: document.getElementById('polRequirePushNumberMatch').checked,
        allowWebAppAuthenticators: document.getElementById('polAllowWebAppAuth').checked,
        allowPrivilegedWebAppAuthenticators: document.getElementById('polAllowPrivilegedWebAppAuth').checked,
        bypassBreakGlass: document.getElementById('polBypassBreakGlass').checked,
        failBehavior: document.getElementById('polFailBehavior').value || 'FailClosed',
        isEnabled: document.getElementById('polEnabled').checked
      };
      if (editId) {
        await apiFetch(`/api/v1/admin/policies/${editId}`, { method: 'PUT', body: JSON.stringify(payload) });
        showBanner('Policy rule updated.', false);
      } else {
        await apiFetch('/api/v1/admin/policies', { method: 'POST', body: JSON.stringify(payload) });
        showBanner('Policy rule created.', false);
      }
      resetPolicyForm();
      loadPolicies();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('testPolicyForm')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const box = document.getElementById('testPolicyResult');
    if (!box) return;
    try {
      const res = await apiFetch('/api/v1/admin/policies/test', {
        method: 'POST',
        body: JSON.stringify({
          username: document.getElementById('testPolUser').value.trim(),
          scenario: document.getElementById('testPolScenario').value
        })
      });
      clearChildren(box);
      box.classList.remove('hidden');
      box.appendChild(el('div', 'panel-title', `Decision: ${res.decision} (Matched rule: ${res.matchedRuleName})`));
      box.appendChild(el('div', 'stat-meta', `${res.domain}\\${res.username} · ${res.scenario} · FailBehavior: ${res.failBehavior} · Login QR: ${res.allowLoginScreenEnrollment ? 'Allowed' : 'Off'} · Trusted window: ${res.trustedMachineWindowMinutes}m`));
      if (res.reason) box.appendChild(el('div', 'mono', res.reason));
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('registerMachineForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await apiFetch('/api/v1/admin/machines', {
        method: 'POST',
        body: JSON.stringify({
          domain: document.getElementById('machDomain').value.trim(),
          machineName: document.getElementById('machName').value.trim(),
          clientCertThumbprint: document.getElementById('machThumb').value.trim() || null
        })
      });
      document.getElementById('machName').value = '';
      document.getElementById('machThumb').value = '';
      openSecretModal({
        title: `One-time workstation credentials for ${res.domain}\\${res.machineName}`,
        subtitle: 'Pass both keys to Register-DomainGateMachine on the endpoint. Only the key hash and encrypted HMAC are retained on the server.',
        secretText: `Machine API Key: ${res.apiKey}\nMachine HMAC Key (Base64): ${res.hmacSecretBase64}`
      });
      loadMachines();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  const createAdminForm = document.getElementById('createAdminForm');
  if (createAdminForm) {
    createAdminForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await apiFetch('/api/v1/admin/accounts', {
          method: 'POST',
          body: JSON.stringify({
            username: document.getElementById('newAdminUser').value.trim(),
            password: document.getElementById('newAdminPass').value,
            role: document.getElementById('newAdminRole').value
          })
        });
        document.getElementById('newAdminUser').value = '';
        document.getElementById('newAdminPass').value = '';
        showBanner('Local admin account created.', false);
        loadAdmins();
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  document.getElementById('auditFilterForm').addEventListener('submit', (ev) => {
    ev.preventDefault();
    auditPage = 1;
    loadAudit();
  });

  document.getElementById('exportAuditCsvBtn')?.addEventListener('click', () => {
    const params = buildAuditParams(false);
    window.location.href = '/api/v1/admin/audit/export?' + params.toString();
  });

  document.getElementById('auditPrevBtn')?.addEventListener('click', () => { if (auditPage > 1) { auditPage--; loadAudit(); } });
  document.getElementById('auditNextBtn')?.addEventListener('click', () => { auditPage++; loadAudit(); });

  document.getElementById('usersSearchInput')?.addEventListener('input', () => { usersPage = 1; loadUsers(); });
  document.getElementById('usersQuickFilter')?.addEventListener('change', () => { usersPage = 1; loadUsers(); });
  document.getElementById('usersPrevBtn')?.addEventListener('click', () => { if (usersPage > 1) { usersPage--; loadUsers(); } });
  document.getElementById('usersNextBtn')?.addEventListener('click', () => { usersPage++; loadUsers(); });

  document.getElementById('machinesSearchInput')?.addEventListener('input', () => { machinesPage = 1; loadMachines(); });
  document.getElementById('machinesQuickFilter')?.addEventListener('change', () => { machinesPage = 1; loadMachines(); });
  document.getElementById('machinesPrevBtn')?.addEventListener('click', () => { if (machinesPage > 1) { machinesPage--; loadMachines(); } });
  document.getElementById('machinesNextBtn')?.addEventListener('click', () => { machinesPage++; loadMachines(); });

  // U5: Stay signed in button + 28-minute idle expiry warning + 60s Overview auto-refresh
  document.getElementById('staySignedInBtn')?.addEventListener('click', async () => {
    try {
      await apiFetch('/api/v1/admin/me');
      showBanner('Session extended.', false);
    } catch {}
  });

  window.setInterval(() => {
    if (els.appShell.classList.contains('hidden')) return;
    const idleSec = (Date.now() - lastActivityMs) / 1000;
    const expBanner = document.getElementById('sessionExpiryBanner');
    if (expBanner && idleSec >= 28 * 60 && idleSec < 30 * 60) {
      expBanner.classList.remove('hidden');
    }
  }, 15000);

  window.setInterval(() => {
    if (!els.appShell.classList.contains('hidden') && activeTab === 'overview') {
      loadDashboard();
    }
  }, 60000);

  // Escape key closes non-mandatory modals / drawer
  document.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Escape') return;
    if (!els.confirmModalBackdrop.classList.contains('hidden')) closeConfirmModal(null);
    else if (!els.secretModalBackdrop.classList.contains('hidden')) clearSecretModal();
    else if (!els.changePasswordBackdrop.classList.contains('hidden') && !changePasswordMandatory) els.changePasswordBackdrop.classList.add('hidden');
    else if (!els.userDrawerBackdrop.classList.contains('hidden')) closeUserDrawer();
  });

  // Boot
  (async () => {
    try {
      const me = await apiFetch('/api/v1/admin/me');
      if (me && me.mfaVerified) {
        showApp(me);
        switchTab('overview');
      } else if (me) {
        showLogin();
        await enterAdminMfaStep(false);
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  })();
})();
