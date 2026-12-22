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

  async function apiFetch(url, options = {}) {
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
      if (enrollSum) enrollSum.textContent = `${m.enrollmentPercent ?? 0}% enrolled`;
      const pendingMach = document.getElementById('metricPendingMachines');
      if (pendingMach) pendingMach.textContent = `${m.pendingMachines ?? 0} pending approvals`;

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
        const list = data.activeLockouts || [];
        if (!list.length) {
          const tr = el('tr');
          const td = el('td', 'empty-state', 'No active account lockouts.');
          td.colSpan = 4;
          tr.appendChild(td);
          lockBody.appendChild(tr);
        } else {
          for (const lk of list) {
            const tr = el('tr');
            tr.appendChild(el('td', 'mono', lk.account));
            tr.appendChild(el('td', '', lk.type));
            tr.appendChild(el('td', 'mono', `${lk.remainingMinutes} min`));
            const tdAct = el('td');
            if (lk.type === 'User') {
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
      clearChildren(auditBody);
      if (!data.recentAudit.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No authentication events recorded yet.');
        td.colSpan = 6;
        tr.appendChild(td);
        auditBody.appendChild(tr);
      } else {
        for (const ev of data.recentAudit) {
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
      clearChildren(pushBody);
      if (!data.recentPush.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No push challenges recorded yet.');
        td.colSpan = 3;
        tr.appendChild(td);
        pushBody.appendChild(tr);
      } else {
        for (const p of data.recentPush) {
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

  // ---------- Users Table (clean 4-column table -> click opens User Detail Drawer) ----------
  async function loadUsers() {
    try {
      const users = await apiFetch('/api/v1/admin/users');
      const body = document.getElementById('usersTableBody');
      clearChildren(body);
      if (!users.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No users enrolled yet. Select an Active Directory user above to begin.');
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
      info.appendChild(el('div', '', `Push device: ${d.deviceName}`));
      info.appendChild(el('div', 'stat-meta mono', `Last seen ${formatUtc(d.lastSeenAtUtc)}`));
      row.appendChild(info);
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
      row.appendChild(btnRev);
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
        openSecretModal({
          title: `Companion push pairing code for ${fullAccount}`,
          subtitle: `Expires UTC: ${formatUtc(res.expiresAtUtc)}. User enters Domain (${res.domain}), Username (${res.username}), and this code in /companion.html.`,
          secretText: `Domain: ${res.domain}\nUsername: ${res.username}\nPairing code: ${res.pairingCode}`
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

  // ---------- Policies ----------
  async function loadPolicies() {
    try {
      const policies = await apiFetch('/api/v1/admin/policies');
      const body = document.getElementById('policiesTableBody');
      clearChildren(body);
      for (const p of policies) {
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

        tr.appendChild(el('td', 'mono', p.trustedMachineWindowMinutes > 0 ? `${p.trustedMachineWindowMinutes}m${p.trustedWindowIncludeLogon ? ' (+Logon)' : ' (RDP/Unlock)'}` : 'Off'));
        tr.appendChild(el('td', '', p.failBehavior));
        const tdState = el('td');
        tdState.appendChild(el('span', p.isEnabled ? 'tag tag-ok' : 'tag', p.isEnabled ? 'Enabled' : 'Disabled'));
        tr.appendChild(tdState);

        const tdAct = el('td');
        const actWrap = el('div', 'row-actions');
        const btnQr = applyRoleGate(el('button', 'btn btn-sm', p.allowLoginScreenEnrollment ? 'Disable login QR' : 'Enable login QR'), 'SuperAdmin');
        btnQr.type = 'button';
        btnQr.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/v1/admin/policies/${p.id}`, {
              method: 'PUT',
              body: JSON.stringify({
                name: p.name,
                priority: p.priority,
                targetAdGroup: p.targetAdGroup,
                targetOuDn: p.targetOuDn || null,
                requireForLogon: p.requireForLogon,
                requireForUnlock: p.requireForUnlock,
                requireForRdp: p.requireForRdp,
                requireForUac: p.requireForUac,
                allowUnenrolledGrace: p.allowUnenrolledGrace,
                allowLoginScreenEnrollment: !p.allowLoginScreenEnrollment,
                trustedMachineWindowMinutes: p.trustedMachineWindowMinutes || 0,
                trustedWindowIncludeLogon: !!p.trustedWindowIncludeLogon,
                bypassBreakGlass: p.bypassBreakGlass,
                failBehavior: p.failBehavior,
                isEnabled: p.isEnabled
              })
            });
            showBanner(`${!p.allowLoginScreenEnrollment ? 'Enabled' : 'Disabled'} login-screen QR enrollment on "${p.name}"`, false);
            loadPolicies();
          } catch (err) { showBanner(err.message, true); }
        });
        actWrap.appendChild(btnQr);

        const btnToggle = applyRoleGate(el('button', 'btn btn-sm', p.isEnabled ? 'Disable' : 'Enable'), 'SuperAdmin');
        btnToggle.type = 'button';
        btnToggle.addEventListener('click', async () => {
          const c = await openConfirmModal({
            title: `${p.isEnabled ? 'Disable' : 'Enable'} policy "${p.name}"`,
            description: p.isEnabled
              ? 'Disabling this rule removes it from evaluation. Ensure another enabled rule still covers affected users.'
              : 'Re-enable this policy rule?',
            confirmLabel: p.isEnabled ? 'Disable rule' : 'Enable rule',
            danger: p.isEnabled
          });
          if (!c) return;
          try {
            await apiFetch(`/api/v1/admin/policies/${p.id}`, {
              method: 'PUT',
              body: JSON.stringify({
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
                bypassBreakGlass: p.bypassBreakGlass,
                failBehavior: p.failBehavior,
                isEnabled: !p.isEnabled
              })
            });
            showBanner(`Updated "${p.name}"`, false);
            loadPolicies();
          } catch (err) { showBanner(err.message, true); }
        });
        actWrap.appendChild(btnToggle);
        tdAct.appendChild(actWrap);
        tr.appendChild(tdAct);
        body.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  // ---------- Machines (C1 typed confirmation on Revoke; C3 secret modal; U3 role gates) ----------
  async function loadMachines() {
    try {
      const machines = await apiFetch('/api/v1/admin/machines');
      const body = document.getElementById('machinesTableBody');
      clearChildren(body);
      if (!machines.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No workstations registered yet.');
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
        tr.appendChild(el('td', 'mono', m.clientCertThumbprint || '-'));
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

  // ---------- Audit Log ----------
  async function loadAudit() {
    try {
      const params = new URLSearchParams();
      const u = document.getElementById('filterUser').value.trim();
      const m = document.getElementById('filterMachine').value.trim();
      const o = document.getElementById('filterOutcome').value;
      if (u) params.set('username', u);
      if (m) params.set('machineName', m);
      if (o) params.set('outcome', o);
      params.set('limit', '150');

      const events = await apiFetch('/api/v1/admin/audit?' + params.toString());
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
        const tr = el('tr');
        tr.appendChild(el('td', 'mono', formatUtc(ev.timestampUtc)));
        tr.appendChild(el('td', 'mono', ev.correlationId));
        tr.appendChild(el('td', '', ev.eventType));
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

  document.getElementById('createPolicyForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await apiFetch('/api/v1/admin/policies', {
        method: 'POST',
        body: JSON.stringify({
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
          bypassBreakGlass: true,
          failBehavior: 'FailClosed',
          isEnabled: true
        })
      });
      document.getElementById('polName').value = '';
      showBanner('Policy rule created.', false);
      loadPolicies();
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
    loadAudit();
  });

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
