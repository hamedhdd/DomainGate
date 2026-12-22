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
    logoutBtn: document.getElementById('logoutBtn'),
    globalBanner: document.getElementById('globalBanner'),
    refreshDashboardBtn: document.getElementById('refreshDashboardBtn'),
    enrollmentResult: document.getElementById('enrollmentResult'),
    machineSecretResult: document.getElementById('machineSecretResult')
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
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

  let pendingMfaEnroll = false;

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

  function showApp(user) {
    els.loginView.classList.add('hidden');
    els.appShell.classList.remove('hidden');
    els.adminIdentityText.textContent = `${user.username} (${user.role})`;
    if (user.defaultDomain) applyDefaultDomain(user.defaultDomain, user.dnsDomainName);
  }

  function outcomeTag(outcome) {
    const okSet = new Set(['Succeeded', 'Approved', 'Confirmed', 'BypassBreakGlass']);
    const warnSet = new Set(['Pending', 'EnrollRequired', 'GraceBypass', 'RequireMfa']);
    const cls = okSet.has(outcome) ? 'tag tag-ok' : warnSet.has(outcome) ? 'tag tag-warn' : 'tag tag-err';
    return el('span', cls, outcome);
  }

  function switchTab(tabName) {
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
  }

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

      const auditBody = document.getElementById('overviewAuditBody');
      clearChildren(auditBody);
      if (!data.recentAudit.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No authentication events recorded yet');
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
      if (!data.recentChallenges.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No push challenges initiated');
        td.colSpan = 3;
        tr.appendChild(td);
        pushBody.appendChild(tr);
      } else {
        for (const ch of data.recentChallenges) {
          const tr = el('tr');
          tr.appendChild(el('td', 'mono', ch.user));
          tr.appendChild(el('td', 'mono', ch.machineName));
          const tdSt = el('td');
          tdSt.appendChild(outcomeTag(ch.status));
          tr.appendChild(tdSt);
          pushBody.appendChild(tr);
        }
      }

      const enrollSum = document.getElementById('metricEnrollmentSummary');
      if (enrollSum) {
        enrollSum.textContent = `${data.metrics.enrollmentPercent ?? 0}% enrolled · ${data.metrics.activeInvites ?? 0} invites · ${data.metrics.activeBypasses ?? 0} bypasses`;
      }
      const pendMach = document.getElementById('metricPendingMachines');
      if (pendMach) {
        pendMach.textContent = `${data.metrics.pendingMachineApprovals ?? 0} pending machine approval(s)`;
      }

      const silentBody = document.getElementById('overviewSilentMachinesBody');
      if (silentBody) {
        clearChildren(silentBody);
        const silent = data.silentMachines || [];
        if (!silent.length) {
          const tr = el('tr');
          const td = el('td', 'empty-state', 'All active endpoints checked in within 24 hours');
          td.colSpan = 2;
          tr.appendChild(td);
          silentBody.appendChild(tr);
        } else {
          for (const m of silent) {
            const tr = el('tr');
            tr.appendChild(el('td', 'mono', `${m.domain}\\${m.machineName}`));
            tr.appendChild(el('td', 'mono', m.lastSeenAtUtc ? formatUtc(m.lastSeenAtUtc) : 'Never'));
            silentBody.appendChild(tr);
          }
        }
      }

      const lockBody = document.getElementById('overviewLockoutsBody');
      if (lockBody) {
        clearChildren(lockBody);
        const locked = data.lockedAccounts || [];
        if (!locked.length) {
          const tr = el('tr');
          const td = el('td', 'empty-state', 'No accounts currently locked out');
          td.colSpan = 4;
          tr.appendChild(td);
          lockBody.appendChild(tr);
        } else {
          for (const l of locked) {
            const tr = el('tr');
            tr.appendChild(el('td', 'mono', l.account));
            tr.appendChild(el('td', '', l.kind));
            tr.appendChild(el('td', 'mono', `${l.remainingSeconds}s`));
            const tdAct = el('td');
            const btn = el('button', 'btn btn-sm', 'Unlock');
            btn.type = 'button';
            btn.addEventListener('click', async () => {
              const ep = l.kind === 'Admin' ? `/api/v1/admin/accounts/${l.id}` : `/api/v1/admin/users/${l.id}`;
              await apiFetch(ep, { method: 'PATCH', body: JSON.stringify({ unlockAccount: true }) });
              showBanner(`Unlocked ${l.account}`, false);
              loadDashboard();
            });
            tdAct.appendChild(btn);
            tr.appendChild(tdAct);
            lockBody.appendChild(tr);
          }
        }
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function loadAdUsers() {
    const body = document.getElementById('adSearchResultsBody');
    if (!body) return;
    const q = (document.getElementById('adUserSearchInput')?.value || '').trim();
    clearChildren(body);
    const loadingTr = el('tr');
    const loadingTd = el('td', 'empty-state', 'Querying Active Directory...');
    loadingTd.colSpan = 4;
    loadingTr.appendChild(loadingTd);
    body.appendChild(loadingTr);

    try {
      const url = q ? `/api/v1/admin/ad/users?q=${encodeURIComponent(q)}` : '/api/v1/admin/ad/users';
      const data = await apiFetch(url);
      if (data.domain) applyDefaultDomain(data.domain, data.dnsDomainName);

      clearChildren(body);
      if (!data.users || !data.users.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No matching Active Directory users found');
        td.colSpan = 4;
        tr.appendChild(td);
        body.appendChild(tr);
        return;
      }

      for (const u of data.users) {
        const tr = el('tr');
        const tdAcc = el('td');
        tdAcc.appendChild(el('div', 'mono', `${u.domain}\\${u.samAccountName}`));
        if (u.userPrincipalName) tdAcc.appendChild(el('div', 'stat-meta', u.userPrincipalName));
        tr.appendChild(tdAcc);

        tr.appendChild(el('td', '', u.displayName || u.samAccountName));

        const tdState = el('td');
        if (!u.isEnabled) tdState.appendChild(el('span', 'tag tag-err', 'AD disabled'));
        else if (u.totpCount > 0) tdState.appendChild(el('span', 'tag tag-ok', '2FA enrolled'));
        else if (u.alreadyTracked) tdState.appendChild(el('span', 'tag tag-warn', 'Awaiting first-login QR'));
        else tdState.appendChild(el('span', 'tag', 'AD user'));
        tr.appendChild(tdState);

        const tdAct = el('td');
        const btn = el('button', 'btn btn-sm', u.alreadyTracked ? 'Select' : 'Select user');
        btn.type = 'button';
        btn.disabled = !u.isEnabled;
        btn.addEventListener('click', () => {
          document.getElementById('newUserDomain').value = u.domain;
          document.getElementById('newUserSam').value = u.samAccountName;
          document.getElementById('newUserDisplay').value = u.displayName || u.samAccountName;
          showBanner(`Selected ${u.domain}\\${u.samAccountName} from Active Directory`, false);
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

  async function loadUsers() {
    try {
      const users = await apiFetch('/api/v1/admin/users');
      const body = document.getElementById('usersTableBody');
      clearChildren(body);
      if (!users.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'Add a domain user above to provision TOTP, Push, or recovery codes');
        td.colSpan = 5;
        tr.appendChild(td);
        body.appendChild(tr);
        return;
      }

      for (const u of users) {
        const tr = el('tr');

        const tdAcc = el('td');
        tdAcc.appendChild(el('div', 'mono', `${u.domain}\\${u.samAccountName}`));
        tdAcc.appendChild(el('div', 'stat-meta', u.displayName || ''));
        tr.appendChild(tdAcc);

        const tdFac = el('td');
        const facWrap = el('div', 'row-actions');
        if (u.totpCount > 0) facWrap.appendChild(el('span', 'tag tag-ok', `TOTP (${u.totpCount})`));
        if (u.pendingTotpCount > 0) facWrap.appendChild(el('span', 'tag tag-warn', `TOTP pending (${u.pendingTotpCount})`));
        if (u.pushDeviceCount > 0) facWrap.appendChild(el('span', 'tag tag-accent', `Push (${u.pushDeviceCount})`));
        if (u.hasActiveLoginInvite) facWrap.appendChild(el('span', 'tag tag-accent', 'Login QR invite'));
        if (!u.totpCount && !u.pendingTotpCount && !u.pushDeviceCount) {
          facWrap.appendChild(el('span', 'tag', 'Unenrolled'));
        }
        tdFac.appendChild(facWrap);
        tr.appendChild(tdFac);

        tr.appendChild(el('td', 'tabular', `${u.unusedRecoveryCodes} remaining`));

        const tdStatus = el('td');
        if (u.isDisabled) tdStatus.appendChild(el('span', 'tag tag-err', 'Disabled'));
        else if (u.lockoutUntilUtc && new Date(u.lockoutUntilUtc) > new Date()) tdStatus.appendChild(el('span', 'tag tag-err', 'Locked out'));
        else if (u.isBreakGlass) tdStatus.appendChild(el('span', 'tag tag-warn', 'Break-glass'));
        else tdStatus.appendChild(el('span', 'tag tag-ok', 'Active'));
        tr.appendChild(tdStatus);

        const tdAct = el('td');
        const acts = el('div', 'row-actions');

        const btnTotp = el('button', 'btn btn-sm', 'Enroll TOTP');
        btnTotp.type = 'button';
        btnTotp.addEventListener('click', () => provisionTotp(u));
        acts.appendChild(btnTotp);

        if (!u.totpCount && !u.pushDeviceCount && !u.isDisabled) {
          const btnInvite = el('button', 'btn btn-sm', u.hasActiveLoginInvite ? 'Rotate QR invite' : 'Issue login QR invite');
          btnInvite.type = 'button';
          btnInvite.addEventListener('click', () => issueLoginInvite(u));
          acts.appendChild(btnInvite);
        }

        const btnRec = el('button', 'btn btn-sm', 'Recovery codes');
        btnRec.type = 'button';
        btnRec.addEventListener('click', () => provisionRecoveryCodes(u));
        acts.appendChild(btnRec);

        const btnPair = el('button', 'btn btn-sm', 'Phone pairing code');
        btnPair.type = 'button';
        btnPair.addEventListener('click', () => issuePushPairingCode(u));
        acts.appendChild(btnPair);

        const btnBypass = el('button', 'btn btn-sm', 'Temp bypass');
        btnBypass.type = 'button';
        btnBypass.addEventListener('click', () => grantTemporaryBypass(u));
        acts.appendChild(btnBypass);

        const btnBg = el('button', 'btn btn-sm', u.isBreakGlass ? 'Remove break-glass' : 'Set break-glass');
        btnBg.type = 'button';
        btnBg.addEventListener('click', async () => {
          await apiFetch(`/api/v1/admin/users/${u.id}`, {
            method: 'PATCH',
            body: JSON.stringify({ isBreakGlass: !u.isBreakGlass })
          });
          showBanner(`Updated break-glass setting for ${u.domain}\\${u.samAccountName}`, false);
          loadUsers();
        });
        acts.appendChild(btnBg);

        if (u.lockoutUntilUtc && new Date(u.lockoutUntilUtc) > new Date()) {
          const btnUnlock = el('button', 'btn btn-sm', 'Unlock');
          btnUnlock.type = 'button';
          btnUnlock.addEventListener('click', async () => {
            await apiFetch(`/api/v1/admin/users/${u.id}`, {
              method: 'PATCH',
              body: JSON.stringify({ unlockAccount: true })
            });
            showBanner(`Unlocked ${u.domain}\\${u.samAccountName}`, false);
            loadUsers();
          });
          acts.appendChild(btnUnlock);
        }

        tdAct.appendChild(acts);
        tr.appendChild(tdAct);
        body.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function provisionTotp(user) {
    try {
      const res = await apiFetch(`/api/v1/admin/users/${user.id}/totp`, {
        method: 'POST',
        body: JSON.stringify({ label: 'DomainGate Authenticator' })
      });

      const box = els.enrollmentResult;
      clearChildren(box);
      box.classList.remove('hidden');

      box.appendChild(el('div', 'panel-title', `TOTP provisioning for ${user.domain}\\${user.samAccountName}`));
      const layout = el('div', 'qr-layout');

      const qrFrame = el('div', 'qr-frame');
      const img = document.createElement('img');
      img.src = res.qrDataUri;
      img.alt = 'TOTP enrollment QR code';
      qrFrame.appendChild(img);
      layout.appendChild(qrFrame);

      const details = el('div', 'field');
      details.appendChild(el('div', 'stat-meta', 'Scan this QR code with REINER SCT Authenticator, Microsoft Authenticator, or any RFC 6238 app, then confirm with a live 6-digit code.'));
      details.appendChild(el('div', 'mono', `Secret: ${res.base32Secret}`));

      const confirmForm = el('form', 'row-actions');
      const codeInput = el('input', 'input mono');
      codeInput.type = 'text';
      codeInput.placeholder = '6-digit code';
      codeInput.maxLength = 6;
      codeInput.required = true;
      const submitBtn = el('button', 'btn btn-primary btn-sm', 'Confirm enrollment');
      submitBtn.type = 'submit';
      confirmForm.appendChild(codeInput);
      confirmForm.appendChild(submitBtn);

      confirmForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        try {
          await apiFetch(`/api/v1/admin/users/${user.id}/totp/${res.enrollmentId}/confirm`, {
            method: 'POST',
            body: JSON.stringify({ code: codeInput.value.trim() })
          });
          box.classList.add('hidden');
          showBanner(`TOTP confirmed for ${user.domain}\\${user.samAccountName}`, false);
          loadUsers();
        } catch (err) {
          showBanner(err.message, true);
        }
      });

      details.appendChild(confirmForm);
      layout.appendChild(details);
      box.appendChild(layout);
      loadUsers();
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function issueLoginInvite(user) {
    try {
      const res = await apiFetch(`/api/v1/admin/users/${user.id}/login-enrollment-invite`, {
        method: 'POST',
        body: JSON.stringify({ ttlHours: 24 })
      });
      const box = els.enrollmentResult;
      clearChildren(box);
      box.classList.remove('hidden');
      box.appendChild(el('div', 'panel-title', `One-time login-screen QR invite for ${user.domain}\\${user.samAccountName}`));
      box.appendChild(el('div', 'mono', `Invite code (shown once): ${res.inviteCode}`));
      box.appendChild(el('div', 'stat-meta', `Expires UTC: ${formatUtc(res.expiresAtUtc)}. Give this code to the user out-of-band; they enter it on the Windows/RDP sign-in screen to reveal their first-time QR code.`));
      if (res.anyPolicyAllowsLoginEnrollment === false) {
        box.appendChild(el('div', 'tag tag-warn', 'Action required: No enabled policy rule currently allows login-screen QR enrollment. Open Domain policies and click "Enable login QR" on the matching rule.'));
      }
      loadUsers();
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function issuePushPairingCode(user) {
    try {
      const res = await apiFetch(`/api/v1/admin/users/${user.id}/push-pairing-code`, {
        method: 'POST',
        body: JSON.stringify({ validMinutes: 15 })
      });
      const box = els.enrollmentResult;
      clearChildren(box);
      box.classList.remove('hidden');
      box.appendChild(el('div', 'panel-title', `One-time phone push pairing code for ${user.domain}\\${user.samAccountName}`));
      box.appendChild(el('div', 'mono', `Pairing code (shown once): ${res.pairingCode}`));
      box.appendChild(el('div', 'stat-meta', `Expires UTC: ${formatUtc(res.expiresAtUtc)}. Give this code to the user; they open /companion.html on their phone and enter Domain (${res.domain}), Username (${res.username}), and this code — no admin login on their phone is needed.`));
      loadUsers();
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function grantTemporaryBypass(user) {
    const minsRaw = window.prompt(`Grant temporary MFA bypass for ${user.domain}\\${user.samAccountName}.\nDuration in minutes (5–60 for Operator, up to 1440 for SuperAdmin):`, '30');
    if (minsRaw === null) return;
    const durationMinutes = parseInt(minsRaw, 10);
    if (!Number.isFinite(durationMinutes) || durationMinutes < 5) {
      showBanner('Enter a valid duration of at least 5 minutes.', true);
      return;
    }
    const usesRaw = window.prompt('Maximum sign-in uses (enter 1 for one-time bypass, or leave blank for time-limited):', '1');
    if (usesRaw === null) return;
    const maxUses = usesRaw.trim() === '' ? null : parseInt(usesRaw, 10);
    const reason = window.prompt('Ticket number or reason (required for audit log):', '');
    if (!reason || !reason.trim()) {
      showBanner('A ticket or reason is required to grant a temporary bypass.', true);
      return;
    }
    try {
      const res = await apiFetch(`/api/v1/admin/users/${user.id}/temporary-bypass`, {
        method: 'POST',
        body: JSON.stringify({ durationMinutes, maxUses, reason: reason.trim() })
      });
      const box = els.enrollmentResult;
      clearChildren(box);
      box.classList.remove('hidden');
      box.appendChild(el('div', 'panel-title', `Temporary MFA bypass granted for ${user.domain}\\${user.samAccountName}`));
      box.appendChild(el('div', 'mono', `Expires UTC: ${formatUtc(res.expiresAtUtc)} | Max uses: ${res.remainingUses ?? 'Unlimited'} | Granted by: ${res.grantedBy}`));
      box.appendChild(el('div', 'stat-meta', `Reason: ${res.reason}`));
      showBanner(`Temporary bypass granted for ${user.domain}\\${user.samAccountName}`, false);
      loadUsers();
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function provisionRecoveryCodes(user) {
    try {
      const res = await apiFetch(`/api/v1/admin/users/${user.id}/recovery-codes`, { method: 'POST' });
      const box = els.enrollmentResult;
      clearChildren(box);
      box.classList.remove('hidden');
      box.appendChild(el('div', 'panel-title', `Single-use recovery codes for ${user.domain}\\${user.samAccountName}`));
      box.appendChild(el('div', 'stat-meta', 'Store these codes offline. Only Argon2id hashes are retained by the server and these values cannot be displayed again.'));

      const grid = el('div', 'code-grid');
      for (const code of res.codes) {
        grid.appendChild(el('div', 'code-cell', code));
      }
      box.appendChild(grid);
      loadUsers();
    } catch (err) {
      showBanner(err.message, true);
    }
  }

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

        const tdTw = el('td', 'mono', p.trustedMachineWindowMinutes > 0 ? `${p.trustedMachineWindowMinutes}m${p.trustedWindowIncludeLogon ? ' (+Logon)' : ' (RDP/Unlock)'}` : 'Off');
        tr.appendChild(tdTw);

        tr.appendChild(el('td', '', p.failBehavior));
        const tdState = el('td');
        tdState.appendChild(el('span', p.isEnabled ? 'tag tag-ok' : 'tag', p.isEnabled ? 'Enabled' : 'Disabled'));
        tr.appendChild(tdState);

        const tdAct = el('td');
        const actWrap = el('div', 'row-actions');
        const btnQr = el('button', 'btn btn-sm', p.allowLoginScreenEnrollment ? 'Disable login QR' : 'Enable login QR');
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
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        actWrap.appendChild(btnQr);

        const btnTw = el('button', 'btn btn-sm', 'Trusted window');
        btnTw.type = 'button';
        btnTw.addEventListener('click', async () => {
          const val = window.prompt(`Set trusted-machine window in minutes for "${p.name}" (0 = disabled, e.g. 15 for 15-minute RDP/Unlock grace):`, String(p.trustedMachineWindowMinutes || 15));
          if (val === null) return;
          const mins = parseInt(val, 10);
          if (!Number.isFinite(mins) || mins < 0 || mins > 1440) {
            showBanner('Enter a number between 0 and 1440 minutes.', true);
            return;
          }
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
                allowLoginScreenEnrollment: !!p.allowLoginScreenEnrollment,
                trustedMachineWindowMinutes: mins,
                trustedWindowIncludeLogon: !!p.trustedWindowIncludeLogon,
                bypassBreakGlass: p.bypassBreakGlass,
                failBehavior: p.failBehavior,
                isEnabled: p.isEnabled
              })
            });
            showBanner(`Updated trusted-machine window on "${p.name}" to ${mins === 0 ? 'Off' : mins + 'm'}`, false);
            loadPolicies();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        actWrap.appendChild(btnTw);
        tdAct.appendChild(actWrap);
        tr.appendChild(tdAct);
        body.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function loadMachines() {
    try {
      const machines = await apiFetch('/api/v1/admin/machines');
      const body = document.getElementById('machinesTableBody');
      clearChildren(body);
      if (!machines.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'Register a Windows domain workstation above to generate its Credential Provider credentials');
        td.colSpan = 6;
        tr.appendChild(td);
        body.appendChild(tr);
        return;
      }

      for (const m of machines) {
        const tr = el('tr');
        tr.appendChild(el('td', 'mono', `${m.domain}\\${m.machineName}`));
        tr.appendChild(el('td', 'mono', m.apiKeyPrefix));
        tr.appendChild(el('td', 'mono', m.clientCertThumbprint || '-'));
        tr.appendChild(el('td', 'mono', formatUtc(m.lastSeenAtUtc)));
        const tdSt = el('td');
        const statusLabel = m.approvalStatus === 'Pending'
          ? `Pending approval${m.enrollmentRequestedFromIp ? ' (' + m.enrollmentRequestedFromIp + ')' : ''}`
          : (m.isActive ? 'Active' : (m.quarantinedAtUtc ? 'Quarantined' : (m.approvalStatus === 'Rejected' ? 'Rejected' : 'Revoked')));
        const statusClass = (m.approvalStatus === 'Pending' || m.quarantinedAtUtc) ? 'tag tag-warn' : (m.isActive ? 'tag tag-ok' : 'tag tag-err');
        tdSt.appendChild(el('span', statusClass, statusLabel));
        tr.appendChild(tdSt);

        const tdAct = el('td');
        const mActs = el('div', 'row-actions');
        if (m.approvalStatus === 'Pending') {
          const btnApprove = el('button', 'btn btn-primary btn-sm', 'Approve');
          btnApprove.type = 'button';
          btnApprove.addEventListener('click', async () => {
            await apiFetch(`/api/v1/admin/machines/${m.id}/approve`, { method: 'POST' });
            showBanner(`Approved auto-enrolled workstation ${m.domain}\\${m.machineName}`, false);
            loadMachines();
          });
          mActs.appendChild(btnApprove);

          const btnReject = el('button', 'btn btn-danger btn-sm', 'Reject');
          btnReject.type = 'button';
          btnReject.addEventListener('click', async () => {
            await apiFetch(`/api/v1/admin/machines/${m.id}/reject`, { method: 'POST' });
            showBanner(`Rejected workstation ${m.domain}\\${m.machineName}`, false);
            loadMachines();
          });
          mActs.appendChild(btnReject);
        } else if (m.isActive) {
          const btnRevoke = el('button', 'btn btn-danger btn-sm', 'Revoke');
          btnRevoke.type = 'button';
          btnRevoke.addEventListener('click', async () => {
            await apiFetch(`/api/v1/admin/machines/${m.id}`, { method: 'DELETE' });
            showBanner(`Revoked endpoint ${m.domain}\\${m.machineName}`, false);
            loadMachines();
          });
          mActs.appendChild(btnRevoke);
        } else if (m.quarantinedAtUtc && m.approvalStatus === 'Approved') {
          const btnReactivate = el('button', 'btn btn-primary btn-sm', 'Reactivate');
          btnReactivate.type = 'button';
          btnReactivate.addEventListener('click', async () => {
            await apiFetch(`/api/v1/admin/machines/${m.id}/reactivate`, { method: 'POST' });
            showBanner(`Reactivated / un-quarantined endpoint ${m.domain}\\${m.machineName}`, false);
            loadMachines();
          });
          mActs.appendChild(btnReactivate);
        }
        tdAct.appendChild(mActs);
        tr.appendChild(tdAct);
        body.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function loadAudit() {
    try {
      const params = new URLSearchParams();
      const u = document.getElementById('filterUser').value.trim();
      const m = document.getElementById('filterMachine').value.trim();
      const o = document.getElementById('filterOutcome').value;
      if (u) params.set('username', u);
      if (m) params.set('machineName', m);
      if (o) params.set('outcome', o);

      const events = await apiFetch(`/api/v1/admin/audit?${params.toString()}`);
      const body = document.getElementById('auditTableBody');
      clearChildren(body);
      if (!events.length) {
        const tr = el('tr');
        const td = el('td', 'empty-state', 'No matching audit events');
        td.colSpan = 8;
        tr.appendChild(td);
        body.appendChild(tr);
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

  // Event bindings
  document.querySelectorAll('.nav-item[data-tab]').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  els.refreshDashboardBtn.addEventListener('click', loadDashboard);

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

  els.loginMfaVerifyBtn.addEventListener('click', async () => {
    els.loginError.classList.add('hidden');
    try {
      const endpoint = pendingMfaEnroll ? '/api/v1/admin/mfa/confirm' : '/api/v1/admin/login/mfa';
      const user = await apiFetch(endpoint, {
        method: 'POST',
        body: JSON.stringify({ code: els.loginMfaCode.value.trim() })
      });
      els.loginMfaCode.value = '';
      showApp(user);
      loadDashboard();
    } catch (err) {
      els.loginError.textContent = err.message;
      els.loginError.classList.remove('hidden');
    }
  });

  els.logoutBtn.addEventListener('click', async () => {
    await fetch('/api/v1/admin/logout', { method: 'POST', credentials: 'same-origin' });
    showLogin();
  });

  document.getElementById('adUserSearchForm')?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    loadAdUsers();
  });

  document.getElementById('createUserForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const sam = document.getElementById('newUserSam').value.trim();
    if (!sam) {
      showBanner('Select a user from Active Directory first', true);
      return;
    }
    try {
      await apiFetch('/api/v1/admin/users', {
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
      showBanner('User enabled for DomainGate 2FA — they will scan QR on first Windows/RDP login', false);
      loadAdUsers();
      loadUsers();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('bulkOnboardForm')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const groupNameOrDn = document.getElementById('bulkGroupInput').value.trim();
    const ttlHours = Number(document.getElementById('bulkTtlHours').value || 24);
    if (!groupNameOrDn) return;
    try {
      const res = await apiFetch('/api/v1/admin/users/bulk-onboard', {
        method: 'POST',
        body: JSON.stringify({ groupNameOrDn, ttlHours })
      });
      const box = document.getElementById('bulkOnboardResult');
      clearChildren(box);
      box.classList.remove('hidden');
      box.appendChild(el('div', 'panel-title', `Bulk onboarded ${res.onboarded.length} user(s) (${res.skipped.length} skipped)`));
      if (res.anyPolicyAllowsLoginEnrollment === false) {
        box.appendChild(el('div', 'tag tag-warn', 'Action required: Enable "Login QR" on the matching rule in Domain policies so users can redeem these invite codes on the logon screen.'));
      }
      if (res.onboarded.length > 0) {
        const actions = el('div', 'row-actions');
        const printBtn = el('button', 'btn btn-sm', 'Print invite sheet');
        printBtn.type = 'button';
        printBtn.addEventListener('click', () => window.print());
        actions.appendChild(printBtn);

        const csvBtn = el('button', 'btn btn-sm', 'Download CSV');
        csvBtn.type = 'button';
        csvBtn.addEventListener('click', () => {
          const rows = [['Domain', 'Username', 'DisplayName', 'InviteCode', 'ExpiresUtc']];
          for (const o of res.onboarded) rows.push([o.domain, o.samAccountName, o.displayName || '', o.inviteCode, o.expiresAtUtc]);
          const csv = rows.map(r => r.map(c => `"${String(c).replace(/"/g, '""')}"`).join(',')).join('\r\n');
          const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = `domaingate-invites-${Date.now()}.csv`;
          a.click();
          URL.revokeObjectURL(url);
        });
        actions.appendChild(csvBtn);
        box.appendChild(actions);

        const tbl = el('table');
        const thead = el('thead');
        const htr = el('tr');
        for (const h of ['Account', 'Display name', 'One-time invite code', 'Expires UTC']) htr.appendChild(el('th', '', h));
        thead.appendChild(htr);
        tbl.appendChild(thead);
        const tb = el('tbody');
        for (const o of res.onboarded) {
          const tr = el('tr');
          tr.appendChild(el('td', 'mono', `${o.domain}\\${o.samAccountName}`));
          tr.appendChild(el('td', '', o.displayName || '-'));
          tr.appendChild(el('td', 'mono', o.inviteCode));
          tr.appendChild(el('td', 'mono', formatUtc(o.expiresAtUtc)));
          tb.appendChild(tr);
        }
        tbl.appendChild(tb);
        box.appendChild(tbl);
      }
      loadUsers();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('createPolicyForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await apiFetch('/api/v1/admin/policies', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('polName').value.trim(),
          priority: Number(document.getElementById('polPriority').value),
          targetAdGroup: document.getElementById('polGroup').value.trim(),
          targetOuDn: document.getElementById('polOu').value.trim() || null,
          requireForLogon: document.getElementById('polLogon').checked,
          requireForUnlock: document.getElementById('polUnlock').checked,
          requireForRdp: document.getElementById('polRdp').checked,
          requireForUac: document.getElementById('polUac').checked,
          allowUnenrolledGrace: document.getElementById('polGrace').checked,
          allowLoginScreenEnrollment: document.getElementById('polLoginEnroll')?.checked || false,
          trustedMachineWindowMinutes: Number(document.getElementById('polTrustedWindow')?.value || 0),
          trustedWindowIncludeLogon: document.getElementById('polTrustedLogon')?.checked || false,
          bypassBreakGlass: true,
          failBehavior: 'FailClosed',
          isEnabled: true
        })
      });
      document.getElementById('polName').value = '';
      showBanner('Policy rule saved', false);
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
      const box = els.machineSecretResult;
      clearChildren(box);
      box.classList.remove('hidden');
      box.appendChild(el('div', 'panel-title', 'Endpoint credentials generated (shown once)'));
      box.appendChild(el('div', 'mono', `API Key: ${res.apiKeyPlaintext}`));
      box.appendChild(el('div', 'mono', `HMAC Key (Base64): ${res.hmacSecretBase64}`));
      box.appendChild(el('div', 'stat-meta', 'Apply to workstation via Register-DomainGateMachine or GPO ADMX policy.'));
      loadMachines();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('auditFilterForm').addEventListener('submit', (ev) => {
    ev.preventDefault();
    loadAudit();
  });

  // Bootstrap check
  apiFetch('/api/v1/admin/me')
    .then(user => {
      if (!user.mfaVerified) {
        showLogin();
        return;
      }
      showApp(user);
      loadDashboard();
    })
    .catch(() => showLogin());
})();
