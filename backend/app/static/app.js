(() => {
  'use strict';

  const API = '/api/v1';
  const CSRF_COOKIE = 'cia_csrf';
  const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
  let currentOfficer = null;

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[ch]));
  }

  function getCookie(name) {
    const prefix = `${name}=`;
    const parts = document.cookie ? document.cookie.split(';') : [];
    for (const part of parts) {
      const trimmed = part.trim();
      if (trimmed.startsWith(prefix)) {
        return decodeURIComponent(trimmed.slice(prefix.length));
      }
    }
    return '';
  }

  function switchAuthTab(tab) {
    document.getElementById('tab-login').classList.toggle('active', tab === 'login');
    document.getElementById('tab-reg').classList.toggle('active', tab === 'register');
    document.getElementById('login-form').classList.toggle('hidden', tab !== 'login');
    document.getElementById('reg-form').classList.toggle('hidden', tab !== 'register');
  }

  function showMsg(elId, text, ok) {
    const el = document.getElementById(elId);
    el.textContent = text;
    el.className = 'alert ' + (ok ? 'ok' : 'err');
  }

  async function apiFetch(path, opts = {}) {
    const method = (opts.method || 'GET').toUpperCase();
    const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    if (UNSAFE_METHODS.has(method)) {
      const csrf = getCookie(CSRF_COOKIE);
      if (csrf) headers['X-CSRF-Token'] = csrf;
    }
    const res = await fetch(API + path, Object.assign({}, opts, {
      method,
      headers,
      credentials: 'same-origin',
    }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || 'Request failed');
    return data;
  }

  async function handleLogin(e) {
    e.preventDefault();
    try {
      await apiFetch('/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: document.getElementById('login-email').value,
          password: document.getElementById('login-pass').value,
        }),
      });
      await loadSession();
    } catch (err) {
      showMsg('auth-msg', err.message, false);
    }
  }

  async function handleRegister(e) {
    e.preventDefault();
    try {
      await apiFetch('/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          full_name: document.getElementById('reg-name').value,
          email: document.getElementById('reg-email').value,
          password: document.getElementById('reg-pass').value,
          department: document.getElementById('reg-dept').value,
          designation: document.getElementById('reg-desig').value,
          jurisdiction: document.getElementById('reg-juris').value,
        }),
      });
      showMsg('auth-msg', 'Registration submitted! Awaiting Admin verification & Officer ID issuance.', true);
      switchAuthTab('login');
    } catch (err) {
      showMsg('auth-msg', err.message, false);
    }
  }

  async function handleRotatePassword(e) {
    e.preventDefault();
    try {
      await apiFetch('/auth/rotate-password', {
        method: 'POST',
        body: JSON.stringify({
          current_password: document.getElementById('rot-cur').value,
          new_password: document.getElementById('rot-new').value,
        }),
      });
      showMsg('rot-msg', 'Password rotated. Reloading workspace...', true);
      await loadSession();
    } catch (err) {
      showMsg('rot-msg', err.message, false);
    }
  }

  async function handleLogout() {
    try { await apiFetch('/auth/logout', { method: 'POST' }); } catch {}
    location.reload();
  }

  async function loadSession() {
    try {
      currentOfficer = await apiFetch('/auth/me');
      document.getElementById('auth-view').classList.add('hidden');
      document.getElementById('app-view').classList.remove('hidden');

      const meBadge = document.getElementById('me-badge');
      meBadge.innerHTML = `${escapeHtml(currentOfficer.full_name)}<br><code>${escapeHtml(currentOfficer.role)}</code>`;

      document.getElementById('officer-id-pill').innerHTML = currentOfficer.officer_id
        ? `<span class="badge ok">${escapeHtml(currentOfficer.officer_id)}</span>`
        : '<span class="badge warn">PENDING APPROVAL</span>';

      document.getElementById('pending-banner').classList.toggle('hidden', currentOfficer.account_status === 'approved');
      document.getElementById('rotate-banner').classList.toggle('hidden', !currentOfficer.must_rotate_password);

      const permsText = (currentOfficer.permissions || []).join(', ') || 'None (Pending Approval)';
      document.getElementById('profile-details').innerHTML = `
        <p><strong>Name:</strong> ${escapeHtml(currentOfficer.full_name)} &nbsp;|&nbsp; <strong>Officer ID:</strong> <code>${escapeHtml(currentOfficer.officer_id || 'Not yet assigned')}</code></p>
        <p><strong>Department:</strong> ${escapeHtml(currentOfficer.department)} &nbsp;|&nbsp; <strong>Jurisdiction:</strong> ${escapeHtml(currentOfficer.jurisdiction)}</p>
        <p><strong>Status:</strong> ${escapeHtml(currentOfficer.account_status.toUpperCase())} &nbsp;|&nbsp; <strong>Permissions:</strong> ${escapeHtml(permsText)}</p>
      `;

      const isAdmin = Array.isArray(currentOfficer.permissions) && currentOfficer.permissions.includes('admin:overview');
      document.getElementById('admin-nav').classList.toggle('hidden', !isAdmin || currentOfficer.must_rotate_password);
    } catch {
      document.getElementById('auth-view').classList.remove('hidden');
      document.getElementById('app-view').classList.add('hidden');
    }
  }

  function showPanel(id, navEl) {
    document.querySelectorAll('main section').forEach((s) => s.classList.add('hidden'));
    const target = document.getElementById(id);
    if (target) target.classList.remove('hidden');
    document.querySelectorAll('.nav-item').forEach((n) => n.classList.remove('active'));
    if (navEl) navEl.classList.add('active');
    if (id === 'panel-cases') loadCases();
    if (id === 'panel-admin-overview') loadAdminOverview();
    if (id === 'panel-officers') loadOfficers();
    if (id === 'panel-audit') loadAuditLogs();
  }

  async function handleCreateCase(e) {
    e.preventDefault();
    try {
      const created = await apiFetch('/investigations', {
        method: 'POST',
        body: JSON.stringify({
          case_reference: document.getElementById('c-ref').value,
          title: document.getElementById('c-title').value,
          identifier_type: document.getElementById('c-type').value,
          identifier_value: document.getElementById('c-val').value,
          lawful_purpose: document.getElementById('c-purpose').value,
        }),
      });
      showMsg('case-msg', `Case ${created.case_id} created and audit-logged.`, true);
      loadCases();
    } catch (err) {
      showMsg('case-msg', err.message, false);
    }
  }

  async function loadCases() {
    try {
      const list = await apiFetch('/investigations');
      document.getElementById('cases-body').innerHTML = list.map((c) => `
        <tr>
          <td><code>${escapeHtml(c.case_id)}</code></td>
          <td>${escapeHtml(c.case_reference)}</td>
          <td>${escapeHtml(c.title)}</td>
          <td>${escapeHtml(c.identifier_type)}: ${escapeHtml(c.identifier_value)}</td>
          <td><code>${escapeHtml(c.owner_officer_id)}</code></td>
        </tr>`).join('') || '<tr><td colspan="5" style="color:var(--muted)">No cases yet.</td></tr>';
    } catch (err) {
      document.getElementById('cases-body').innerHTML =
        `<tr><td colspan="5" style="color:var(--warn)">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  async function loadAdminOverview() {
    try {
      const ov = await apiFetch('/admin/overview');
      document.getElementById('admin-kpis').innerHTML = [
        ['Total Officers', ov.total_officers],
        ['Approved', ov.approved_officers],
        ['Pending Approvals', ov.pending_approvals],
        ['Security Alerts', ov.security_alerts],
      ].map(([l, v]) =>
        `<div class="card"><div class="kpi-label">${escapeHtml(l)}</div><div class="kpi-val">${escapeHtml(v)}</div></div>`
      ).join('');

      const pending = await apiFetch('/admin/officers?account_status=pending');
      document.getElementById('pending-body').innerHTML = pending.map((o) => `
        <tr>
          <td>${escapeHtml(o.full_name)}</td>
          <td>${escapeHtml(o.email)}</td>
          <td>${escapeHtml(o.department)}</td>
          <td>${escapeHtml(o.auth_provider)}</td>
          <td>
            <button class="btn btn-ok btn-sm" type="button" data-action="approve" data-id="${escapeHtml(o.id)}">Approve &amp; Issue ID</button>
            <button class="btn btn-danger btn-sm" type="button" data-action="reject" data-id="${escapeHtml(o.id)}">Reject</button>
          </td>
        </tr>`).join('') || '<tr><td colspan="5" style="color:var(--muted)">No pending requests.</td></tr>';
    } catch (err) {
      document.getElementById('pending-body').innerHTML =
        `<tr><td colspan="5" style="color:var(--warn)">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  async function loadOfficers() {
    try {
      const list = await apiFetch('/admin/officers');
      document.getElementById('officers-body').innerHTML = list.map((o) => {
        const cls = o.account_status === 'approved' ? 'ok' : o.account_status === 'suspended' ? 'danger' : 'warn';
        const controls = o.account_status === 'approved'
          ? `<button class="btn btn-danger btn-sm" type="button" data-action="suspend" data-id="${escapeHtml(o.id)}">Suspend</button>`
          : o.account_status === 'suspended'
            ? `<button class="btn btn-ok btn-sm" type="button" data-action="reactivate" data-id="${escapeHtml(o.id)}">Reactivate</button>`
            : '';
        return `
          <tr>
            <td><code>${escapeHtml(o.officer_id || '—')}</code></td>
            <td>${escapeHtml(o.full_name)}</td>
            <td>${escapeHtml(o.role)}</td>
            <td>${escapeHtml(o.department)}</td>
            <td><span class="badge ${cls}">${escapeHtml(o.account_status)}</span></td>
            <td>${controls}</td>
          </tr>`;
      }).join('');
    } catch (err) {
      document.getElementById('officers-body').innerHTML =
        `<tr><td colspan="6" style="color:var(--warn)">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  async function loadAuditLogs() {
    try {
      const logs = await apiFetch('/admin/audit-logs?limit=40');
      document.getElementById('audit-body').innerHTML = logs.map((l) => {
        const sevCls = l.severity === 'security_alert' ? 'danger' : l.severity === 'warning' ? 'warn' : '';
        return `
          <tr>
            <td>${escapeHtml(l.seq)}</td>
            <td>${escapeHtml(l.timestamp)}</td>
            <td><code>${escapeHtml(l.actor_officer_id || '—')}</code></td>
            <td>${escapeHtml(l.action)}</td>
            <td><span class="badge ${sevCls}">${escapeHtml(l.severity)}</span></td>
            <td><code>${escapeHtml(String(l.entry_hash || '').slice(0, 14))}…</code></td>
          </tr>`;
      }).join('');
    } catch (err) {
      document.getElementById('audit-body').innerHTML =
        `<tr><td colspan="6" style="color:var(--warn)">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  async function verifyAuditChain() {
    const out = document.getElementById('audit-verify-out');
    try {
      const r = await apiFetch('/admin/audit-logs/verify');
      out.innerHTML = r.valid
        ? `<span style="color:var(--ok)">✓ Verified intact across ${escapeHtml(r.total_entries)} audit entries.</span>`
        : `<span style="color:var(--danger)">✗ Tampering detected at seq ${escapeHtml(r.broken_at_seq)}: ${escapeHtml(r.detail)}</span>`;
    } catch (err) {
      out.textContent = err.message;
    }
  }

  // Event wiring (no inline handlers)
  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('[data-auth-tab]').forEach((btn) => {
      btn.addEventListener('click', () => switchAuthTab(btn.dataset.authTab));
    });
    document.querySelectorAll('[data-panel]').forEach((nav) => {
      nav.addEventListener('click', () => showPanel(nav.dataset.panel, nav));
    });

    document.getElementById('login-form').addEventListener('submit', handleLogin);
    document.getElementById('reg-form').addEventListener('submit', handleRegister);
    document.getElementById('rotate-form').addEventListener('submit', handleRotatePassword);
    document.getElementById('case-form').addEventListener('submit', handleCreateCase);
    document.getElementById('logout-btn').addEventListener('click', handleLogout);
    document.getElementById('verify-audit-btn').addEventListener('click', verifyAuditChain);

    // Delegated admin actions
    document.body.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-action][data-id]');
      if (!btn) return;
      const action = btn.dataset.action;
      const id = btn.dataset.id;
      try {
        if (action === 'approve') {
          const note = prompt('Enter offline verification reference (e.g. Badge/Memo #):', 'Verified official credentials');
          if (!note) return;
          await apiFetch(`/admin/officers/${encodeURIComponent(id)}/approve`, {
            method: 'POST',
            body: JSON.stringify({ role: 'investigating_officer', verification_note: note }),
          });
          loadAdminOverview();
        } else if (action === 'reject') {
          const reason = prompt('Enter rejection reason:');
          if (!reason) return;
          await apiFetch(`/admin/officers/${encodeURIComponent(id)}/reject`, {
            method: 'POST',
            body: JSON.stringify({ reason }),
          });
          loadAdminOverview();
        } else if (action === 'suspend') {
          const reason = prompt('Enter suspension reason:');
          if (!reason) return;
          await apiFetch(`/admin/officers/${encodeURIComponent(id)}/suspend`, {
            method: 'POST',
            body: JSON.stringify({ reason }),
          });
          loadOfficers();
        } else if (action === 'reactivate') {
          const reason = prompt('Enter reactivation justification:');
          if (!reason) return;
          await apiFetch(`/admin/officers/${encodeURIComponent(id)}/reactivate`, {
            method: 'POST',
            body: JSON.stringify({ reason }),
          });
          loadOfficers();
        }
      } catch (err) {
        alert(err.message);
      }
    });

    loadSession();
  });
})();
