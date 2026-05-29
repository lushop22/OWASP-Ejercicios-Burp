const API = '';

function getToken()          { return localStorage.getItem('sc_token'); }
function authHeaders(extra)  { return { 'Content-Type': 'application/json', 'Authorization': `Bearer ${getToken()}`, ...extra }; }
function requireAuth()       { if (!getToken()) window.location.href = '/index.html'; }

async function loadCurrentUser() {
  try {
    const res  = await fetch(`${API}/api/auth/me`, { headers: authHeaders() });
    if (!res.ok) { logout(); return null; }
    const user = await res.json();
    document.querySelectorAll('[data-user-name]').forEach(el => el.textContent = user.username);
    document.querySelectorAll('[data-user-id]').forEach(el   => el.textContent = user.id);
    document.querySelectorAll('[data-user-role]').forEach(el => el.textContent = user.role);
    return user;
  } catch { logout(); return null; }
}

function logout() {
  localStorage.removeItem('sc_token');
  localStorage.removeItem('sc_user');
  window.location.href = '/index.html';
}

function showResult(id, data, isError = false) {
  const box = document.getElementById(id);
  if (!box) return;
  box.className = 'result-box visible' + (isError ? ' error' : '');
  box.textContent = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
}

function toggleAccordion(btn) {
  const body = btn.nextElementSibling;
  const open = body.classList.toggle('open');
  btn.querySelector('.acc-arrow').textContent = open ? '▲' : '▼';
}

async function apiFetch(url, options = {}) {
  const res  = await fetch(url, { headers: authHeaders(), ...options });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data, headers: res.headers };
}

/** Decodifica un JWT sin verificar firma */
function decodeJWT(token) {
  try {
    const pad = s => s + '='.repeat(-s.length % 4);
    const parts = token.split('.');
    return {
      header:    JSON.parse(atob(pad(parts[0].replace(/-/g,'+').replace(/_/g,'/')))),
      payload:   JSON.parse(atob(pad(parts[1].replace(/-/g,'+').replace(/_/g,'/')))),
      signature: parts[2] || '',
      raw:       { h: parts[0], p: parts[1], s: parts[2] || '' }
    };
  } catch { return null; }
}

/** Construye un JWT con alg:none (sin firma) */
function buildNoneJWT(payload) {
  const encode = obj => btoa(JSON.stringify(obj)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
  const header = encode({ alg: 'none', typ: 'JWT' });
  const body   = encode(payload);
  return `${header}.${body}.`;
}
