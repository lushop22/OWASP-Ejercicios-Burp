/**
 * Utilidades de autenticación compartidas por todas las páginas del lab.
 */

const API = '';  // mismo origen

/** Obtiene el token JWT del localStorage */
function getToken() {
  return localStorage.getItem('vulnbank_token');
}

/** Cabeceras base con Authorization */
function authHeaders(extra = {}) {
  return { 'Content-Type': 'application/json', 'Authorization': `Bearer ${getToken()}`, ...extra };
}

/** Redirige al login si no hay sesión */
function requireAuth() {
  if (!getToken()) { window.location.href = '/index.html'; }
}

/** Carga los datos del usuario actual en elementos con data-user-* */
async function loadCurrentUser() {
  try {
    const res  = await fetch(`${API}/api/auth/me`, { headers: authHeaders() });
    if (!res.ok) { logout(); return null; }
    const user = await res.json();

    document.querySelectorAll('[data-user-name]').forEach(el => el.textContent = user.username);
    document.querySelectorAll('[data-user-id]').forEach(el  => el.textContent = user.id);
    document.querySelectorAll('[data-user-role]').forEach(el => el.textContent = user.role);
    document.querySelectorAll('[data-user-balance]').forEach(el =>
      el.textContent = `$${user.balance?.toLocaleString('en-US', {minimumFractionDigits:2})}`
    );
    return user;
  } catch { logout(); return null; }
}

function logout() {
  localStorage.removeItem('vulnbank_token');
  localStorage.removeItem('vulnbank_user');
  window.location.href = '/index.html';
}

/** Muestra un resultado JSON en un .result-box */
function showResult(boxId, data, isError = false) {
  const box = document.getElementById(boxId);
  if (!box) return;
  box.className = 'result-box visible' + (isError ? ' error' : '');
  box.textContent = JSON.stringify(data, null, 2);
}

/** Toggle accordion */
function toggleAccordion(btn) {
  const body = btn.nextElementSibling;
  const open = body.classList.toggle('open');
  btn.querySelector('.acc-arrow').textContent = open ? '▲' : '▼';
}

/** Fetch wrapper con manejo de errores */
async function apiFetch(url, options = {}) {
  const res  = await fetch(url, { headers: authHeaders(), ...options });
  const data = await res.json();
  return { ok: res.ok, status: res.status, data };
}
