const API = '';

function getToken()         { return localStorage.getItem('cv_token'); }
function getUser()          { try { return JSON.parse(localStorage.getItem('cv_user')||'{}'); } catch { return {}; } }
function authHeaders(extra) { return {'Content-Type':'application/json','Authorization':`Bearer ${getToken()}`,...extra}; }
function requireAuth()      { if (!getToken()) window.location.href='/index.html'; }

async function loadCurrentUser() {
  try {
    const res = await fetch('/api/auth/me', {headers: authHeaders()});
    if (!res.ok) { logout(); return null; }
    const u = await res.json();
    document.querySelectorAll('[data-user-name]').forEach(el => el.textContent = u.username);
    document.querySelectorAll('[data-user-id]').forEach(el   => el.textContent = u.id);
    document.querySelectorAll('[data-user-role]').forEach(el => el.textContent = u.role);
    return u;
  } catch { logout(); return null; }
}

function logout() {
  localStorage.clear();
  window.location.href = '/index.html';
}

function showResult(id, data, isError=false) {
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

async function apiFetch(url, options={}) {
  const res  = await fetch(url, {headers: authHeaders(), ...options});
  const data = await res.json().catch(() => ({}));
  return {ok: res.ok, status: res.status, data};
}

// ── Utilidades cripto ──────────────────────────────────────────────────────

/** Decodifica un JWT sin verificar firma */
function decodeJWT(token) {
  try {
    const pad = s => s + '='.repeat(-s.length % 4);
    const b64 = s => JSON.parse(atob(pad(s.replace(/-/g,'+').replace(/_/g,'/'))));
    const parts = token.split('.');
    return { header: b64(parts[0]), payload: b64(parts[1]), sig: parts[2]||'', raw: parts };
  } catch { return null; }
}

/** Construye un JWT firmado con HMAC-SHA256 (requiere SubtleCrypto) */
async function signJWT(header, payload, secret) {
  const enc = s => btoa(JSON.stringify(s)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
  const msg = enc(header) + '.' + enc(payload);
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret),
    {name:'HMAC', hash:'SHA-256'}, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(msg));
  const b64sig = btoa(String.fromCharCode(...new Uint8Array(sig)))
    .replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
  return msg + '.' + b64sig;
}

/** Flip de bit en un token hex: XOR el byte en posición bytePos con xorVal */
function hexFlipByte(hexStr, bytePos, xorVal) {
  const chars = hexStr.split('');
  const pos   = bytePos * 2;                         // cada byte = 2 chars hex
  const orig  = parseInt(hexStr.slice(pos, pos+2), 16);
  const newVal = (orig ^ xorVal).toString(16).padStart(2, '0');
  chars.splice(pos, 2, ...newVal.split(''));
  return chars.join('');
}

/** Decodifica base64 a string */
function b64Decode(str) {
  try { return atob(str); } catch { return '(base64 inválido)'; }
}

/** Intenta parsear base64 → JSON */
function b64DecodeJSON(str) {
  try { return JSON.parse(atob(str)); } catch { return null; }
}
