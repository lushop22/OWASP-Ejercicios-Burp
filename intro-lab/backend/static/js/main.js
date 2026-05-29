// BurpAcademy — Utilidades compartidas

const API = '';

async function apiFetch(url, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  const res  = await fetch(url, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data, headers: res.headers };
}

function showResult(id, data, type = 'normal') {
  const box = document.getElementById(id);
  if (!box) return;
  box.className = 'result-box visible' + (type === 'error' ? ' error' : type === 'success' ? ' success' : '');
  box.textContent = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
}

// Verificación de flag con feedback visual
function setupFlagCheck(inputId, buttonId, correctFlag, successMsg) {
  const input  = document.getElementById(inputId);
  const button = document.getElementById(buttonId);
  const result = document.getElementById(inputId + '-result');
  if (!button) return;
  button.addEventListener('click', () => {
    const val = input.value.trim().toUpperCase().replace(/\s/g, '-');
    const ok  = val === correctFlag.toUpperCase();
    if (result) {
      result.style.display = 'block';
      result.className = 'flag-result ' + (ok ? 'ok' : 'bad');
      result.textContent = ok
        ? `✅ ¡CORRECTO! ${successMsg || 'Flag válida — ejercicio completado.'}`
        : `❌ Incorrecto. La flag tiene el formato correcto. Sigue buscando...`;
    }
    if (ok) {
      saveProgress(correctFlag);
      input.style.borderColor = '#27ae60';
    } else {
      input.style.borderColor = '#e74c3c';
    }
  });
  input.addEventListener('keypress', e => { if (e.key === 'Enter') button.click(); });
}

// Guardar progreso en localStorage
function saveProgress(flag) {
  const flags = JSON.parse(localStorage.getItem('ba_flags') || '[]');
  if (!flags.includes(flag)) {
    flags.push(flag);
    localStorage.setItem('ba_flags', JSON.stringify(flags));
    updateProgressDisplay();
  }
}

function getProgress() {
  return JSON.parse(localStorage.getItem('ba_flags') || '[]');
}

function updateProgressDisplay() {
  const flags = getProgress();
  const total = 9;  // EJ1, EJ2-GET, EJ2-POST, EJ3, EJ4, EJ5, EJ6, EJ7, EJ8
  const pct   = Math.round((flags.length / total) * 100);
  const el    = document.getElementById('progress-count');
  const fill  = document.getElementById('progress-fill');
  const text  = document.getElementById('progress-text');
  if (el)   el.textContent   = `${flags.length}/${total}`;
  if (fill) fill.style.width = `${pct}%`;
  if (text) text.textContent = `${pct}% completado`;
}

document.addEventListener('DOMContentLoaded', updateProgressDisplay);
