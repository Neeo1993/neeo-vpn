let toastTimer = null;
function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.style.display = 'block';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.style.display = 'none'; }, 3000);
}

function applyTheme(mode) {
  let effective = mode || 'light';
  if (effective === 'system') {
    effective = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  document.documentElement.setAttribute('data-theme', effective);
  if (androidPort) androidPort.postMessage('theme:' + effective);
}

async function onThemeChanged() {
  const mode = document.getElementById('themeSelect').value;
  applyTheme(mode);
  await saveConfig();
}

function updateSettingsRows() {
  document.getElementById('splitListRow').hidden = document.getElementById('splitMode').value === 'disabled';
  document.getElementById('updateIntervalRow').hidden = !document.getElementById('autoCheckUpdates').checked;
}

async function onPingChanged() {
  cancelPing();
  pingResults = {};
  renderNodes(appState.nodes);
  await saveConfig('ping');
}

function go(viewName) {
  currentView = viewName;
  const navHighlight = viewName === 'config-detail' ? 'configs' : viewName;
  document.querySelectorAll('.nav-item').forEach(el => {
    el.classList.toggle('active', el.dataset.nav === navHighlight);
    if (el.dataset.nav === navHighlight) el.setAttribute('aria-current', 'page');
    else el.removeAttribute('aria-current');
  });
  document.querySelectorAll('.view').forEach(el => {
    el.classList.toggle('active', el.id === 'view-' + viewName);
  });
  if (viewName === 'strategies') { dpiTab(0); dpiFetch(); }
  if (viewName === 'logs') renderActiveLogTab();
  refreshLiveView();
}

function fmtBytes(n) {
  n = Number(n || 0);
  const u = t('common.bytes').split(',');
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + ' ' + u[i];
}

function esc(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
