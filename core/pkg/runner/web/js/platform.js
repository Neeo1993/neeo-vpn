function openAboutModal() {
  document.getElementById('aboutModal').classList.add('open');
}
function closeAboutModal() {
  document.getElementById('aboutModal').classList.remove('open');
}

function openSupportAuthorModal() {
  document.getElementById('supportAuthorModal').classList.add('open');
}
function closeSupportAuthorModal() {
  document.getElementById('supportAuthorModal').classList.remove('open');
}
function openSupportAuthorFromAbout() {
  closeAboutModal();
  openSupportAuthorModal();
}

async function copyText(text) {
  if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch (_) {}
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand && document.execCommand('copy');
  ta.remove();
  if (!ok) throw new Error(t('donate.clipboardUnavailable'));
}

async function copyWalletAddress(kind) {
  const isTon = kind === 'ton';
  const el = isTon ? document.getElementById('donateAddrTon') : document.getElementById('donateAddrTrc20');
  const label = isTon ? 'USDT TON' : 'USDT TRC20';
  const addr = (el?.textContent || '').trim();
  if (!addr) return;
  try {
    await copyText(addr);
    toast(t('donate.copied', { label }));
  } catch (e) {
    toast(t('settings.copyFail', { msg: e.message }));
  }
}

let androidAppsCache = [];
let androidAppsSelected = new Set();

function renderSidebar(platform, collapsed) {
  const button = document.getElementById('toggleSidebar');
  button.hidden = platform !== 'windows';
  document.getElementById('appShell').classList.toggle('compact-sidebar', !button.hidden && collapsed);
  button.title = collapsed ? t('sidebar.expand') : t('sidebar.collapse');
  button.setAttribute('aria-label', button.title);
  button.setAttribute('aria-expanded', String(!collapsed));
}

async function toggleSidebar() {
  const button = document.getElementById('toggleSidebar');
  if (button.disabled || appState?.platform !== 'windows') return;
  button.disabled = true;
  const collapsed = !appState.config.sidebar_collapsed;
  renderSidebar('windows', collapsed);
  try {
    await api('/api/config', 'POST', {sidebar_collapsed:collapsed});
    await loadState(false);
  } catch (e) {
    renderSidebar('windows', !!appState.config.sidebar_collapsed);
    toast(e.message);
  } finally {
    button.disabled = false;
  }
}

let alwaysOnChecked = false;
function maybeOfferAlwaysOn() {
  if (!androidPort || alwaysOnChecked || !foreground() || !document.hasFocus()) return;
  const status = appState?.status;
  if (status?.state !== 'connected' || status.routing_mode === 'antidpi' || appState.antidpi?.local) return;
  if (document.querySelector('.modal-backdrop.open, dialog[open]')) return;
  androidPort.postMessage('always-on-check');
}

function openAlwaysOnSettings() {
  androidPort?.postMessage('always-on-settings');
}

let tvBackgroundStatus = null;
function updateTVBackground(message) {
  const match = /^tv-status:(true|false|null):(true|false)$/.exec(message);
  if (!match || !document.documentElement.hasAttribute('data-tv')) return;
  tvBackgroundStatus = {restricted:match[1], settings:match[2] === 'true'};
  if (appState) applyPlatformUI(appState.platform, !!appState.battery_unrestricted);
}

function applyPlatformUI(platform, batteryUnrestricted) {
  const isAndroid = platform === 'android';
  document.getElementById('checkDpiLog').hidden = isAndroid || !appState?.antidpi;
  document.getElementById('exportDpiLog').textContent = isAndroid ? t('common.share') : t('common.download');
  document.getElementById('exportReport').textContent = isAndroid ? t('common.share') : t('common.download');
  document.getElementById('rowMinimizeToTray').style.display = isAndroid ? 'none' : '';
  document.getElementById('rowVideoTransport').hidden = !isAndroid;
  document.getElementById('videoHint').hidden = !isAndroid;
  document.getElementById('rowAlwaysOn').hidden = !isAndroid || document.documentElement.hasAttribute('data-tv');
  document.getElementById('rowAndroidBattery').style.display = isAndroid ? '' : 'none';
  if (isAndroid) {
    const tag = document.getElementById('batteryStatusTag');
    const btn = document.getElementById('batteryOptBtn');
    if (document.documentElement.hasAttribute('data-tv')) {
      const restricted = tvBackgroundStatus?.restricted;
      const hint = document.getElementById('tvBackgroundHint');
      tag.textContent = t(restricted === 'true' ? 'settings.batteryRestricted' :
        restricted === 'false' ? 'settings.tvAllowed' : 'settings.tvUnknown');
      tag.className = restricted === 'true' ? 'tag warn' : restricted === 'false' ? 'tag direct' : 'tag';
      const lines = [t(batteryUnrestricted ? 'settings.tvExempt' : 'settings.tvManaged')];
      if (tvBackgroundStatus?.settings === false) lines.push(t('settings.tvNoVpnPanel'));
      hint.textContent = lines.join(' ');
      hint.hidden = false;
      btn.textContent = t('settings.batteryConfigure');
    } else if (batteryUnrestricted) {
      tag.textContent = t('settings.batteryUnrestricted');
      tag.className = 'tag direct';
      btn.textContent = t('settings.batteryConfigure');
    } else {
      tag.textContent = t('settings.batteryRestricted');
      tag.className = 'tag warn';
      btn.textContent = t('settings.batteryAllow');
    }
  }
  document.getElementById('autoStartLabel').textContent = isAndroid
    ? t('settings.autoStartAndroid')
    : t('settings.autoStartWin');
  document.getElementById('splitTitle').textContent = isAndroid
    ? t('settings.splitTitleAndroid')
    : t('settings.splitTitleWin');
  document.getElementById('splitProcsLabel').textContent = isAndroid
    ? t('settings.splitProcsAndroid')
    : t('settings.splitProcsWin');
  document.getElementById('splitProcsDesc').textContent = isAndroid
    ? t('settings.splitDescAndroid')
    : t('settings.splitDescWin');
  document.getElementById('splitProcs').placeholder = isAndroid
    ? 'com.whatsapp\nru.sberbankmobile\norg.telegram.messenger'
    : 'steam.exe\ndiscord.exe\nqbittorrent.exe';
  document.getElementById('pickAppsBtn').style.display = isAndroid ? 'inline-flex' : 'none';
}

async function requestBatteryUnrestricted() {
  try {
    if (document.documentElement.hasAttribute('data-tv') && androidPort) {
      androidPort.postMessage('tv-background:' + document.getElementById('autoStart').checked);
      return;
    }
    await api('/api/android/battery-optimization', 'POST');
  } catch (e) {
    toast(t('common.errorPrefix', { msg: e.message }));
  }
}

async function openAppsPickerModal() {
  const cur = (document.getElementById('splitProcs').value || '').split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
  androidAppsSelected = new Set(cur);
  document.getElementById('appsSearchInput').value = '';
  document.getElementById('appsPickerList').innerHTML = '<div class="empty">' + esc(t('modal.apps.loading')) + '</div>';
  document.getElementById('appsPickerModal').classList.add('open');
  try {
    const res = await api('/api/android/apps');
    androidAppsCache = (res.apps || []).slice().sort((a, b) => (a.label || a.package_name).localeCompare(b.label || b.package_name));
    renderAppsPickerList();
  } catch (e) {
    document.getElementById('appsPickerList').innerHTML = '<div class="empty">' + esc(t('common.errorPrefix', { msg: e.message })) + '</div>';
  }
}

function closeAppsPickerModal() {
  document.getElementById('appsPickerModal').classList.remove('open');
}

function togglePickedApp(pkg, checked) {
  if (checked) androidAppsSelected.add(pkg);
  else androidAppsSelected.delete(pkg);
}

let appsPickerBound = false;
function renderAppsPickerList() {
  const q = (document.getElementById('appsSearchInput').value || '').trim().toLowerCase();
  const list = androidAppsCache.filter(a => {
    if (!q) return true;
    return (a.label || '').toLowerCase().includes(q) || (a.package_name || '').toLowerCase().includes(q);
  });
  const el = document.getElementById('appsPickerList');
  if (!appsPickerBound) {
    appsPickerBound = true;
    el.addEventListener('change', (ev) => {
      const cb = ev.target && ev.target.closest ? ev.target.closest('input[type="checkbox"][data-pkg]') : null;
      if (cb) togglePickedApp(cb.dataset.pkg, cb.checked);
    });
  }
  if (!list.length) {
    el.innerHTML = '<div class="empty">' + esc(t('modal.apps.empty')) + '</div>';
    return;
  }
  el.innerHTML = list.map(a => {
    const chk = androidAppsSelected.has(a.package_name) ? 'checked' : '';
    const pkgEsc = esc(a.package_name);
    return '<label class="app-pick-row">'
      + '<input type="checkbox" ' + chk + ' data-pkg="' + pkgEsc + '" />'
      + '<div class="app-pick-meta">'
      + '<div class="app-pick-name">' + esc(a.label || a.package_name) + '</div>'
      + '<div class="app-pick-pkg mono">' + pkgEsc + '</div>'
      + '</div>'
      + (a.system ? '<span class="tag">sys</span>' : '')
      + '</label>';
  }).join('');
}

async function applyPickedApps() {
  document.getElementById('splitProcs').value = Array.from(androidAppsSelected).sort().join('\n');
  closeAppsPickerModal();
  await saveConfig('split');
}
