function openAboutModal() {
  document.getElementById('aboutModal').classList.add('open');
}
function closeAboutModal() {
  document.getElementById('aboutModal').classList.remove('open');
}

let androidAppsCache = [];
let androidAppsSelected = new Set();

function renderSidebar(platform, collapsed) {
  const button = document.getElementById('toggleSidebar');
  button.hidden = platform !== 'windows';
  document.getElementById('appShell').classList.toggle('compact-sidebar', !button.hidden && collapsed);
  button.title = collapsed ? 'Развернуть боковую панель' : 'Свернуть боковую панель';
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

function applyPlatformUI(platform, batteryUnrestricted) {
  const isAndroid = platform === 'android';
  document.getElementById('exportReport').textContent = isAndroid ? 'Поделиться' : 'Скачать';
  document.getElementById('rowMinimizeToTray').style.display = isAndroid ? 'none' : '';
  document.getElementById('rowAndroidBattery').style.display = isAndroid ? '' : 'none';
  if (isAndroid) {
    const tag = document.getElementById('batteryStatusTag');
    const btn = document.getElementById('batteryOptBtn');
    if (batteryUnrestricted) {
      tag.textContent = 'Без ограничений';
      tag.className = 'tag direct';
      btn.textContent = 'Настроить';
    } else {
      tag.textContent = 'Ограничено';
      tag.className = 'tag warn';
      btn.textContent = 'Разрешить';
    }
  }
  document.getElementById('autoStartLabel').textContent = isAndroid
    ? 'Запускать при включении устройства'
    : 'Запускать вместе с Windows';
  document.getElementById('splitTitle').textContent = isAndroid
    ? 'Приложения с VPN'
    : 'Программы с VPN';
  document.getElementById('splitProcsLabel').textContent = isAndroid
    ? 'Пакеты приложений'
    : 'Имена процессов';
  document.getElementById('splitProcsDesc').textContent = isAndroid
    ? 'Выберите из списка или укажите пакеты по одному на строку'
    : 'По одному имени на строку';
  document.getElementById('splitProcs').placeholder = isAndroid
    ? 'com.whatsapp\nru.sberbankmobile\norg.telegram.messenger'
    : 'steam.exe\ndiscord.exe\nqbittorrent.exe';
  document.getElementById('pickAppsBtn').style.display = isAndroid ? 'inline-flex' : 'none';
}

async function requestBatteryUnrestricted() {
  try {
    await api('/api/android/battery-optimization', 'POST');
  } catch (e) {
    toast('Ошибка: ' + e.message);
  }
}

async function openAppsPickerModal() {
  const cur = (document.getElementById('splitProcs').value || '').split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
  androidAppsSelected = new Set(cur);
  document.getElementById('appsSearchInput').value = '';
  document.getElementById('appsPickerList').innerHTML = '<div class="empty">Загрузка списка приложений...</div>';
  document.getElementById('appsPickerModal').classList.add('open');
  try {
    const res = await api('/api/android/apps');
    androidAppsCache = (res.apps || []).slice().sort((a, b) => (a.label || a.package_name).localeCompare(b.label || b.package_name));
    renderAppsPickerList();
  } catch (e) {
    document.getElementById('appsPickerList').innerHTML = '<div class="empty">Ошибка: ' + esc(e.message) + '</div>';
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
    el.innerHTML = '<div class="empty">Приложения не найдены</div>';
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
