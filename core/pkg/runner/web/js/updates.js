let checkingUpdates = false;
function renderUpdateUI(upd, problem) {
  const statusEl = document.getElementById('updateStatusText');
  const applyBtn = document.getElementById('applyUpdateBtn');
  const checkBtn = document.getElementById('checkUpdateBtn');
  const sideBtn = document.getElementById('sideUpdateBtn');
  const sideLbl = document.getElementById('sideUpdateLabel');
  const mobBtn = document.getElementById('mobUpdateBtn');
  const mobLbl = document.getElementById('mobUpdateLabel');

  if (upd && upd.applying) {
    statusEl.textContent = 'Загрузка и установка обновления v' + (upd.latest_version || '') + '...';
    applyBtn.style.display = 'inline-flex';
    applyBtn.disabled = true;
    applyBtn.textContent = 'Обновление...';
    checkBtn.disabled = true;
    sideBtn.style.display = 'inline-flex';
    sideBtn.disabled = true;
    sideLbl.textContent = 'Обновление...';
    if (mobBtn) { mobBtn.style.display = 'inline-flex'; mobBtn.disabled = true; mobLbl.textContent = 'Обновление...'; }
    return;
  }
  applyBtn.disabled = false;
  applyBtn.textContent = 'Обновить';
  checkBtn.disabled = checkingUpdates;
  sideBtn.disabled = false;
  if (mobBtn) mobBtn.disabled = false;

  if (!upd || (!upd.checked_at && !upd.error && !upd.available)) {
    statusEl.textContent = '';
    applyBtn.style.display = 'none';
    sideBtn.style.display = 'none';
    if (mobBtn) mobBtn.style.display = 'none';
    return;
  }
  if (upd.error) {
    statusEl.textContent = problemMessage(problem, upd.error);
    applyBtn.style.display = 'none';
    sideBtn.style.display = 'none';
    if (mobBtn) mobBtn.style.display = 'none';
    return;
  }
  if (upd.available) {
    statusEl.textContent = 'Доступна версия v' + upd.latest_version;
    const hasAsset = !!upd.download_url;
    applyBtn.style.display = hasAsset ? 'inline-flex' : 'none';
    sideLbl.textContent = 'Обновить до v' + upd.latest_version;
    sideBtn.style.display = hasAsset ? 'inline-flex' : 'none';
    if (mobBtn) { mobLbl.textContent = 'v' + upd.latest_version; mobBtn.style.display = hasAsset ? 'inline-flex' : 'none'; }
  } else {
    statusEl.textContent = 'Установлена последняя версия';
    applyBtn.style.display = 'none';
    sideBtn.style.display = 'none';
    if (mobBtn) mobBtn.style.display = 'none';
  }
}

let geoMigrationShown = false;
function openGeoMigrationModal() {
  const st = document.getElementById('geoMigrationStatus');
  st.style.display = 'none';
  st.textContent = '';
  document.getElementById('geoMigrationApplyBtn').disabled = false;
  document.getElementById('geoMigrationCancelBtn').disabled = false;
  document.getElementById('geoMigrationModal').classList.add('open');
}
function closeGeoMigrationModal() {
  document.getElementById('geoMigrationModal').classList.remove('open');
}
async function dismissGeoMigration() {
  const cancelBtn = document.getElementById('geoMigrationCancelBtn');
  const applyBtn = document.getElementById('geoMigrationApplyBtn');
  cancelBtn.disabled = true;
  applyBtn.disabled = true;
  try {
    await api('/api/geo/migration-080', 'POST', { action: 'dismiss' });
    if (appState) appState.geo_migration_080_prompt = false;
    closeGeoMigrationModal();
  } catch (e) {
    cancelBtn.disabled = false;
    applyBtn.disabled = false;
    toast('Ошибка: ' + e.message);
  }
}
async function applyGeoMigration() {
  const cancelBtn = document.getElementById('geoMigrationCancelBtn');
  const applyBtn = document.getElementById('geoMigrationApplyBtn');
  const st = document.getElementById('geoMigrationStatus');
  cancelBtn.disabled = true;
  applyBtn.disabled = true;
  st.style.display = 'block';
  st.textContent = 'Загрузка и проверка новых баз GeoLite2...';
  try {
    const res = await api('/api/geo/migration-080', 'POST', { action: 'apply' });
    if (appState) appState.geo_migration_080_prompt = false;
    closeGeoMigrationModal();
    await loadState(true, true);
    toast(res.warnings?.length ? ('Базы обновлены. ' + res.warnings.join(' ')) : 'Базы GeoLite2 и GeoLite2 ASN обновлены');
  } catch (e) {
    cancelBtn.disabled = false;
    applyBtn.disabled = false;
    st.style.display = 'block';
    st.textContent = 'Ошибка: ' + e.message;
  }
}

async function applyUpdateFromSidebar() {
  if (appState && appState.update && appState.update.applying) return;
  go('settings');
  await applyUpdate();
}

async function checkForUpdates() {
  const btn = document.getElementById('checkUpdateBtn');
  checkingUpdates = true;
  btn.disabled = true; btn.textContent = 'Проверка...';
  try {
    const res = await api('/api/updates/check', 'POST');
    const upd = res.update || {};
    if (appState) appState.update = upd;
    renderUpdateUI(upd, res.update_problem);
    if (upd.error) toast('Ошибка проверки обновлений');
    else if (upd.available) toast('Доступна версия v' + upd.latest_version);
    else toast('Установлена последняя версия');
  } catch (e) {
    toast('Ошибка: ' + e.message);
  } finally {
    checkingUpdates = false;
    btn.disabled = !!(appState && appState.update && appState.update.applying);
    btn.textContent = 'Проверить';
  }
}

async function applyUpdate() {
  const btn = document.getElementById('applyUpdateBtn');
  const checkBtn = document.getElementById('checkUpdateBtn');
  const sideBtn = document.getElementById('sideUpdateBtn');
  const sideLbl = document.getElementById('sideUpdateLabel');
  const mobBtn = document.getElementById('mobUpdateBtn');
  const mobLbl = document.getElementById('mobUpdateLabel');
  const statusEl = document.getElementById('updateStatusText');
  btn.disabled = true;
  btn.textContent = 'Обновление...';
  checkBtn.disabled = true;
  if (sideBtn) { sideBtn.disabled = true; }
  if (sideLbl) { sideLbl.textContent = 'Обновление...'; }
  if (mobBtn) { mobBtn.disabled = true; }
  if (mobLbl) { mobLbl.textContent = 'Обновление...'; }
  statusEl.textContent = 'Загрузка и установка обновления, приложение перезапустится автоматически...';
  try {
    await api('/api/updates/apply', 'POST');
    toast('Обновление загружено, перезапуск...');
  } catch (e) {
    toast('Ошибка обновления: ' + e.message);
    btn.disabled = false;
    btn.textContent = 'Обновить';
    checkBtn.disabled = checkingUpdates;
    if (sideBtn) { sideBtn.disabled = false; }
    if (mobBtn) { mobBtn.disabled = false; }
    await loadState(false);
  }
}

async function openExternalURL(url) {
  if (!url) return;
  try {
    await api('/api/open-url', 'POST', { url });
  } catch (e) {
    toast('Ошибка: ' + e.message);
  }
}

function updateGeoPills(conf) {
  const cPill = document.getElementById('countryDbPill');
  cPill.textContent = 'Country.mmdb: ' + (conf.country_mmdb_cached ? 'загружена' : 'нет');
  cPill.className = 'tag ' + (conf.country_mmdb_cached ? 'direct' : '');

  const aPill = document.getElementById('asnDbPill');
  aPill.textContent = 'Country-asn.mmdb: ' + (conf.asn_mmdb_cached ? 'загружена' : 'нет');
  aPill.className = 'tag ' + (conf.asn_mmdb_cached ? 'direct' : '');
}
