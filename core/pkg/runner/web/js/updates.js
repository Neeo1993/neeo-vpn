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
    statusEl.textContent = t('update.installing', { ver: upd.latest_version || '' });
    applyBtn.style.display = 'inline-flex';
    applyBtn.disabled = true;
    applyBtn.textContent = t('update.updating');
    checkBtn.disabled = true;
    sideBtn.style.display = 'inline-flex';
    sideBtn.disabled = true;
    sideLbl.textContent = t('update.updating');
    if (mobBtn) { mobBtn.style.display = 'inline-flex'; mobBtn.disabled = true; mobLbl.textContent = t('update.updating'); }
    return;
  }
  applyBtn.disabled = false;
  applyBtn.textContent = t('sidebar.updateShort');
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
    statusEl.textContent = t('update.available', { ver: upd.latest_version });
    const hasAsset = !!upd.download_url;
    applyBtn.style.display = hasAsset ? 'inline-flex' : 'none';
    sideLbl.textContent = t('update.toVersion', { ver: upd.latest_version });
    sideBtn.style.display = hasAsset ? 'inline-flex' : 'none';
    if (mobBtn) { mobLbl.textContent = 'v' + upd.latest_version; mobBtn.style.display = hasAsset ? 'inline-flex' : 'none'; }
  } else {
    statusEl.textContent = t('update.upToDate');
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
    toast(t('common.errorPrefix', { msg: e.message }));
  }
}
async function applyGeoMigration() {
  const cancelBtn = document.getElementById('geoMigrationCancelBtn');
  const applyBtn = document.getElementById('geoMigrationApplyBtn');
  const st = document.getElementById('geoMigrationStatus');
  cancelBtn.disabled = true;
  applyBtn.disabled = true;
  st.style.display = 'block';
  st.textContent = t('modal.geoMig.loading');
  try {
    const res = await api('/api/geo/migration-080', 'POST', { action: 'apply' });
    if (appState) appState.geo_migration_080_prompt = false;
    closeGeoMigrationModal();
    await loadState(true, true);
    toast(res.warnings?.length ? t('modal.geoMig.doneWarn', { warn: warningTexts(res.warnings, res.conf?.warning_messages).join(' ') }) : t('modal.geoMig.done'));
  } catch (e) {
    cancelBtn.disabled = false;
    applyBtn.disabled = false;
    st.style.display = 'block';
    st.textContent = t('common.errorPrefix', { msg: e.message });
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
  btn.disabled = true; btn.textContent = t('settings.checkingUpdates');
  try {
    const res = await api('/api/updates/check', 'POST');
    const upd = res.update || {};
    if (appState) appState.update = upd;
    renderUpdateUI(upd, res.update_problem);
    if (upd.error) toast(t('update.checkError'));
    else if (upd.available) toast(t('update.available', { ver: upd.latest_version }));
    else toast(t('update.upToDate'));
  } catch (e) {
    toast(t('common.errorPrefix', { msg: e.message }));
  } finally {
    checkingUpdates = false;
    btn.disabled = !!(appState && appState.update && appState.update.applying);
    btn.textContent = t('settings.checkUpdates');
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
  btn.textContent = t('update.updating');
  checkBtn.disabled = true;
  if (sideBtn) { sideBtn.disabled = true; }
  if (sideLbl) { sideLbl.textContent = t('update.updating'); }
  if (mobBtn) { mobBtn.disabled = true; }
  if (mobLbl) { mobLbl.textContent = t('update.updating'); }
  statusEl.textContent = t('update.autoRestart');
  try {
    await api('/api/updates/apply', 'POST');
    toast(t('update.downloaded'));
  } catch (e) {
    toast(t('update.error', { msg: e.message }));
    btn.disabled = false;
    btn.textContent = t('sidebar.updateShort');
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
    toast(t('common.errorPrefix', { msg: e.message }));
  }
}

function updateGeoPills(conf) {
  const cPill = document.getElementById('countryDbPill');
  cPill.textContent = 'Country.mmdb: ' + (conf.country_mmdb_cached ? t('settings.geoPillLoaded') : t('settings.geoPillMissing'));
  cPill.className = 'tag ' + (conf.country_mmdb_cached ? 'direct' : '');

  const aPill = document.getElementById('asnDbPill');
  aPill.textContent = 'Country-asn.mmdb: ' + (conf.asn_mmdb_cached ? t('settings.geoPillLoaded') : t('settings.geoPillMissing'));
  aPill.className = 'tag ' + (conf.asn_mmdb_cached ? 'direct' : '');
}
