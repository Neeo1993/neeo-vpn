/* ---------- GENERAL CONFIG SAVE & VPN TOGGLE ---------- */
let renderConfirmation = null;
function confirmDisconnect(message, title=() => t('modal.disconnect.title'), button=() => t('modal.disconnect.btn'), {choose=false, destructive=false}={}) {
  const modal = document.getElementById('disconnectModal');
  const cancel = document.getElementById('disconnectCancel');
  const accept = document.getElementById('disconnectAccept');
  if (modal.classList.contains('open')) return Promise.resolve(false);
  const label = value => typeof value === 'function' ? value() : value;
  renderConfirmation = () => {
    document.getElementById('disconnectTitle').textContent = label(title);
    document.getElementById('disconnectMessage').textContent = label(message);
    accept.textContent = label(button);
  };
  renderConfirmation();
  const select = document.getElementById('finalChoice');
  select.style.display = choose ? 'block' : 'none';
  select.value = '';
  accept.disabled = choose;
  select.onchange = () => { accept.disabled = !select.value; };
  const previous = document.activeElement;
  accept.className = destructive ? 'btn danger' : 'btn accent';
  modal.classList.add('open');
  cancel.focus();
  return new Promise(resolve => {
    function finish(ok) {
      modal.classList.remove('open');
      renderConfirmation = null;
      cancel.onclick = accept.onclick = modal.onkeydown = null;
      previous?.focus();
      select.onchange = null;
      resolve(ok && choose ? select.value : ok);
    }
    cancel.onclick = () => finish(false);
    accept.onclick = () => finish(true);
    modal.onkeydown = e => {
      if (e.key === 'Escape') { e.preventDefault(); finish(false); }
      if (e.key === 'Tab') {
        e.preventDefault();
        const items = [select, cancel, accept].filter(el => el.style.display !== 'none' && !el.disabled);
        items[(items.indexOf(document.activeElement) + (e.shiftKey ? -1 : 1) + items.length) % items.length].focus();
      }
    };
  });
}

let pendingSave = Promise.resolve();
function saveSettings(section='general') {
  if (!inputsLoaded) return Promise.resolve(false);
  const values = collectConfig();
  const sections = {split_tunnel_mode:'split', split_tunnel_processes:'split', proxy_dns_servers:'dns', default_ping_mode:'ping'};
  const save = pendingSave.then(async () => {
    const cfg = {};
    for (const [key, value] of Object.entries(values)) {
      if ((sections[key] || 'general') === section && JSON.stringify(value) !== JSON.stringify(formBaseline[key])) cfg[key] = value;
    }
    if (!Object.keys(cfg).length) return true;
    await api('/api/config', 'POST', cfg);
    Object.assign(formBaseline, cfg);
    return true;
  });
  pendingSave = save.catch(() => {});
  return save;
}

function collectConfig() {
  const cfg = {};
  cfg.sub_refresh_hours = Math.max(0, parseInt(document.getElementById('subRefreshHours').value || '0', 10) || 0);
  cfg.conf_refresh_hours = Math.max(0, parseInt(document.getElementById('refreshHours').value || '0', 10) || 0);
  cfg.geo_refresh_hours = Math.max(0, parseInt(document.getElementById('geoRefreshHours').value || '0', 10) || 0);
  cfg.log_retention_days = Math.max(0, parseInt(document.getElementById('logRetentionDays').value || '0', 10) || 0);
  cfg.default_ping_mode = document.getElementById('pingMode').value || 'connect';
  cfg.proxy_dns_servers = document.getElementById('proxyDnsServers').value.split(/[\n,]+/).map(s=>s.trim()).filter(Boolean);
  cfg.allow_insecure_tls = document.getElementById('allowInsecureTls').checked;
  if (androidUI) cfg.video_transport = document.getElementById('videoTransport').value || 'auto';
  cfg.auto_start = document.getElementById('autoStart').checked;
  cfg.auto_connect = document.getElementById('autoConnect').checked;
  cfg.auto_recover = document.getElementById('autoRecover').checked;
  cfg.minimize_to_tray = document.getElementById('minimizeToTray').checked;
  cfg.auto_check_updates = document.getElementById('autoCheckUpdates').checked;
  cfg.update_check_interval = document.getElementById('updateCheckInterval').value || 'daily';
  cfg.split_tunnel_mode = document.getElementById('splitMode').value;
  cfg.split_tunnel_processes = document.getElementById('splitProcs').value.split(/[\n,]+/).map(s=>s.trim()).filter(Boolean);
  cfg.theme = document.getElementById('themeSelect').value || 'light';
  cfg.language = document.getElementById('languageSelect').value || 'system';
  return cfg;
}

async function saveConfig(section='general') {
  try {
    if (!await saveSettings(section)) return;

    toast(t('settings.saved'));
    await loadState(false);
  } catch (e) {
    toast(t('common.errorPrefix', { msg: e.message }));
    await loadState(true);
  }
}

async function toggleVPN() {
  if (stateUnavailable) return;
  const wasConnected = appState?.status?.state === 'connected';
  const wasLocal = !!appState?.antidpi?.local;
  await changeConnection(async () => {
    if (androidUI) {
      await loadState(false);
      // A stale button must never invert the user's intended action.
      if (wasConnected !== (appState.status.state === 'connected') ||
          wasLocal !== !!appState.antidpi?.local) return;
    }
    if (appState.status.state === 'connected') {
      if (androidUI) await timedCoreRequest('/api/stop', 'POST', 15000);
      else await api('/api/stop', 'POST');
      toast(t('status.disconnected'));
    } else {
      if (!await saveSettings()) return;
      if (appState.antidpi?.local && !appState.antidpi.mobile) {
        try { await api('/api/start', 'POST'); }
        catch (e) { throw new Error(I18N[currentLang]['dpi.' + e.message] || e.message || t('dpi.driver')); }
      } else if (androidUI) {
        // Allow 60s for VPN permission and 5s for service binding (plus route/sub fetch in VPN mode).
        await timedCoreRequest('/api/start', 'POST', wasLocal ? 75000 : 120000);
      } else await api('/api/start', 'POST');
      toast(t('status.connected'));
    }
  });
}

async function copyDebugReport() {
  try {
    const res = await apiFetch('/api/debug-report');
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const txt = await res.text();
    await copyText(txt);
    toast(t('settings.reportCopied'));
  } catch (e) { toast(t('settings.copyFail', { msg: e.message })); }
}

async function exportAntiDPI(button, check = false) {
  if (button.disabled) return;
  button.disabled = true;
  try {
    if (androidUI) {
      if (!androidPort) throw new Error(t('common.noCoreLink'));
      androidPort.postMessage('share-antidpi');
      return;
    }
    let checks;
    if (check) {
      button.textContent = t('logs.dpiChecking');
      const active = await apiFetch('/api/antidpi/diagnostics', {method:'POST'});
      if (!active.ok) throw new Error('HTTP '+active.status);
      checks = await active.json();
    }
    const response = await apiFetch('/api/antidpi/report');
    if (!response.ok) throw new Error('HTTP '+response.status);
    const report = await response.json();
    if (checks) report.active_checks = checks;
    downloadReportFile(new Blob([JSON.stringify(report,null,2)], {type:'application/json'}), 'neeo-antidpi.json');
  } catch (e) { toast(t('settings.downloadFail', {msg:e.message})); }
  finally {
    button.disabled = false;
    if (check) button.textContent = t('logs.dpiCheck');
  }
}

function downloadReportFile(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

async function downloadDebugReport() {
  try {
    if (androidUI) {
      if (!androidPort) throw new Error(t('common.noCoreLink'));
      androidPort.postMessage('share-report');
      return;
    }
    const res = await apiFetch('/api/debug-report');
    if (!res.ok) throw new Error('HTTP ' + res.status);
    downloadReportFile(await res.blob(), 'neeo-vpn-debug.txt');
  } catch (e) { toast(t('settings.downloadFail', { msg: e.message })); }
}
