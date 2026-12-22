let inputsLoaded = false;
let formBaseline = {};
let stateQueue = Promise.resolve();
let stateBusy = 0;
let stateUnavailable = false;

// Keep the serialized queue moving even if a WebView request never settles
// after suspend. Only reads are retried, never a connection command.
async function fetchState(query, timeout = 8000) {
  const path = '/api/state?compact=1' + query;
  if (!androidUI) return api(path);
  const data = await timedCoreRequest(path, 'GET', timeout);
  if (!data?.status?.state || (!query && !data.config)) throw new Error(t('common.noCoreLink'));
  return data;
}

function showStateUnavailable() {
  stateUnavailable = true;
  document.getElementById('powerBtn').disabled = true;
  for (const id of ['mobState', 'sideState', 'powerLabel']) {
    document.getElementById(id).textContent = t('common.noCoreLink');
  }
  for (const id of ['mobLed', 'sideLed']) document.getElementById(id).className = 'status-dot err';
}

function loadState(fillInputs=true, force=false) {
  ++stateBusy;
  const next = stateQueue.then(async () => {
    try {
      await readState(fillInputs, force || stateUnavailable);
    } catch (e) {
      if (androidUI) showStateUnavailable();
      throw e;
    }
  });
  stateQueue = next.catch(() => {}).finally(() => { --stateBusy; });
  return next;
}

async function readState(fillInputs, force) {
  const prior = appState;
  const query = prior && !force ? '&config=' + prior.config_rev + '&nodes=' + prior.nodes_rev : '';
  const next = await fetchState(query);
  stateUnavailable = false;
  const oldNode = selectedNodeID(), oldProfile = selectedProfileID();
  const preserveGroups = !pingJob && !fillInputs && !next.sources && !!refreshingSource;
  if (prior && prior.nodes_rev !== next.nodes_rev) {
    reconcilePing(prior.nodes || [], next.nodes || []);
  }
  appState = Object.assign({}, prior, next, {problem: next.problem, update_problem: next.update_problem});
  if (inputsLoaded) maybeOfferAlwaysOn();
  if (!fillInputs && inputsLoaded && !next.config && !('nodes' in next) &&
      JSON.stringify(prior.antidpi) === JSON.stringify(next.antidpi) &&
      JSON.stringify(prior.status) === JSON.stringify(next.status) &&
      JSON.stringify(prior.update) === JSON.stringify(next.update) &&
      JSON.stringify(prior.warnings) === JSON.stringify(next.warnings) &&
      prior.battery_unrestricted === next.battery_unrestricted) return;
  const st = appState.status || {};
  const cfg = appState.config || {};
  const nodes = appState.nodes || [];
  const conf = appState.conf || {};

  applyTheme(cfg.theme || 'light');
  if (next.config) applyLanguage(cfg.language || 'system');
  if (next.config) renderSidebar(appState.platform, !!cfg.sidebar_collapsed);
  applyPlatformUI(appState.platform || '', !!appState.battery_unrestricted);
  if (appState.version) {
    const vStr = 'v' + appState.version;
    document.getElementById('appVerLabel').textContent = vStr;
    document.getElementById('settingsVerTag').textContent = vStr;
    document.getElementById('aboutVer').textContent = vStr;
  }
  renderUpdateUI(appState.update || {}, next.update_problem);
  updateStatusUI(st, cfg, nodes, conf);
  if (appState.antidpi) dpiSync(next);
  if (appState.geo_migration_080_prompt && !geoMigrationShown) {
    geoMigrationShown = true;
    openGeoMigrationModal();
  }
  if (next.config || oldProfile !== selectedProfileID()) renderConfigsList(cfg);
  updateGeoPills(conf);

  if (fillInputs || !inputsLoaded) {
    if (!inputsLoaded && androidPort && document.documentElement.hasAttribute('data-tv')) {
      androidPort.postMessage('tv-intro:' + !!cfg.auto_start);
    }
    inputsLoaded = true;
    if (!collapsedGroupsDirty && Array.isArray(cfg.collapsed_groups)) {
      collapsedGroups = new Set(cfg.collapsed_groups.filter(g => typeof g === 'string' && g.trim()));
      try { localStorage.setItem('neeo_collapsed_groups', JSON.stringify(Array.from(collapsedGroups))); } catch (_) {}
    }
    const defPing = cfg.default_ping_mode || 'connect';
    document.getElementById('subRefreshHours').value = cfg.sub_refresh_hours ?? 24;
    document.getElementById('refreshHours').value = cfg.conf_refresh_hours ?? 24;
    document.getElementById('geoRefreshHours').value = cfg.geo_refresh_hours ?? 24;
    document.getElementById('logRetentionDays').value = cfg.log_retention_days ?? 7;
    document.getElementById('pingMode').value = defPing;
    const proxyDns = Array.isArray(cfg.proxy_dns_servers) && cfg.proxy_dns_servers.length
      ? cfg.proxy_dns_servers
      : ['https://dns.adguard-dns.com/dns-query', 'https://9.9.9.9/dns-query'];
    document.getElementById('proxyDnsServers').value = proxyDns.join('\n');
    document.getElementById('allowInsecureTls').checked = !!cfg.allow_insecure_tls;
    document.getElementById('videoTransport').value = cfg.video_transport || 'auto';
    document.getElementById('autoStart').checked = !!cfg.auto_start;
    document.getElementById('autoConnect').checked = cfg.auto_connect !== false;
    document.getElementById('autoRecover').checked = cfg.auto_recover !== false;
    document.getElementById('minimizeToTray').checked = cfg.minimize_to_tray !== false;
    document.getElementById('autoCheckUpdates').checked = cfg.auto_check_updates !== false;
    document.getElementById('updateCheckInterval').value = cfg.update_check_interval || 'daily';
    document.getElementById('mmdbUrl').value = cfg.country_mmdb_url || '';
    document.getElementById('asnMmdbUrl').value = cfg.asn_mmdb_url || '';
    document.getElementById('splitMode').value = cfg.split_tunnel_mode || 'disabled';
    document.getElementById('splitProcs').value = (cfg.split_tunnel_processes || []).join('\n');
    document.getElementById('themeSelect').value = cfg.theme || 'light';
    document.getElementById('languageSelect').value = cfg.language || 'system';
    draftModules = (cfg.modules || []).map(m => Object.assign({}, m));
    modulesLoaded = true;
    renderModules();
    updateSettingsRows();
    formBaseline = collectConfig();
  }

  if ('nodes' in next || 'sources' in next || oldNode !== selectedNodeID() || fillInputs) {
    renderNodes(nodes, preserveGroups ? {oldNode} : null);
  }

  renderBanners(st, cfg, next.problem);
}

function renderBanners(st, cfg, problem = appState?.problem) {
  if (st.last_error) {
    if (dismissedStatusError !== st.last_error) {
      dismissedStatusError = '';
      showProblem(problemMessage(problem, st.last_error), problem, selectedNodeID(), false);
    }
  } else {
    dismissedStatusError = '';
    if (!activeActionProblem) dismissProblem(false);
  }

  const warnEl = document.getElementById('warnBanner');
  const warns = warningTexts(appState?.warnings, appState?.warning_messages);
  const pending = (cfg.configs || []).filter(c => c.pending_id);
  pending.forEach(c => warns.push(t('warn.pendingFinal', { name: c.name, cur: c.effective_final, next: c.pending_final })));
  const current = (cfg.configs || []).find(c => c.id === cfg.active_config_id);
  const effMode = (st.state === 'connected' && st.routing_mode) ? st.routing_mode : (cfg.routing_mode || 'config');
  if (effMode === 'config') {
    warningTexts(current?.diagnostics, appState?.diagnostic_messages?.[current?.id]).forEach(w => { if (!warns.includes(w)) warns.push(w); });
  }
  if (current?.result_code === 'failed') warns.push(profileResult(current));
  const hosts = [...new Set(Object.values(cfg.http_approved || {}))];
  const http = document.getElementById('httpSources');
  http.textContent = hosts.length ? t('warn.httpApproved', { hosts: hosts.join(', ') }) : '';
  http.style.display = hosts.length ? 'block' : 'none';
  updateLegacyASNWarning();
  if (cfg.asn_mmdb_url === legacyASNUrl) warns.push(t('warn.legacyAsn'));
  if (warns.length) { warnEl.style.display = 'block'; warnEl.textContent = warns.join('\n'); }
  else warnEl.style.display = 'none';
}
