function selectedNodeID() {
  const st = appState?.status || {};
  const cfg = appState?.config || {};
  const selected = st.state === 'connected' ? st : cfg;
  if (selected.node_selection_required) return '';
  const id = selected.active_node_id;
  const source = selected.active_node_source_id;
  if (source && !appState?.nodes?.some(n => n.id === id && n.source_id === source)) return '';
  return id || (!selected.active_node_name && appState?.nodes?.[0]?.id) || '';
}

function selectedProfileID() {
  const st = appState?.status || {};
  if (st.state === 'connected' && st.routing_mode === 'config') return st.active_config_id || '';
  return appState?.config?.active_config_id || '';
}

function updateStatusUI(st, cfg, nodes) {
  const isOn = st.state === 'connected';
  const isErr = st.state === 'error';
  const btn = document.getElementById('powerBtn');
  const lbl = document.getElementById('powerLabel');
  const ring = document.getElementById('connRing');
  const led = document.getElementById('sideLed');
  const sideState = document.getElementById('sideState');
  const mobLed = document.getElementById('mobLed');
  const mobState = document.getElementById('mobState');

  if (busyConnecting) {
    btn.className = 'conn-action'; btn.disabled = true; lbl.textContent = t('status.wait');
    ring.className = 'conn-ring busy'; led.className = 'status-dot busy'; sideState.textContent = t('status.changing');
    mobLed.className = 'status-dot busy'; mobState.textContent = t('status.changing');
  } else if (isOn) {
    btn.className = 'conn-action on'; btn.disabled = false; lbl.textContent = t('status.disconnect');
    ring.className = 'conn-ring on'; led.className = 'status-dot on'; sideState.textContent = t('status.connected');
    mobLed.className = 'status-dot on'; mobState.textContent = t('status.connected');
  } else if (isErr) {
    btn.className = 'conn-action'; btn.disabled = false; lbl.textContent = t('status.retry');
    ring.className = 'conn-ring err'; led.className = 'status-dot err'; sideState.textContent = t('status.error');
    mobLed.className = 'status-dot err'; mobState.textContent = t('status.error');
  } else {
    btn.className = 'conn-action'; btn.disabled = false; lbl.textContent = t('status.connect');
    ring.className = 'conn-ring'; led.className = 'status-dot'; sideState.textContent = t('status.disconnected');
    mobLed.className = 'status-dot'; mobState.textContent = t('status.disconnected');
  }

  const activeId = selectedNodeID();
  const activeNode = (nodes || []).find(n => n.id === activeId);
  const nodeName = (isOn && st.active_node_name) || activeNode?.name || cfg.active_node_name || t('status.noServer');
  document.getElementById('heroNode').textContent = nodeName;
  document.getElementById('sideNode').textContent = nodeName;
  document.getElementById('sideStatus').title = sideState.textContent + ' · ' + nodeName;
  const local = appState?.antidpi?.local;
  const mode = ((!local && isOn && st.routing_mode) || cfg.routing_mode || 'config').toLowerCase();
  const routing = document.getElementById('routingMode');
  routing.value = mode;
  routing.disabled = busyConnecting;
  document.getElementById('sideModeSub').textContent = routing.selectedOptions?.[0]?.textContent || t('home.routing.' + mode);
  document.getElementById('trafficStats').hidden = !isOn;
  const empty = !nodes.length && !isOn;
  btn.hidden = empty;
  const firstUse = empty && !appState.sources?.length;
  const add = document.getElementById('addSourceBtn');
  const actions = document.documentElement.hasAttribute('data-tv') ? '.server-head .row' : '.page-head';
  const target = document.querySelector('#view-home ' + (firstUse ? '.conn-panel' : actions));
  if (target?.appendChild && add.parentElement !== target) target.appendChild(add);
  add.classList.toggle('accent', firstUse);
  add.classList.toggle('sec', !firstUse);
  document.querySelector('.connection-card')?.classList?.toggle('first-use', firstUse);
  if (!isOn && !activeId) btn.disabled = true;
  if (empty) {
    document.getElementById('heroNode').textContent = appState.sources?.length ? t('status.noAvailableServers') : t('status.addFirstConnection');
  }
  document.getElementById('heroMeta').textContent = empty
    ? (appState.sources?.length ? t('status.tryRefreshSubs') : t('status.needSubOrServer'))
    : !isOn && !activeNode ? t('status.chooseServerFromList')
    : mode === 'direct' ? t('status.directNoVpn')
    : isOn ? t('status.connected') : t('status.readyToConnect');
  document.getElementById('cntNodes').textContent = nodes.length;
  document.getElementById('homePingBtn').disabled = !nodes.length;
  document.getElementById('pingMode').disabled = false;
  updateSourceButtons();
  const configs = cfg.configs || [];
  document.getElementById('cntConf').textContent = configs.length;
  document.getElementById('cTabProfilesCnt').textContent = configs.length;
  document.getElementById('cTabModulesCnt').textContent = modulesLoaded ? draftModules.length : (cfg.modules || []).length;

  const activeProf = configs.find(c => c.id === selectedProfileID());
  const profileName = (isOn && st.active_conf_name) || activeProf?.name;
  const edit = document.getElementById('homeEditConfLink');
  edit.hidden = mode !== 'config' || empty;
  if (appState?.antidpi) dpiHome(local, isOn, btn, lbl);
  if (stateUnavailable) showStateUnavailable();
  edit.textContent = profileName ? t('status.rulesPrefix', { name: profileName }) : t('status.chooseRuleSet');
}

let problemCategory = '';
let dismissedStatusError = '';
let activeActionProblem = false;
function showProblem(message, problem, nodeID, isAction = false) {
  const node = appState?.nodes?.find(n => n.id === nodeID);
  const title = [node?.name, node?.protocol?.toUpperCase()].filter(Boolean).join(' · ');
  const el = document.getElementById('problemText');
  const text = [title, message].filter(Boolean).join('\n');
  if (el.textContent !== text) el.textContent = text;
  problemCategory = problem?.category || '';
  activeActionProblem = !!isAction;
  document.getElementById('errBanner').style.display = 'block';
}

function dismissProblem(manual = true) {
  if (manual && appState?.status?.last_error) {
    dismissedStatusError = appState.status.last_error;
  }
  activeActionProblem = false;
  document.getElementById('errBanner').style.display = 'none';
  document.getElementById('problemText').textContent = '';
  problemCategory = '';
}

function openProblemLogs() {
  setLogTab(problemCategory === 'dns' ? 'dns' : 'sys');
  go('logs');
}

async function changeConnection(action, nodeID = selectedNodeID()) {
  if (busyConnecting || !appState || !inputsLoaded) return;
  busyConnecting = true;
  updateStatusUI(appState.status, appState.config, appState.nodes);
  let failure;
  dismissedStatusError = '';
  dismissProblem(false);
  try {
    await action();
  } catch (e) {
    if (e.problem && currentView === 'home') failure = e;
    else toast(e.message);
  } finally {
    try { await loadState(false); }
    catch (e) { toast(t('status.stateFetchError', { msg: e.message })); }
    busyConnecting = false;
    if (failure) showProblem(failure.message, failure.problem, appState?.antidpi?.local ? '' : nodeID, true);
    updateStatusUI(appState.status, appState.config, appState.nodes);
  }
}

async function setRoutingMode(mode) {
  await changeConnection(async () => {
    await api('/api/routing-mode', 'POST', { mode });
    toast(t('home.routingChanged'));
  });
}
