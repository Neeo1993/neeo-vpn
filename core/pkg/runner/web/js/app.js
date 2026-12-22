let logCursor = '', logSeq = 0;
let liveEpoch = 0, liveBusy = false, liveQueued = false;
let hostVisible = !window.__NEEO_HIDDEN__, uiStarted = false, wasVisible = false;
function foreground() { return uiStarted && hostVisible && !document.hidden; }

async function clearLogs() {
  await api('/api/logs/clear', 'POST');
  logsData = { proxy: [], dns: [], system: [] };
  logCursor = ''; logSeq = 0;
  renderActiveLogTab();
  refreshLiveView();
}

function refreshLiveView() {
  ++liveEpoch;
  if (liveBusy) liveQueued = true;
  else pollLive();
}

function mergeLogs(delta) {
  let changed = delta.reset;
  for (const key of ['proxy', 'dns', 'system']) {
    const incoming = delta[key] || [];
    if (!delta.reset && !incoming.length && logsData[key].length === delta.counts[key]) continue;
    logsData[key] = incoming.concat(delta.reset ? [] : logsData[key]).slice(0, delta.counts[key]);
    changed = true;
  }
  logSeq = delta.seq;
  logCursor = delta.cursor;
  return changed;
}

async function pollLive() {
  if (!foreground() || paused || liveBusy) return;
  const epoch = liveEpoch;
  liveBusy = true;
  try {
    const inLogs = currentView === 'logs';
    const connections = inLogs && activeLogTab === 'conns';
    const detail = !inLogs ? null : connections ? '/api/connections'
      : '/api/logs?since=' + logSeq + '&cursor=' + logCursor;
    const [stats, data] = await Promise.all([api('/api/live').catch(() => null), detail ? api(detail).catch(() => null) : null]);
    if (!stats || epoch !== liveEpoch || !foreground()) return;
    if (data && connections) connsData = data;
    const counts = data?.counts || stats.logs;
    const values = {cntLogs: counts.proxy + counts.dns, lCntProxy: counts.proxy, lCntDns: counts.dns,
      lCntSys: counts.system, lCntConns: stats.count, mDown: fmtBytes(stats.downloadTotal),
      mUp: fmtBytes(stats.uploadTotal), mConns: stats.count};
    for (const [id, value] of Object.entries(values)) {
      const el = document.getElementById(id);
      if (el.textContent !== String(value)) el.textContent = value;
    }
    if (data && (connections || mergeLogs(data))) renderActiveLogTab();
  } catch (_) {
    // A transient service restart is retried by the next timer.
  } finally {
    liveBusy = false;
    if (liveQueued) { liveQueued = false; pollLive(); }
  }
}

function syncVisibility() {
  const visible = foreground();
  if (visible === wasVisible) return;
  wasVisible = visible;
  if (visible) loadState(!inputsLoaded, true).catch(() => {});
  refreshLiveView();
}
function setHostVisible(visible) {
  hostVisible = visible;
  if (!visible && pairing) closePairModal();
  syncVisibility();
}
function startUI() {
  if (uiStarted) return;
  uiStarted = true;
  applyStaticTranslations();
  renderLogFilterChips();
  document.addEventListener('visibilitychange', syncVisibility);
  syncVisibility();
  setInterval(pollLive, 1200);
  setInterval(() => {
    if (foreground() && !stateBusy) loadState(false).catch(() => {});
  }, 4000);
}

applyStaticTranslations();

if (!androidUI) {
  startUI();
} else if (window === window.top) {
  for (const id of ['mobState', 'sideState', 'powerLabel']) {
    document.getElementById(id).textContent = t('status.wait');
  }
  // Only the native WebView posts a port with no source window. The token
  // arrives separately on that private port, never in the page URL or HTML.
  window.addEventListener('message', function bindCore(event) {
    if (!event.isTrusted || event.source !== null || event.data !== 'neeo-ui' || event.ports.length !== 1) return;
    const port = event.ports[0];
    port.onmessage = function receiveSession(message) {
      if (androidPort || !/^[0-9a-f]{64}$/.test(message.data)) return;
      window.removeEventListener('message', bindCore);
      port.onmessage = async event => {
        if (event.data.startsWith('tv-status:')) {
          updateTVBackground(event.data);
          return;
        }
        if (event.data === 'always-on-checked') {
          alwaysOnChecked = true;
          return;
        }
        if (event.data !== 'tv-enable-boot' || !document.documentElement.hasAttribute('data-tv')) {
          return onPairMessage(event);
        }
        try {
          await api('/api/config', 'POST', {auto_start:true});
          document.getElementById('autoStart').checked = formBaseline.auto_start = true;
          toast(t('settings.tvBootEnabled'));
        } catch (e) { toast(e.message); }
      };
      androidPort = port;
      _sessionToken = message.data;
      if (document.documentElement.hasAttribute('data-tv') && typeof MutationObserver === 'function') {
        enableTV();
      }
      androidPort.postMessage('lang:' + currentLang);
      startUI();
    };
  });
}
