// Invitations travel on the existing private Android port. The subscription
// itself stays in the two Go cores, never in the QR, DOM or clipboard.
let pairing = null, scanKey = '';
const pairAPI = body => api('/api/android/pair', 'POST', body);

function phoneUI() {
  return androidUI && !document.documentElement.hasAttribute('data-tv');
}

function localTVKey(node) {
  return 'node:' + node.source_id + ':' + node.id;
}

function sourceSelection(key) {
  const source = appState.sources?.find(s => s.key === key);
  if (source) {
    const manual = source.source_id === 'manual';
    const name = manual ? source.name : (appState.config.subscription_names?.[source.source_id] || source.name);
    return {key, name, manual, removable:true};
  }
  const node = appState.nodes?.find(n => n.protocol === 'naive' && localTVKey(n) === key);
  if (node) return {key, name:node.name, manual:true, removable:false};
}

async function scanTV(key) {
  if (!phoneUI() || !androidPort || scanKey) return;
  const source = sourceSelection(key);
  if (!source) return;
  const {name, manual} = source;
  if (!await confirmDisconnect(() => t(manual ? 'pair.nodeWarning' : 'pair.warning', {name}),
      () => t(manual ? 'pair.nodeTitle' : 'pair.title'), () => t('pair.scan'))) return;
  scanKey = key;
  androidPort.postMessage('pair-scan');
}

function receiveFromPhone() {
  if (!androidPort || pairing) return;
  closeSourceModal();
  pairing = {};
  document.getElementById('pairModal').classList.add('open');
  androidPort.postMessage('pair-address');
}

function closePairModal(discard = true) {
  const prior = pairing;
  pairing = null;
  clearTimeout(prior?.timer);
  document.getElementById('pairModal').classList.remove('open');
  const img = document.getElementById('pairImage');
  img.hidden = true;
  img.removeAttribute('src');
  if (discard && prior?.id) pairAPI({action:'cancel', id:prior.id}).catch(() => {});
}

async function waitForPhone(session) {
  if (session !== pairing) return;
  const id = session.id;
  try {
    const {host, manual} = await pairAPI({action:'status', id});
    if (session !== pairing) return;
    if (!host) {
      session.timer = setTimeout(() => waitForPhone(session), 900);
      return;
    }
    closePairModal(false);
    if (!await confirmDisconnect(() => t(manual ? 'pair.nodeAccept' : 'pair.accept', {host}), () => t('pair.receive'), () => t('common.add'))) return;
    const saved = await pairAPI({action:'accept', id});
    if (saved.source_id === 'manual') {
      toast(t('group.serverAdded'));
      await loadState(false).catch(() => toast(t('group.serverSavedRefreshFail')));
    } else await refreshSubscriptions(saved.source_id, true);
  } catch (e) {
    if (session === pairing) closePairModal();
    toast(e.message && !e.message.startsWith('HTTP ') ? e.message : t('pair.error'));
  } finally {
    if (session !== pairing) pairAPI({action:'cancel', id}).catch(() => {});
  }
}

async function onPairMessage(event) {
  const data = event.data;
  if (data.startsWith('pair-scan:') && scanKey) {
    const key = scanKey;
    scanKey = '';
    const code = data.slice('pair-scan:'.length);
    if (!code) return;
    try {
      await pairAPI({action:'send', key, code});
      toast(t('pair.sent'));
    } catch (_) { toast(t('pair.error')); }
    return;
  }
  const session = pairing;
  if (!session) return;
  if (data.startsWith('pair-address:')) {
    try {
      const result = await pairAPI({action:'start', ip:data.slice('pair-address:'.length)});
      if (session !== pairing) {
        pairAPI({action:'cancel',id:result.id}).catch(() => {});
        return;
      }
      session.id = result.id;
      androidPort.postMessage('pair-image:' + result.id + ':' + result.code);
    } catch (_) {
      if (session === pairing) { closePairModal(); toast(t('pair.error')); }
    }
  } else if (session.id && data.startsWith('pair-image:' + session.id + ':')) {
    const png = data.slice(('pair-image:' + session.id + ':').length);
    if (!png) { closePairModal(); toast(t('pair.error')); return; }
    const img = document.getElementById('pairImage');
    img.src = 'data:image/png;base64,' + png;
    img.hidden = false;
    waitForPhone(session);
  }
}
