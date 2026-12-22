/* ---------- SERVERS ---------- */
const LOCAL_CONNECTIONS_GROUP = 'Локальные подключения';
let renderedNodeGroups = [];
let pingPending = {};
let collapsedGroups = new Set();
let collapsedGroupsDirty = false;
try {
  const savedCollapsed = JSON.parse(localStorage.getItem('neeo_collapsed_groups') || '[]');
  if (Array.isArray(savedCollapsed)) {
    savedCollapsed.forEach(g => { if (typeof g === 'string' && g.trim()) collapsedGroups.add(g); });
  }
} catch (_) {}

function getNodeGroupName(n) {
  if (!n) return 'Подписка';
  const g = (n.group || '').trim();
  if ((n.protocol || '').toLowerCase() === 'naive' || g === 'Naive' || g === 'Ручные серверы' || g === LOCAL_CONNECTIONS_GROUP) {
    return LOCAL_CONNECTIONS_GROUP;
  }
  return g || 'Подписка';
}

function nodePingSortRank(node) {
  const p = node && pingResults[node.id];
  if (!p || typeof p.delay_ms !== 'number') return { bucket: 1, delay: 0 };
  if (p.delay_ms < 0) return { bucket: 2, delay: 0 };
  return { bucket: 0, delay: p.delay_ms };
}

function sortNodesByPing(nodes) {
  return nodes
    .map((node, idx) => ({ node, idx, rank: nodePingSortRank(node) }))
    .sort((a, b) => {
      if (a.rank.bucket !== b.rank.bucket) return a.rank.bucket - b.rank.bucket;
      if (a.rank.bucket === 0 && a.rank.delay !== b.rank.delay) return a.rank.delay - b.rank.delay;
      return a.idx - b.idx;
    })
    .map(item => item.node);
}

function buildNodeGroups(nodes) {
  const groups = new Map();
  for (const n of (nodes || [])) {
    const name = getNodeGroupName(n);
    const key = name === LOCAL_CONNECTIONS_GROUP || !n.source_id ? name : 'source:' + n.source_id;
    if (!groups.has(key)) groups.set(key, {key, name, nodes: []});
    groups.get(key).nodes.push(n);
  }
  const ordered = Array.from(groups.values()).filter(g => g.key !== LOCAL_CONNECTIONS_GROUP);
  if (groups.has(LOCAL_CONNECTIONS_GROUP)) ordered.push(groups.get(LOCAL_CONNECTIONS_GROUP));
  // Display names never participate in grouping, targeting or collapsing.
  const totals = new Map(), ordinals = new Map();
  for (const g of ordered) {
    g.nodes = sortNodesByPing(g.nodes);
    g.original = g.name;
    if (g.key !== LOCAL_CONNECTIONS_GROUP) {
      g.name = appState?.config?.subscription_names?.[g.nodes[0].source_id] || g.name;
    }
    totals.set(g.name, (totals.get(g.name) || 0) + 1);
  }
  for (const g of ordered) {
    if (totals.get(g.name) < 2 || g.key === LOCAL_CONNECTIONS_GROUP) continue;
    const ordinal = (ordinals.get(g.name) || 0) + 1;
    ordinals.set(g.name, ordinal);
    g.name += ' #' + ordinal;
  }
  return ordered;
}

let collapsedSave = Promise.resolve();
function saveCollapsedGroups() {
  const list = Array.from(collapsedGroups);
  try { localStorage.setItem('neeo_collapsed_groups', JSON.stringify(list)); } catch (_) {}
  if (appState && appState.config) appState.config.collapsed_groups = list;
  collapsedGroupsDirty = true;
  const save = collapsedSave.then(() => api('/api/collapsed-groups', 'POST', { groups: list }))
    .catch(() => {})
    .finally(() => { if (save === collapsedSave) collapsedGroupsDirty = false; });
  collapsedSave = save;
}

function toggleNodeGroup(groupIdx) {
  const grp = renderedNodeGroups[groupIdx];
  if (!grp) return;
  if (collapsedGroups.has(grp.key)) collapsedGroups.delete(grp.key);
  else collapsedGroups.add(grp.key);
  saveCollapsedGroups();
  renderNodes((appState && appState.nodes) || []);
  document.querySelector('[data-group="' + groupIdx + '"]')?.focus({preventScroll:true});
}

function renderPingTag(nodeId) {
  if (pingPending[nodeId]) return '<span class="tag mono">...</span>';
  const p = pingResults[nodeId];
  if (!p) return '';
  if (p.delay_ms < 0) return '<span class="tag err mono">' + esc(t('group.pingNoReply')) + '</span>';
  const cls = p.delay_ms <= 180 ? 'direct' : (p.delay_ms <= 350 ? 'warn' : 'err');
  return '<span class="tag ' + cls + ' mono">' + p.delay_ms + ' ' + esc(t('common.ms')) + '</span>';
}

const pingIcon = '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>';
const refreshSubIcon = '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>';
const deleteIcon = '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M4 6h16M9 6V3h6v3m-9 0 1 15h10l1-15M10 10v7m4-7v7"/></svg>';
const chevIcon = '<svg class="ic node-group-chev" aria-hidden="true" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>';
const pingTags = new Map();

function renameButton(source, name) {
  if (!source || source.source_id === 'manual') return '';
  const label = esc(t('group.renameAria', { name }));
  return '<button type="button" class="node-ping-btn" data-rename="' + esc(source.key)
    + '" aria-label="' + label + '" title="' + label + '">'
    + '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="m15 5 4 4M4 16 17 3a2.83 2.83 0 0 1 4 4L8 20l-5 1z"/></svg></button>';
}

function refreshSubButton(source, name) {
  if (!source || source.source_id === 'manual') return '';
  const title = t('group.refreshSubAria', { name });
  return '<button type="button" class="node-ping-btn refresh-sub-btn" aria-label="' + esc(title) + '" title="' + esc(title)
    + '" data-refresh-sub="' + esc(source.source_id) + '">' + refreshSubIcon + '</button>';
}

function removeButton(source, name) {
  const title = source.source_id === 'manual' ? t('group.removeServerAria', { name }) : t('group.removeSubAria', { name });
  return '<button type="button" class="node-ping-btn remove-source" aria-label="' + esc(title) + '" title="' + esc(title)
    + '" data-remove="' + esc(source.key) + '">' + deleteIcon + '</button>';
}

function sourceActions(source, name) {
  if (!source) return '';
  if (!phoneUI()) return renameButton(source, name) + removeButton(source, name);
  return moreButton(source.key, name);
}

function moreButton(key, name) {
  const label = esc(t('group.more', {name}));
  return '<button type="button" class="node-ping-btn" data-more="' + esc(key)
    + '" aria-haspopup="dialog" aria-label="' + label + '" title="' + label + '">'
    + '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="currentColor">'
    + '<circle cx="12" cy="5" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="12" cy="19" r="1.5"/></svg></button>';
}

let sourceOpener = null;
function openSourceActions(button) {
  const selected = sourceSelection(button.dataset.more);
  if (!phoneUI() || !selected || sourceBusy || busyConnecting) return;
  sourceOpener = button;
  document.getElementById('actionsTitle').textContent = selected.name;
  document.getElementById('actionsRename').hidden = selected.manual;
  document.getElementById('actionsRemove').hidden = !selected.removable;
  document.getElementById('sourceActionsModal').classList.add('open');
  document.getElementById('actionsSend').focus();
}

function closeSourceActions() {
  document.getElementById('sourceActionsModal').classList.remove('open');
  sourceOpener?.focus({preventScroll:true});
  sourceOpener = null;
}

function runSourceAction(action) {
  const opener = sourceOpener;
  closeSourceActions();
  if (!opener || sourceBusy || busyConnecting) return;
  const key = opener.dataset.more;
  if (action === 'send') scanTV(key);
  if (action === 'rename') openRenameModal(key);
  if (action === 'remove') removeSource(opener);
}

function renderNodes(nodes, refresh = null) {
  pingTags.clear();
  const activeId = selectedNodeID();
  const sources = appState.sources || [];
  const subscriptions = new Map(), manual = new Map(), shown = new Set();
  for (const src of sources) {
    if (src.source_id === 'manual') manual.set(src.node_id, src);
    else subscriptions.set(src.source_id, src);
  }
  const previous = renderedNodeGroups;
  renderedNodeGroups = buildNodeGroups(nodes);
  const home = document.getElementById('homeNodes');
  // Keep the other groups mounted during a targeted refresh. A changed
  // group order needs new indices in all delegated click handlers.
  const patchGroups = refresh &&
    previous.length === renderedNodeGroups.length &&
    renderedNodeGroups.every((g, i) => g.key === previous[i].key);
  // 0.8.0 persisted display labels. Keep the same source collapsed after a rename.
  let migrated = false;
  for (const grp of renderedNodeGroups) {
    if (grp.key !== grp.original && collapsedGroups.delete(grp.original)) {
      collapsedGroups.add(grp.key);
      migrated = true;
    }
  }
  if (migrated) saveCollapsedGroups();
  const html = renderedNodeGroups.map((grp, gIdx) => {
    const collapsed = collapsedGroups.has(grp.key);
    const groupBusy = grp.nodes.every(n => !!pingPending[n.id]);
    const src = grp.key !== LOCAL_CONNECTIONS_GROUP && subscriptions.get(grp.nodes[0].source_id);
    if (src) shown.add(src.key);
    if (patchGroups && src && src.source_id !== refreshingSource &&
        (refresh.oldNode === activeId || !grp.nodes.some(n => n.id === refresh.oldNode || n.id === activeId)) &&
        grp.name === previous[gIdx].name && JSON.stringify(grp.nodes) === JSON.stringify(previous[gIdx].nodes)) {
      return null;
    }
    const names = new Map();
    for (const n of grp.nodes) names.set(n.name, (names.get(n.name) || 0) + 1);
    const rows = collapsed ? '' : grp.nodes.map(n => {
      const active = n.id === activeId;
      const item = n.source_id === 'manual' && manual.get(n.id);
      if (item) shown.add(item.key);
      const id = esc(n.id);
      const label = esc(n.name);
      const info = esc((n.protocol || '').toUpperCase() + ' · ' + n.server + ':' + n.port);
      const detail = names.get(n.name) > 1 ? '<span class="list-meta">' + info + '</span>' : '';
      return '<div class="list-row server-row' + (active ? ' selected' : '') + '">'
        + '<button type="button" class="select-node" data-select="' + id + '" aria-pressed="' + active + '" title="' + info + '">'
        + '<span class="radio-dot ' + (active ? 'on' : '') + '"></span><span class="node-name">' + label + detail + '</span></button>'
        + '<span data-ping="' + id + '">' + renderPingTag(n.id) + '</span>'
        + '<button type="button" class="node-ping-btn" title="' + esc(t('group.pingServer')) + '" aria-label="' + esc(t('group.pingServerAria', { name: n.name })) + '" '
        + (pingPending[n.id] ? 'disabled ' : '') + 'data-test-node="' + id + '">' + pingIcon + '</button>'
        + (item ? sourceActions(item, n.name) :
          phoneUI() && n.protocol === 'naive' && n.source_id !== 'manual' ? moreButton(localTVKey(n), n.name) : '') + '</div>';
    }).join('');
    const displayName = grp.key === LOCAL_CONNECTIONS_GROUP ? t('group.local')
      : (grp.name === 'Подписка' ? t('group.subscription') : grp.name);
    return '<div class="node-group' + (collapsed ? ' collapsed' : '') + '"><div class="node-group-head' + (src ? ' subscription-head' : '') + '">'
      + '<button type="button" class="node-group-title" aria-expanded="' + !collapsed + '" data-group="' + gIdx + '">'
      + chevIcon + '<span class="node-group-name">' + esc(displayName) + '</span><span class="tag num">' + grp.nodes.length + '</span></button>'
      + '<div class="group-actions"><button type="button" class="node-ping-btn group-ping" data-test-group="' + gIdx + '" aria-label="' + esc(t('group.pingGroupAria', { name: displayName })) + '" '
      + (groupBusy ? 'disabled ' : '') + 'title="' + esc(t('group.pingGroup')) + '">' + pingIcon + '</button>'
      + (src ? refreshSubButton(src, displayName) : '')
      + sourceActions(src, displayName) + '</div></div><div class="list">' + rows + '</div></div>';
  });

  // A collapsed group, a failed download or a Naive-only subscription must not
  // turn a visible source into a different deletion target.
  const localIDs = new Set(nodes.filter(n => n.source_id === 'manual').map(n => n.id));
  const counts = new Map();
  for (const n of nodes) counts.set(n.source_id, (counts.get(n.source_id) || 0) + 1);
  const extra = sources.map((src, index) => {
    if (shown.has(src.key) || (src.source_id === 'manual' && localIDs.has(src.node_id))) return '';
    const count = counts.get(src.source_id);
    const desc = src.source_id === 'manual' ? t('group.manualServer') : count ? t('group.subLocalOnly') : t('group.subEmpty');
    const name = src.source_id === 'manual' ? src.name :
      (appState.config?.subscription_names?.[src.source_id] || src.name) + ' · #' + (index + 1);
    return '<div class="list-row server-row"><div class="list-main"><div class="node-name">' + esc(name)
      + '</div><div class="list-meta">' + esc(desc) + '</div></div>' + refreshSubButton(src, name) + sourceActions(src, name) + '</div>';
  }).join('');
  const extras = extra ? '<div class="list">' + extra + '</div>' : '';
  if (patchGroups) {
    html.forEach((markup, i) => { if (markup !== null) home.children[i].outerHTML = markup; });
    home.children[html.length]?.remove();
    if (extras) home.insertAdjacentHTML('beforeend', extras);
  } else {
    home.innerHTML = html.join('') + extras;
  }
  document.querySelector('.server-section').hidden = !nodes.length && !sources.length;
  updateSourceButtons();
  if (pingJob) document.querySelectorAll('[data-ping]').forEach(el => {
    pingTags.set(el.dataset.ping, el);
  });
}

function activePingMode(forceMode) {
  if (forceMode) return forceMode;
  const sel = document.getElementById('pingMode');
  if (sel && sel.value) return sel.value;
  return (appState && appState.config && appState.config.default_ping_mode) || 'connect';
}

// Keep other groups' measurements and sort order when one list changes.
// Never carry a result over to a different source or endpoint.
function reconcilePing(previous, next) {
  const byID = new Map(next.map(n => [n.id, n]));
  for (const old of previous) {
    const n = byID.get(old.id);
    if (n && old.source_id === n.source_id && old.server === n.server &&
        old.port === n.port && old.protocol === n.protocol) continue;
    delete pingResults[old.id];
    if (pingPending[old.id]) cancelPing();
  }
}

function setPingAction(running) {
  const button = document.getElementById('homePingBtn');
  button.title = running ? t('home.stopPing') : t('home.pingAll');
  button.setAttribute('aria-label', button.title);
  button.innerHTML = running
    ? '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><rect x="5" y="5" width="14" height="14" rx="2" fill="currentColor"/></svg>'
    : pingIcon;
}

let pingJob = null;
function pingAction(mode) {
  if (pingJob) { cancelPing(); renderNodes(appState?.nodes || []); }
  else runPing(mode);
}
function cancelPing() {
  if (!pingJob) return;
  pingJob.abort();
  pingJob = null;
  pingPending = {};
  setPingAction(false);
}

async function runPing(forceMode, nodeIds, label) {
  const mode = activePingMode(forceMode);
  const allNodes = appState?.nodes || [];
  if (!allNodes.length) return;
  cancelPing();
  const job = pingJob = new AbortController();
  const targetIds = nodeIds?.length ? nodeIds : allNodes.map(n => n.id);
  targetIds.forEach(id => { pingPending[id] = true; });
  setPingAction(true);
  renderNodes(allNodes);
  try {
    const body = nodeIds?.length ? {mode, node_ids: targetIds} : {mode};
    const res = await apiFetch('/api/ping?stream=1', {
      method: 'POST', signal: job.signal, headers: {'Content-Type':'application/json'}, body: JSON.stringify(body)
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const reader = res.body?.getReader();
    const decoder = reader ? new TextDecoder() : null;
    let buffer = '', completed = false;
    while (job === pingJob) {
      const chunk = reader ? await reader.read() : null;
      if (job !== pingJob || chunk?.done) break;
      buffer += reader ? decoder.decode(chunk.value, {stream:true}) : await res.text();
      if (job !== pingJob) return;
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) {
        if (!line.trim()) continue;
        const r = JSON.parse(line);
        if (r.done) { completed = true; continue; }
        pingResults[r.node_id] = r;
        delete pingPending[r.node_id];
        const el = pingTags.get(r.node_id);
        if (el && foreground()) {
          el.innerHTML = renderPingTag(r.node_id);
          el.nextElementSibling.disabled = false;
        }
      }
      if (!reader) break;
    }
    if (job !== pingJob) return;
    if (!completed) throw new Error(t('group.pingInterrupted'));
    toast(t('group.pingDone'));
  } catch (e) {
    if (job === pingJob) toast(t('group.pingError', { msg: e.message }));
  } finally {
    if (job === pingJob) {
      cancelPing();
      if (foreground()) renderNodes(appState?.nodes || []);
    }
  }
}

async function runPingNode(nodeId) {
  if (!nodeId) return;
  const node = ((appState && appState.nodes) || []).find(n => n.id === nodeId);
  await runPing(null, [nodeId], node ? node.name : '');
}

async function runPingGroup(groupIdx) {
  const grp = renderedNodeGroups[groupIdx];
  if (!grp || !grp.nodes || !grp.nodes.length) return;
  await runPing(null, grp.nodes.map(n => n.id), grp.name);
}

let sourceBusy = false;
let refreshingSource = null;
function showRefreshProgress(button, id) {
  const active = refreshingSource === id;
  button.classList.toggle('refreshing', active);
  if (active) button.setAttribute('aria-busy', 'true');
  else button.removeAttribute('aria-busy');
}
function updateSourceButtons() {
  const hasSubs = appState?.sources?.some(s => s.source_id !== 'manual');
  const refresh = document.getElementById('refreshSubBtn');
  refresh.hidden = !hasSubs;
  showRefreshProgress(refresh, '');
  document.querySelectorAll('[data-refresh-sub]').forEach(btn => showRefreshProgress(btn, btn.dataset.refreshSub));
  refresh.disabled = sourceBusy || busyConnecting;
  document.getElementById('addSourceBtn').disabled = sourceBusy || busyConnecting || !appState;
  document.querySelectorAll('[data-remove], [data-refresh-sub], [data-rename], [data-more]').forEach(btn => btn.disabled = sourceBusy || busyConnecting);
}

let renameKey = '';
function openRenameModal(key) {
  if (sourceBusy || busyConnecting) return;
  const src = appState.sources.find(s => s.key === key && s.source_id !== 'manual');
  if (!src) return;
  renameKey = key;
  const input = document.getElementById('groupName');
  const group = renderedNodeGroups.find(g => g.key === 'source:' + src.source_id);
  input.placeholder = group?.original || src.name;
  input.value = appState.config.subscription_names?.[src.source_id] || '';
  document.getElementById('renameError').textContent = '';
  document.getElementById('renameModal').classList.add('open');
  input.focus();
  input.select();
}

function closeRenameModal() {
  if (sourceBusy) return;
  document.getElementById('renameModal').classList.remove('open');
  const button = Array.from(document.querySelectorAll('[data-rename], [data-more]')).find(b => (b.dataset.rename || b.dataset.more) === renameKey);
  renameKey = '';
  (button || document.getElementById('addSourceBtn')).focus({preventScroll:true});
}

async function saveGroupName() {
  if (sourceBusy || !renameKey) return;
  sourceBusy = true;
  updateSourceButtons();
  const controls = document.querySelectorAll('#renameModal button, #groupName');
  controls.forEach(el => el.disabled = true);
  const name = document.getElementById('groupName').value.trim();
  let saved = false;
  try {
    await api('/api/config', 'POST', {source_edit:{rename:renameKey, name}});
    saved = true;
    await loadState(false);
  } catch (e) {
    if (saved) toast(t('group.nameSavedRefreshFail'));
    else document.getElementById('renameError').textContent = e.message;
  } finally {
    sourceBusy = false;
    controls.forEach(el => el.disabled = false);
    updateSourceButtons();
    if (saved) closeRenameModal();
    else document.getElementById('groupName').focus();
  }
}

function openSourceModal() {
  if (sourceBusy || busyConnecting || !inputsLoaded) return;
  document.getElementById('toast').style.display = 'none';
  document.getElementById('sourceModal').classList.add('open');
  validateSource();
  document.getElementById('newSource').focus();
}

function closeSourceModal() {
  if (sourceBusy) return;
  document.getElementById('sourceModal').classList.remove('open');
  document.getElementById('newSource').value = '';
  document.getElementById('addSourceBtn').focus({preventScroll:true});
}

function validateSource() {
  const raw = document.getElementById('newSource').value.trim();
  const many = /[\r\n]/.test(raw);
  document.getElementById('sourceError').textContent = many ? t('group.pasteSingleLink') : '';
  const submit = document.getElementById('sourceSubmit');
  submit.disabled = sourceBusy || !raw || many;
  submit.textContent = !raw || many ? t('common.add') : /^https?:\/\//i.test(raw) ? t('group.addSub') : t('group.addServer');
}

async function addSource() {
  if (sourceBusy || document.getElementById('sourceSubmit').disabled) return;
  const input = document.getElementById('newSource');
  const raw = input.value.trim();
  const subscription = /^https?:\/\//i.test(raw);
  sourceBusy = input.readOnly = true;
  updateSourceButtons();
  const submit = document.getElementById('sourceSubmit');
  submit.disabled = true;
  submit.textContent = t('group.adding');
  const dismiss = document.querySelectorAll('#sourceModal button[type=button]');
  dismiss.forEach(b => b.disabled = true);
  let saved;
  try {
    saved = await api('/api/config', 'POST', {source_edit:{add:raw}});
  } catch (e) {
    document.getElementById('sourceError').textContent = e.message;
  } finally {
    sourceBusy = input.readOnly = false;
    dismiss.forEach(b => b.disabled = false);
    updateSourceButtons();
    if (!saved) {
      submit.disabled = false;
      submit.textContent = t('common.add');
      input.focus();
    }
  }
  if (!saved) return;
  closeSourceModal();
  if (subscription) {
    await refreshSubscriptions(saved.source_id, true);
  } else {
    toast(t('group.serverAdded'));
    await loadState(false).catch(() => toast(t('group.serverSavedRefreshFail')));
  }
}

async function refreshSubscriptions(sourceId = '', added = false) {
  if (sourceBusy || busyConnecting) return;
  if (added && !sourceId) {
    toast(t('group.subAddedManualRefresh'));
    await loadState(false).catch(() => {});
    return;
  }
  const single = !!sourceId;
  sourceBusy = true;
  refreshingSource = sourceId;
  updateSourceButtons();
  try {
    if (added) {
      await loadState(false);
      toast(t('group.subAddedLoading'));
    }
    if (single) {
      await api('/api/refresh-nodes?compact=1&scope=single', 'POST', {source_id:sourceId});
    } else {
      await api('/api/refresh-nodes?compact=1', 'POST');
    }
    await loadState(false);
    const available = added && appState.nodes.some(n => n.source_id === sourceId);
    toast(added ? (available ? t('group.subAdded') : t('group.subSavedNoServers'))
      : appState.warnings?.length ? t('group.checkRefreshWarnings')
      : single ? t('group.subUpdated') : t('group.subsUpdated'));
  } catch (e) {
    toast(added ? t('group.subSavedLoadFail') : e.message);
    await loadState(false).catch(() => {});
  } finally {
    sourceBusy = false;
    refreshingSource = null;
    updateSourceButtons();
  }
}

async function removeSource(button) {
  if (sourceBusy || busyConnecting) return;
  const source = appState.sources.find(s => s.key === (button.dataset.remove || button.dataset.more));
  if (!source) return;
  const manual = source.source_id === 'manual';
  const name = button.closest('.node-group-head, .server-row')?.querySelector('.node-group-name, .node-name')?.textContent || source.name;
  const message = () => manual ? t('group.removeServerMsg', { name: source.name }) : t('group.removeSubMsg', { name });
  if (!await confirmDisconnect(message, () => manual ? t('group.removeServerTitle') : t('group.removeSubTitle'), () => t('common.delete'), {destructive:true})) return;
  sourceBusy = true;
  updateSourceButtons();
  const patch = {source_edit:{remove:source.key}};
  try {
    try {
      await api('/api/config', 'POST', patch);
    } catch (e) {
      if (!e.confirmNodeID) throw e;
      if (!await confirmDisconnect(() => t('group.disconnectActiveSourceMsg'), () => t('group.disconnectVpnTitle'), () => t('modal.disconnect.btn'), {destructive:true})) return;
      await api('/api/config', 'POST', patch, Object.assign({}, e.sentHeaders, {'X-Neeo-Confirm-Disconnect':e.confirmNodeID}));
    }
    cancelPing();
    toast(manual ? t('group.serverRemoved') : t('group.subRemoved'));
  } catch (e) {
    toast(e.message);
  } finally {
    await loadState(false).catch(() => {});
    sourceBusy = false;
    updateSourceButtons();
  }
}

document.getElementById('homeNodes').addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button || button.disabled) return;
  const action = button.dataset;
  if (action.more) openSourceActions(button);
  else if (action.rename) openRenameModal(action.rename);
  else if (action.remove) removeSource(button);
  else if (action.refreshSub) return refreshSubscriptions(action.refreshSub);
  else if (action.select) selectNode(action.select);
  else if (action.testNode) runPingNode(action.testNode);
  else if (action.testGroup) runPingGroup(Number(action.testGroup));
  else if (action.group) toggleNodeGroup(Number(action.group));
});

function closeTopModal() {
  if (document.getElementById('disconnectModal').classList.contains('open')) {
    document.getElementById('disconnectCancel').click();
    return true;
  }
  const modal = document.querySelector('.modal-backdrop.open');
  if (!modal) return false;
  const close = {sourceActionsModal:closeSourceActions, pairModal:closePairModal, renameModal:closeRenameModal, sourceModal:closeSourceModal, addConfModal:closeAddConfigModal,
    appsPickerModal:closeAppsPickerModal, aboutModal:closeAboutModal, supportAuthorModal:closeSupportAuthorModal}[modal.id];
  if (close) close();
  return !!close;
}

document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && !e.defaultPrevented && closeTopModal()) e.preventDefault();
});
document.getElementById('sourceModal').addEventListener('keydown', e => {
  if (e.key === 'Enter' && e.target.id === 'newSource' && !e.isComposing) {
    e.preventDefault();
    addSource();
  }
});
for (const modal of ['sourceModal', 'renameModal', 'sourceActionsModal']) {
  document.getElementById(modal).addEventListener('keydown', trapModalTab);
}
function trapModalTab(e) {
  if (e.key === 'Tab') {
    const items = Array.from(e.currentTarget.querySelectorAll('button:enabled:not([hidden]),textarea,input:enabled'));
    if (!items.length) { e.preventDefault(); return; }
    const i = items.indexOf(document.activeElement);
    e.preventDefault();
    items[(i + (e.shiftKey ? -1 : 1) + items.length) % items.length].focus();
  }
}

async function selectNode(id) {
  await changeConnection(async () => {
    const name = appState.nodes.find(n => n.id === id)?.name || '';
    const res = await api('/api/nodes/select', 'POST', { id });
    toast(res.status.state === 'connected' ? t('group.selectedConnected', { name: res.status.active_node_name }) : t('group.selectedNode', { name }));
  }, id);
}
