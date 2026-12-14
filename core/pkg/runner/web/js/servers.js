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
  for (const g of ordered) g.nodes = sortNodesByPing(g.nodes);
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
  if (p.delay_ms < 0) return '<span class="tag err mono">Нет ответа</span>';
  const cls = p.delay_ms <= 180 ? 'direct' : (p.delay_ms <= 350 ? 'warn' : 'err');
  return '<span class="tag ' + cls + ' mono">' + p.delay_ms + ' мс</span>';
}

const pingIcon = '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>';
const refreshSubIcon = '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>';
const deleteIcon = '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M4 6h16M9 6V3h6v3m-9 0 1 15h10l1-15M10 10v7m4-7v7"/></svg>';
const chevIcon = '<svg class="ic node-group-chev" aria-hidden="true" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>';
const pingTags = new Map();

function refreshSubButton(source, name) {
  if (!source || source.source_id === 'manual') return '';
  const title = 'Обновить подписку ' + name;
  return '<button type="button" class="node-ping-btn refresh-sub-btn" aria-label="' + esc(title) + '" title="' + esc(title)
    + '" data-refresh-sub="' + esc(source.source_id) + '">' + refreshSubIcon + '</button>';
}

function removeButton(source, name) {
  const title = (source.source_id === 'manual' ? 'Удалить сервер ' : 'Удалить подписку ') + name;
  return '<button type="button" class="node-ping-btn remove-source" aria-label="' + esc(title) + '" title="' + esc(title)
    + '" data-remove="' + esc(source.key) + '">' + deleteIcon + '</button>';
}

function renderNodes(nodes) {
  pingTags.clear();
  const activeId = selectedNodeID();
  const sources = appState.sources || [];
  const subscriptions = new Map(), manual = new Map(), shown = new Set();
  for (const src of sources) {
    if (src.source_id === 'manual') manual.set(src.node_id, src);
    else subscriptions.set(src.source_id, src);
  }
  renderedNodeGroups = buildNodeGroups(nodes);
  // 0.8.0 persisted display labels. Keep the same source collapsed after a rename.
  let migrated = false;
  for (const grp of renderedNodeGroups) {
    if (grp.key !== grp.name && collapsedGroups.delete(grp.name)) {
      collapsedGroups.add(grp.key);
      migrated = true;
    }
  }
  if (migrated) saveCollapsedGroups();
  const html = renderedNodeGroups.map((grp, gIdx) => {
    const collapsed = collapsedGroups.has(grp.key);
    const groupBusy = grp.nodes.every(n => !!pingPending[n.id]);
    const src = grp.name !== LOCAL_CONNECTIONS_GROUP && subscriptions.get(grp.nodes[0].source_id);
    if (src) shown.add(src.key);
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
        + '<button type="button" class="node-ping-btn" title="Проверить пинг" aria-label="Проверить пинг сервера ' + label + '" '
        + (pingPending[n.id] ? 'disabled ' : '') + 'data-test-node="' + id + '">' + pingIcon + '</button>'
        + (item ? removeButton(item, n.name) : '') + '</div>';
    }).join('');
    return '<div class="node-group' + (collapsed ? ' collapsed' : '') + '"><div class="node-group-head">'
      + '<button type="button" class="node-group-title" aria-expanded="' + !collapsed + '" data-group="' + gIdx + '">'
      + chevIcon + '<span class="node-group-name">' + esc(grp.name) + '</span><span class="tag num">' + grp.nodes.length + '</span></button>'
      + '<button type="button" class="node-ping-btn group-ping" data-test-group="' + gIdx + '" aria-label="Проверить пинг группы ' + esc(grp.name) + '" '
      + (groupBusy ? 'disabled ' : '') + 'title="Проверить пинг группы">' + pingIcon + '</button>'
      + (src ? refreshSubButton(src, grp.name) : '')
      + (src ? removeButton(src, grp.name) : '') + '</div><div class="list">' + rows + '</div></div>';
  }).join('');

  // A collapsed group, a failed download or a Naive-only subscription must not
  // turn a visible source into a different deletion target.
  const localIDs = new Set(nodes.filter(n => n.source_id === 'manual').map(n => n.id));
  const counts = new Map();
  for (const n of nodes) counts.set(n.source_id, (counts.get(n.source_id) || 0) + 1);
  const extra = sources.map((src, index) => {
    if (shown.has(src.key) || (src.source_id === 'manual' && localIDs.has(src.node_id))) return '';
    const count = counts.get(src.source_id);
    const desc = src.source_id === 'manual' ? 'Ручной сервер' : count ? 'Подписка · локальные подключения' : 'Подписка без серверов';
    const name = src.source_id === 'manual' ? src.name : src.name + ' · №' + (index + 1);
    return '<div class="list-row server-row"><div class="list-main"><div class="node-name">' + esc(name)
      + '</div><div class="list-meta">' + desc + '</div></div>' + refreshSubButton(src, name) + removeButton(src, name) + '</div>';
  }).join('');
  document.getElementById('homeNodes').innerHTML = html + (extra ? '<div class="list">' + extra + '</div>' : '');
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
  document.getElementById('homePingBtn').textContent = 'Проверить все';
}

async function runPing(forceMode, nodeIds, label) {
  const mode = activePingMode(forceMode);
  const allNodes = appState?.nodes || [];
  if (!allNodes.length) return;
  cancelPing();
  const job = pingJob = new AbortController();
  const targetIds = nodeIds?.length ? nodeIds : allNodes.map(n => n.id);
  targetIds.forEach(id => { pingPending[id] = true; });
  document.getElementById('homePingBtn').textContent = 'Остановить';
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
    if (!completed) throw new Error('Ответ прерван');
    toast('Проверка завершена');
  } catch (e) {
    if (job === pingJob) toast('Ошибка пинга: ' + e.message);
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
function updateSourceButtons() {
  const hasSubs = appState?.sources?.some(s => s.source_id !== 'manual');
  const refresh = document.getElementById('refreshSubBtn');
  refresh.hidden = !hasSubs;
  refresh.disabled = sourceBusy || busyConnecting;
  document.getElementById('addSourceBtn').disabled = sourceBusy || busyConnecting || !appState;
  document.querySelectorAll('[data-remove], [data-refresh-sub]').forEach(btn => btn.disabled = sourceBusy || busyConnecting);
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
  document.getElementById('sourceError').textContent = many ? 'Вставьте одну ссылку' : '';
  const submit = document.getElementById('sourceSubmit');
  submit.disabled = sourceBusy || !raw || many;
  submit.textContent = !raw || many ? 'Добавить' : /^https?:\/\//i.test(raw) ? 'Добавить подписку' : 'Добавить сервер';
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
  submit.textContent = 'Добавление…';
  const dismiss = document.querySelectorAll('#sourceModal button[type=button]');
  dismiss.forEach(b => b.disabled = true);
  let saved = false;
  try {
    await api('/api/config', 'POST', {source_edit:{add:raw}});
    saved = true;
  } catch (e) {
    document.getElementById('sourceError').textContent = e.message;
  } finally {
    sourceBusy = input.readOnly = false;
    dismiss.forEach(b => b.disabled = false);
    updateSourceButtons();
    if (!saved) {
      submit.disabled = false;
      submit.textContent = 'Добавить';
      input.focus();
    }
  }
  if (!saved) return;
  closeSourceModal();
  cancelPing();
  if (subscription) {
    await refreshSubscriptions(true);
  } else {
    toast('Сервер добавлен');
    await loadState(false).catch(() => toast('Сервер сохранён. Не удалось обновить список'));
  }
}

async function refreshSubscriptions(added=false) {
  if (sourceBusy || busyConnecting) return;
  const refresh = document.getElementById('refreshSubBtn');
  sourceBusy = true;
  updateSourceButtons();
  refresh.classList.add('refreshing');
  refresh.setAttribute('aria-busy','true');
  try {
    if (added) {
      await loadState(false);
      toast('Подписка добавлена. Загружаем серверы…');
    }
    await api('/api/refresh-nodes?compact=1', 'POST');
    await loadState(false);
    const latest = appState.sources.filter(s => s.source_id !== 'manual').pop();
    const available = latest && appState.nodes.some(n => n.source_id === latest.source_id);
    toast(added ? (available ? 'Подписка добавлена' : 'Подписка сохранена. Новых серверов нет')
      : appState.warnings?.length ? 'Проверьте предупреждения об обновлении' : 'Подписки обновлены');
  } catch (e) {
    toast(added ? 'Подписка сохранена. Не удалось загрузить серверы' : e.message);
    await loadState(false).catch(() => {});
  } finally {
    sourceBusy = false;
    refresh.classList.remove('refreshing');
    refresh.removeAttribute('aria-busy');
    updateSourceButtons();
  }
}

async function removeSource(button) {
  if (sourceBusy || busyConnecting) return;
  const source = appState.sources.find(s => s.key === button.dataset.remove);
  if (!source) return;
  const manual = source.source_id === 'manual';
  const name = button.closest('.node-group-head, .server-row')?.querySelector('.node-group-name, .node-name')?.textContent || source.name;
  const message = manual ? '«' + source.name + '» исчезнет из списка.' :
    '«' + name + '» и все серверы этой подписки будут удалены из приложения.';
  if (!await confirmDisconnect(message, manual ? 'Удалить сервер?' : 'Удалить подписку?', 'Удалить')) return;
  sourceBusy = true;
  updateSourceButtons();
  const patch = {source_edit:{remove:source.key}};
  try {
    try {
      await api('/api/config', 'POST', patch);
    } catch (e) {
      if (!e.confirmNodeID) throw e;
      if (!await confirmDisconnect(e.message, 'Отключить VPN?')) return;
      await api('/api/config', 'POST', patch, Object.assign({}, e.sentHeaders, {'X-Neeo-Confirm-Disconnect':e.confirmNodeID}));
    }
    cancelPing();
    toast(manual ? 'Сервер удалён' : 'Подписка удалена');
  } catch (e) {
    toast(e.message);
  } finally {
    await loadState(false).catch(() => {});
    sourceBusy = false;
    updateSourceButtons();
  }
}

async function refreshOneSubscription(sourceId, button) {
  if (!sourceId || sourceBusy || busyConnecting) return;
  sourceBusy = true;
  if (button) {
    button.classList.add('refreshing');
    button.setAttribute('aria-busy', 'true');
  }
  updateSourceButtons();
  try {
    await api('/api/refresh-nodes?compact=1', 'POST', { source_id: sourceId });
    await loadState(false);
    toast(appState.warnings?.length ? 'Проверьте предупреждения об обновлении' : 'Подписка обновлена');
  } catch (e) {
    toast(e.message);
    await loadState(false).catch(() => {});
  } finally {
    sourceBusy = false;
    if (button) {
      button.classList.remove('refreshing');
      button.removeAttribute('aria-busy');
    }
    updateSourceButtons();
  }
}

document.getElementById('homeNodes').addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button || button.disabled) return;
  const action = button.dataset;
  if (action.remove) removeSource(button);
  else if (action.refreshSub) refreshOneSubscription(action.refreshSub, button);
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
  const close = {sourceModal:closeSourceModal, addConfModal:closeAddConfigModal,
    appsPickerModal:closeAppsPickerModal, aboutModal:closeAboutModal}[modal.id];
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
  if (e.key === 'Tab') {
    const items = Array.from(e.currentTarget.querySelectorAll('button:enabled,textarea'));
    const i = items.indexOf(document.activeElement);
    e.preventDefault();
    items[(i + (e.shiftKey ? -1 : 1) + items.length) % items.length].focus();
  }
});

async function selectNode(id) {
  await changeConnection(async () => {
    const name = appState.nodes.find(n => n.id === id)?.name || '';
    const res = await api('/api/nodes/select', 'POST', { id });
    toast(res.status.state === 'connected' ? 'Подключено к ' + res.status.active_node_name : 'Выбран сервер: ' + name);
  }, id);
}
