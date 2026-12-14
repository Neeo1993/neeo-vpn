/* ---------- UNIFIED LOGS ---------- */
function setLogTab(tab) {
  activeLogTab = tab;
  document.getElementById('lTabProxy').classList.toggle('active', tab === 'proxy');
  document.getElementById('lTabConns').classList.toggle('active', tab === 'conns');
  document.getElementById('lTabDns').classList.toggle('active', tab === 'dns');
  document.getElementById('lTabSys').classList.toggle('active', tab === 'sys');
  renderLogFilterChips();
  renderActiveLogTab();
  refreshLiveView();
}

function renderLogFilterChips() {
  const el = document.getElementById('logFilterChips');
  if (activeLogTab === 'proxy' || activeLogTab === 'conns') {
    const opts = activeLogTab === 'proxy'
      ? [['ALL','Все'],['PROXY','PROXY'],['DIRECT','DIRECT'],['REJECT','REJECT'],['ERROR','Ошибки']]
      : [['ALL','Все'],['PROXY','PROXY'],['DIRECT','DIRECT']];
    el.innerHTML = opts.map(([k, label]) =>
      '<button class="f-chip ' + (routeFilter===k?'active':'') + '" onclick="routeFilter=\'' + k + '\';renderLogFilterChips();renderActiveLogTab();">' + label + '</button>'
    ).join('');
  } else if (activeLogTab === 'dns') {
    const opts = [['ALL','Все'],['RESOLVED','RESOLVED'],['CACHED','CACHED'],['ERROR','Ошибки']];
    el.innerHTML = opts.map(([k, label]) =>
      '<button class="f-chip ' + (dnsFilter===k?'active':'') + '" onclick="dnsFilter=\'' + k + '\';renderLogFilterChips();renderActiveLogTab();">' + label + '</button>'
    ).join('');
  } else {
    el.innerHTML = '';
  }
}

function routeTag(route, level) {
  if (level === 'ERROR') return '<span class="tag err">' + esc(route || 'ERR') + '</span>';
  const cls = route === 'DIRECT' ? 'direct' : (route === 'REJECT' ? 'reject' : 'proxy');
  return '<span class="tag ' + cls + '">' + esc(route || 'PROXY') + '</span>';
}

function renderActiveLogTab() {
  const q = (document.getElementById('logSearch').value || '').toLowerCase();
  const head = document.getElementById('logHead');
  const body = document.getElementById('logBody');

  if (activeLogTab === 'proxy') {
    head.innerHTML = '<tr><th style="width:76px;">Время</th><th style="width:88px;">Маршрут</th><th style="width:52px;">Прот.</th><th style="width:88px;">Outbound</th><th>Цель</th><th style="width:76px;">Задержка</th><th>Детали</th></tr>';
    const rows = (logsData.proxy || []).filter(e => {
      if (routeFilter === 'ERROR' && e.level !== 'ERROR') return false;
      else if (routeFilter !== 'ALL' && routeFilter !== 'ERROR' && e.route !== routeFilter) return false;
      if (q && !(e.target + ' ' + e.outbound + ' ' + e.detail).toLowerCase().includes(q)) return false;
      return true;
    }).slice(0, 250);
    body.innerHTML = rows.length ? rows.map(e =>
      '<tr><td class="mono">' + esc(e.time) + '</td><td>' + routeTag(e.route, e.level) + '</td><td class="mono">' + esc(e.protocol) + '</td><td class="mono">' + esc(e.outbound) + '</td><td class="selectable mono">' + esc(e.target) + '</td><td class="mono">' + esc(e.latency || '—') + '</td><td class="wrap" style="color:' + (e.level==='ERROR'?'var(--err-ink)':'var(--muted)') + ';">' + esc(e.level==='ERROR'?e.detail:'') + '</td></tr>'
    ).join('') : '<tr><td colspan="7" class="empty">Событий маршрутизации пока нет</td></tr>';
  } else if (activeLogTab === 'conns') {
    head.innerHTML = '<tr><th style="width:92px;">Маршрут</th><th>Процесс</th><th>Назначение</th><th>Правило</th><th style="width:130px;">Трафик</th></tr>';
    const list = (connsData.connections || []).filter(c => {
      const chain = (c.chains || []).join(' ').toLowerCase();
      const route = chain.includes('direct') ? 'DIRECT' : 'PROXY';
      if (routeFilter !== 'ALL' && routeFilter !== route) return false;
      const host = (c.metadata?.host || c.metadata?.destinationIP || '') + ':' + (c.metadata?.destinationPort || '');
      const proc = c.metadata?.processPath || c.metadata?.process || '';
      if (q && !(host + ' ' + proc + ' ' + (c.rule || '')).toLowerCase().includes(q)) return false;
      return true;
    });
    body.innerHTML = list.length ? list.map(c => {
      const chain = (c.chains || []).join(' ').toLowerCase();
      const route = chain.includes('direct') ? 'DIRECT' : 'PROXY';
      const host = (c.metadata?.host || c.metadata?.destinationIP || '—') + ':' + (c.metadata?.destinationPort || '');
      const proc = (c.metadata?.process || c.metadata?.processPath || '—').split(/[\\/]/).pop();
      return '<tr><td>' + routeTag(route, 'INFO') + '</td><td>' + esc(proc) + '</td><td class="selectable mono">' + esc(host) + '</td><td class="wrap mono">' + esc(c.rule || '') + ' ' + esc(c.rulePayload || '') + '</td><td class="mono">' + fmtBytes(c.download) + ' / ' + fmtBytes(c.upload) + '</td></tr>';
    }).join('') : '<tr><td colspan="5" class="empty">Нет активных соединений</td></tr>';
  } else if (activeLogTab === 'dns') {
    head.innerHTML = '<tr><th style="width:76px;">Время</th><th style="width:94px;">Статус</th><th style="width:68px;">Тип</th><th>Домен</th><th>Ответ</th><th style="width:76px;">Задержка</th></tr>';
    const rows = (logsData.dns || []).filter(e => {
      if (dnsFilter !== 'ALL' && e.status !== dnsFilter) return false;
      if (q && !(e.domain + ' ' + e.answer + ' ' + e.detail).toLowerCase().includes(q)) return false;
      return true;
    }).slice(0, 250);
    body.innerHTML = rows.length ? rows.map(e => {
      const cls = e.status === 'CACHED' ? 'direct' : (e.status === 'ERROR' ? 'err' : 'proxy');
      return '<tr><td class="mono">' + esc(e.time) + '</td><td><span class="tag ' + cls + '">' + esc(e.status) + '</span></td><td class="mono">' + esc(e.qtype || '—') + '</td><td class="selectable mono">' + esc(e.domain || e.detail) + '</td><td class="selectable mono" style="color:var(--accent-ink);">' + esc(e.answer || '—') + '</td><td class="mono">' + esc(e.latency || '—') + '</td></tr>';
    }).join('') : '<tr><td colspan="6" class="empty">DNS-запросов пока нет</td></tr>';
  } else {
    head.innerHTML = '<tr><th style="width:76px;">Время</th><th style="width:72px;">Уровень</th><th style="width:92px;">Источник</th><th>Сообщение</th></tr>';
    const rows = (logsData.system || []).filter(e => !q || (e.source + ' ' + e.message).toLowerCase().includes(q)).slice(0, 250);
    body.innerHTML = rows.length ? rows.map(e =>
      '<tr><td class="mono">' + esc(e.time) + '</td><td><span class="tag ' + (e.level==='ERROR'?'err':'') + '">' + esc(e.level) + '</span></td><td class="mono">' + esc(e.source) + '</td><td class="wrap selectable mono">' + esc(e.message) + '</td></tr>'
    ).join('') : '<tr><td colspan="4" class="empty">Системных событий пока нет</td></tr>';
  }
}

function togglePause() {
  paused = !paused;
  document.getElementById('pauseBtn').textContent = paused ? 'Продолжить' : 'Пауза';
  refreshLiveView();
}
