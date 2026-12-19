let dpiData = null, dpiPage = 0, dpiRequest = 0, dpiDraft = null, dpiSaving = false;
function dpiEl(id) { return document.getElementById(id); }
function dpiLabel(v) {
  if (!v) return t('dpi.choose');
  return ['direct','record','packet'].includes(v) ? t('dpi.' + v) : v.replace(':pos=', ' · ');
}
function dpiError(code) {
  return I18N[currentLang]['dpi.' + code] || t('dpi.invalid');
}
function dpiHome(local, on, button, label) {
  dpiEl('dpiNav').hidden = dpiEl('dpiModes').hidden = false;
  dpiEl('view-home').classList.toggle('dpi-local', local);
  dpiEl('dpiSummary').hidden = !local;
  dpiEl('dpiVPN').setAttribute('aria-pressed', String(!local));
  dpiEl('dpiLocal').setAttribute('aria-pressed', String(local));
  const locked = busyConnecting || on || dpiSaving;
  dpiEl('dpiVPN').disabled = dpiEl('dpiLocal').disabled = locked;
  const error = appState.antidpi.driver_update || appState.antidpi.error;
  dpiEl('dpiModeHint').textContent = error ? dpiError(error) : locked ? t('dpi.busy') : '';
  if (!local) return;
  document.querySelector('.connection-card').classList.remove('first-use');
  button.hidden = false;
  button.disabled = busyConnecting || dpiSaving || !!appState.antidpi.driver_update;
  if (!busyConnecting) label.textContent = on ? t('dpi.disable') : t('dpi.enable');
  dpiEl('heroNode').textContent = dpiEl('sideNode').textContent = 'AntiDPI';
  dpiEl('sideStatus').title = 'AntiDPI';
  dpiEl('sideModeSub').textContent = 'HTTPS · QUIC';
  dpiEl('heroMeta').textContent = t('dpi.ip');
}
function dpiSync(next) {
  const d = next.antidpi;
  if (dpiSaving) return;
  if (!dpiData || d.revision !== dpiData.revision || next.config || next.nodes ||
      (d.testing !== dpiData.testing || (!d.testing && d.version !== dpiData.version))) dpiFetch();
  else dpiProgress(d);
}
async function dpiFetch() {
  const seq = ++dpiRequest;
  try {
    const data = await api('/api/antidpi');
    if (seq !== dpiRequest || dpiSaving) return;
    dpiData = data;
    dpiRender();
  } catch (e) { if (seq === dpiRequest) toast(dpiError(e.message)); }
}
async function dpiPost(body) {
  if (dpiSaving) return false;
  ++dpiRequest;
  dpiSaving = true;
  try {
    dpiData = await api('/api/antidpi', 'POST', body);
    dpiRender();
    return true;
  } catch (e) {
    if (dpiEl('dpiEditor').open) dpiEl('dpiEditError').textContent = dpiError(e.message);
    else toast(dpiError(e.message));
    dpiRender();
    return false;
  } finally {
    dpiSaving = false;
    await loadState(false).catch(() => {});
  }
}
function dpiSave(config, revision = dpiData.revision) {
  return dpiPost({ action:'save', config, revision });
}
async function dpiChange(key, value) {
  if (dpiSaving) return;
  if (!dpiData) await dpiFetch();
  if (dpiData) return dpiSave({...dpiData.config, [key]:value});
}
function dpiMode(local) {
  if (local !== appState.antidpi.local) dpiChange('local', local);
}

let dpiFocus = '', dpiInspect = -1, dpiMore = false, dpiQuic = false, dpiFlowOnly = false;
function dpiCatalog() { return dpiQuic ? dpiData.quic_strategies : dpiData.strategies; }
function dpiKey(s) { return dpiQuic ? 'quic:'+s.id : s.id; }
function dpiPinned(s) { return dpiQuic ? s.quic : s.strategy; }
function dpiFlow(v) { return dpiData.flow?.find(r => r.id === v); }
function dpiProtocol() { return dpiQuic ? 'QUIC · UDP 443' : 'HTTPS · TCP 443'; }
function dpiTransport(quic) {
  dpiQuic = quic;
  dpiInspect = -1;
  dpiMore = dpiFlowOnly = false;
  dpiRender();
}
function dpiProtocols() {
  return `<div class="dpi-tabs" role="group" aria-label="${t('dpi.transport')}">
    <button aria-pressed="${!dpiQuic}" onclick="dpiTransport(false)">HTTPS · TCP</button>
    <button aria-pressed="${dpiQuic}" onclick="dpiTransport(true)">QUIC · HTTP/3</button></div>`;
}
function dpiCoverage() {
  return t(dpiQuic ? 'dpi.quicHint' : 'dpi.localHint');
}
function dpiTab(i) { dpiPage = i; dpiOpen(-1); }
function dpiOpen(i,k = -1) {
  dpiFocus = dpiData?.config.services[i]?.id || '';
  dpiInspect = k;
  if (k < 0) dpiMore = dpiFlowOnly = false;
  dpiRender();
  dpiEl('view-strategies').scrollTop = 0;
}
function dpiPreferences() {
  go('settings');
  dpiEl('dpiSettings').scrollIntoView({block:'center'});
  dpiEl('dpiAuto').focus();
}
function dpiIcon(kind) {
  const paths = {
    next:'M9 6l6 6-6 6', back:'M20 12H4m7-7-7 7 7 7',
    tune:'M3 7h4m4 0h10M3 17h10m4 0h4M7 5h4v4H7zM13 15h4v4h-4z',
    youtube:'M3 5h18v14H3z M10 9l5 3-5 3z',
    discord:'M4 4h16v13H9l-5 4z M8 10h.5m3.3 0h.5m3.2 0h.5',
    telegram:'M2 10l20-7-7 18-4-7zM11 14 22 3',
    globe:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M3 12h18M12 3q-8 9 0 18 8-9 0-18',
    pin:'M14 3l7 7-4 1-4 5-1 4-8-8 4-1 5-4zM8 16l-5 5',
    check:'M4 12l5 5L20 6', play:'M6 4l13 8-13 8z', stop:'M5 5h14v14H5z'
  };
  return '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="' +
    (Object.hasOwn(paths,kind) ? paths[kind] : paths.globe) + '"/></svg>';
}
function dpiName(v) {
  const flow = dpiFlow(v);
  if (flow) return 'Flowseal · '+flow.group+' · '+flow.sources[0];
  if (!v || !v.includes(':pos=')) return dpiLabel(v);
  const [method, pos] = v.split(':pos=');
  const labels = {'midsld':t('dpi.mid'), '2':t('dpi.two'), '1':t('dpi.one'),
    'sniext+1':t('dpi.sni'), 'host+1':t('dpi.hostname'), '1,midsld':t('dpi.double')};
  return (method === 'multisplit' ? t('dpi.split') : t('dpi.order')) + ' · ' + (labels[pos] || pos);
}
function dpiCurrent(s) {
  return dpiPinned(s) || dpiData.results?.[dpiKey(s)]?.choice || (dpiQuic ? "direct" : dpiCatalog()[1]);
}
function dpiStatus(s) {
  return !s.enabled ? t('dpi.disabled') : dpiPinned(s) ? t('dpi.fixed') :
    dpiData.config.auto ? t('dpi.choose') : t('dpi.manual');
}
function dpiTiming(s) {
  if (!dpiData.running) return t('dpi.inactive');
  if (s && (!s.enabled || !s.resources.some(r => r.test))) return t('dpi.empty');
  if (s && dpiPinned(s)) return t('dpi.fixedHint');
  if (!dpiData.config.auto) return t('dpi.paused');
  if (!dpiData.next) return t('dpi.autoHint');
  return t('dpi.schedule',{time:new Date(dpiData.next).toLocaleTimeString(currentLang,{hour:'2-digit',minute:'2-digit'})});
}
function dpiMetric(score) {
  if (!score?.total) return '<small>' + t('dpi.untested') + '</small>';
  const cls = score.ok === score.total ? 'dpi-ok' : score.ok ? 'dpi-warn' : 'dpi-error';
  return '<span class="'+cls+'">'+Number(score.ok)+' / '+Number(score.total)+'</span>' +
    '<small>'+(score.ok ? Number(score.ms)+' '+t('dpi.ms') : t('dpi.failed'))+'</small>';
}
function dpiService(s,i) {
  const current = dpiCurrent(s);
  const score = dpiData.results?.[dpiKey(s)]?.scores?.find(v => v.strategy === current);
  return `<button class="dpi-row dpi-service" onclick="dpiOpen(${i})">
    <span class="dpi-identity"><span class="dpi-icon">${dpiIcon(s.id)}</span>
      <span><b>${esc(s.name)}</b><small>${t('dpi.hostCount',{n:s.resources.length})}</small></span></span>
    <span><b>${esc(dpiName(current))}</b><small>${dpiStatus(s)}</small></span>
    <span>${s.enabled ? dpiMetric(score) : '—'}</span>${dpiIcon('next')}</button>`;
}
function dpiServiceList(services) {
  if (!services.length) return '<div class="card-hint">'+t('dpi.addHint')+'</div>';
  return `${dpiProtocols()}<div class="dpi-panel"><div class="dpi-row dpi-service dpi-columns">
    <span>${t('dpi.service')}</span><span>${t('dpi.choice')}</span><span>${t('dpi.success')}</span></div>
    ${services.map(dpiService).join('')}</div>
    <div class="card-hint">${t('dpi.openHint')} ${dpiCoverage()}</div>`;
}
function dpiVariants(s,i) {
  const current = dpiCurrent(s), result = dpiData.results?.[dpiKey(s)];
  const options = dpiCatalog().map((v,k) => ({v,k,score:result?.scores?.find(x => x.strategy === v)}));
  const rank = a => a.score?.total ? a.score.ok/a.score.total : -1;
  options.sort((a,b) => Number(b.v === current)-Number(a.v === current) || rank(b)-rank(a) ||
    (a.score?.ms || Infinity)-(b.score?.ms || Infinity) || a.k-b.k);
  const visible = dpiFlowOnly ? options.filter(x => dpiFlow(x.v)) : options;
  const rows = visible.slice(0,dpiMore ? options.length : 3).map(({v,k,score}) =>
    `<button class="dpi-row dpi-variant ${v === current ? 'dpi-selected' : ''}" onclick="dpiOpen(${i},${k})">
      <span><b>${esc(dpiName(v))}</b> ${v === current ? '<span class="dpi-tag">'+dpiIcon('check')+t('dpi.selected')+'</span>' : ''}
      <small>${esc(dpiFlow(v)?.steps.map(step=>step.split(':')[0]).join(' + ') || v)}</small></span><span>${dpiMetric(score)}</span>
      <span class="dpi-link">${t('dpi.view')} ${dpiIcon('next')}</span></button>`).join('');
  return `<div class="dpi-panel"><div class="dpi-line dpi-pad">
    <h2 class="card-title">${t('dpi.catalog')} · ${options.length}</h2><small>${t('dpi.success')} · ${t('dpi.avg')}</small></div>
    ${rows}<div class="dpi-line dpi-pad">
    <button class="link-btn" onclick="dpiExpand()">${dpiMore ? t('dpi.less') : t('dpi.more',{n:options.length})}</button>
    ${dpiQuic ? '<small>Flowseal 2.0.0</small>' :
    '<button class="link-btn" aria-pressed="'+dpiFlowOnly+'" onclick="dpiFilterFlow()">'+(dpiFlowOnly?t('dpi.showAll'):'Flowseal 2.0.0')+'</button>'}</div></div>`;
}
function dpiFilterFlow() { dpiFlowOnly = !dpiFlowOnly; dpiMore = true; dpiRender(); }
function dpiExpand() { dpiFlowOnly = false; dpiMore = !dpiMore; dpiRender(); }
function dpiHostStats(s,score) {
  return s.resources.filter(r => r.test).slice(0,dpiQuic ? 1 : s.resources.length).map((r,j) => {
    const h = score?.hosts?.[j], p = h?.sample;
    const failure = p?.failure ? I18N[currentLang]['dpi.fail.'+p.failure] || t('dpi.failed') : '';
    const reason = p ? [p.stage?.toUpperCase(),failure,p.http ? 'HTTP '+Number(p.http) : '',Number(p.ms)+' '+t('dpi.ms')].filter(Boolean).join(' · ') : '';
    return `<div class="dpi-line dpi-pad"><span>${esc(r.host)}</span>
      <span class="${failure ? 'dpi-error' : ''}">${h ? Number(h.ok)+' / '+Number(h.total)+' · '+esc(reason) : t('dpi.untested')}</span></div>`;
  }).join('');
}
function dpiCheckButton(s,i) {
  if (dpiData.testing) return '<button class="btn sec" onclick="dpiTest()">'+dpiIcon('stop')+t('dpi.stop')+'</button>';
  if (!dpiData.running) return '<button class="btn sec" onclick="go(\'home\')">'+t('dpi.home')+'</button>';
  if (!s.enabled) return '<button class="btn sec" onclick="dpiEnabled('+i+',true)">'+t('dpi.enable')+'</button>';
  if (!s.resources.some(r=>r.test)) return '<button class="btn sec" onclick="dpiEdit('+i+')">'+t('dpi.edit')+'</button>';
  const inspecting = dpiInspect >= 0;
  return '<button class="btn '+(inspecting?'sec':'accent')+'" onclick="dpiTestItem('+i+')">'+dpiIcon('play')+
    (inspecting ? t('dpi.testOptions') : t('dpi.now'))+'</button>';
}

function dpiDetail(s,i) {
  const current = dpiCurrent(s), result = dpiData.results?.[dpiKey(s)];
  const k = dpiInspect, v = dpiCatalog()[k] || current;
  const flow = dpiFlow(v);
  const score = result?.scores?.find(x=>x.strategy === v);
  const old = dpiCatalog().indexOf(result?.previous);
  const stamp = result?.scores?.length ? new Date(result.at).toLocaleString(currentLang) : t('dpi.untested');
  const failed = result?.scores?.length && !result.scores.some(x=>x.total && x.ok === x.total);
  const top = `<div class="dpi-line">
    <button class="link-btn" onclick="dpiOpen(${k<0 ? -1 : i})">${dpiIcon('back')} ${k<0 ? t('dpi.services') : esc(s.name)}</button>
    <button class="link-btn" onclick="dpiEdit(${i})">${dpiIcon('tune')} ${t('dpi.edit')} (${s.resources.length})</button></div>`;
  if (k >= 0) {
    return top + `<div class="page-head"><h1 class="page-title">${esc(dpiName(v))}</h1>
      ${v === current ? '<span class="dpi-tag">'+dpiIcon('check')+t('dpi.selected')+'</span>' : ''}</div>
      <div class="dpi-panel"><div class="dpi-line dpi-pad"><b>${esc(s.name)} · ${dpiProtocol()}</b>
      <code class="dpi-steps">${v === 'direct' ? v : (flow?.steps || [v]).map(step=>esc('--lua-desync='+step)).join('<br>')}</code></div>
      <div class="dpi-pad">${flow ? 'Flowseal 2.0.0 · '+esc(flow.sources.join(', ')) : v === 'direct' ? t('dpi.control') : v.startsWith('multisplit') ? t('dpi.splitHint') : t('dpi.orderHint')}
      <small>${s.resources.map(r=>esc((r.suffix?'*.':'')+r.host)).join(' · ')}</small></div></div>
      <div class="dpi-panel"><div class="dpi-line dpi-pad"><h2 class="card-title">${t('dpi.results')}</h2><small>${score ? esc(stamp) : t('dpi.untested')}</small></div>
      ${dpiHostStats(s,score)}</div>
      <div class="card-hint">${!s.enabled ? t('dpi.disabled')+'. ' : ''}${dpiPinned(s) ? t('dpi.replacePin') : dpiData.config.auto ? t('dpi.autoChoice') : t('dpi.manualChoice')} ${dpiCoverage()}</div>
      <div class="dpi-actions">${dpiCheckButton(s,i)}
      ${v !== current ? '<button class="btn accent" onclick="dpiChoose('+i+','+k+')">'+t('dpi.select')+'</button>' :
        !dpiPinned(s) && old >= 0 && old !== k ? '<button class="btn sec" onclick="dpiChoose('+i+','+old+')">'+t('dpi.undo')+'</button>' : ''}</div>`;
  }
  return top + `<div class="page-head"><h1 class="page-title">${esc(s.name)}</h1>
    <div class="dpi-actions"><label class="dpi-identity"><small>${t('dpi.service')}</small><input class="switch" type="checkbox" aria-label="${esc(s.name)}" onchange="dpiEnabled(${i},this.checked)" ${s.enabled?'checked':''}></label>
    <button class="btn sec" onclick="dpiPin(${i})">${dpiIcon('pin')}${dpiPinned(s) ? t('dpi.unpin') : t('dpi.pin')}</button></div></div>
    ${dpiProtocols()}
    <div class="dpi-panel"><div class="dpi-line dpi-pad">
    <button class="dpi-identity dpi-current" onclick="dpiOpen(${i},${dpiCatalog().indexOf(current)})">
    <span class="dpi-icon">${dpiIcon(s.id)}</span><span><small>${dpiStatus(s)} · ${dpiProtocol()}</small><b>${esc(dpiName(current))}</b>
    <small class="dpi-link">${t('dpi.params')} ${dpiIcon('next')}</small></span></button>
    ${dpiCheckButton(s,i)}</div><div class="dpi-pad dpi-line"><small>${esc(stamp)}</small><small>${dpiTiming(s)}</small></div></div>
    ${failed ? '<div class="dpi-warn">'+t('dpi.notFound')+'</div>' : ''}
    ${dpiVariants(s,i)}<div class="card-hint">${t('dpi.inspectHint')} ${dpiCoverage()}</div>`;
}
async function dpiChoose(i,k) {
  const s = dpiData.config.services[i], strategy = dpiCatalog()[k];
  const ok = dpiPinned(s) ? await dpiPick(i,strategy) :
    await dpiPost({action:'choose',revision:dpiData.revision,id:dpiKey(s),strategy});
  if (ok && dpiFocus === s.id) dpiOpen(i);
}
function dpiPin(i) {
  const s = dpiData.config.services[i];
  return dpiPick(i,dpiPinned(s) ? '' : dpiCurrent(s));
}
function dpiTest(id = '') {
  dpiPost({ action:dpiData.testing ? 'stop' : 'test', id });
}
function dpiProgress(d) {
  if (!dpiData) return;
  const changed = !!dpiData.testing !== !!d.testing;
  Object.assign(dpiData, {testing:d.testing,done:d.done,total:d.total});
  if (changed) return dpiRender();
  const bar = dpiEl('dpiProgress'), action = dpiEl('dpiTest');
  const service = dpiData.config.services.find(s => s.id === d.testing || 'quic:'+s.id === d.testing);
  const name = service ? service.name+' · '+(d.testing.startsWith('quic:') ? 'QUIC' : 'TCP') :
    dpiData.items?.find(s => 'tls:' + s.id === d.testing)?.name || 'TLS';
  const error = d.driver_update || d.error;
  bar.hidden = !d.testing && !error;
  const progress = bar.querySelector('progress');
  progress.hidden = !d.testing;
  progress.max = d.total || 1;
  progress.value = d.done || 0;
  progress.setAttribute('aria-label', t('dpi.test'));
  bar.querySelector('span').textContent = d.testing ? t('dpi.progress', {name,done:d.done,total:d.total}) : error ? dpiError(error) : '';
  action.hidden = !d.testing && dpiPage !== 0;
  action.disabled = !d.testing && !d.running;
  action.textContent = d.testing ? t('dpi.stop') : t('dpi.all');
  dpiEl('dpiList').querySelectorAll('[data-test]').forEach(b => {
    b.disabled = !!d.testing || b.dataset.test === 'off';
  });
}
function dpiOptions(selected) {
  const choices = ['direct','record','packet'];
  return ['',...choices].map(s => '<option value="' + esc(s) + '"' +
    (s === selected ? ' selected' : '') + '>' + esc(dpiLabel(s)) + '</option>').join('');
}
function dpiResults(r, id) {
  if (!r?.scores?.length) return '';
  const best = r.scores.find(s => s.strategy === r.choice);
  const complete = best && best.ok === best.total;
  return '<details data-key="' + esc(id) + '"><summary>' + t('dpi.results') + ' · ' +
    esc(new Date(r.at).toLocaleString(currentLang)) + ' · ' +
    (complete ? esc(dpiLabel(r.choice)) : t('dpi.noChange')) +
    '</summary><table><thead><tr><th>' + t('dpi.choice') + '</th><th>' + t('dpi.ok') +
    '</th><th>' + t('dpi.ms') + '</th></tr></thead><tbody>' +
    r.scores.map(s => '<tr><td>' + esc(dpiLabel(s.strategy)) + '</td><td>' +
      Number(s.ok) + '/' + Number(s.total) + '</td><td>' + (s.ok ? Number(s.ms) : '—') + '</td></tr>').join('') +
    '</tbody></table></details>';
}

function dpiCard(s,i) {
  if (s.vpn !== (dpiPage === 1)) return '';
  const key = 'tls:' + s.id, cfg = dpiData.config;
  const picked = cfg[s.vpn ? 'vpn' : 'sources']?.[s.id] || '';
  const enabled = cfg.assist && s.supported;
  const verified = dpiData.results?.['verified:' + s.id]?.choice;
  const note = !s.supported ? t('dpi.unsupported') : !enabled ? t('dpi.off') :
    [s.applied ? t('dpi.using') + ' · ' + dpiLabel(s.applied) : '',
     verified ? t('dpi.verified') + ' · ' + dpiLabel(verified) : '',
     s.vpn ? t('dpi.next') : '', picked ? t('dpi.fixed') : cfg.auto ? t('dpi.choose') : '',
     dpiLabel(picked || 'direct')].filter(Boolean).join(' · ');
  return `<section class="card"><h2 class="card-title">${esc(s.name)}</h2>
    <div class="card-hint">${esc(note)}</div><div class="dpi-actions">
    <button class="btn sec" data-test="${enabled?'on':'off'}" onclick="dpiTestItem(${i})">${t('dpi.test')}</button>
    <select aria-label="${t('dpi.choice')} · ${esc(s.name)}" onchange="dpiPick(${i},this.value)" ${enabled?'':'disabled'}>
    ${dpiOptions(picked)}</select></div>${dpiResults(dpiData.results?.[key],key)}</section>`;
}
function dpiRender() {
  if (!dpiData) return;
  const c = dpiData.config, tls = dpiPage !== 0;
  const i = c.services.findIndex(s => s.id === dpiFocus);
  if (i < 0) dpiFocus = '';
  dpiEl('dpiSettings').hidden = false;
  dpiEl('dpiAuto').checked = c.auto;
  dpiEl('dpiAssist').checked = c.assist;
  dpiEl('dpiEnabled').textContent = t('dpi.summary', {on:c.services.filter(s => s.enabled).length,total:c.services.length});
  dpiEl('dpiHeading').hidden = dpiEl('dpiTabs').hidden = dpiEl('dpiToolbar').hidden = i >= 0;
  dpiEl('dpiPreferences').innerHTML = dpiIcon('tune')+t('dpi.choose')+' · '+(c.auto?t('dpi.on'):t('dpi.disabled'));
  [...dpiEl('dpiTabs').children].forEach((b,index) => b.setAttribute('aria-pressed', String(index === dpiPage)));
  dpiEl('dpiHint').innerHTML = tls ? (!c.assist ? t('dpi.off') : dpiPage === 1 ? t('dpi.vpnHint') : t('dpi.sourceHint')) :
    '<h2 class="card-title">'+t('dpi.services')+'</h2>'+dpiTiming();
  dpiEl('dpiAdd').hidden = dpiEl('dpiRestore').hidden = tls || i >= 0;
  const list = dpiEl('dpiList');
  const open = new Set([...list.querySelectorAll('details[open]')].map(el => el.dataset.key));
  list.innerHTML = tls ? (dpiData.items || []).map(dpiCard).join('') || '<div class="card-hint">'+t('dpi.none')+'</div>' :
    i >= 0 ? dpiDetail(c.services[i],i) : dpiServiceList(c.services);
  list.querySelectorAll('details').forEach(el => { el.open = open.has(el.dataset.key); });
  dpiProgress(dpiData);
}
function dpiTestItem(i) {
  dpiTest(dpiPage ? 'tls:' + dpiData.items[i].id : dpiKey(dpiData.config.services[i]));
}
function dpiEnabled(i, enabled) {
  dpiChange('services', dpiData.config.services.map((s,j) => i === j ? {...s,enabled} : s));
}
function dpiPick(i, strategy) {
  if (!dpiPage) return dpiChange('services', dpiData.config.services.map((s,j) => i === j ? {...s,[dpiQuic?'quic':'strategy']:strategy} : s));
  const {vpn,id} = dpiData.items[i], key = vpn ? 'vpn' : 'sources';
  const map = {...dpiData.config[key]};
  if (strategy) map[id] = strategy; else delete map[id];
  dpiChange(key, map);
}
function dpiResource(r = {host:'',suffix:false,test:true}) {
  const row = document.createElement('div');
  row.className = 'dpi-host';
  row.innerHTML = '<input maxlength="253" type="text" spellcheck="false" aria-label="' + t('dpi.host') +
    '" placeholder="example.org"><label><input type="checkbox">' + t('dpi.sub') +
    '</label><label><input type="checkbox">' + t('dpi.probe') + '</label><button class="btn ghost">' +
    t('common.delete') + '</button>';
  const [host,sub,test] = row.querySelectorAll('input');
  host.value = r.host; sub.checked = r.suffix; test.checked = r.test;
  row.querySelector('button').onclick = () => row.remove();
  dpiEl('dpiResources').appendChild(row);
}
function dpiResetHosts() {
  dpiEl('dpiResources').replaceChildren();
  dpiDraft.standard.resources.forEach(dpiResource);
}
function dpiEdit(i) {
  const service = dpiData.config.services[i];
  const standard = dpiData.defaults.find(d => d.id === service?.id);
  dpiDraft = {i, revision:dpiData.revision, config:dpiData.config,standard};
  dpiEl('dpiResetHosts').hidden = !standard;
  dpiEl('dpiEditorTitle').textContent = service ? t('dpi.edit') : t('dpi.add');
  dpiEl('dpiName').value = service?.name || '';
  dpiEl('dpiRemove').hidden = !service;
  dpiEl('dpiEditError').textContent = '';
  dpiEl('dpiResources').replaceChildren();
  if (service) service.resources.forEach(dpiResource); else dpiResource();
  dpiEl('dpiEditor').showModal();
  dpiEl('dpiName').focus();
}
function dpiClose() { dpiEl('dpiEditor').close(); }
async function dpiApply(remove = false) {
  const {i,config,revision} = dpiDraft;
  const services = [...config.services];
  if (remove) services.splice(i,1);
  else {
    const name = dpiEl('dpiName').value.trim();
    const resources = [...dpiEl('dpiResources').children].map(el => {
      const [host,sub,test] = el.querySelectorAll('input');
      return {host:host.value.trim(),suffix:sub.checked,test:test.checked};
    });
    if (i < 0) services.push({id:'s' + Date.now(),name,enabled:true,strategy:'',resources});
    else services[i] = {...services[i],name,resources};
  }
  if (await dpiSave({...config,services},revision)) dpiClose();
}
async function dpiRemove() {
  const draft = dpiDraft, name = draft.config.services[draft.i].name;
  dpiClose();
  if (await confirmDisconnect(() => t('dpi.remove',{name}), () => t('dpi.edit'), () => t('common.delete'), {destructive:true})) {
    dpiEl('dpiEditor').showModal();
    await dpiApply(true);
  } else dpiEl('dpiEditor').showModal();
}
async function dpiRestore() {
  if (!await confirmDisconnect(() => t('dpi.reset'), () => t('dpi.restore'), () => t('dpi.restore'))) return;
  const defaults = dpiData.defaults;
  dpiChange('services', [...defaults,...dpiData.config.services.filter(s => !defaults.some(d => s.id === d.id))]);
}
