let dpiData = null, dpiPage = 0, dpiRequest = 0, dpiDraft = null, dpiSaving = false;
function dpiEl(id) { return document.getElementById(id); }
function dpiLabel(v) {
  if (!v) return t('dpi.choose');
  return ['direct','record','packet','combined'].includes(v) ? t('dpi.' + v) : v.replace(':pos=', ' · ');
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
  dpiEl('sideModeSub').textContent = t('dpi.mode');
  dpiEl('heroMeta').textContent = t('dpi.localMode');
}
function dpiSync(next) {
  const d = next.antidpi;
  renderRouteTest(d);
  if (dpiSaving) return;
  if (!dpiData || (d.telegram_version !== dpiData.telegram_version && dpiEl('view-strategies').classList.contains('active')) ||
      d.running !== dpiData.running || d.published !== dpiData.published || d.revision !== dpiData.revision || next.config || next.nodes ||
      d.quick !== dpiData.quick || d.background !== dpiData.background ||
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
  const toolbar = dpiEl('dpiToolbar');
  toolbar.setAttribute('aria-busy','true');
  try {
    dpiData = await api('/api/antidpi', 'POST', body);
    dpiRender();
    return true;
  } catch (e) {
    if (dpiEl('dpiEditor').open) dpiEl('dpiEditError').textContent = dpiError(e.message);
    else toast(dpiData?.mobile && body.action === 'start-test' && !I18N[currentLang]['dpi.' + e.message] ? t('dpi.mobileStart') : dpiError(e.message));
    dpiRender();
    return false;
  } finally {
    dpiSaving = false;
    toolbar.removeAttribute('aria-busy');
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
function dpiManage(managed) {
  if (dpiSaving || !dpiData) return;
  return dpiSave({...dpiData.config,managed,auto:managed});
}
function dpiMode(local) {
  if (local !== appState.antidpi.local) dpiChange('local', local);
}

let dpiFocus = '', dpiInspect = -1, dpiMore = false, dpiQuic = false;
function dpiCatalog() { return dpiQuic ? dpiData.quic_strategies : dpiData.strategies; }
function dpiKey(s) { return dpiQuic ? 'quic:'+s.id : s.id; }
function dpiPinned(s) { return dpiManaged() ? '' : dpiQuic ? s.quic : s.strategy; }
function dpiFlow(v) { return dpiData.flow?.find(r => r.id === v); }
function dpiBye(v) { return dpiData.bye?.find(r => r.id === v); }
function dpiByeSteps(p) {
  if (p.count) return ['udp-fake × '+p.count, 'TTL '+p.ttl];
  const steps = [];
  if (p.position) steps.push(p.method+' '+p.position);
  if (p.ttl) steps.push('TTL '+p.ttl);
  if (p.drop_sack) steps.push('Drop SACK');
  if (p.record) steps.push('tlsrec '+p.record);
  if (p.minor) steps.push('tlsminor '+p.minor);
  return steps;
}
function dpiProtocol() { return dpiQuic ? 'QUIC · UDP 443' : 'HTTPS · TCP 443'; }
function dpiTransport(quic) {
  dpiQuic = quic;
  dpiInspect = -1;
  dpiMore = false;
  dpiRender();
}
function dpiProtocols() {
  return `<div class="dpi-tabs" role="group" aria-label="${t('dpi.transport')}">
    <button aria-pressed="${!dpiQuic}" onclick="dpiTransport(false)">HTTPS · TCP</button>
    <button aria-pressed="${dpiQuic}" onclick="dpiTransport(true)">QUIC · HTTP/3</button></div>`;
}
function dpiTab(i) { dpiPage = i; dpiOpen(-1); }
function dpiOpen(i,k = -1) {
  if (k < 0 && !dpiFocus) dpiQuic = false;
  dpiFocus = dpiData?.config.services[i]?.id || '';
  dpiInspect = k;
  if (k < 0 && (!dpiFocus || !dpiData?.mobile)) dpiMore = false;
  dpiRender();
  dpiEl('view-strategies').scrollTop = 0;
}
function dpiPreferences() {
  go('settings');
  const settings = dpiEl('dpiSettings');
  settings.open = true;
  settings.scrollIntoView({block:'center'});
  dpiEl('dpiManaged').focus();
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
  const bye = dpiBye(v);
  if (bye) return 'ByeDPI · '+dpiByeSteps(bye).join(' · ');
  const flow = dpiFlow(v);
  if (flow) return 'Flowseal · '+flow.group+' · '+flow.sources[0];
  if (!v || !v.includes(':pos=')) return dpiLabel(v);
  const [method, pos] = v.split(':pos=');
  const labels = {'midsld':t('dpi.mid'), '2':t('dpi.two'), '1':t('dpi.one'),
    'sniext+1':t('dpi.sni'), 'host+1':t('dpi.hostname'), '1,midsld':t('dpi.double')};
  return (method === 'multisplit' ? t('dpi.split') : t('dpi.order')) + ' · ' + (labels[pos] || pos);
}
function dpiManaged() { return !!dpiData?.config.managed; }
function dpiInitial(s,quic) {
  if (quic) return 'direct';
  return s.id === 'youtube' && dpiData.strategies.includes('flow-youtube-general') ? 'flow-youtube-general' : dpiData.strategies[1];
}
function dpiCurrent(s) {
  const pinned = dpiPinned(s);
  return (dpiCatalog().includes(pinned) && pinned) || dpiData.results?.[dpiKey(s)]?.choice || dpiInitial(s,dpiQuic);
}
function dpiStatus(s) {
  return !s.enabled ? t('dpi.disabled') : dpiPinned(s) ? t('dpi.fixed') :
    dpiData.config.auto ? t('dpi.choose') : t('dpi.manual');
}
function dpiTiming(s) {
  if (!dpiData.running) return t(dpiData.config.local ? 'dpi.readyCheck' : 'dpi.switchHint');
  if (s && (!s.enabled || !s.resources.some(r => r.test))) return t('dpi.empty');
  if (s && dpiPinned(s)) return t('dpi.fixedHint');
  if (dpiData.background || (dpiData.quick && dpiData.testing)) return t('dpi.background');
  if (dpiData.testing) return t('dpi.checkingNow');
  if (!dpiData.config.auto) return t('dpi.paused');
  if (!dpiData.next) return t('dpi.autoHint');
  return t('dpi.schedule',{time:new Date(dpiData.next).toLocaleTimeString(currentLang,{hour:'2-digit',minute:'2-digit'})});
}
function dpiOptionalH3(s,score) {
  const sample = score?.hosts?.[0]?.sample;
  if (score?.ok || sample?.stage !== 'quic' || sample.failure !== 'timeout') return false;
  const tcp = dpiData.results?.[s.id];
  const active = (!dpiManaged() && s.strategy) || tcp?.choice || dpiInitial(s,false);
  const primary = tcp?.scores?.find(v=>v.strategy === active)?.hosts?.[0];
  return primary?.total >= 2 && primary.ok === primary.total;
}
function dpiMetric(s,score) {
  if (!score?.total) return '<small>' + t('dpi.untested') + '</small>';
  if (dpiQuic && dpiOptionalH3(s,score)) return '<small>'+t('dpi.h3Unknown')+'</small>';
  const cls = score.ok === score.total ? 'dpi-ok' : score.ok ? 'dpi-warn' : 'dpi-error';
  return '<span class="'+cls+'">'+Number(score.ok)+' / '+Number(score.total)+'</span>' +
    '<small>'+(score.ok ? Number(score.ms)+' '+t('dpi.ms') : t('dpi.failed'))+'</small>';
}
function dpiStamp(score, result) {
  const date = score?.measured || result?.at;
  return date && score?.total ? new Date(date).toLocaleString(currentLang, {day:'numeric', month:'short',hour:'2-digit',minute:'2-digit'}) : t('dpi.untested');
}
function dpiHasTelegram(s) {
  return s.id === 'telegram' && dpiData.mobile && dpiData.telegram_android;
}
function dpiTelegramState(s) {
  const v = dpiData.telegram_android;
  if (!s.enabled || !v.enabled) return t('dpi.disabled');
  if (v.received_data) return t('dpi.appReply');
  if (v.tcp_connected) return t('dpi.appConnected');
  if (v.tcp_failed) return t('dpi.appFailed');
  if ([v.ipv4,v.ipv6].some(f=>f?.matched)) return t('dpi.appPending');
  if ([v.ipv4,v.ipv6].some(f=>f?.outside_ranges || f?.other_port || f?.tls_http || f?.udp)) return t('dpi.appSkipped');
  return v.unknown_owner ? t('dpi.ownerUnknown') : t('dpi.noAttempts');
}
function dpiTelegramRows(v) {
  const rows = ['ipv4','ipv6'].map(family => {
    const f = v[family] || {}, count = Number(f.tcp_connected || 0) + Number(f.tcp_failed || 0);
    const causes = ['timeout','reset','refused','unreachable','cancelled','denied','other']
      .filter(k => f[k]).map(k => t('dpi.fail.'+k)+' × '+Number(f[k]));
    if (f.matched > count) causes.push(t('dpi.appWait',{n:Number(f.matched)-count}));
    const skipped = {outside_ranges:t('dpi.appRange'),other_port:t('dpi.appPort'),tls_http:'TLS / HTTP',udp:'UDP',other_owner:t('dpi.appOther')};
    for (const [k,label] of Object.entries(skipped)) if (f[k]) causes.push(label+' × '+Number(f[k]));
    if (f.unknown_owner) causes.push(t('dpi.ownerUnknown')+' × '+Number(f.unknown_owner));
    const total = count ? t('dpi.appCounts',{connected:Number(f.tcp_connected),total:count,replies:Number(f.received_data)}) : causes.length ? '' : t('dpi.noAttempts');
    return '<div class="dpi-pad"><div class="dpi-line"><b>'+(family==='ipv4'?'IPv4':'IPv6')+'</b><span>'+total+'</span></div>'+
      (causes.length ? '<small>'+causes.join(' · ')+'</small>' : '')+'</div>';
  }).join('');
  return rows+(v.sample_limited ? '<small class="dpi-pad">'+t('dpi.appLimit')+'</small>' : '');
}
function dpiTelegramStats(s) {
  const v = dpiData.telegram_android;
  const sessions = (dpiData.telegram_history || []).slice().reverse();
  const past = sessions.length ? '<details data-key="telegram-history" class="dpi-pad"><summary>'+t('dpi.appHistory',{n:sessions.length})+'</summary>'+
    sessions.map(item=>{
      const at = new Date(item.stats.last_ms).toLocaleString(currentLang,{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit',second:'2-digit'});
      return '<div class="dpi-pad"><b>'+esc(at)+' · '+t(item.end==='network_changed'?'dpi.appNetwork':'dpi.appRestart')+'</b></div>'+dpiTelegramRows(item.stats);
    }).join('')+'</details>' : '';
  return '<section class="dpi-panel"><div class="dpi-line dpi-pad"><h2 class="card-title">'+t('dpi.nativeApp')+'</h2>'+
    '<span class="'+(v.tcp_failed && !v.tcp_connected ? 'dpi-warn':'')+'">'+dpiTelegramState(s)+'</span></div>'+dpiTelegramRows(v)+past+'</section>'+
    '<h2 class="card-title">Telegram Web</h2>';
}
function dpiWebStatus(s,score) {
  const v = dpiData.web_status?.[dpiKey(s)];
  if (!s.enabled || !v || !s.resources.some(r=>r.test)) return '';
  const connection = v.connectivity==='connected' ? t('dpi.socketUp') : v.connectivity==='unavailable' ? t('dpi.noTCP') : t('dpi.socketUnknown');
  const label = {passed:t('dpi.verified'),failed:t('dpi.notVerified'),partial:t('dpi.partial'),untested:t('dpi.untested')}[v.validation];
  const tone = v.validation==='passed' ? 'dpi-ok' : v.validation==='untested' ? '' : 'dpi-warn';
  return '<div class="dpi-pad"><div class="dpi-line"><span>'+(dpiQuic?'QUIC':'TCP')+'</span><b>'+connection+'</b></div>'+
    '<div class="dpi-line"><span>'+t('dpi.strategyTest')+'</span><b class="'+tone+'">'+label+'</b></div>'+
    (score?.hosts?.[0]?.telegram_web && v.validation!=='untested' ? dpiWebClients(score.hosts[0].telegram_web)+'<small>'+t('dpi.webOnly')+'</small>' : '')+'</div>';
}
function dpiWebClients(checks) {
  if (!checks) return '';
  return '<small class="dpi-ip-stats">'+checks.map((v,i)=>{
    const error = v.failure==='content' ? t('dpi.webContent') : I18N[currentLang]['dpi.fail.'+v.failure] || t('dpi.failed');
    return (i===0?'WebA':'WebK')+' · '+(v.ok?t('dpi.passed'):esc([v.stage?.toUpperCase(),error].filter(Boolean).join(' · ')));
  }).join('<br>')+'</small>';
}
function dpiWebIP(ip) {
  if (!ip) return '';
  const lines = ['ipv4','ipv6'].map(k => {
    const f=ip[k], label=k==='ipv4'?'IPv4':'IPv6';
    if (!f?.attempts) return label+' · '+t('dpi.noAttempts');
    const latency=f.best_ms ? ' · '+Number(f.best_ms)+' '+t('dpi.ms') : '';
    const error=f.failure ? ' · '+esc(I18N[currentLang]['dpi.fail.'+f.failure] || t('dpi.failed')) : '';
    return label+' · '+Number(f.ok)+' / '+Number(f.attempts)+latency+error;
  });
  return '<small class="dpi-ip-stats">'+lines.join('<br>')+'</small>';
}
function dpiOverview(s,quic) {
  const key = (quic?'quic:':'')+s.id, result = dpiData.results?.[key];
  const pin = !dpiManaged() && (quic?s.quic:s.strategy);
  const choice = pin || result?.choice || dpiInitial(s,quic);
  const score = result?.scores?.find(v=>v.strategy === choice);
  const testing = dpiData.testing === key;
  const ok = score?.total && score.ok === score.total;
  const validation = dpiData.web_status?.[key]?.validation;
  const status = !s.enabled ? 'disabled' : testing ? 'checking' : !s.resources.some(r=>r.test) ? 'noHost' :
    result?.tcp_unavailable ? 'noTCP' : validation==='untested' ? 'waiting' : ok ? 'passed' : score?.ok ? 'partial' : score ? (quic && dpiOptionalH3(s,score)?'h3Unknown':'failed') : 'waiting';
  const tone = status === 'passed' ? 'dpi-ok' : ['failed','partial','noTCP'].includes(status) ? 'dpi-warn' : '';
  return `<span><span class="dpi-protocol">${dpiHasTelegram(s)?'Web · ':''}${quic?'HTTP/3':'HTTPS'} · </span><b class="${tone}">${t('dpi.'+status)}</b><small>${s.enabled && score && validation!=='untested' ? dpiStamp(score,result) : ''}</small></span>`;
}
function dpiService(s,i) {
  return `<button class="dpi-row dpi-service" onclick="dpiOpen(${i})">
    <span class="dpi-identity"><span class="dpi-icon">${dpiIcon(s.id)}</span>
      <span><b>${esc(s.name)}</b><small>${dpiHasTelegram(s) ? t('dpi.nativeApp')+' · '+dpiTelegramState(s) : t('dpi.hostCount',{n:s.resources.length})}</small></span></span>
    ${dpiOverview(s,false)}${dpiOverview(s,true)}${dpiIcon('next')}</button>`;
}
function dpiServiceList(services) {
  if (!services.length) return '<div class="card-hint">'+t('dpi.addHint')+'</div>';
  return `<div class="dpi-panel"><div class="dpi-row dpi-service dpi-columns">
    <span>${t('dpi.service')}</span><span>HTTPS</span><span>HTTP/3</span></div>
    ${services.map(dpiService).join('')}</div>`;
}
function dpiPinWarning(s) {
  const pin = dpiPinned(s);
  return dpiData.mobile && !dpiQuic && pin && !dpiCatalog().includes(pin)
    ? '<div class="card-hint">'+t('dpi.pinUnavailable')+'</div>' : '';
}
function dpiSelected(s) {
  const status = dpiData.web_status?.[dpiKey(s)];
  return status && status.validation!=='passed' ? t('dpi.saved') : dpiIcon('check')+t('dpi.selected');
}
function dpiVariants(s,i) {
  const current = dpiCurrent(s), result = dpiData.results?.[dpiKey(s)];
  const options = dpiCatalog().map((v,k) => ({v,k,score:result?.scores?.find(x => x.strategy === v)}));
  const rank = a => a.score?.total ? (a.score.hosts?.[0]?.ok === 2 ? 1 : 0) + a.score.ok/a.score.total : -1;
  options.sort((a,b) => Number(b.v === current)-Number(a.v === current) || rank(b)-rank(a) ||
    (a.score?.ms || Infinity)-(b.score?.ms || Infinity) || a.k-b.k);
  const tested = options.filter(x => x.score?.total).length;
  const rows = options.slice(0,dpiMore ? options.length : 3).map(({v,k,score}) =>
    `<div class="dpi-option ${dpiManaged()?'':'dpi-editable'} ${v === current ? 'dpi-selected' : ''}">
      <button class="dpi-row dpi-variant" onclick="dpiOpen(${i},${k})">
      <span><b>${esc(dpiName(v))}</b> ${v === current ? '<span class="dpi-tag">'+dpiSelected(s)+'</span>' : ''}
      <small>${score ? dpiStamp(score,result) : ''}</small></span><span>${dpiMetric(s,score)}</span>
      <span class="dpi-link">${t('dpi.view')} ${dpiIcon('next')}</span></button>
      ${!dpiManaged() && v !== current ? `<button class="btn sec" onclick="dpiChoose(${i},${k})">${t('dpi.chooseNow')}</button>` : ''}
      </div>`).join('');
  return `<div class="dpi-panel"><div class="dpi-line dpi-pad">
    <h2 class="card-title">${t('dpi.catalog')} · ${t('dpi.tested',{done:tested,total:options.length})}</h2><small>${t('dpi.success')} · ${t('dpi.avg')}</small></div>
    ${rows}<div class="dpi-line dpi-pad">
    <button class="link-btn" onclick="dpiExpand()">${dpiMore ? t('dpi.less') : t('dpi.more',{n:options.length})}</button>
    </div></div>`;
}
function dpiExpand() { dpiMore = !dpiMore; dpiRender(); }
function dpiHostStats(s,score) {
  return s.resources.filter(r => r.test).slice(0,dpiQuic ? 1 : s.resources.length).map((r,j) => {
    const h = score?.hosts?.[j], p = h?.sample;
    const failure = h?.telegram_web && p?.failure==='content' ? t('dpi.webContent') : p?.failure ? I18N[currentLang]['dpi.fail.'+p.failure] || t('dpi.failed') : '';
    const reason = p ? [p.stage?.toUpperCase(),failure,p.http ? 'HTTP '+Number(p.http) : '',Number(p.ms)+' '+t('dpi.ms')].filter(Boolean).join(' · ') : '';
    return `<div class="dpi-line dpi-pad"><span>${esc(r.host)}</span>
      <span class="${failure && !(dpiQuic && dpiOptionalH3(s,score)) ? 'dpi-error' : ''}">${h ? Number(h.ok)+' / '+Number(h.total)+' · '+esc(reason) : t('dpi.untested')}</span>${dpiWebClients(h?.telegram_web)}${dpiWebIP(h?.ip)}</div>`;
  }).join('');
}
function dpiCheckLabel() {
  if (dpiData.testing) return t('dpi.stop');
  if (dpiData.driver_update) return t('dpi.home');
  if (dpiData.running) return t('dpi.testOptions');
  if (!dpiData.config.local && appState?.status?.state === 'connected') return t('dpi.home');
  return t('dpi.startCheck');
}
async function dpiCheck(id = '') {
  if (!dpiData || dpiSaving || busyConnecting) return;
  if (dpiData.testing) return dpiPost({action:'stop'});
  if (dpiData.driver_update) return go('home');
  if (dpiData.running) return dpiTest(id);
  if (!dpiData.config.local) {
    if (appState?.status?.state === 'connected') return go('home');
    const revision = dpiData.revision;
    if (!await confirmDisconnect(()=>t('dpi.confirmStart'),()=>t('dpi.title'),()=>t('dpi.startCheck'))) return;
    if (dpiData.revision !== revision || !await dpiChange('local',true)) return;
  }
  return dpiPost({action:'start-test',revision:dpiData.revision,id});
}
function dpiCheckButton(s,i) {
  if (!s.enabled || !s.resources.some(r=>r.test)) return '<small>'+t('dpi.empty')+'</small>';
  return '<button class="btn sec" onclick="dpiTestItem('+i+')">'+
    dpiIcon(dpiData.testing?'stop':'play')+dpiCheckLabel()+'</button>';
}

function dpiDetail(s,i) {
  const current = dpiCurrent(s), result = dpiData.results?.[dpiKey(s)];
  const k = dpiInspect, v = dpiCatalog()[k] || current;
  const flow = dpiFlow(v);
  const score = result?.scores?.find(x=>x.strategy === v);
  const old = dpiCatalog().indexOf(result?.previous);
  const stamp = dpiStamp(score,result);
  const recent = dpiData.mobile && result?.fresh_scores ? result.scores.slice(0,result.fresh_scores) : result?.scores;
  const failed = recent?.length && !recent.some(x=>x.total && x.ok === x.total);
  const managed = dpiManaged();
  const mode = managed ? '<button class="link-btn" onclick="dpiPreferences()">'+dpiIcon('tune')+t('dpi.manage')+'</button>' : '';
  const top = `<div class="dpi-line">
    <button class="link-btn" onclick="dpiOpen(${k<0 ? -1 : i})">${dpiIcon('back')} ${k<0 ? t('dpi.services') : esc(s.name)}</button>
    ${managed ? mode : `<button class="link-btn" onclick="dpiEdit(${i})">${dpiIcon('tune')} ${t('dpi.edit')} (${s.resources.length})</button>`}</div>`;
  if (k >= 0) {
    const bye = dpiBye(v);
    const steps = bye ? dpiByeSteps(bye).map(esc).join('<br>') : v === 'direct' || (dpiData.mobile && !flow) ? esc(v) :
      (flow?.steps || [v]).map(step => esc((dpiData.mobile ? '' : '--lua-desync=')+step)).join('<br>');
    let explanation;
    if (bye) {
      const hints = {fake:t('dpi.byeFake'),split:t('dpi.byeSplit'),disorder:t('dpi.byeDisorder'),oob:t('dpi.byeOob'),
        disoob:t('dpi.byeDisoob'),'udp-fake':t('dpi.byeUdp')};
      explanation = [hints[bye.method], bye.drop_sack && t('dpi.byeSack'), bye.record && t('dpi.byeRecord'), bye.minor && t('dpi.byeMinor'),
        (bye.position?.includes('+s') || bye.record?.includes('+s')) && t('dpi.byeSni')].filter(Boolean).join(' ');
    } else if (flow) explanation = dpiData.mobile ? t(dpiQuic ? 'dpi.mobileQUIC' : 'dpi.mobileFlow') : 'Flowseal 2.0.0 · '+esc(flow.sources.join(', '));
    else if (v === 'direct') explanation = t('dpi.control');
    else explanation = t(dpiData.mobile ? 'dpi.mobileMethod' : v.startsWith('multisplit') ? 'dpi.splitHint' : 'dpi.orderHint');
    return top + `<div class="page-head"><h1 class="page-title">${esc(dpiName(v))}</h1>
      ${v === current ? '<span class="dpi-tag">'+dpiSelected(s)+'</span>' : ''}</div>
      <div class="dpi-panel"><div class="dpi-line dpi-pad"><b>${esc(s.name)} · ${dpiProtocol()}</b>
      <code class="dpi-steps">${steps}</code></div>
      <div class="dpi-pad">${explanation}
      <small>${s.resources.map(r=>esc((r.suffix?'*.':'')+r.host)).join(' · ')}</small></div></div>
      <div class="dpi-panel"><div class="dpi-line dpi-pad"><h2 class="card-title">${t('dpi.results')}</h2><small>${score ? esc(stamp) : t('dpi.untested')}</small></div>
      ${dpiHostStats(s,score)}</div>
      <div class="dpi-actions">${dpiCheckButton(s,i)}
      ${managed ? '' : v !== current ? '<button class="btn accent" onclick="dpiChoose('+i+','+k+')">'+t('dpi.select')+'</button>' :
        !dpiPinned(s) && old >= 0 && old !== k ? '<button class="btn sec" onclick="dpiChoose('+i+','+old+')">'+t('dpi.undo')+'</button>' : ''}</div>`;
  }
  return top + `<div class="page-head"><h1 class="page-title">${esc(s.name)}</h1>
    ${managed ? '<span class="dpi-tag">'+t("dpi.choose")+'</span>' : `<div class="dpi-actions"><label class="dpi-identity"><small>${t('dpi.service')}</small><input class="switch" type="checkbox" aria-label="${esc(s.name)}" onchange="dpiEnabled(${i},this.checked)" ${s.enabled?'checked':''}></label>
    <button class="btn sec" onclick="dpiPin(${i})">${dpiIcon('pin')}${dpiPinned(s) ? t('dpi.unpin') : t('dpi.pin')}</button></div>`}</div>
    ${dpiHasTelegram(s) ? dpiTelegramStats(s) : ''}
    ${dpiProtocols()}
    <div class="dpi-panel"><div class="dpi-line dpi-pad">
    <button class="dpi-identity dpi-current" onclick="dpiOpen(${i},${dpiCatalog().indexOf(current)})">
    <span class="dpi-icon">${dpiIcon(s.id)}</span><span><small>${dpiStatus(s)} · ${dpiProtocol()}</small><b>${esc(dpiName(current))}</b>
    <small class="dpi-link">${t('dpi.params')} ${dpiIcon('next')}</small></span></button>
    ${dpiCheckButton(s,i)}</div>${dpiWebStatus(s,score)}<div class="dpi-pad dpi-line"><small>${esc(stamp)}</small><small>${dpiTiming(s)}</small></div></div>
    ${result?.tcp_unavailable ? '<div class="dpi-warn">'+t('dpi.noTCPHint')+'</div>' : dpiQuic && dpiOptionalH3(s,result?.scores?.find(x=>x.strategy === current)) ? '<div class="card-hint">'+t('dpi.h3Fallback')+'</div>' : failed ? '<div class="dpi-warn">'+t('dpi.notFound')+'</div>' : ''}
    ${s.id === 'telegram' && !dpiHasTelegram(s) && !dpiQuic && s.resources.some(r => r.host.includes('/')) ? '<div class="card-hint">'+t('dpi.telegramApp')+'</div>' : ''}
    ${dpiPinWarning(s)}${dpiVariants(s,i)}`;
}
async function dpiChoose(i,k) {
  if (dpiManaged()) return;
  const s = dpiData.config.services[i], strategy = dpiCatalog()[k];
  const ok = dpiPinned(s) ? await dpiPick(i,strategy) :
    await dpiPost({action:'choose',revision:dpiData.revision,id:dpiKey(s),strategy});
  if (ok && dpiFocus === s.id) dpiOpen(i);
}
function dpiPin(i) {
  if (dpiManaged()) return;
  const s = dpiData.config.services[i];
  return dpiPick(i,dpiPinned(s) ? '' : dpiCurrent(s));
}
function dpiFullTest() {
  if (!dpiSaving && dpiData.quick) return dpiPost({action:'test',id:''});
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
  bar.setAttribute('aria-busy',String(!!d.testing));
  progress.hidden = !d.testing;
  progress.max = d.total || 1;
  progress.value = d.done || 0;
  progress.setAttribute('aria-label', t('dpi.test'));
  bar.querySelector('span').textContent = d.testing ? (d.quick?t('dpi.quick')+' · ':'')+t('dpi.progress', {name,done:d.done,total:d.total}) : error ? dpiError(error) : '';
  action.hidden = !d.testing && dpiPage !== 0;
  dpiEl('dpiFull').hidden = !d.quick || dpiPage !== 0;
  action.disabled = false;
  action.textContent = d.testing || !d.running ? dpiCheckLabel() : t('dpi.all');
  if (d.local && d.testing) dpiEl('dpiEnabled').textContent = bar.querySelector('span').textContent;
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
  const picked = !cfg.managed && cfg[s.vpn ? 'vpn' : 'sources']?.[s.id] || '';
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
    <select aria-label="${t('dpi.choice')} · ${esc(s.name)}" onchange="dpiPick(${i},this.value)" ${enabled && !cfg.managed?'':'disabled'}>
    ${dpiOptions(picked)}</select></div>${dpiResults(dpiData.results?.[key],key)}</section>`;
}
function dpiRender() {
  if (!dpiData) return;
  const c = dpiData.config, tls = dpiPage !== 0;
  const i = c.services.findIndex(s => s.id === dpiFocus);
  if (i < 0) dpiFocus = '';
  dpiEl('dpiSettings').hidden = false;
  dpiEl('dpiVoice').closest('label').querySelector('.setting-label').textContent = t(dpiData.mobile ? 'dpi.mobileVoice' : 'dpi.voice');
  dpiEl('dpiVoice').checked = c.voice;
  dpiEl('dpiManaged').checked = c.managed;
  dpiEl('dpiAdvanced').hidden = !!c.managed;
  dpiEl('dpiAuto').checked = c.auto;
  dpiEl('dpiAssist').checked = c.assist;
  dpiEl('dpiEnabled').textContent = t('dpi.summary', {on:c.services.filter(s => s.enabled).length,total:c.services.length});
  dpiEl('dpiHeading').hidden = dpiEl('dpiTabs').hidden = dpiEl('dpiToolbar').hidden = i >= 0;
  dpiEl('dpiPreferences').innerHTML = dpiIcon('tune')+t(c.managed?'dpi.choose':'dpi.manual');
  [...dpiEl('dpiTabs').children].forEach((b,index) => b.setAttribute('aria-pressed', String(index === dpiPage)));
  dpiEl('dpiHint').innerHTML = tls ? (!c.assist ? t('dpi.off') : dpiPage === 1 ? t('dpi.vpnHint') : t('dpi.sourceHint')) :
    '<h2 class="card-title">'+t('dpi.services')+'</h2>'+dpiTiming();
  dpiEl('dpiAdd').hidden = dpiEl('dpiRestore').hidden = c.managed || tls || i >= 0;
  const list = dpiEl('dpiList');
  const open = new Set([...list.querySelectorAll('details[open]')].map(el => el.dataset.key));
  list.innerHTML = tls ? (dpiData.items || []).map(dpiCard).join('') || '<div class="card-hint">'+t('dpi.none')+'</div>' :
    i >= 0 ? dpiDetail(c.services[i],i) : dpiServiceList(c.services);
  list.querySelectorAll('details').forEach(el => { el.open = open.has(el.dataset.key); });
  dpiProgress(dpiData);
}
function dpiTestItem(i) {
  return dpiPage ? dpiTest('tls:' + dpiData.items[i].id) : dpiCheck(dpiKey(dpiData.config.services[i]));
}
function dpiEnabled(i, enabled) {
  dpiChange('services', dpiData.config.services.map((s,j) => i === j ? {...s,enabled} : s));
}
function dpiPick(i, strategy) {
  if (dpiManaged()) return;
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
  if (r.host.includes('/')) {
    host.readOnly = true;
    host.setAttribute('aria-label',t('dpi.networkRange'));
    sub.disabled = test.disabled = true;
    sub.parentElement.hidden = test.parentElement.hidden = true;
  }
  row.querySelector('button').onclick = () => row.remove();
  dpiEl('dpiResources').appendChild(row);
}
function dpiResetHosts() {
  dpiEl('dpiResources').replaceChildren();
  dpiDraft.standard.resources.forEach(dpiResource);
}
function dpiEdit(i) {
  if (dpiManaged()) return;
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

function routeValue(sample) {
  if (!sample) return '—';
  const ms = Number(sample.ms)+' '+t('dpi.ms');
  const failure = sample.protect==='failed' ? t('routeTest.protect') : sample.bind==='failed' ? t('routeTest.bind') :
    I18N[currentLang]['dpi.fail.'+sample.failure] || t('dpi.failed');
  return sample.ok ? '<span class="dpi-ok">'+ms+'</span>' :
    '<span class="dpi-warn">'+esc(failure)+'</span><br><small>'+ms+'</small>';
}
function routeContents(d) {
  const r = d.telegram_route, phase = r?.phase;
  const active = ['waiting','checking','ready','baseline','stopping'].includes(phase);
  const title = phase ? t('routeTest.'+phase) : t(d.local && d.running ? 'routeTest.intro':'routeTest.enable');
  let content = '<div role="status">'+esc(title)+'</div>';
  if (r) {
    const net = r.network==='wifi' ? 'Wi-Fi' : r.network==='ethernet' ? 'Ethernet' :
      t(r.network==='cellular'?'routeTest.cellular':'routeTest.other');
    const stamp = new Date(r.at_ms).toLocaleString(currentLang);
    content += '<small>'+esc(net+' · '+stamp)+'</small>';
    if (r.rows?.length) {
      const paths = {app:t('routeTest.appPath'), direct:t('routeTest.directPath'),bound:t('routeTest.boundPath'),
        engine:t('routeTest.enginePath'),off:t('routeTest.offPath')};
      content += '<table><thead><tr><th>TCP</th>'+r.rows.map(row=>'<td>'+esc(row.family)+'</td>').join('')+'</tr></thead><tbody>'+
        Object.entries(paths).map(([key,label])=>'<tr><th scope="row">'+label+'</th>'+
          r.rows.map(row=>'<td>'+routeValue(row[key])+'</td>').join('')+'</tr>').join('')+'</tbody></table>';
      for (const row of r.rows) if (row.verdict) content+='<div><b>'+esc(row.family)+'</b> · '+esc(t('routeTest.'+row.verdict))+'</div>';
    }
  }
  const id = Number(r?.id||0);
  const action = (name,label,style='sec') => '<button class="btn '+style+'" onclick="routeAction(\''+name+'\','+id+')">'+label+'</button>';
  let buttons = phase==='ready' ? action('off',t('routeTest.off'),'accent') : '';
  if (['waiting','checking','ready'].includes(phase)) buttons += action('cancel',t('routeTest.cancel'));
  if (!active && d.running && d.local) buttons += action('start',t('routeTest.start'));
  if (r?.rows?.length && !active) buttons+='<button class="btn sec" onclick="exportAntiDPI(this)">'+t('logs.dpiExport')+'</button>';
  if (buttons) content+='<div class="dpi-line">'+buttons+'</div>';
  return content;
}
let routeRenderKey = '';
function renderRouteTest(d) {
  const card = dpiEl('routeTest');
  card.hidden = !d.mobile;
  if (card.hidden) return;
  const key = JSON.stringify([currentLang,d.running,d.local,d.telegram_route]);
  if (key===routeRenderKey) return;
  routeRenderKey = key;
  dpiEl('routeTestBody').innerHTML = routeContents(d);
}
async function routeAction(name,run) {
  if (dpiSaving || busyConnecting) return;
  if (name==='off' && !await confirmDisconnect(()=>t('routeTest.confirm'),()=>t('routeTest.title'),()=>t('routeTest.off'))) return;
  await dpiPost({action:'route-'+name,run});
}
