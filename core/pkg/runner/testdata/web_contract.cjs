// Run the assembled classic script in a fresh JS context without native access.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const html = fs.readFileSync(0, 'utf8');
const js = html.split('<script>')[1].split('</script>')[0];
const script = new vm.Script(js);
const collect = (src, regex) => new Set([...src.matchAll(regex)].map(m => m[1]));

const ids = collect(html, /\bid="([^"]+)"/g);
const refs = collect(js, /(?:getElementById|dpiEl)\(['"]([^'"]+)['"]\)/g);
// pollLive iterates over a map of element IDs instead of using string literals.
const dynamic = js.match(/const values = \{cntLogs:[^}]+}/)[0];
for (const m of dynamic.matchAll(/(\w+):/g)) refs.add(m[1]);
const functions = collect(js, /function (\w+)\(/g);
const handlers = new Set();
for (const [, body] of html.matchAll(/\bon\w+="([^"]+)"/g)) {
  for (const name of collect(body, /(?<!\.)\b(\w+)\(/g)) {
    if (name !== 'if') handlers.add(name);
  }
}
assert.deepEqual([...refs].filter(id => !ids.has(id)), [], 'unresolved element IDs');
assert.deepEqual([...handlers].filter(fn => !functions.has(fn)), [], 'unresolved handlers');
assert(html.includes('UQDLjbi_MfbXsfdAIfHU2lVsT_GNbHpzoroaH9VIx1_qAGem'), 'missing TON address');
assert(html.includes('TFQavtqzQeEeybX3iAfsnuX1aZBNoFqMhS'), 'missing TRC20 address');
console.log(refs.size, 'IDs,', handlers.size, 'handlers');

const writes = [];
const storage = new Map();
const home = {addEventListener(type, cb) {this[type] = cb;}};
const elements = new Map();
const i18nKeys = [
  ...collect(html, /\bdata-i18n(?:-(?:html|placeholder|title|aria-label|title-aria))?="([^"]+)"/g),
  ...collect(js, /\bt\(['"]([a-zA-Z0-9_.-]+)['"]\s*[,)]/g)
];
assert(i18nKeys.includes('common.noCoreLink'), 'camelCase literal keys must be checked');
// Reject duplicate object literal keys inside I18N.ru / I18N.en.
const i18nBlock = js.match(/const I18N = \{([\s\S]*?)\n\};/);
assert(i18nBlock, 'missing I18N block');
for (const lang of ['ru', 'en']) {
  const m = i18nBlock[1].match(new RegExp(`\\b${lang}:\\s*\\{([\\s\\S]*?)\\n  \\},?`));
  assert(m, 'missing I18N.' + lang);
  const seen = new Set();
  const dups = [];
  for (const km of m[1].matchAll(/^\s*'([^']+)'\s*:/gm)) {
    if (seen.has(km[1])) dups.push(km[1]);
    seen.add(km[1]);
  }
  assert.deepEqual(dups, [], 'duplicate I18N.' + lang + ' keys');
}
const placeholders = text => [...text.matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',');
const translated = new Map();
const copied = [];
const ctx = vm.createContext({
  assert, writes, storage, home, elements, copied, i18nKeys, placeholders, setTimeout, clearTimeout,
  navigator: {language: 'ru-RU', languages: ['ru-RU'], clipboard: {writeText: async t => { copied.push(t); }}},
  localStorage: {getItem: k => storage.get(k), setItem: (k, v) => storage.set(k, v)},
  document: {
    documentElement: {hasAttribute: () => true},
    getElementById(id) {
      if (id === 'homeNodes') return home;
      if (!elements.has(id)) elements.set(id, {style:{}, dataset:{}, focus() {}, addEventListener() {},
        classList:{toggle(name, on) {this[name] = on;}, add(name) {this[name] = true;}, remove(name) {this[name] = false;}, contains(name) {return !!this[name];}},
        setAttribute(name, val) {this[name] = val;}, removeAttribute(name) {delete this[name];}});
      return elements.get(id);
    },
    querySelector: selector => selector === '.modal-backdrop.open' && elements.get('sourceActionsModal')?.classList.open ? {id:'sourceActionsModal'} : ({focus() {}}),
    querySelectorAll: selector => translated.get(selector) || [],
    addEventListener() {}
  },
  window: {addEventListener() {}}
});
// Use the actual translation attributes, including controls whose text changes at runtime.
for (const [tag] of html.matchAll(/<[^<>]*\bdata-i18n[^<>]*>/g)) {
  const id = tag.match(/\bid="([^"]+)"/)?.[1];
  const el = ctx.document.getElementById(id || Symbol());
  for (const [, attr, key] of tag.matchAll(/\b(data-i18n[\w-]*)="([^"]+)"/g)) {
    const selector = '[' + attr + ']';
    if (!translated.has(selector)) translated.set(selector, []);
    translated.get(selector).push(el);
    el.dataset[attr.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = key;
  }
}
script.runInContext(ctx);
vm.runInContext(`
(async () => {
  assert.equal(uiStarted, false, 'Android must wait for the private message port');
  assert.equal(tvBack, null, 'mobile Android must not install TV controls');
  {
    const original = {api, loadState, changeConnection, saveSettings};
    const writes = [];
    api = () => new Promise(() => {});
    await assert.rejects(fetchState('', 5), /ядром/);
    let attempts = 0;
    api = () => { attempts++; return new Promise(() => {}); };
    await assert.rejects(timedCoreRequest('/api/start', 'POST', 5), /ядром/);
    assert.equal(attempts, 1, 'never retry a timed-out command');
    api = async () => ({status:{state:'connected'}, config:{}});
    assert.equal((await fetchState('')).status.state, 'connected');
    changeConnection = action => action();
    saveSettings = async () => {writes.push('save'); return true;};
    api = async path => writes.push(path);
    appState = {status:{state:'disconnected'}, antidpi:{local:true, mobile:true}};
    loadState = async () => { appState.status.state = 'connected'; };
    await toggleVPN();
    assert.deepEqual(writes, [], 'stale enable must neither start nor stop AntiDPI');
    loadState = async () => { appState.status.state = 'disconnected'; };
    await toggleVPN();
    assert.deepEqual(writes, [], 'stale disable must not start AntiDPI');
    const timed = [];
    const origTimed = timedCoreRequest;
    timedCoreRequest = async (path, method, timeout) => { timed.push({path, method, timeout}); };
    appState = {status:{state:'disconnected'}, antidpi:{local:false, mobile:true}};
    loadState = async () => {};
    await toggleVPN();
    assert.equal(timed.length, 1);
    assert.equal(timed[0].path, '/api/start');
    appState.status.state = 'connected';
    await toggleVPN();
    assert.equal(timed.length, 2);
    assert.equal(timed[1].path, '/api/stop');
    clearTimeout(toastTimer);
    timedCoreRequest = origTimed;
    ({api, loadState, changeConnection, saveSettings} = original);
    appState = null;
  }
  {
    const img = document.getElementById('pairImage');
    const origWait = waitForPhone;
    waitForPhone = () => {};
    pairing = {id:'sess1'};
    await onPairMessage({data:'pair-image:sess1:AAAA'});
    assert.equal(img.hidden, false);
    assert.equal(img.src, 'data:image/png;base64,AAAA');
    closePairModal(false);
    assert.equal(img.hidden, true);
    waitForPhone = origWait;
  }
  const previousHasAttribute = document.documentElement.hasAttribute;
  {
    const messages = [];
    const query = document.querySelector;
    androidPort = {postMessage: value => messages.push(value)};
    uiStarted = true;
    document.hasFocus = () => true;
    document.querySelector = () => null;
    for (const state of ['connecting','error','disconnected']) {
      appState = {status:{state}};
      maybeOfferAlwaysOn();
    }
    appState = {status:{state:'connected', routing_mode:'antidpi'}};
    maybeOfferAlwaysOn();
    appState = {status:{state:'connected', routing_mode:'proxy'},antidpi:{local:true}};
    maybeOfferAlwaysOn();
    appState.antidpi.local = false;
    hostVisible = false;
    maybeOfferAlwaysOn();
    hostVisible = true;
    document.querySelector = () => ({});
    maybeOfferAlwaysOn();
    assert.equal(messages.length,0);
    document.querySelector = () => null;
    maybeOfferAlwaysOn();
    alwaysOnChecked = true;
    maybeOfferAlwaysOn();
    openAlwaysOnSettings();
    assert.equal(messages.join(','),'always-on-check,always-on-settings');
    document.querySelector = query;
    alwaysOnChecked = uiStarted = false;
    androidPort = appState = null;
  }
  applyPlatformUI('android',false);
  assert.equal(document.getElementById('rowAlwaysOn').hidden,true);
  assert.equal(document.getElementById('rowVideoTransport').hidden,false);
  assert.equal(document.getElementById('batteryStatusTag').textContent,t('settings.tvUnknown'));
  assert.equal(document.getElementById('tvBackgroundHint').textContent,t('settings.tvManaged'));
  updateTVBackground('tv-status:false:false');
  applyPlatformUI('android',false);
  assert.equal(document.getElementById('batteryStatusTag').textContent,t('settings.tvAllowed'));
  assert(document.getElementById('tvBackgroundHint').textContent.includes(t('settings.tvNoVpnPanel')));
  updateTVBackground('tv-status:true:true');
  assert.equal(document.getElementById('batteryOptBtn').textContent,t('settings.batteryConfigure'));
  applyPlatformUI('android',true);
  assert.equal(document.getElementById('batteryStatusTag').textContent,t('settings.batteryRestricted'));
  assert.equal(document.getElementById('tvBackgroundHint').textContent,t('settings.tvExempt'));
  tvBackgroundStatus = null;
  const subscription = {source_id:'example',key:'selected-subscription'};
  assert(!sourceActions(subscription,'example').includes('data-more='), 'TV cannot open a camera');
  document.documentElement.hasAttribute = attr => attr === 'data-android';
  applyPlatformUI('android',false);
  assert.equal(document.getElementById('rowAlwaysOn').hidden,false);
  assert.equal(document.getElementById('rowVideoTransport').hidden,false);
  assert.equal(document.getElementById('batteryStatusTag').textContent,t('settings.batteryRestricted'));
  const localSource = {source_id:'manual',key:'manual-key',name:'Local'};
  const localNaive = {id:'naive-id',source_id:'example',protocol:'naive',name:'Proxy'};
  appState = {sources:[subscription,localSource],nodes:[localNaive],config:{}};
  assert(sourceActions(localSource,'example').includes('data-more="manual-key"'));
  const actions=sourceActions(subscription,'example');
  assert(actions.includes('data-more="selected-subscription"') && !actions.includes('data-rename') && !actions.includes('data-remove'));
  for (const [more,renameHidden,removeHidden] of [['selected-subscription',false,false],['manual-key',true,false],[localTVKey(localNaive),true,true]]) {
    openSourceActions({dataset:{more},focus() {}});
    assert.equal(elements.get('actionsRename').hidden,renameHidden);
    assert.equal(elements.get('actionsRemove').hidden,removeHidden);
    assert(closeTopModal());
  }
  appState = null;
  document.documentElement.hasAttribute = previousHasAttribute;
  const box = (left, top, width = 40) => ({left, top, right:left + width, bottom:top + 40});
  const icon = box(400, 60);
  assert.equal(tvDistance(icon, box(400, 0), 'ArrowDown'), Infinity);
  assert.equal(tvDistance(icon, box(340, 120), 'ArrowLeft'), Infinity);
  assert(tvDistance(icon, box(0, 110, 460), 'ArrowDown') < tvDistance(icon, box(400, 170), 'ArrowDown'));
  assert(tvDistance(icon, box(340, 60), 'ArrowLeft') < tvDistance(icon, box(260, 60), 'ArrowLeft'));
  const pause = box(870, 30);
  assert(tvDistance(pause, box(680, 90, 80), 'ArrowDown') < tvDistance(pause, box(800, 148, 240), 'ArrowDown'),
    'the TV remote must reach log tabs before search');
  const example = {name:'<test>',id:'safe',enabled:true,strategy:'direct',
    resources:[{host:'example.org',suffix:true,test:true}]};
  dpiData = {config:{assist:true,services:[example]},strategies:['direct','multisplit:pos=2'],running:true};
  const item = dpiServiceList([example]);
  assert(item.includes('&lt;test&gt;') && item.includes('dpiOpen(0)'));
  assert(dpiDetail(example,0).includes('dpiOpen(0,1)'));
  dpiInspect = 1;
  const inspect = dpiDetail(example,0);
  assert(inspect.includes('*.example.org') && inspect.includes('--lua-desync=multisplit:pos=2'));
  assert(inspect.includes('dpiChoose(0,1)'));
  dpiInspect = -1;
  dpiData.results = {safe:{choice:'direct',scores:[{strategy:'direct',ok:0,total:2,ms:0}]}};
  assert(dpiDetail(example,0).includes(t('dpi.notFound')));
  const send = dpiPost;
  let request;
  dpiPost = async body => { request=body; return true; };
  dpiData.revision = 8;
  await dpiChoose(0,1);
  assert.equal(request.action,'save');
  assert.equal(request.config.services[0].strategy,'multisplit:pos=2');
  await dpiPin(0);
  assert.equal(request.config.services[0].strategy,'');
  example.strategy='';
  await dpiChoose(0,1);
  assert.equal(request.action,'choose');
  assert.equal(request.id,'safe');
  assert.equal(request.strategy,'multisplit:pos=2');
  assert.equal(request.revision,8);
  const desktopDpi = dpiData;
  dpiData = {...desktopDpi, mobile:true,strategies:['direct','record','packet','combined'],flow:null};
  assert(dpiServiceList([example]).includes('HTTP/3'));
  assert.equal(dpiInitial(example,false),'record');
  assert(dpiDetail(example,0).includes('dpiTransport(true)'));
  dpiInspect=3;
  const mobileDetail=dpiDetail(example,0);
  assert(mobileDetail.includes(t('dpi.combined')) && !mobileDetail.includes('--lua-desync'));
  await dpiChoose(0,3);
  assert.equal(request.strategy,'combined');
  dpiData.quic_strategies=['direct','flow-quic-general','flow-quic-alt'];
  dpiData.flow=[{id:'flow-quic-general',group:'QUIC',sources:['general'],steps:['quic_google × 6']}];
  dpiQuic=true;
  dpiInspect=1;
  const mobileQUIC=dpiDetail(example,0);
  assert(mobileQUIC.includes('quic_google × 6') && !mobileQUIC.includes('--lua-desync'));
  await dpiChoose(0,1);
  assert.equal(request.id,'quic:safe');
  dpiData.bye=[{id:'bye-udp-3',method:'udp-fake',count:3,ttl:8},
    {id:'bye-disorder-record',method:'disorder',position:'1',record:'1+s'}];
  dpiData.quic_strategies.push('bye-udp-3');
  dpiData.strategies.push('bye-disorder-record');
  const collapsed=dpiVariants(example,0);
  assert(collapsed.includes('dpiExpand()') && !collapsed.includes('dpiOpen(0,3)'));
  dpiMore=true;
  const catalog=dpiVariants(example,0);
  assert(catalog.includes('ByeDPI ·') && catalog.includes('Flowseal ·'));
  assert(catalog.includes('dpiOpen(0,3)') && catalog.includes('dpiOpen(0,1)') && !catalog.includes('dpiFilter('));
  dpiMore=false;
  dpiInspect=3;
  const byeUdp=dpiDetail(example,0);
  assert(byeUdp.includes('TTL 8') && byeUdp.includes(t('dpi.byeUdp')));
  await dpiChoose(0,3);
  assert.equal(request.strategy,'bye-udp-3');
  dpiQuic=false;
  dpiInspect=4;
  const byeTcp=dpiDetail(example,0);
  assert(byeTcp.includes('disorder 1') && byeTcp.includes('tlsrec 1+s') && !byeTcp.includes('--lua-desync'));
  dpiData.config.managed=true;
  assert(!dpiDetail(example,0).includes('class="card-hint"'));
  dpiInspect=-1;
  for (const device of [{tcp_fake:true,drop_sack:false},{tcp_fake:false,drop_sack:true}]) {
    dpiData.device=device;
    const service=dpiDetail(example,0);
    assert(!service.includes('TCP Fake') && !service.includes('Drop SACK') && !service.includes(t('dpi.managedLock')));
    assert(!service.includes('dpiChoose(') && service.includes('dpiPreferences()'));
  }
  dpiData.config.managed=false;
  assert(dpiDetail({...example,strategy:'unavailable-pin'},0).includes(t('dpi.pinUnavailable')));
  assert.equal(dpiByeSteps({method:'fake',position:'11',ttl:5,drop_sack:true}).join(','),'fake 11,TTL 5,Drop SACK');
  const tg = {...example,id:'telegram',name:'Telegram'};
  dpiData.telegram_android={enabled:true,non_tls_tcp:44,tcp_connected:0,tcp_failed:44,
    ipv4:{tcp_connected:0,tcp_failed:44,received_data:0,timeout:43,refused:1},ipv6:{}};
  dpiData.results.telegram={choice:'record',tcp_unavailable:true,scores:[]};
  const tgDetail=dpiDetail(tg,0);
  assert(tgDetail.includes(t('dpi.nativeApp')) && tgDetail.includes('Telegram Web'));
  assert(tgDetail.includes('IPv4') && tgDetail.includes('IPv6') && tgDetail.includes(t('dpi.noTCPHint')));
  assert(tgDetail.includes(t('dpi.fail.timeout')+' × 43') && tgDetail.includes(t('dpi.fail.refused')+' × 1'));
  assert(dpiService(tg,0).includes(t('dpi.appFailed')));
  dpiData.telegram_android.received_data=2;
  assert.equal(dpiTelegramState(tg),t('dpi.appReply'));
  dpiData.telegram_android={enabled:true,ipv4:{matched:2},ipv6:{}};
  dpiData.telegram_history=[{end:'network_changed',stats:{last_ms:1000,ipv4:{matched:3,tcp_connected:1,tcp_failed:1,received_data:1},ipv6:{}}}];
  dpiData.web_status={telegram:{connectivity:'unavailable',validation:'failed'}};
  const failedWeb=dpiDetail(tg,0);
  assert(failedWeb.includes(t('dpi.appPending')) && failedWeb.includes(t('dpi.appWait',{n:2})));
  assert(failedWeb.includes(t('dpi.appNetwork')) && failedWeb.includes(t('dpi.appWait',{n:1})));
  assert(failedWeb.includes(t('dpi.notVerified')) && dpiSelected(tg)===t('dpi.saved'));
  dpiData.web_status.telegram={connectivity:'connected',validation:'partial'};
  const partialWeb=dpiWebStatus(tg,{hosts:[{telegram_web:[{ok:true},{ok:false,stage:'http',failure:'content'}]}]});
  assert(partialWeb.includes(t('dpi.socketUp')) && partialWeb.includes(t('dpi.partial')) && partialWeb.includes(t('dpi.webContent')) && partialWeb.includes('WebA') && partialWeb.includes('WebK'));
  const tgPaths=dpiWebIP({ipv4:{attempts:2,ok:0,failure:'timeout'},ipv6:{attempts:2,ok:2,best_ms:34}});
  assert(tgPaths.includes('IPv4 · 0 / 2') && tgPaths.includes('IPv6 · 2 / 2'));
  dpiData=desktopDpi;
  dpiQuic=true;
  dpiData.quic_strategies=['direct','flow-quic-general'];
  dpiData.flow=[{id:'flow-quic-general',group:'QUIC',sources:['general'],steps:['fake:blob=test','send:repeats=1']}];
  dpiInspect=1;
  const h3=dpiDetail(example,0);
  assert(h3.includes('Flowseal 2.0.0') && h3.includes('--lua-desync=send:repeats=1') && h3.includes('UDP 443'));
  await dpiChoose(0,1);
  assert.equal(request.id,'quic:safe');
  assert.equal(request.strategy,'flow-quic-general');
  await dpiPin(0);
  assert.equal(request.config.services[0].quic,'direct');
  assert.equal(request.config.services[0].strategy,'');
  dpiQuic=false;
  dpiInspect=-1;
  dpiData.config.managed=true;
  dpiData.config.local=true;
  dpiData.running=false;
  request=null;
  assert.equal(dpiCheckLabel(),t('dpi.startCheck'));
  await dpiCheck('safe');
  assert.equal(request.action,'start-test');
  assert.equal(request.revision,8);
  assert.equal(request.id,'safe');
  request=null;
  await dpiChoose(0,1);
  await dpiPin(0);
  assert.equal(request,null);
  assert(!dpiDetail(example,0).includes('dpiPin('));
  assert(!dpiDetail(example,0).includes('dpiChoose('));
  assert(!dpiDetail(example,0).includes('dpiEdit('));
  dpiData.running=true;
  dpiData.testing='safe';
  dpiData.quick=true;
  await dpiFullTest();
  assert.equal(request.action,'test');
  await dpiCheck();
  assert.equal(request.action,'stop');
  dpiData.testing='';
  await dpiManage(false);
  assert.equal(request.config.managed,false);
  assert.equal(request.config.auto,false);
  dpiPost=send;
  const unsupported = dpiCard({name:'UDP',id:'node',vpn:false,supported:false},0);
  assert(unsupported.includes('data-test="off"') && unsupported.includes('disabled'));
  dpiData = null;
  api = async (path, method, payload) => {
    assert.equal(path, '/api/collapsed-groups');
    assert.equal(method, 'POST');
    writes.push(payload.groups);
  };
  const nodes = [
    {id:'a', source_id:'sub-a', group:'Same #1', name:'Alpha'},
    {id:'b', source_id:'sub-b', group:'Same #2', name:'Beta'},
    {id:'c', source_id:'manual', group:LOCAL_CONNECTIONS_GROUP, name:'Local'},
    {id:'d', source_id:'sub-b', protocol:'naive', name:'Naive'}
  ];
  appState = {nodes, config:{}, sources:[
    {source_id:'sub-a', key:'key-a'}, {source_id:'sub-b', key:'key-b'}
  ]};
  const issue = {category:'dns', stage:'DNS', hint:'Check network'};
  const message = problemMessage(issue, 'https://private.example/s?token=secret');
  assert(!message.includes('secret') && message.includes(issue.hint));
  assert.equal(problemMessage(undefined, 'legacy'), 'legacy');
  showProblem(message, issue, 'b');
  assert(elements.get('problemText').textContent.includes('Beta'));
  assert.equal(elements.get('errBanner').style.display, 'block');
  const called = [];
  const originalGo = go, originalTab = setLogTab;
  go = view => called.push(view);
  setLogTab = tab => called.push(tab);
  openProblemLogs();
  assert.equal(called.join(','), 'dns,logs');
  go = originalGo; setLogTab = originalTab;
  dismissProblem();
  assert.equal(elements.get('problemText').textContent, '');
  collapsedGroups = new Set(['Same #2']);
  renderNodes(nodes);
  await collapsedSave;
  assert.equal(writes[0][0], 'source:sub-b');
  assert.equal(renderedNodeGroups.length, 3);
  assert.equal(renderedNodeGroups[2].nodes.length, 2);
  assert(home.innerHTML.includes('Alpha') && !home.innerHTML.includes('Beta'));
  nodes[1].group = 'Renamed';
  renderNodes(nodes);
  assert(!home.innerHTML.includes('Beta'));
  toggleNodeGroup(1);
  toggleNodeGroup(0);
  await collapsedSave;
  assert.equal(writes.at(-1).join(), 'source:sub-a');
  assert.equal(storage.get('neeo_collapsed_groups'), JSON.stringify(writes.at(-1)));
  assert(home.innerHTML.includes('Beta') && !home.innerHTML.includes('Alpha'));
  assert(home.innerHTML.includes('data-refresh-sub="sub-a"'));
  assert(home.innerHTML.includes('data-remove="key-a"'));
  assert(home.innerHTML.includes('data-rename="key-a"'));
  appState.config.subscription_names = {'sub-a':'<Work>', 'sub-b':'<Work>'};
  renderNodes(nodes);
  assert(home.innerHTML.includes('&lt;Work&gt; #1') && home.innerHTML.includes('&lt;Work&gt; #2'));
  assert(!home.innerHTML.includes('Alpha') && home.innerHTML.includes('Beta'));
  assert.equal(renderedNodeGroups[0].key, 'source:sub-a');
  assert.equal(renderedNodeGroups[2].name, LOCAL_CONNECTIONS_GROUP);

  const requests = [];
  api = async (path, method, body) => {requests.push({path,method,body}); return {};};
  loadState = async () => {
    if (refreshingSource !== 'sub-a') return;
    home.children = [{}, {outerHTML:'unchanged'}, {}];
    renderNodes(nodes, {oldNode:selectedNodeID()});
  };
  toast = () => {};
  await home.click({target:{closest: () => ({dataset:{refreshSub:'sub-a'}})}});
  assert.equal(home.children[1].outerHTML, 'unchanged');
  assert(home.children[0].outerHTML.includes('data-refresh-sub="sub-a"'));
  assert.equal(requests.length, 1);
  assert.equal(requests[0].path, '/api/refresh-nodes?compact=1&scope=single');
  assert.equal(requests[0].body.source_id, 'sub-a');
  await refreshSubscriptions();
  assert.equal(requests[1].path, '/api/refresh-nodes?compact=1');
  assert.equal(requests[1].body, undefined);
  pingResults = {a:{delay_ms:50},b:{delay_ms:20},c:{delay_ms:90}};
  reconcilePing(nodes,[{...nodes[0],server:'new.test'},...nodes.slice(1)]);
  assert(!pingResults.a && pingResults.b.delay_ms===20 && pingResults.c.delay_ms===90);
  setPingAction(true);
  assert(elements.get('homePingBtn').innerHTML.includes('<rect'));
  setPingAction(false);
  assert.equal(elements.get('homePingBtn').innerHTML, pingIcon);
  appState.platform = 'windows';
  renderSidebar('windows', false);
  await toggleSidebar();
  assert.equal(requests.at(-1).body.sidebar_collapsed,true);
  assert(elements.get('appShell').classList['compact-sidebar']);
  renderSidebar('android',true);
  assert(!elements.get('appShell').classList['compact-sidebar']);
  assert(elements.get('toggleSidebar').hidden);

  // Error banner dismissal persistence & rollback error preservation
  appState.status = {state:'disconnected', last_error:'timeout error'};
  showProblem('Timeout', {category:'connection'}, 'a', false);
  dismissProblem();
  assert.equal(dismissedStatusError, 'timeout error');
  assert.equal(elements.get('errBanner').style.display, 'none');
  showProblem('Rollback failed', {category:'connection'}, 'b', true);
  assert.equal(activeActionProblem, true);
  assert.equal(elements.get('errBanner').style.display, 'block');
  dismissProblem(false);
  assert.equal(activeActionProblem, false);

  // Update button re-enabling after failed apply and mobile button disabling
  renderUpdateUI({applying:true, latest_version:'0.9.0'});
  assert.equal(elements.get('checkUpdateBtn').disabled, true);
  assert.equal(elements.get('mobUpdateBtn').disabled, true);
  renderUpdateUI({applying:false, error:'failed'});
  assert.equal(elements.get('checkUpdateBtn').disabled, false);
  assert.equal(elements.get('mobUpdateBtn').disabled, false);

  // Log delta merge and reset handling
  logsData = {proxy:[{seq:1}], dns:[], system:[]};
  mergeLogs({reset:false, cursor:'c1', seq:2, counts:{proxy:2, dns:0, system:0}, proxy:[{seq:2}], dns:[], system:[]});
  assert.deepEqual(logsData.proxy.map(e => e.seq), [2, 1]);
  mergeLogs({reset:true, cursor:'c2', seq:5, counts:{proxy:1, dns:0, system:0}, proxy:[{seq:5}], dns:[], system:[]});
  assert.deepEqual(logsData.proxy.map(e => e.seq), [5]);

  // Support author modal & wallet copy flow
  openAboutModal();
  assert.equal(elements.get('aboutModal').classList.contains('open'), true);
  openSupportAuthorFromAbout();
  assert.equal(elements.get('aboutModal').classList.contains('open'), false);
  assert.equal(elements.get('supportAuthorModal').classList.contains('open'), true);
  document.getElementById('donateAddrTon').textContent = 'UQDLjbi_MfbXsfdAIfHU2lVsT_GNbHpzoroaH9VIx1_qAGem';
  document.getElementById('donateAddrTrc20').textContent = 'TFQavtqzQeEeybX3iAfsnuX1aZBNoFqMhS';
  await copyWalletAddress('ton');
  await copyWalletAddress('trc20');
  assert.equal(copied.join(','), 'UQDLjbi_MfbXsfdAIfHU2lVsT_GNbHpzoroaH9VIx1_qAGem,TFQavtqzQeEeybX3iAfsnuX1aZBNoFqMhS');
  closeSupportAuthorModal();
  assert.equal(elements.get('supportAuthorModal').classList.contains('open'), false);

  // Full RU/EN localization contract
  const ruKeys = Object.keys(I18N.ru).sort();
  const enKeys = Object.keys(I18N.en).sort();
  assert.equal(enKeys.join(','), ruKeys.join(','), 'I18N.ru and I18N.en key mismatch');
  for (const key of ruKeys) {
    assert.equal(placeholders(I18N.ru[key]), placeholders(I18N.en[key]), 'placeholder mismatch: ' + key);
  }
  for (const key of i18nKeys) {
    assert(Object.prototype.hasOwnProperty.call(I18N.ru, key), 'missing ru key: ' + key);
    assert(Object.prototype.hasOwnProperty.call(I18N.en, key), 'missing en key: ' + key);
  }
  applyLanguage('en');
  assert.equal(currentLang, 'en');
  assert.equal(t('nav.home'), 'Home');
  assert.equal(t('donate.title'), 'Support development');
  assert(problemMessage({code:'dns', category:'dns', stage:'Разрешение адреса', hint:'x'}, '').includes('DNS resolution'));
  const failedProfile = {id:'one', result:'Обновление не применено. Истекло время загрузки', result_code:'failed'};
  appState.result_reasons = {one:'timeout'};
  assert.equal(profileResult(failedProfile), 'Update was not applied. The download timed out.');
  assert.equal(profileResult({result_code:'pending', effective_final:'PROXY', pending_final:'DIRECT'}).includes('PROXY → DIRECT'), true);
  assert.equal(profileResult({result_code:'checked'}), 'Verified');
  assert.equal(profileResult({result:'legacy'}), 'legacy');
  assert.equal(warningTexts(['Модуль'], [{code:'moduleCached', value:'Test'}])[0], 'Using the cached copy of module “Test”.');
  assert.equal(warningTexts(['База'], [{code:'databaseCached', value:'Country.mmdb'}])[0], 'Using the cached Country.mmdb database.');
  const restored = problemMessage({code:'connection',detail_code:'restored'},'Предыдущее подключение восстановлено');
  assert(restored.includes('previous connection was restored') && !restored.includes('Предыдущее'));
  assert(!problemMessage({code:'dns'},'ошибка адреса').includes('ошибка'));
  applyLanguage('ru');
  assert.equal(profileResult(failedProfile), failedProfile.result);
  assert.equal(currentLang, 'ru');
  assert.equal(t('nav.home'), 'Главное');
  paused = true;
  pingJob = {};
  const consent = confirmDisconnect(() => t('modal.http.message', {hosts:'example.test'}),
    () => t('modal.http.title'), () => t('modal.continue'));
  applyLanguage('en');
  applyLanguage('en'); // Full snapshot on foreground resume.
  assert.equal(elements.get('disconnectTitle').textContent, 'Unencrypted connection');
  assert.equal(elements.get('disconnectAccept').textContent, 'Continue');
  assert(elements.get('disconnectMessage').textContent.includes('example.test'));
  assert.equal(elements.get('pauseBtn').textContent, t('logs.resume'));
  assert.equal(elements.get('homePingBtn').title, t('home.stopPing'));
  elements.get('disconnectCancel').onclick();
  assert.equal(await consent, false);
  const choice = confirmDisconnect(() => t('modal.final.message'), () => t('modal.final.title'), () => t('modal.continue'), {choose:true});
  const select = elements.get('finalChoice');
  select.value = 'PROXY';
  select.onchange();
  applyLanguage('ru');
  assert.equal(elements.get('disconnectTitle').textContent, t('modal.final.title'));
  assert.equal(elements.get('disconnectAccept').disabled, false);
  elements.get('disconnectAccept').onclick();
  assert.equal(await choice, 'PROXY');
  const deletion = confirmDisconnect(() => t('group.disconnectActiveSourceMsg'), () => t('group.disconnectVpnTitle'), () => t('modal.disconnect.btn'), {destructive:true});
  applyLanguage('en');
  assert.equal(elements.get('disconnectAccept').className, 'btn danger');
  assert.equal(elements.get('disconnectAccept').textContent, 'Disconnect and delete');
  elements.get('disconnectCancel').onclick();
  assert.equal(await deletion, false);
})()`, ctx).catch(err => { console.error(err); process.exitCode = 1; });
