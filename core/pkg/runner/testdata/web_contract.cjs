// Run the assembled classic script in a fresh JS context without native access.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const html = fs.readFileSync(0, 'utf8');
const js = html.split('<script>')[1].split('</script>')[0];
const script = new vm.Script(js);
const collect = (src, regex) => new Set([...src.matchAll(regex)].map(m => m[1]));

const ids = collect(html, /\bid="([^"]+)"/g);
const refs = collect(js, /getElementById\(['"]([^'"]+)['"]\)/g);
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
const copied = [];
const ctx = vm.createContext({
  assert, writes, storage, home, elements, copied, html, js, setTimeout, clearTimeout,
  navigator: {language: 'ru-RU', languages: ['ru-RU'], clipboard: {writeText: async t => { copied.push(t); }}},
  localStorage: {getItem: k => storage.get(k), setItem: (k, v) => storage.set(k, v)},
  document: {
    documentElement: {hasAttribute: () => true},
    getElementById(id) {
      if (id === 'homeNodes') return home;
      if (!elements.has(id)) elements.set(id, {style:{}, addEventListener() {},
        classList:{toggle(name, on) {this[name] = on;}, add(name) {this[name] = true;}, remove(name) {this[name] = false;}, contains(name) {return !!this[name];}},
        setAttribute(name, val) {this[name] = val;}, removeAttribute(name) {delete this[name];}});
      return elements.get(id);
    },
    querySelector: () => ({focus() {}}),
    querySelectorAll: () => [],
    addEventListener() {}
  },
  window: {addEventListener() {}}
});
script.runInContext(ctx);
vm.runInContext(`
(async () => {
  assert.equal(uiStarted, false, 'Android must wait for the private message port');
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
  assert.deepEqual(copied, [
    'UQDLjbi_MfbXsfdAIfHU2lVsT_GNbHpzoroaH9VIx1_qAGem',
    'TFQavtqzQeEeybX3iAfsnuX1aZBNoFqMhS'
  ]);
  closeSupportAuthorModal();
  assert.equal(elements.get('supportAuthorModal').classList.contains('open'), false);

  // Full RU/EN localization contract
  const ruKeys = Object.keys(I18N.ru).sort();
  const enKeys = Object.keys(I18N.en).sort();
  assert.deepEqual(enKeys, ruKeys, 'I18N.ru and I18N.en key mismatch');
  for (const [, key] of html.matchAll(/\bdata-i18n(?:-(?:html|placeholder|title|aria-label|title-aria))?="([^"]+)"/g)) {
    assert(Object.prototype.hasOwnProperty.call(I18N.ru, key), 'missing ru HTML key: ' + key);
    assert(Object.prototype.hasOwnProperty.call(I18N.en, key), 'missing en HTML key: ' + key);
  }
  for (const [, key] of js.matchAll(/\bt\(['"]([a-z0-9_.]+)['"]\s*[,)]/g)) {
    assert(Object.prototype.hasOwnProperty.call(I18N.ru, key), 'missing ru JS key: ' + key);
    assert(Object.prototype.hasOwnProperty.call(I18N.en, key), 'missing en JS key: ' + key);
  }
  applyLanguage('en');
  assert.equal(currentLang, 'en');
  assert.equal(t('nav.home'), 'Home');
  assert.equal(t('donate.title'), 'Support development');
  assert(problemMessage({code:'dns', category:'dns', stage:'Разрешение адреса', hint:'x'}, '').includes('DNS resolution'));
  applyLanguage('ru');
  assert.equal(currentLang, 'ru');
  assert.equal(t('nav.home'), 'Главное');
})()`, ctx).catch(err => { console.error(err); process.exitCode = 1; });
