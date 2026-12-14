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
console.log(refs.size, 'IDs,', handlers.size, 'handlers');

const writes = [];
const storage = new Map();
const home = {addEventListener() {}};
const elements = new Map();
const ctx = vm.createContext({
  assert, writes, storage, home, elements, setTimeout, clearTimeout,
  localStorage: {getItem: k => storage.get(k), setItem: (k, v) => storage.set(k, v)},
  document: {
    documentElement: {hasAttribute: () => true},
    getElementById(id) {
      if (id === 'homeNodes') return home;
      if (!elements.has(id)) elements.set(id, {style:{}, addEventListener() {}});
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
})()`, ctx).catch(err => { console.error(err); process.exitCode = 1; });
