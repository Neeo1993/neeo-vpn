const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const html = fs.readFileSync(0, 'utf8');
const go = fs.readdirSync('.').filter(path => path.endsWith('.go') && !path.endsWith('_test.go'))
  .map(path => fs.readFileSync(path, 'utf8')).join('\n');
const js=html.split('<script>')[1].split('</script>')[0];
new vm.Script(js);
const collect=(src,re)=>new Set([...src.matchAll(re)].map(m=>m[1]));
const ids=collect(html,/\bid="([^"]+)"/g);
const refs=collect(js,/getElementById\(['"]([^'"]+)['"]\)/g);
const dynamic=js.match(/const values = \{cntLogs:[^}]+}/)[0];
for(const m of dynamic.matchAll(/(\w+):/g))refs.add(m[1]);
const routes=collect(go,/mux.HandleFunc\("([^"]+)"/g);
const requests=collect(js,/['"](\/api\/[a-z\d\/-]+)/g);
const fnames=collect(js,/function (\w+)\(/g);
const handlers=new Set([...html.matchAll(/\bon\w+="([^"]+)"/g)].flatMap(m=>[...m[1].matchAll(/(?<!\.)\b(\w+)\(/g)].map(n=>n[1])));
handlers.delete('if');
for(const [kind,used,defined] of [['id',refs,ids],['route',requests,routes],['handler',handlers,fnames]]) {
  assert.deepEqual([...used].filter(k => !defined.has(k)), [], kind);
  console.log(kind, used.size);
}
const writes=[],storage=new Map(),home={};
const ctx=vm.createContext({console,assert, writes,storage,home,
localStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v)},
document:{documentElement:{hasAttribute:()=>true},getElementById:id=>id==='homeNodes'?home:{addEventListener(){}},querySelector:()=>({focus(){}}),querySelectorAll:()=>[],addEventListener(){}},window:{addEventListener(){}},setTimeout,clearTimeout});
home.addEventListener=()=>{};
vm.runInContext(js,ctx);
vm.runInContext(`
(async()=>{
api=async(path,method,payload)=>{assert.equal(path,'/api/collapsed-groups'); assert.equal(method,'POST');writes.push(payload.groups)};
const nodes=[{id:'a',source_id:'sub-a',group:'Same #1',name:'Alpha'},{id:'b',source_id:'sub-b',group:'Same #2',name:'Beta'},{id:'c',source_id:'manual',group:LOCAL_CONNECTIONS_GROUP,name:'Local'},{id:'d',source_id:'sub-b',protocol:'naive',name:'Naive'}];
appState={nodes,config:{},sources:[{source_id:'sub-a',key:'key-a'},{source_id:'sub-b',key:'key-b'}]};
collapsedGroups=new Set(['Same #2']);
renderNodes(nodes);
await collapsedSave;
assert.equal(writes[0][0],'source:sub-b');
assert.equal(renderedNodeGroups.length,3);
assert.equal(renderedNodeGroups[2].nodes.length,2);
assert(home.innerHTML.includes('Alpha')&&!home.innerHTML.includes('Beta'));
nodes[1].group='Renamed';
renderNodes(nodes);
assert(!home.innerHTML.includes('Beta'));
toggleNodeGroup(1);toggleNodeGroup(0);
await collapsedSave;
assert.equal(writes.at(-1).join(),'source:sub-a');
assert.equal(storage.get('neeo_collapsed_groups'),JSON.stringify(writes.at(-1)));
assert(home.innerHTML.includes('Beta')&&!home.innerHTML.includes('Alpha'));
assert(home.innerHTML.includes('data-refresh-sub="sub-a"')&&home.innerHTML.includes('data-remove="key-a"'));
console.log("grouping, rename, legacy collapse, persistence and source actions passed");
})()`,ctx).catch(e=>{console.error(e);process.exitCode=1});
