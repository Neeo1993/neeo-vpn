const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

async function check(file, lang) {
  const go = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
  const html = go.slice(go.indexOf('<html'), go.indexOf('</html>'));
  const js = html.split('<script>')[1].split('</script>')[0];
  const ids = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) =>
    [id, {style:{}, scrollIntoView() {}}]));
  for (const [, id] of js.matchAll(/getElementById\('([^']+)'\)/g)) assert(ids.has(id), id);
  for (const [, url] of js.matchAll(/fetch\('(\/api\/[^']+)'/g)) assert(go.includes('HandleFunc("' + url + '"'), url);
  const calls = [];
  let fail = true, reboot = false;
  const ctx = vm.createContext({
    window: {__NEEO_LANG__:lang},
    document: {documentElement:{}, getElementById: id => ids.get(id)},
    fetch: async (url, opts) => {
      calls.push(url);
      if (url === '/api/install') {
        return {ok:true, json:async () => ({dir:'test', preferences:{auto_start:true}, reboot_required:reboot})};
      }
      if (url === '/api/post-install') {
        assert.equal(JSON.parse(opts.body).auto_start, true);
        if (fail) return {ok:false, json:async () => ({error:'test failure'})};
      }
      return {ok:true, json:async () => ({})};
    }
  });
  new vm.Script(js).runInContext(ctx);
  for (const [, handler] of html.matchAll(/\bon\w+="(\w+)\(/g)) assert.equal(typeof ctx[handler], 'function', handler);
  assert.equal(ctx.document.documentElement.lang, lang);
  const keys = vm.runInContext('Object.keys(STR).sort().join()', ctx);
  for (const [, key] of js.matchAll(/\bSTR\.(\w+)/g)) assert(vm.runInContext('STR.' + key, ctx), key);
  if (!ids.has('finishBtn')) return keys;

  ids.get('dirInput').value = 'test';
  await ctx.doInstall();
  assert.equal(ids.get('restartNotice').hidden, true);
  reboot = true;
  await ctx.doInstall();
  assert.equal(ids.get('restartNotice').hidden, false);
  assert.match(ids.get('restartNotice').textContent, lang === 'en' ? /Restart Windows/ : /Перезагрузите Windows/);
  ids.get('chkPostAutoStart').checked = true;
  await ctx.doFinishAndClose();
  assert(!calls.includes('/api/close'));
  assert.equal(ids.get('postError').hidden, false);
  assert(ids.get('postError').textContent.includes('test failure'));
  assert.equal(ids.get('finishBtn').disabled, false);
  assert.equal(ids.get('finishBtn').textContent, lang === 'en' ? 'Try again' : 'Повторить');
  assert.equal(ids.get('closeWithoutRetry').hidden, false);
  if (lang === 'ru') {
    await ctx.doClose();
    assert.equal(calls.at(-1), '/api/close');
  } else {
    fail = false;
    await ctx.doFinishAndClose();
    assert.equal(calls.filter(url => url === '/api/post-install').length, 2);
    assert.equal(ids.get('postError').hidden, true);
  }
  return keys;
}
(async () => {
  for (const file of ['main_windows.go','uninstaller/main_windows.go']) {
    assert.equal(await check(file,'ru'), await check(file,'en'));
  }
})().catch(err => {console.error(err); process.exitCode = 1;});
