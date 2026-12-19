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
  const error = appState.antidpi.error;
  dpiEl('dpiModeHint').textContent = error ? dpiError(error) : locked ? t('dpi.busy') : '';
  if (!local) return;
  document.querySelector('.connection-card').classList.remove('first-use');
  button.hidden = false;
  button.disabled = busyConnecting || dpiSaving;
  if (!busyConnecting) label.textContent = on ? t('dpi.disable') : t('dpi.enable');
  dpiEl('heroNode').textContent = dpiEl('sideNode').textContent = 'AntiDPI';
  dpiEl('sideStatus').title = 'AntiDPI';
  dpiEl('sideModeSub').textContent = 'HTTPS · TCP 443';
  dpiEl('heroMeta').textContent = t('dpi.ip');
}
function dpiSync(next) {
  const d = next.antidpi;
  if (dpiSaving) return;
  if (!dpiData || d.revision !== dpiData.revision || next.config || next.nodes ||
      (!d.testing && d.version !== dpiData.version)) dpiFetch();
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
function dpiTab(i) { dpiPage = i; dpiRender(); }
function dpiTest(id = '') {
  dpiPost({ action:dpiData.testing || appState.antidpi.testing ? 'stop' : 'test', id });
}
function dpiProgress(d) {
  if (!dpiData) return;
  dpiData.testing = d.testing;
  const bar = dpiEl('dpiProgress'), action = dpiEl('dpiTest');
  const name = dpiData.config.services.find(s => s.id === d.testing)?.name ||
    dpiData.items?.find(s => 'tls:' + s.id === d.testing)?.name || 'TLS';
  bar.hidden = !d.testing && !d.error;
  bar.textContent = d.testing ? t('dpi.progress', {name,done:d.done,total:d.total}) : d.error ? dpiError(d.error) : '';
  action.hidden = !d.testing && dpiPage !== 0;
  action.disabled = !d.testing && !d.running;
  action.textContent = d.testing ? t('dpi.stop') : t('dpi.all');
  dpiEl('dpiList').querySelectorAll('[data-test]').forEach(b => {
    b.disabled = !!d.testing || b.dataset.test === 'off';
  });
}
function dpiOptions(selected, tls) {
  const choices = tls ? ['direct','record','packet'] : dpiData.strategies;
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
function dpiCard(s, i, tls) {
  if (tls && s.vpn !== (dpiPage === 1)) return '';
  const key = tls ? 'tls:' + s.id : s.id;
  const result = dpiData.results?.[key];
  const cfg = dpiData.config;
  const picked = tls ? cfg[s.vpn ? 'vpn' : 'sources']?.[s.id] || '' : s.strategy;
  const enabled = tls ? cfg.assist && s.supported : s.enabled;
  const ready = enabled && (tls || (dpiData.running && s.resources.some(r => r.test)));
  const verified = tls && dpiData.results?.['verified:' + s.id]?.choice;
  const current = picked || (tls ? 'direct' : result?.choice || dpiData.strategies[1]);
  const detail = tls ? [s.applied ? t('dpi.using') + ' · ' + dpiLabel(s.applied) : '',
    verified ? t('dpi.verified') + ' · ' + dpiLabel(verified) : ''].filter(Boolean).join(' · ') :
    s.resources.map(r => (r.suffix ? '*.' : '') + r.host).join(' · ');
  const note = tls && !s.supported ? t('dpi.unsupported') : !enabled ? '' :
    [tls && s.vpn ? t('dpi.next') : '', picked ? t('dpi.fixed') : tls && !cfg.auto ? '' : t('dpi.choose'), dpiLabel(current),
     !tls && !result?.scores?.some(x => x.strategy === current && x.ok === x.total) ? t('dpi.unverified') : ''].filter(Boolean).join(' · ');
  return '<section class="card"><div class="dpi-line"><h2 class="card-title">' + esc(s.name) +
    '</h2>' + (tls ? '' : '<input type="checkbox" class="switch" aria-label="' + esc(s.name) +
    '" onchange="dpiEnabled(' + i + ',this.checked)" ' + (enabled ? 'checked' : '') + '>') +
    '</div><div class="card-hint">' + esc(detail) + (detail && note ? '<br>' : '') + esc(note) +
    '</div><div class="dpi-actions">' +
    (tls ? '' : '<button class="btn sec" onclick="dpiEdit(' + i + ')">' + t('dpi.edit') + '</button>') +
    '<button class="btn sec" data-test="' + (ready ? 'on' : 'off') + '" onclick="dpiTestItem(' + i + ')">' +
    t('dpi.test') + '</button><select aria-label="' + t('dpi.choice') + ' · ' + esc(s.name) +
    '" onchange="dpiPick(' + i + ',this.value)" ' + (tls && !enabled ? 'disabled' : '') + '>' +
    dpiOptions(picked, tls) + '</select></div>' + dpiResults(result, key) + '</section>';
}
function dpiRender() {
  if (!dpiData) return;
  const c = dpiData.config, tls = dpiPage !== 0;
  dpiEl('dpiSettings').hidden = false;
  dpiEl('dpiAuto').checked = c.auto;
  dpiEl('dpiAssist').checked = c.assist;
  dpiEl('dpiEnabled').textContent = t('dpi.summary', {on:c.services.filter(s => s.enabled).length,total:c.services.length});
  [...dpiEl('dpiTabs').children].forEach((b,i) => b.setAttribute('aria-pressed', String(i === dpiPage)));
  dpiEl('dpiHint').textContent = tls ? (!c.assist ? t('dpi.off') : dpiPage === 1 ? t('dpi.vpnHint') : t('dpi.sourceHint')) :
    t('dpi.localHint') + (dpiData.running ? '' : ' ' + t('dpi.inactive'));
  dpiEl('dpiAdd').hidden = dpiEl('dpiRestore').hidden = tls;
  const list = dpiEl('dpiList');
  const open = new Set([...list.querySelectorAll('details[open]')].map(el => el.dataset.key));
  list.innerHTML = ((tls ? dpiData.items : c.services) || []).map((s,i) => dpiCard(s,i,tls)).join('') ||
    '<div class="card-hint">' + t('dpi.none') + '</div>';
  list.querySelectorAll('details').forEach(el => { el.open = open.has(el.dataset.key); });
  dpiProgress(dpiData);
}
function dpiTestItem(i) {
  dpiTest(dpiPage ? 'tls:' + dpiData.items[i].id : dpiData.config.services[i].id);
}
function dpiEnabled(i, enabled) {
  dpiChange('services', dpiData.config.services.map((s,j) => i === j ? {...s,enabled} : s));
}
function dpiPick(i, strategy) {
  if (!dpiPage) return dpiChange('services', dpiData.config.services.map((s,j) => i === j ? {...s,strategy} : s));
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
function dpiEdit(i) {
  const service = dpiData.config.services[i];
  dpiDraft = {i, revision:dpiData.revision, config:dpiData.config};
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
