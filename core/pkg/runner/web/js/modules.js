/* ---------- MODULES ---------- */
function renderModules() {
  const el = document.getElementById('modulesList');
  document.getElementById('cTabModulesCnt').textContent = draftModules.length;
  if (!draftModules.length) { el.innerHTML = '<div class="empty">' + esc(t('modules.empty')) + '</div>'; return; }
  el.innerHTML = draftModules.map((m, i) => '<div style="padding:12px; border:1px solid var(--border); border-radius:8px; background:var(--bg); display:flex; flex-direction:column; gap:8px;">'
    + '<div class="row" style="justify-content:space-between;">'
    + '<input type="text" style="flex:1;" value="' + esc(m.name) + '" oninput="updateMod(' + i + ',\'name\',this.value)" placeholder="' + esc(t('modules.namePlaceholder')) + '" />'
    + '<label class="check-row"><input type="checkbox" ' + (m.enabled ? 'checked' : '') + ' onchange="updateMod(' + i + ',\'enabled\',this.checked)" /> <span>' + esc(t('modules.enabled')) + '</span></label>'
    + '<button class="btn danger sm" type="button" onclick="delMod(' + i + ')">' + esc(t('common.delete')) + '</button>'
    + '</div>'
    + '<label class="check-row"><input type="checkbox" ' + (m.required ? 'checked' : '') + ' onchange="updateMod(' + i + ',\'required\',this.checked)" /> <span>' + esc(t('modules.required')) + '</span></label>'
    + '<input type="text" value="' + esc(m.source || '') + '" oninput="updateMod(' + i + ',\'source\',this.value)" placeholder="' + esc(t('modules.sourcePlaceholder')) + '" />'
    + '<textarea oninput="updateMod(' + i + ',\'content\',this.value)" placeholder="[General]\nmtu = 1400\n\n[Rule]\nDOMAIN-SUFFIX,example.com,DIRECT">' + esc(m.content || '') + '</textarea>'
    + '</div>').join('');
}
function addModule() {
  draftModules.push({ id: 'mod-' + Date.now(), name: t('modules.newName'), content: '', enabled: true, priority: draftModules.length + 1, _unsaved: true });
  modulesLoaded = true;
  renderModules();
}
function updateMod(i, k, v) {
  if (draftModules[i]) draftModules[i][k] = v;
}
async function delMod(i) {
  if (i < 0 || i >= draftModules.length) return;
  const removed = draftModules.splice(i, 1)[0];
  renderModules();
  if (removed && !removed._unsaved) {
    if (!await saveModules()) {
      draftModules.splice(i, 0, removed);
      renderModules();
    }
  }
}

async function saveModules() {
  const modules = draftModules.map((m,i) => ({
    id:m.id, name:m.name, content:m.content || '', source:(m.source || '').trim(),
    enabled:!!m.enabled, required:!!m.required, priority:i+1
  }));
  try {
    const result = await api('/api/modules', 'POST', modules);
    draftModules = modules;
    renderModules();
    await loadState(false);
    toast(result.conf?.warnings?.length ? t('modules.savedWarnings') : t('modules.saved'));
    return true;
  } catch(e) { toast(e.message); return false; }
}
