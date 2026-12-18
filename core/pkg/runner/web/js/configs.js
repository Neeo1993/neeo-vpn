/* ---------- CONFIGS MASTER & DETAIL ---------- */
function setConfigsMasterTab(tab) {
  document.getElementById('cTabProfiles').classList.toggle('active', tab === 'profiles');
  document.getElementById('cTabModules').classList.toggle('active', tab === 'modules');
  document.getElementById('cPaneProfiles').style.display = tab === 'profiles' ? 'block' : 'none';
  document.getElementById('cPaneModules').style.display = tab === 'modules' ? 'block' : 'none';
}

function openAddConfigModal() {
  document.getElementById('newConfName').value = '';
  document.getElementById('newConfSource').value = '';
  document.getElementById('addConfModal').classList.add('open');
  setTimeout(() => document.getElementById('newConfSource').focus(), 40);
}
function closeAddConfigModal() {
  document.getElementById('addConfModal').classList.remove('open');
}

function renderConfigsList(cfg) {
  const list = cfg.configs || [];
  const activeId = selectedProfileID();
  const el = document.getElementById('configsList');
  if (!el._delegated) {
    el._delegated = true;
    el.addEventListener('click', (ev) => {
      const target = ev.target.closest('[data-cfg-action]');
      if (!target || !el.contains(target)) return;
      const action = target.getAttribute('data-cfg-action');
      const id = target.getAttribute('data-cfg-id') || '';
      if (!id) return;
      if (['apply','keep','restore'].includes(action)) decideConfig(id, action, target.dataset.token);
      else if (action === 'select') selectConfigProfile(id);
      else if (action === 'detail') openConfigDetail(id, 'configs');
      else if (action === 'refresh') refreshConfigProfile(id);
      else if (action === 'delete') deleteConfigProfile(id);
    });
  }
  if (!list.length) {
    el.innerHTML = '<div class="empty">' + esc(t('rules.emptyList')) + '</div>';
    return;
  }
  el.innerHTML = list.map(c => {
    const isAct = c.id === activeId;
    const crCount = appState.rule_counts?.[c.id] || 0;
    const safeId = esc(c.id);
    function decision(action, token, text) {
      return '<button class="btn sm ' + (action === 'apply' ? 'accent' : 'sec') + '" data-cfg-action="' + action + '" data-cfg-id="' + safeId + '" data-token="' + esc(token) + '">' + esc(text) + '</button>';
    }
    const actions = c.pending_id
      ? decision('keep', c.pending_id, t('rules.keepCurrent')) + decision('apply', c.pending_id, t('rules.applyNew'))
      : (c.can_restore ? decision('restore', c.revision, t('rules.restorePrev')) : '');
    const report = (c.result || c.effective_final || actions)
      ? '<div class="route-result">' + (c.effective_final ? 'FINAL ' + esc(c.effective_final) + ' · ' : '')
        + esc([c.last_attempt, profileResult(c)].filter(Boolean).join(' · '))
        + (c.pending_id ? '<div>' + esc(t('rules.pendingFinalPrompt', { final: c.pending_final })) + '</div>' : '')
        + (actions ? '<div class="row">' + actions + '</div>' : '') + '</div>' : '';
    return '<div class="list-row ' + (isAct ? 'selected' : '') + '">'
      + '<span class="radio-dot ' + (isAct ? 'on' : '') + '" style="cursor:pointer;" data-cfg-action="select" data-cfg-id="' + safeId + '"></span>'
      + '<div class="list-main" style="cursor:pointer;" data-cfg-action="select" data-cfg-id="' + safeId + '">'
      + '<div class="list-title">'
      + '<span>' + esc(c.name) + '</span>'
      + (isAct ? '<span class="tag proxy">' + esc(t('rules.activeTag')) + '</span>' : '')
      + (crCount > 0 ? '<span class="tag direct">' + esc(t('rules.plusRules', { count: crCount })) + '</span>' : '')
      + '</div>'
      + '<div class="list-meta">' + esc(c.source || t('rules.localSet')) + (c.last_updated ? esc(t('rules.updatedAt', { date: c.last_updated })) : '') + '</div>'
      + '</div>'
      + '<div class="row">'
      + '<button class="btn sec sm" data-cfg-action="detail" data-cfg-id="' + safeId + '">' + esc(t('rules.configure')) + '</button>'
      + '<button class="btn ghost sm icon-only" title="' + esc(t('rules.refreshSetTitle')) + '" aria-label="' + esc(t('common.refresh')) + '" data-cfg-action="refresh" data-cfg-id="' + safeId + '"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg></button>'
      + '<button class="btn ghost sm icon-only" title="' + esc(t('rules.deleteSetTitle')) + '" aria-label="' + esc(t('common.delete')) + '" data-cfg-action="delete" data-cfg-id="' + safeId + '"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg></button>'
      + '</div></div>' + report;
  }).join('');
}

async function decideConfig(id, action, token) {
  if (action === 'restore' && !await confirmDisconnect(() => t('rules.restoreConfirmMsg'), () => t('rules.restoreConfirmTitle'), () => t('rules.restoreConfirmBtn'))) return;
  try {
    const res = await api('/api/configs/decision', 'POST', { id, action, token });
    if (editingConf?.id === id && action !== 'keep') renderConfigDetail(res.conf);
    toast(action === 'keep' ? t('rules.keptCurrent') : t('rules.versionApplied'));
  } catch (e) { toast(e.message); }
  finally { await loadState(false); }
}

function openActiveConfigEditor() {
  const id = selectedProfileID();
  if (!id) { go('configs'); return; }
  openConfigDetail(id, 'home');
}

async function openConfigDetail(id, returnTo='configs') {
  try {
    previousNavBeforeDetail = returnTo;
    const insp = await api('/api/configs/inspect?id=' + encodeURIComponent(id));
    renderConfigDetail(insp);
    setDetailTab('rules');
    go('config-detail');
  } catch (e) { toast(t('common.errorPrefix', { msg: e.message })); }
}

function closeConfigDetail() {
  go(previousNavBeforeDetail || 'configs');
}

function renderConfigLabels(conf) {
  const notice = document.getElementById('routeWarnings');
  notice.textContent = warningTexts(conf.warnings, conf.warning_messages).join('\n');
  notice.style.display = notice.textContent ? 'block' : 'none';

  const isActive = selectedProfileID() === conf.id;
  document.getElementById('detailTitle').textContent = conf.name || t('rules.setTitle');
  document.getElementById('detailSubtitle').textContent = (conf.source || t('rules.localSet')) + (conf.last_updated ? t('rules.updatedAt', { date: conf.last_updated }) : '');
  document.getElementById('detailMakeActiveBtn').style.display = isActive ? 'none' : 'inline-flex';
  document.getElementById('detailRefreshBtn').textContent = conf.source ? t('rules.refreshFromUrl') : t('rules.refreshDeps');
}

function renderConfigDetail(conf) {
  editingConf = conf;
  renderConfigLabels(conf);
  editingCustomRules = (conf.custom_rules || []).map(r => Object.assign({}, r));
  document.getElementById('edName').value = conf.name || '';
  document.getElementById('edSource').value = conf.source || '';
  document.getElementById('confRawEditor').value = conf.raw || '';

  const g = (conf.parsed && conf.parsed.general) || {};
  document.getElementById('edMtu').value = g.mtu || 1420;
  document.getElementById('edFinal').value = (conf.parsed && conf.parsed.final && conf.parsed.final.policy) || conf.fallback_final || 'PROXY';
  document.getElementById('edDns').value = (g.dns_servers || []).join(', ');
  document.getElementById('edFbDns').value = (g.fallback_dns_servers || []).join(', ');
  document.getElementById('edSkipProxy').value = (g.skip_proxy || []).join(', ');
  document.getElementById('edIpv6').value = g.ipv6 ? 'true' : 'false';
  document.getElementById('edTunExcl').value = (g.tun_excluded_routes || []).join(', ');

  const baseCount = ((conf.parsed && conf.parsed.rules) || []).length;
  document.getElementById('dTabRulesCnt').textContent = baseCount + editingCustomRules.length;

  renderCustomRulesTable();
  renderBaseRulesTable();
}

function setDetailTab(tab) {
  document.getElementById('dTabRules').classList.toggle('active', tab === 'rules');
  document.getElementById('dTabGeneral').classList.toggle('active', tab === 'general');
  document.getElementById('dTabRaw').classList.toggle('active', tab === 'raw');
  document.getElementById('dPaneRules').style.display = tab === 'rules' ? 'flex' : 'none';
  document.getElementById('dPaneGeneral').style.display = tab === 'general' ? 'block' : 'none';
  document.getElementById('dPaneRaw').style.display = tab === 'raw' ? 'block' : 'none';
}

async function addNewConfig() {
  const name = document.getElementById('newConfName').value.trim();
  const source = document.getElementById('newConfSource').value.trim();
  const btn = document.getElementById('addConfSubmitBtn');
  btn.disabled = true; btn.textContent = source ? t('rules.loading') : t('rules.creating');
  try {
    const res = await api('/api/configs/add', 'POST', { name, source });
    closeAddConfigModal();
    await loadState(false);
    toast(t('rules.setAdded', { name: res.profile.name }));
    renderConfigDetail(res.conf);
    setDetailTab('rules');
    previousNavBeforeDetail = 'configs';
    go('config-detail');
  } catch (e) {
    toast(t('common.errorPrefix', { msg: e.message }));
  } finally {
    btn.disabled = false; btn.textContent = t('common.create');
  }
}

async function selectConfigProfile(id) {
  await changeConnection(async () => {
    await api('/api/configs/select', 'POST', { id });
    toast(t('rules.activeChanged'));
    if (editingConf && editingConf.id === id) {
      document.getElementById('detailMakeActiveBtn').style.display = 'none';
    }
  });
}

async function activateEditedConfig() {
  if (!editingConf) return;
  await selectConfigProfile(editingConf.id);
}

async function refreshConfigProfile(id) {
  toast(t('rules.refreshingSet'));
  try {
    const res = await api('/api/configs/refresh', 'POST', { id });
    if (editingConf && editingConf.id === id) renderConfigDetail(res.conf);
    await loadState(false);
    const c = appState.config.configs.find(c => c.id === id);
    toast(c?.pending_id ? t('rules.finalChangedToast') : t('rules.setUpdated'));
  } catch (e) { toast(t('rules.refreshError', { msg: e.message })); }
}

async function refreshEditedConfig() {
  if (!editingConf) return;
  await refreshConfigProfile(editingConf.id);
}

async function deleteConfigProfile(id) {
  try {
    await api('/api/configs/delete', 'POST', { id });
    toast(t('rules.setDeleted'));
    await loadState(false);
  } catch (e) { toast(t('common.errorPrefix', { msg: e.message })); }
}

function updateRulePlaceholder() {
  const t = document.getElementById('crType').value;
  const map = {
    'RULE-SET': 'https://.../rules.list',
    'DOMAIN-SUFFIX': 'youtube.com',
    'DOMAIN': 'api.example.com',
    'DOMAIN-KEYWORD': 'google',
    'GEOIP': 'RU',
    'IP-ASN': '13335',
    'IP-CIDR': '1.1.1.0/24',
    'DST-PORT': '3724',
    'PROCESS-NAME': 'steam.exe'
  };
  document.getElementById('crValue').placeholder = map[t] || '';
}

function addCustomRule() {
  if (!editingConf) return;
  const type = document.getElementById('crType').value;
  const value = document.getElementById('crValue').value.trim();
  const policy = document.getElementById('crPolicy').value;
  const noResolve = document.getElementById('crNoResolve').checked;
  if (!value) { toast(t('rules.enterValue')); return; }
  if (type === 'DST-PORT' && (!/^[0-9]+$/.test(value) || Number(value) < 1 || Number(value) > 65535)) {
    toast(t('rules.invalidPort'));
    return;
  }
  editingCustomRules.push({
    id: 'cr-' + Date.now() + '-' + Math.floor(Math.random()*1000),
    enabled: true, type, value, policy, no_resolve: noResolve
  });
  document.getElementById('crValue').value = '';
  document.getElementById('crNoResolve').checked = false;
  renderCustomRulesTable();
}

function renderCustomRulesTable() {
  document.getElementById('customRulesCount').textContent = editingCustomRules.length;
  const baseCount = ((editingConf && editingConf.parsed && editingConf.parsed.rules) || []).length;
  document.getElementById('dTabRulesCnt').textContent = baseCount + editingCustomRules.length;

  const body = document.getElementById('customRulesBody');
  if (!editingCustomRules.length) {
    body.innerHTML = '<tr><td colspan="6" class="empty">' + esc(t('rules.noCustomRules')) + '</td></tr>';
    return;
  }
  const rsMap = {};
  ((editingConf && editingConf.rule_sets) || []).forEach(r => { rsMap[r.url] = r; });

  body.innerHTML = editingCustomRules.map((r, i) => {
    let cacheCell = '—';
    if (r.type === 'RULE-SET') {
      const info = rsMap[r.value];
      cacheCell = info && info.cached
        ? '<span class="tag direct mono">' + fmtBytes(info.size_bytes) + '</span>'
        : '<span class="tag warn">' + esc(t('rules.saveToFetch')) + '</span>';
    }
    return '<tr>'
      + '<td><input type="checkbox" style="width:15px; height:15px; accent-color:var(--accent);" ' + (r.enabled ? 'checked' : '') + ' onchange="editingCustomRules[' + i + '].enabled=this.checked" /></td>'
      + '<td class="mono">' + esc(r.type) + (r.no_resolve ? ' <span class="tag">no-res</span>' : '') + '</td>'
      + '<td class="wrap selectable mono">' + esc(r.value) + '</td>'
      + '<td><select style="height:26px; font-size:12px; padding:0 28px 0 8px; background-position:right 8px center;" onchange="editingCustomRules[' + i + '].policy=this.value">'
      + '<option value="PROXY" ' + (r.policy==='PROXY'?'selected':'') + '>PROXY</option>'
      + '<option value="DIRECT" ' + (r.policy==='DIRECT'?'selected':'') + '>DIRECT</option>'
      + '<option value="REJECT" ' + (r.policy==='REJECT'?'selected':'') + '>REJECT</option>'
      + '</select></td>'
      + '<td>' + cacheCell + '</td>'
      + '<td><div class="row" style="gap:4px;">'
      + '<button class="btn ghost sm icon-only" aria-label="' + esc(t('rules.moveUp')) + '" onclick="moveCustomRule(' + i + ',-1)"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="18 15 12 9 6 15"/></svg></button>'
      + '<button class="btn ghost sm icon-only" aria-label="' + esc(t('rules.moveDown')) + '" onclick="moveCustomRule(' + i + ',1)"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg></button>'
      + '<button class="btn ghost sm icon-only" aria-label="' + esc(t('common.delete')) + '" onclick="delCustomRule(' + i + ')"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>'
      + '</div></td></tr>';
  }).join('');
}

function moveCustomRule(i, dir) {
  const j = i + dir;
  if (j < 0 || j >= editingCustomRules.length) return;
  const tmp = editingCustomRules[i];
  editingCustomRules[i] = editingCustomRules[j];
  editingCustomRules[j] = tmp;
  renderCustomRulesTable();
}

function delCustomRule(i) {
  editingCustomRules.splice(i, 1);
  renderCustomRulesTable();
}

function renderBaseRulesTable() {
  const rules = (editingConf && editingConf.parsed && editingConf.parsed.rules) || [];
  const rsList = (editingConf && editingConf.rule_sets) || [];
  document.getElementById('baseRulesSummary').textContent = t('rules.baseRulesSummary', { rules: rules.length, sets: rsList.length });

  const q = (document.getElementById('baseRulesFilter').value || '').toLowerCase();
  const rsMap = {};
  rsList.forEach(r => { rsMap[r.url] = r; });

  const filtered = rules.filter(r => !q || (r.type + ' ' + r.value + ' ' + r.policy).toLowerCase().includes(q));
  document.getElementById('confRulesBody').innerHTML = filtered.length ? filtered.map(r => {
    let cacheCell = '—';
    if (r.type === 'RULE-SET') {
      const info = rsMap[r.value];
      cacheCell = info && info.cached
        ? '<span class="tag direct mono">' + fmtBytes(info.size_bytes) + '</span>'
        : '<span class="tag err">' + esc(t('rules.notLoaded')) + '</span>';
    }
    const pCls = r.policy === 'DIRECT' ? 'direct' : (r.policy === 'REJECT' ? 'reject' : 'proxy');
    return '<tr><td class="mono">' + esc(r.type) + '</td><td class="wrap selectable mono">' + esc(r.value) + '</td><td><span class="tag ' + pCls + '">' + esc(r.policy) + '</span></td><td>' + cacheCell + '</td></tr>';
  }).join('') : '<tr><td colspan="4" class="empty">' + esc(t('rules.noRulesFound')) + '</td></tr>';
}

function buildRawFromGeneralFields() {
  const raw = document.getElementById('confRawEditor').value;
  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  const updates = {
    'mtu': document.getElementById('edMtu').value.trim(),
    'ipv6': document.getElementById('edIpv6').value,
    'dns-server': document.getElementById('edDns').value.trim(),
    'fallback-dns-server': document.getElementById('edFbDns').value.trim(),
    'skip-proxy': document.getElementById('edSkipProxy').value.trim(),
    'tun-excluded-routes': document.getElementById('edTunExcl').value.trim()
  };
  const finalPolicy = document.getElementById('edFinal').value;
  let section = '';
  let sawFinal = false;
  let sawGeneralSection = false;
  const seenKeys = {};
  const out = lines.map(line => {
    const t = line.trim();
    if (t.startsWith('[') && t.endsWith(']')) {
      section = t.slice(1, -1).toLowerCase();
      if (section === 'general') sawGeneralSection = true;
      return line;
    }
    if (section === 'general' && t.includes('=')) {
      const k = t.split('=')[0].trim().toLowerCase();
      if (Object.prototype.hasOwnProperty.call(updates, k)) {
        seenKeys[k] = true;
        if (updates[k] !== '') return k + ' = ' + updates[k];
      }
    }
    if (section === 'rule' && t.toUpperCase().startsWith('FINAL,')) {
      sawFinal = true;
      return 'FINAL,' + finalPolicy + (/,\s*dns-failed\b/i.test(t) ? ',dns-failed' : '');
    }
    return line;
  });
  const missingGeneral = Object.keys(updates).filter(k => !seenKeys[k] && updates[k] !== '').map(k => k + ' = ' + updates[k]);
  if (missingGeneral.length) {
    if (sawGeneralSection) {
      const idx = out.findIndex(l => l.trim().toLowerCase() === '[general]');
      out.splice(idx + 1, 0, ...missingGeneral);
    } else {
      out.unshift('[General]', ...missingGeneral, '');
    }
  }
  if (!sawFinal) {
    out.push('', '[Rule]', 'FINAL,' + finalPolicy);
  }
  return out.join('\n');
}

async function saveEditedConfig(overrideRaw) {
  if (!editingConf) return;
  const btn = document.getElementById('detailSaveBtn');
  btn.disabled = true; btn.textContent = t('rules.saving');
  try {
    let rawToSave = overrideRaw;
    if (rawToSave === undefined) {
      const generalOpen = document.getElementById('dPaneGeneral').style.display !== 'none';
      if (generalOpen) {
        rawToSave = buildRawFromGeneralFields();
        document.getElementById('confRawEditor').value = rawToSave;
      } else {
        rawToSave = document.getElementById('confRawEditor').value;
      }
    }
    const payload = {
      id: editingConf.id,
      name: document.getElementById('edName').value.trim() || editingConf.name,
      source: document.getElementById('edSource').value.trim(),
      raw_cache: rawToSave,
      last_updated: editingConf.last_updated,
      revision: editingConf.revision,
      custom_rules: editingCustomRules
    };
    const res = await api('/api/configs/update', 'POST', payload);
    renderConfigDetail(res.conf);
    toast(t('rules.changesSaved'));
    await loadState(false);
  } catch (e) {
    toast(t('common.errorPrefix', { msg: e.message }));
  } finally {
    btn.disabled = false; btn.textContent = t('common.save');
  }
}

function applyVisualConfEdits() {
  const nextRaw = buildRawFromGeneralFields();
  document.getElementById('confRawEditor').value = nextRaw;
  saveEditedConfig(nextRaw);
}

function saveRawConfText() {
  saveEditedConfig(document.getElementById('confRawEditor').value);
}

const legacyASNUrl = 'https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/Country-asn.mmdb';
function updateLegacyASNWarning() {
  const legacy = document.getElementById('asnMmdbUrl').value.trim() === legacyASNUrl;
  document.getElementById('legacyASN').style.display = legacy ? 'block' : 'none';
}

function useGeoDefaults(asnOnly = false) {
  const country = document.getElementById('mmdbUrl');
  const asn = document.getElementById('asnMmdbUrl');
  if (!asnOnly) country.value = country.dataset.defaultUrl;
  asn.value = asn.dataset.defaultUrl;
  updateLegacyASNWarning();
  toast(t('settings.geoClickSave'));
}

async function saveAndFetchGeo() {
  const btn = document.getElementById('geoSaveBtn');
  btn.disabled = true; btn.textContent = t('rules.loading');
  try {
    const res = await api('/api/geo/refresh', 'POST', {
      country:document.getElementById('mmdbUrl').value.trim(), asn:document.getElementById('asnMmdbUrl').value.trim()
    });
    if (res.conf) updateGeoPills(res.conf);
    toast(res.warnings?.length ? t('settings.geoCheckedWarn', { warn: warningTexts(res.warnings, res.conf?.warning_messages).join(' ') }) : t('settings.geoCheckedOk'));
    await loadState(false);
  } catch (e) { toast(t('common.errorPrefix', { msg: e.message })); }
  finally { btn.disabled = false; btn.textContent = t('settings.geoSaveFetch'); }
}
