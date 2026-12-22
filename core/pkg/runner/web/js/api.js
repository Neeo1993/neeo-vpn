let appState = null;
let currentView = 'home';
let previousNavBeforeDetail = 'configs';
let editingConf = null;
let editingCustomRules = [];
let draftModules = [];
let modulesLoaded = false;
let logsData = { proxy: [], dns: [], system: [] };
let connsData = { connections: [], downloadTotal: 0, uploadTotal: 0 };
let pingResults = {};
let activeLogTab = 'proxy';
let routeFilter = 'ALL';
let dnsFilter = 'ALL';
let paused = false;
let busyConnecting = false;

const androidUI = document.documentElement.hasAttribute('data-android');
let androidPort = null;
let _sessionToken = '';
function getApiToken() {
  if (_sessionToken) return _sessionToken;
  if (androidUI) throw new Error(t('common.noCoreLink'));
  if (typeof window.__NEEO_TOKEN__ === 'string' && window.__NEEO_TOKEN__) {
    _sessionToken = window.__NEEO_TOKEN__;
    return _sessionToken;
  }
  try {
    const params = new URLSearchParams(window.location.search);
    const urlTok = params.get('token');
    if (urlTok) {
      _sessionToken = urlTok;
      window.history.replaceState(null, '', window.location.pathname || '/');
      return _sessionToken;
    }
  } catch (_) {}
  return '';
}

function apiFetch(path, options = {}) {
  const h = Object.assign({}, options.headers);
  const tok = getApiToken();
  if (tok) h['X-Neeo-Token'] = tok;
  if (androidUI) {
    options.mode = 'same-origin';
    options.redirect = 'error';
  }
  return fetch(path, Object.assign({}, options, { headers: h }));
}

// The API retains the original error for clients that need technical details.
// Keep links and credentials out of user-visible guidance.
function problemMessage(problem, detail) {
  if (!problem) return detail;
  const text = String(detail || '');
  const safe = text.length <= 240 && !/[:][/][/]|password|token|bearer|uuid|[0-9a-f]{8}-[0-9a-f]{4}-/i.test(text);
  const stage = (problem.code && I18N[currentLang]?.['problem.' + problem.code + '.stage']) || problem.stage;
  const hint = (problem.code && I18N[currentLang]?.['problem.' + problem.code + '.hint']) || problem.hint;
  const translated = currentLang === 'en' && reasonText(problem.detail_code);
  const technical = safe && (currentLang !== 'en' || !/[а-яё]/i.test(text)) ? text : '';
  return [stage, translated || technical, hint].filter(Boolean).join(' · ');
}

async function api(path, method='GET', body=null, extraHeaders={}, signal) {
  const res = await apiFetch(path, {
    method, signal,
    headers: Object.assign(body ? {'Content-Type':'application/json'} : {}, extraHeaders),
    body: body ? JSON.stringify(body) : null
  });
  const text = await res.text();
  let data = {};
  if (text) {
    try { data = JSON.parse(text); }
    catch (_) { data = { error: text.trim() }; }
  }
  if (!res.ok) {
    if (res.status === 409 && (data.http_consent || data.choose_final)) {
      const choose = !!data.choose_final;
      const hosts = Array.isArray(data.http_consent?.hosts) ? data.http_consent.hosts.join('\n') : '';
      const promptMsg = () => choose
        ? t('modal.final.message')
        : (hosts ? t('modal.http.message', { hosts }) : data.error);
      const answer = await confirmDisconnect(promptMsg, () => choose ? t('modal.final.title') : t('modal.http.title'), () => t('modal.continue'), {choose});
      if (!answer) throw new Error(t('common.actionCanceled'));
      const headers = Object.assign({}, extraHeaders);
      if (choose) headers['X-Neeo-Final'] = answer;
      else {
        const ids = (headers['X-Neeo-Allow-HTTP'] || '').split(',').filter(Boolean);
        headers['X-Neeo-Allow-HTTP'] = ids.concat(data.http_consent.ids).join(',');
      }
      return api(path, method, body, headers);
    }
    const detail = res.status === 413 ? t('reason.requestSize') : data.error || ('HTTP ' + res.status);
    const err = new Error(problemMessage(data.problem, detail));
    err.problem = data.problem;
    err.sentHeaders = extraHeaders;
    if (res.status === 409) err.confirmNodeID = data.confirm_node_id;
    throw err;
  }
  return data;
}

async function timedCoreRequest(path, method, timeout) {
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  let timer;
  try {
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error(t('common.noCoreLink')));
        controller?.abort();
      }, timeout);
    });
    return await Promise.race([api(path, method, null, {}, controller?.signal), deadline]);
  } finally {
    clearTimeout(timer);
  }
}
