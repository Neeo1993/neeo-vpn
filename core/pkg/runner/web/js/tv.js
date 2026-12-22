// Rank aligned controls first. A wide server row can be directly below a small icon.
function tvDistance(from, to, key) {
  const horizontal = key === 'ArrowLeft' || key === 'ArrowRight';
  const forward = key === 'ArrowRight' || key === 'ArrowDown';
  const [start, end, low, high] = horizontal
    ? ['left', 'right', 'top', 'bottom'] : ['top', 'bottom', 'left', 'right'];
  const gap = forward ? to[start] - from[end] : from[start] - to[end];
  if (gap < -1) return Infinity;
  const offset = Math.max(0, from[low] - to[high], to[low] - from[high]);
  if (horizontal && offset > 0) return Infinity;
  const centers = Math.abs(to[low] + to[high] - from[low] - from[high]) / 2;
  // Do not skip a whole row just because the next row aligns more closely.
  return gap + Math.min(offset, 120) * 0.08 + centers * 0.02;
}

let tvBack = null, tvEnabled = false;
function enableTV() {
  const root = document.documentElement;
  if (!androidUI || tvEnabled) return;
  tvEnabled = true;
  root.setAttribute('data-tv', '');
  document.getElementById('pairOpen').hidden = false;
  document.querySelector('meta[name=viewport]').content = 'width=1080';
  const sidebar = document.querySelector('.sidebar');
  const logs = document.querySelector('#view-logs .tbl-wrap');
  logs.tabIndex = 0;
  const controls = 'button,input,select,textarea,summary,a[href],[tabindex="0"]';
  const visible = el => el && !el.disabled &&
    !el.closest('details:not([open]) > :not(summary)') &&
    el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden';
  const items = scope => Array.from(scope.querySelectorAll(controls)).filter(visible);
  const overlay = () => document.querySelector('dialog[open], #disconnectModal.open') ||
    document.querySelector('.modal-backdrop.open');
  const view = () => document.querySelector('.view.active');
  let previousView, modal, opener, last, content;
  function focus(el) {
    if (!visible(el)) return;
    el.focus({preventScroll:true});
    el.scrollIntoView({block:'nearest', inline:'nearest'});
  }
  function enter(page) {
    const power = page.querySelector('#powerBtn');
    const add = page.querySelector('#addSourceBtn');
    focus(visible(add) && !page.querySelector('[data-select]') ? add :
      visible(power) ? power : items(page)[0] || sidebar.querySelector('.active'));
  }
  document.addEventListener('focusin', e => {
    if (!overlay()) {
      last = e.target;
      if (view()?.contains(last)) content = last;
    }
  });
  function sync() {
    const page = view();
    if (!page) return;
    page.querySelectorAll('.list-main[data-cfg-action="select"]:not([tabindex])').forEach(el => {
      el.tabIndex = 0;
      el.setAttribute('role', 'button');
    });
    const next = overlay();
    if (next) {
      if (!modal) opener = last;
      modal = next;
      if (!next.contains(document.activeElement) || !visible(document.activeElement)) focus(items(next)[0]);
      return;
    }
    const closed = modal;
    modal = null;
    if (!appState) return;
    if (previousView !== page) {
      previousView = page;
      content = null;
      page.scrollTop = 0;
      enter(page);
    } else if (closed && visible(opener)) {
      focus(opener);
    } else if (document.activeElement === document.body || !visible(document.activeElement)) {
      // Server lists are replaced after ping, refresh, or selection.
      const id = last?.dataset.select;
      const replacement = id && Array.from(page.querySelectorAll('[data-select]')).find(el => el.dataset.select === id);
      if (visible(replacement)) focus(replacement);
      else enter(page);
    }
  }
  let scheduled = false;
  new MutationObserver(() => {
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => { scheduled = false; sync(); });
  }).observe(document.body, {subtree:true, childList:true, attributes:true, attributeFilter:['class','hidden','disabled','open']});
  tvBack = () => {
    const top = overlay();
    if (top?.matches('dialog')) { top.close(); return true; }
    if (top?.id === 'geoMigrationModal') { document.getElementById('geoMigrationCancelBtn').click(); return true; }
    return false;
  };
  document.addEventListener('keydown', e => {
    if (e.isComposing || e.defaultPrevented) return;
    const el = document.activeElement;
    if (!el) return;
    const key = e.key;
    if (key === 'Enter' && e.repeat) { e.preventDefault(); return; }
    if (key === 'Enter' && el.matches?.('button,input[type=checkbox],input[type=radio],[data-cfg-action="select"]')) {
      e.preventDefault();
      el.click();
      return;
    }
    if (!['ArrowLeft','ArrowRight','ArrowUp','ArrowDown'].includes(key)) return;
    if (el.matches?.('textarea,input:not([type=checkbox]):not([type=radio])') &&
        (key === 'ArrowLeft' || key === 'ArrowRight') && el.selectionStart != null &&
        (key === 'ArrowLeft' ? el.selectionStart > 0 : el.selectionEnd < el.value.length)) return;
    e.preventDefault();
    const top = overlay();
    const menu = sidebar.contains(el);
    if (top && !top.contains(el)) { focus(items(top)[0]); return; }
    if (!top && menu && key === 'ArrowRight') {
      if (visible(content)) focus(content);
      else enter(view());
      return;
    }
    if (el === logs) {
      const before = logs.scrollTop;
      if (key === 'ArrowDown' || key === 'ArrowUp') {
        logs.scrollTop += key === 'ArrowDown' ? 100 : -100;
        if (logs.scrollTop !== before) return;
      }
    }
    const rect = el.getBoundingClientRect();
    let best = Infinity, target;
    for (const candidate of items(top || (menu ? sidebar : view()))) {
      if (candidate === el) continue;
      const distance = tvDistance(rect, candidate.getBoundingClientRect(), key);
      if (distance < best) { best = distance; target = candidate; }
    }
    if (target) focus(target);
    else if (!menu && !top && key === 'ArrowLeft') focus(sidebar.querySelector('.active'));
  }, true);
  sync();
}
