const TOKEN = new URLSearchParams(window.location.search).get('token') || '';
const PALETTE = [
  '#2563eb', '#0891b2', '#059669', '#ea580c', '#d97706',
  '#db2777', '#4f46e5', '#65a30d', '#0d9488', '#c026d3',
  '#0284c7', '#e11d48', '#8b5cf6', '#ca8a04'
];

const PROTO_LABELS = {
  vless: 'VLESS',
  vmess: 'VMess',
  trojan: 'Trojan',
  shadowsocks: 'Shadowsocks',
  hysteria2: 'Hysteria2',
  hysteria: 'Hysteria',
  tuic: 'TUIC',
  anytls: 'AnyTLS',
  wireguard: 'WireGuard',
  white_dns: 'WhiteDNS',
  ssh: 'SSH',
  socks5: 'SOCKS5',
  socks4: 'SOCKS4',
  http: 'HTTP',
  https: 'HTTPS'
};

const STRATEGY_SHORT = {
  round_robin: 'Round-Robin',
  least_connections: 'Least-Conns',
  urltest: 'URLTest'
};

const SKIN_LABELS = {
  manjaro: 'Manjaro',
  win11: 'Win 11',
  macos: 'macOS'
};

const MULTI_VARIANT_APPS = new Set([
  'chrome', 'google-chrome', 'google-chrome-stable', 'google-chrome-beta', 'google-chrome-unstable',
  'firefox', 'firefox-bin', 'firefox-esr', 'firefox-developer-edition', 'firefox-nightly',
  'brave', 'brave-browser', 'brave-browser-stable',
  'msedge', 'microsoft-edge', 'microsoft-edge-stable',
  'chromium', 'chromium-browser', 'telegram', 'telegram-desktop'
]);

let appState = null;
let logs = [];
let coreLogs = [];
let liveTelemetry = {
  active_connections: 0,
  total_upload: 0,
  total_download: 0,
  up_bytes_per_sec: 0,
  down_bytes_per_sec: 0,
  active_outbounds: [],
  outbound_traffic: {}
};

let activePage = 'proxies';
let activeGroupTab = 'default'; // 'default', 'grp_...', 'sub_...', or '__lbs__'
let activeActivityTab = 'connections';
let latencyMap = new Map();
let expandedLbIds = new Set();
let groupSelectedIds = new Set();
let crossSelectedIds = new Set();
let crossNameTouched = false;
let lbmSelectedIds = new Set();
let lbmNameTouched = false;

let sortField = null;
let sortAsc = true;
let editingProxyId = null;
let editingLbId = null;
let portModalProxyId = null;
let renameAction = null;
let pendingImportJson = null;
let appsCache = null;
let prevRingCss = '';
let prevActiveSig = '';

const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add('hidden'), 2800);
}

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}), 'x-xetun-token': TOKEN };
  if (opts.body && typeof opts.body === 'object') {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let v = Number(bytes);
  let idx = 0;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx++;
  }
  return `${v.toFixed(v >= 10 || idx === 0 ? 1 : 2)} ${units[idx]}`;
}

function formatTrafficPair(up, down) {
  if ((!up || up <= 0) && (!down || down <= 0)) return '';
  return `${formatBytes(up || 0)} ↑  ${formatBytes(down || 0)} ↓`;
}

function getProfileTraffic(pid) {
  const pair = (liveTelemetry.outbound_traffic || {})[pid];
  return pair ? [pair[0] || 0, pair[1] || 0] : [0, 0];
}

function getLbTraffic(lb) {
  let up = 0;
  let dn = 0;
  for (const pid of lb.proxy_ids || []) {
    const [u, d] = getProfileTraffic(pid);
    up += u;
    dn += d;
  }
  return [up, dn];
}

function protoLabel(proto) {
  return PROTO_LABELS[proto] || String(proto || '').toUpperCase();
}

function effectiveGroupId(p) {
  if (p.subscription_id && p.subscription_id.trim()) return p.subscription_id;
  if (p.group_id && p.group_id.trim()) return p.group_id;
  return 'default';
}

function getOrderedGroups() {
  if (!appState?.config) return [{ id: 'default', name: 'Default', kind: 'default' }];
  const cfg = appState.config;
  const list = [
    { id: 'default', name: cfg.default_group_name || 'Default', kind: 'default' }
  ];
  for (const g of cfg.custom_groups || []) {
    list.push({ id: g.id, name: g.name, kind: 'custom' });
  }
  for (const s of cfg.subscriptions || []) {
    list.push({ id: s.id, name: s.name, kind: 'sub', sub: s });
  }
  return list;
}

function getGroupName(gid) {
  if (!gid || gid === 'default') return appState?.config?.default_group_name || 'Default';
  if (gid === 'cross') return 'Cross-Group';
  const found = getOrderedGroups().find((g) => g.id === gid);
  return found ? found.name : 'Default';
}

function suggestSmartLbName(ids) {
  if (!appState?.config || ids.length === 0) return '';
  const gids = [];
  for (const id of ids) {
    const p = appState.config.profiles.find((x) => x.id === id);
    if (p) {
      const g = effectiveGroupId(p);
      if (!gids.includes(g)) gids.push(g);
    }
  }
  const gnames = gids.map((g) => getGroupName(g));
  if (gnames.length === 1) {
    const existingCnt = (appState.config.load_balancers || []).filter(
      (lb) => !lb.auto_generated && lb.group_id === gids[0]
    ).length + 1;
    return `LB · ${gnames[0]} #${existingCnt} (${ids.length})`;
  }
  if (gnames.length === 2) {
    return `LB · ${gnames[0]} + ${gnames[1]} (${ids.length})`;
  }
  if (gnames.length > 2) {
    return `LB · ${gnames[0]} + ${gnames[1]}+ (${ids.length})`;
  }
  return `Load Balancer (${ids.length})`;
}

function closeAllHeaderMenus(exceptId = null) {
  ['dd-tunnel-menu', 'dd-tools-menu'].forEach((id) => {
    if (id !== exceptId) $(id)?.classList.add('hidden');
  });
}

function toggleHeaderMenu(menuId) {
  const el = $(menuId);
  const willOpen = el.classList.contains('hidden');
  closeAllHeaderMenus(menuId);
  el.classList.toggle('hidden', !willOpen);
}

document.addEventListener('click', (e) => {
  if (!e.target.closest('.dd-wrap')) {
    closeAllHeaderMenus();
  }
});

function resolveEffectiveTheme(themeMode, backendPrefersDark) {
  if (themeMode === 'light') return 'light';
  if (themeMode === 'dark') return 'dark';
  if (typeof backendPrefersDark === 'boolean') {
    return backendPrefersDark ? 'dark' : 'light';
  }
  if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
    return 'light';
  }
  return 'dark';
}

function applyAppearance(cfg, sysDark) {
  const skin = ['manjaro', 'win11', 'macos'].includes(cfg.ui_skin) ? cfg.ui_skin : 'manjaro';
  const tmode = ['system', 'dark', 'light'].includes(cfg.theme_mode) ? cfg.theme_mode : 'system';
  const resolved = resolveEffectiveTheme(tmode, sysDark);

  document.documentElement.setAttribute('data-skin', skin);
  document.documentElement.setAttribute('data-theme', resolved);
  $('header-skin-tag').textContent = SKIN_LABELS[skin] || 'Manjaro';

  document.querySelectorAll('[data-skin-choice]').forEach((el) => {
    el.classList.toggle('active', el.getAttribute('data-skin-choice') === skin);
  });
  document.querySelectorAll('[data-tmode]').forEach((el) => {
    el.classList.toggle('active', el.getAttribute('data-tmode') === tmode);
  });
}

if (window.matchMedia) {
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', (ev) => {
    if (appState?.config?.theme_mode === 'system') {
      applyAppearance(appState.config, ev.matches);
    }
  });
}

function buildRingCss(colors) {
  if (!colors || colors.length === 0) return '#3f3f46';
  if (colors.length === 1) return colors[0];
  const step = 360 / colors.length;
  const stops = colors.map((c, idx) => {
    const start = (idx * step).toFixed(1);
    const end = ((idx + 1) * step).toFixed(1);
    return `${c} ${start}deg ${end}deg`;
  });
  return `conic-gradient(from 0deg, ${stops.join(', ')})`;
}

// Fast, zero-reflow real-time updater for Ring Colors, Active Rows & Traffic Counters
function updateLiveTelemetryDom() {
  if (!appState) return;
  const { config, last_error } = appState;
  const lbs = config.load_balancers || [];
  const activeProxy = config.profiles.find((p) => p.id === config.active_proxy_id);
  const activeLb = lbs.find((lb) => lb.enabled && lb.id === config.active_proxy_id);

  let outerColors = ['#3f3f46'];
  let innerColor = '#52525b';
  let statusText = 'Direct (Off)';
  const activeOutbounds = liveTelemetry.active_outbounds || [];
  const activeProfileIds = new Set();

  $('mp-direct').className = `mode-pill${config.mode === 'direct' ? ' active-direct' : ''}`;
  $('mp-autoswitch').className = `mode-pill${config.mode === 'auto_switch' ? ' active-auto' : ''}`;
  $('mp-tunnel').className = `mode-pill${config.mode === 'fixed' ? ' active-tunnel' : ''}`;
  $('chk-autoswitch-tun').checked = Boolean(config.auto_switch_tun);

  if (config.mode === 'auto_switch') {
    innerColor = last_error ? '#f59e0b' : '#10b981';
    const flowColors = [];
    const flowNames = [];

    for (const tag of activeOutbounds) {
      const p = config.profiles.find((x) => x.id === tag);
      if (p) {
        activeProfileIds.add(p.id);
        if (!flowColors.includes(p.color)) flowColors.push(p.color);
        if (!flowNames.includes(p.name)) flowNames.push(p.name);
      } else {
        const lb = lbs.find((x) => x.id === tag || `${x.id}-urltest` === tag);
        if (lb) {
          if (!flowColors.includes(lb.color)) flowColors.push(lb.color);
          const lbl = `⚡ ${lb.name}`;
          if (!flowNames.includes(lbl)) flowNames.push(lbl);
        }
      }
    }

    outerColors = flowColors.length > 0 ? flowColors : ['#dc2626'];
    $('mp-tunnel-label').textContent = 'Tunnel ▾';
    const baseMode = config.auto_switch_tun ? 'Auto-Switch (TUN)' : 'Auto-Switch (SysProxy)';
    statusText = flowNames.length > 0
      ? `${baseMode} · Live: ${flowNames.slice(0, 3).join(' + ')}`
      : baseMode;
  } else if (config.mode === 'fixed') {
    innerColor = last_error ? '#f59e0b' : '#10b981';
    if (activeLb) {
      outerColors = [activeLb.color];
      $('mp-tunnel-label').textContent = `Tunnel: ⚡ ${activeLb.name} ▾`;
      statusText = `[LB] ⚡ ${activeLb.name} (${activeLb.proxy_ids.length} nodes)`;
      for (const tag of activeOutbounds) {
        if (config.profiles.some((x) => x.id === tag)) activeProfileIds.add(tag);
      }
    } else if (activeProxy) {
      outerColors = [activeProxy.color];
      $('mp-tunnel-label').textContent = `Tunnel: ${activeProxy.name} ▾`;
      statusText = `[${getGroupName(effectiveGroupId(activeProxy))}] ${activeProxy.name}`;
      if (activeOutbounds.includes(activeProxy.id)) activeProfileIds.add(activeProxy.id);
    }
  } else {
    $('mp-tunnel-label').textContent = 'Tunnel ▾';
  }

  const ringCss = buildRingCss(outerColors);
  if (ringCss !== prevRingCss) {
    prevRingCss = ringCss;
    $('tray-preview').style.background = ringCss;
    $('footer-dot').style.background = outerColors[0] || '#52525b';
  }
  $('tray-preview-inner').style.background = innerColor;
  $('footer-status').textContent = statusText;

  // Update live row active-flow borders
  const sig = `${config.mode}|${[...activeProfileIds].join(',')}`;
  if (sig !== prevActiveSig) {
    prevActiveSig = sig;
    document.querySelectorAll('tr[data-pid]').forEach((tr) => {
      tr.classList.toggle('live-flow-row', activeProfileIds.has(tr.getAttribute('data-pid')));
    });
  }

  // Update visible per-proxy & per-LB Traffic cells without rebuilding table
  document.querySelectorAll('[data-traffic-pid]').forEach((td) => {
    const pid = td.getAttribute('data-traffic-pid');
    const [u, d] = getProfileTraffic(pid);
    const txt = formatTrafficPair(u, d);
    if (td.textContent !== txt) td.textContent = txt;
  });
  document.querySelectorAll('[data-traffic-lbid]').forEach((td) => {
    const lbid = td.getAttribute('data-traffic-lbid');
    const lb = lbs.find((x) => x.id === lbid);
    if (lb) {
      const [u, d] = getLbTraffic(lb);
      const txt = formatTrafficPair(u, d);
      if (td.textContent !== txt) td.textContent = txt;
    }
  });
}

async function refreshState() {
  appState = await api('/api/state');
  if (appState.telemetry) liveTelemetry = appState.telemetry;
  if (appState.latencies) {
    for (const [pid, ms] of Object.entries(appState.latencies)) {
      if (!latencyMap.has(pid) || latencyMap.get(pid)?.ok) {
        latencyMap.set(pid, { ok: true, delay_ms: ms });
      }
    }
  }
  const [logRes, coreRes] = await Promise.all([api('/api/logs'), api('/api/core-logs')]);
  logs = logRes.logs || [];
  coreLogs = coreRes.lines || [];
  renderAll();
}

function renderAll() {
  const { config, last_error, system_prefers_dark, desktop_shortcut_exists, whitedns_desktop_available } = appState;
  applyAppearance(config, system_prefers_dark);

  const groups = getOrderedGroups();
  $('cnt-proxies').textContent = String(config.profiles.length);
  $('cnt-groups').textContent = String(groups.length);
  $('cnt-rules').textContent = String(config.rules.length);
  $('cnt-logs').textContent = String(logs.length);

  $('desktop-btn-label').textContent = desktop_shortcut_exists
    ? '✓ Desktop Shortcut Installed'
    : '+ Add Shortcut to Desktop';
  $('set-shortcut-status').textContent = desktop_shortcut_exists
    ? '✓ Shortcut is installed on Desktop & Application Menu (click to update)'
    : 'Create launcher icon on Desktop & Application Menu';

  $('wdns-detect-banner').classList.toggle('hidden', !whitedns_desktop_available);

  const errEl = $('error-banner');
  if (last_error) {
    errEl.textContent = `Core Error: ${last_error}`;
    errEl.classList.remove('hidden');
  } else {
    errEl.classList.add('hidden');
  }

  // Clean stale selections
  const validPids = new Set(config.profiles.map((p) => p.id));
  groupSelectedIds.forEach((id) => { if (!validPids.has(id)) groupSelectedIds.delete(id); });
  crossSelectedIds.forEach((id) => { if (!validPids.has(id)) crossSelectedIds.delete(id); });

  prevRingCss = '';
  prevActiveSig = '';
  renderTunnelMenu(config);
  renderTestTargetSelectors();

  const dedicatedCount = config.profiles.filter((p) => p.local_port_enabled && p.local_port).length;
  $('footer-ports').textContent =
    dedicatedCount > 0
      ? `Mixed: 127.0.0.1:${config.mixed_port} · Dedicated: ${dedicatedCount}`
      : `Mixed: 127.0.0.1:${config.mixed_port}`;

  renderFooterTraffic();
  renderGroupTabs();
  renderCurrentProxiesView();
  updateLiveTelemetryDom();
  renderRules();
  renderConnections();
  renderCoreLogs();
  renderGroupsModalList();
  renderTargetsModalList();
  renderSettings();
}

function renderTunnelMenu(config) {
  const enabledLbs = (config.load_balancers || []).filter((lb) => lb.enabled && lb.proxy_ids.length > 0);
  const lbSec = $('dd-lb-section');
  const lbList = $('dd-tunnel-lbs');
  lbList.innerHTML = '';

  if (enabledLbs.length > 0) {
    lbSec.classList.remove('hidden');
    for (const lb of enabledLbs) {
      const active = config.mode === 'fixed' && config.active_proxy_id === lb.id;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `dd-item${active ? ' active' : ''}`;
      btn.innerHTML = `<span style="display:flex;align-items:center;gap:6px;overflow:hidden;text-overflow:ellipsis"><span class="dot" style="background:${lb.color}"></span><span class="pname"></span></span><span class="mono" style="font-size:11px;color:var(--text-muted)">${active ? '✓' : `${lb.proxy_ids.length} nodes`}</span>`;
      btn.querySelector('.pname').textContent = `⚡ ${lb.name}`;
      btn.onclick = async () => {
        closeAllHeaderMenus();
        await activateTunnelTarget(lb.id);
      };
      lbList.appendChild(btn);
    }
  } else {
    lbSec.classList.add('hidden');
  }

  const list = $('dd-tunnel-proxies');
  list.innerHTML = '';
  for (const p of config.profiles) {
    const active = config.mode === 'fixed' && config.active_proxy_id === p.id;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `dd-item${active ? ' active' : ''}`;
    const lat = latencyMap.get(p.id);
    const pingTxt = lat?.ok ? `${lat.delay_ms}ms` : protoLabel(p.protocol);
    btn.innerHTML = `<span style="display:flex;align-items:center;gap:6px;overflow:hidden;text-overflow:ellipsis"><span class="dot" style="background:${p.color}"></span><span class="pname"></span></span><span class="mono" style="font-size:11px;color:var(--text-muted)">${active ? '✓' : pingTxt}</span>`;
    btn.querySelector('.pname').textContent = p.name;
    btn.onclick = async () => {
      closeAllHeaderMenus();
      await activateTunnelTarget(p.id);
    };
    list.appendChild(btn);
  }
}

async function activateTunnelTarget(targetId) {
  try {
    const isAlreadyActive = appState.config.mode === 'fixed' && appState.config.active_proxy_id === targetId;
    if (isAlreadyActive) {
      await api('/api/mode', { method: 'POST', body: { mode: 'direct' } });
    } else {
      const res = await api('/api/mode', {
        method: 'POST',
        body: { mode: 'fixed', active_proxy_id: targetId }
      });
      if (res.error) showToast(res.error);
    }
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
}

function renderTestTargetSelectors() {
  const targets = appState.config.test_targets || [];
  const activeId = appState.config.active_test_target_id;
  for (const selId of ['test-target-select', 'set-active-target']) {
    const sel = $(selId);
    sel.innerHTML = '';
    for (const t of targets) {
      const opt = document.createElement('option');
      opt.value = t.id;
      opt.textContent = `🎯 ${t.name}`;
      sel.appendChild(opt);
    }
    if (activeId) sel.value = activeId;
  }
}

function renderFooterTraffic() {
  const dnSpeed = formatBytes(liveTelemetry.down_bytes_per_sec || 0);
  const upSpeed = formatBytes(liveTelemetry.up_bytes_per_sec || 0);
  const dnTot = formatBytes(liveTelemetry.total_download || 0);
  const upTot = formatBytes(liveTelemetry.total_upload || 0);
  $('footer-traffic').textContent = `Proxy / Direct: ↑ ${upSpeed}/s  ↓ ${dnSpeed}/s   |   Session: ↑ ${upTot}  ↓ ${dnTot}`;
}

// ==========================================================================
// GROUP TABS & STANDARD GROUP VIEW (With Row #1 Auto-LB + Expandable LBs!)
// ==========================================================================
function renderGroupTabs() {
  const groups = getOrderedGroups();
  const lbs = appState.config.load_balancers || [];

  const validIds = new Set([...groups.map((g) => g.id), '__lbs__']);
  if (!validIds.has(activeGroupTab)) activeGroupTab = 'default';

  const tabsEl = $('group-tabs');
  tabsEl.innerHTML = '';

  for (const g of groups) {
    const count = appState.config.profiles.filter((p) => effectiveGroupId(p) === g.id).length;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `group-tab${activeGroupTab === g.id ? ' active' : ''}`;
    btn.textContent = `${g.name} (${count})`;
    btn.title = 'Click to open group · Double-click to rename';
    btn.onclick = () => {
      if (activeGroupTab !== g.id) {
        activeGroupTab = g.id;
        groupSelectedIds.clear();
        renderGroupTabs();
        renderCurrentProxiesView();
        prevActiveSig = '';
        updateLiveTelemetryDom();
      }
    };
    btn.ondblclick = () => openRenameGroupModal(g.id, g.name);
    tabsEl.appendChild(btn);
  }

  // Dedicated "⚡ Load Balancers" Tab
  const lbTab = document.createElement('button');
  lbTab.type = 'button';
  lbTab.className = `group-tab lb-hub-tab${activeGroupTab === '__lbs__' ? ' active' : ''}`;
  lbTab.textContent = `⚡ Load Balancers (${lbs.length})`;
  lbTab.onclick = () => {
    activeGroupTab = '__lbs__';
    renderGroupTabs();
    renderCurrentProxiesView();
    prevActiveSig = '';
    updateLiveTelemetryDom();
  };
  tabsEl.appendChild(lbTab);

  // Quick "+" Tab to create group / subscription
  const plusTab = document.createElement('button');
  plusTab.type = 'button';
  plusTab.className = 'group-tab';
  plusTab.style.padding = '0 10px';
  plusTab.title = 'Add Group or Subscription';
  plusTab.textContent = '+';
  plusTab.onclick = () => $('groups-modal').classList.remove('hidden');
  tabsEl.appendChild(plusTab);
}

function renderCurrentProxiesView() {
  const isLbHub = activeGroupTab === '__lbs__';
  $('standard-group-view').classList.toggle('hidden', isLbHub);
  $('lb-hub-view').classList.toggle('hidden', !isLbHub);

  if (isLbHub) {
    renderLbHubView();
  } else {
    renderStandardGroupInfoStrip();
    renderStandardGroupTable();
  }
}

function renderStandardGroupInfoStrip() {
  const groups = getOrderedGroups();
  const cur = groups.find((g) => g.id === activeGroupTab) || groups[0];
  $('gis-name').textContent = cur.name;
  $('btn-rename-current-group').onclick = () => openRenameGroupModal(cur.id, cur.name);

  const subMeta = $('gis-sub-meta');
  if (cur.kind === 'sub' && cur.sub) {
    const sub = cur.sub;
    subMeta.classList.remove('hidden');
    const used = (sub.upload_bytes || 0) + (sub.download_bytes || 0);
    const barWrap = $('sub-strip-bar-wrap');
    if (sub.total_bytes && sub.total_bytes > 0) {
      const pct = Math.min(100, (used / sub.total_bytes) * 100);
      barWrap.classList.remove('hidden');
      $('sub-strip-bar-fill').style.width = `${pct.toFixed(1)}%`;
      $('sub-strip-usage').textContent = `${formatBytes(used)} / ${formatBytes(sub.total_bytes)} · ${pct.toFixed(0)}%`;
    } else {
      barWrap.classList.add('hidden');
      $('sub-strip-usage').textContent = used > 0 ? `Used: ${formatBytes(used)}` : 'Subscription';
    }

    if (sub.expire_timestamp) {
      const diffMs = sub.expire_timestamp * 1000 - Date.now();
      const days = Math.floor(diffMs / 86400000);
      const hours = Math.max(0, Math.floor((diffMs % 86400000) / 3600000));
      $('sub-strip-expire').textContent = diffMs >= 0 ? `⏳ ${days}d ${hours}h left` : 'Expired';
    } else {
      $('sub-strip-expire').textContent = 'Unlimited';
    }

    $('sub-strip-refresh').onclick = async () => {
      $('sub-strip-refresh').disabled = true;
      const res = await api(`/api/subscriptions/${sub.id}/refresh`, { method: 'POST' });
      $('sub-strip-refresh').disabled = false;
      showToast(res.ok ? `Updated (${res.nodes_count} nodes)` : res.error || 'Update failed');
      await refreshState();
    };
  } else {
    subMeta.classList.add('hidden');
  }

  updateGroupSelectionButtonLabel();
}

function updateGroupSelectionButtonLabel() {
  const n = groupSelectedIds.size;
  $('lbl-lb-selection').textContent =
    n > 0 ? `⚡ + Load Balance Selected (${n})` : '⚡ + New Load Balance';
}

function getLbBestLatency(lb) {
  let best = null;
  let anyPending = false;
  for (const pid of lb.proxy_ids || []) {
    const lat = latencyMap.get(pid);
    if (lat?.pending) anyPending = true;
    if (lat?.ok && (best === null || lat.delay_ms < best)) {
      best = lat.delay_ms;
    }
  }
  return { best, anyPending };
}

async function testLoadBalancerMembers(lb) {
  const targetId = $('test-target-select').value;
  for (const pid of lb.proxy_ids) {
    latencyMap.set(pid, { pending: true });
  }
  renderCurrentProxiesView();
  await Promise.all(
    lb.proxy_ids.map(async (pid) => {
      try {
        const res = await api(`/api/profiles/${pid}/test`, {
          method: 'POST',
          body: { target_id: targetId }
        });
        latencyMap.set(pid, res);
      } catch (e) {
        latencyMap.set(pid, { ok: false, error: e.message });
      }
      renderCurrentProxiesView();
    })
  );
}

function appendExpandedLbMemberRows(tbody, lb, colCount, showGroupBadge) {
  const profMap = new Map(appState.config.profiles.map((p) => [p.id, p]));
  lb.proxy_ids.forEach((pid, mIdx) => {
    const p = profMap.get(pid);
    if (!p) return;
    const subTr = document.createElement('tr');
    subTr.className = 'lb-sub-row';
    subTr.setAttribute('data-pid', p.id);
    subTr.style.setProperty('--row-color', p.color);

    if (colCount === 8 && !showGroupBadge) {
      // Standard Group Table (8 cols: chk, #, Type, Address, Name, Latency, Traffic, Actions)
      const tdEmpty = document.createElement('td');
      const tdIdx = document.createElement('td');
      tdIdx.innerHTML = `<span class="idx-cell"><span class="muted-inline">↳</span><span class="dot" style="background:${p.color}"></span><span class="mono">${mIdx + 1}</span></span>`;

      const tdType = document.createElement('td');
      tdType.innerHTML = `<span class="proto-tag">${protoLabel(p.protocol)}</span>`;

      const tdAddr = document.createElement('td');
      tdAddr.className = 'mono';
      tdAddr.textContent = p.protocol === 'white_dns' ? (p.wdns_domains || p.server) : `${p.server}:${p.port}`;

      const tdName = document.createElement('td');
      const gname = getGroupName(effectiveGroupId(p));
      tdName.innerHTML = `<span class="grp-badge" style="margin-right:6px"></span><span class="mname"></span>`;
      tdName.querySelector('.grp-badge').textContent = gname;
      tdName.querySelector('.mname').textContent = p.name;

      const tdLat = document.createElement('td');
      tdLat.className = 'latency-cell mono';
      const lat = latencyMap.get(p.id);
      if (lat?.ok) {
        tdLat.classList.add(lat.delay_ms < 260 ? 'lat-fast' : 'lat-good');
        tdLat.textContent = `${lat.delay_ms} ms`;
      } else {
        tdLat.classList.add('lat-idle');
        tdLat.textContent = lat?.pending ? '...' : 'Test';
      }
      tdLat.onclick = (ev) => { ev.stopPropagation(); testSingleProxy(p.id); };

      const tdTraf = document.createElement('td');
      tdTraf.className = 'mono';
      tdTraf.setAttribute('data-traffic-pid', p.id);
      const [u, d] = getProfileTraffic(p.id);
      tdTraf.textContent = formatTrafficPair(u, d);

      const tdAct = document.createElement('td');
      if (!lb.auto_generated && lb.proxy_ids.length > 1) {
        const btnRem = document.createElement('button');
        btnRem.className = 'btn btn-danger btn-table';
        btnRem.textContent = 'Remove';
        btnRem.onclick = async (ev) => {
          ev.stopPropagation();
          const nextIds = lb.proxy_ids.filter((id) => id !== p.id);
          await api('/api/load-balancers', {
            method: 'POST',
            body: { id: lb.id, proxy_ids: nextIds }
          });
          await refreshState();
        };
        tdAct.appendChild(btnRem);
      }

      subTr.append(tdEmpty, tdIdx, tdType, tdAddr, tdName, tdLat, tdTraf, tdAct);
    } else {
      // All-LBs Hub Table (8 cols: #, Scope, Strategy/Type, Name, Addr/Members, Latency, Traffic, Actions)
      const tdIdx = document.createElement('td');
      tdIdx.innerHTML = `<span class="idx-cell"><span class="muted-inline">↳</span><span class="dot" style="background:${p.color}"></span><span class="mono">${mIdx + 1}</span></span>`;

      const tdGrp = document.createElement('td');
      const gb = document.createElement('span');
      gb.className = 'grp-badge';
      gb.textContent = getGroupName(effectiveGroupId(p));
      tdGrp.appendChild(gb);

      const tdType = document.createElement('td');
      tdType.innerHTML = `<span class="proto-tag">${protoLabel(p.protocol)}</span>`;

      const tdName = document.createElement('td');
      tdName.textContent = p.name;

      const tdAddr = document.createElement('td');
      tdAddr.className = 'mono';
      tdAddr.textContent = p.protocol === 'white_dns' ? (p.wdns_domains || p.server) : `${p.server}:${p.port}`;

      const tdLat = document.createElement('td');
      tdLat.className = 'latency-cell mono';
      const lat = latencyMap.get(p.id);
      if (lat?.ok) {
        tdLat.classList.add(lat.delay_ms < 260 ? 'lat-fast' : 'lat-good');
        tdLat.textContent = `${lat.delay_ms} ms`;
      } else {
        tdLat.classList.add('lat-idle');
        tdLat.textContent = lat?.pending ? '...' : 'Test';
      }
      tdLat.onclick = (ev) => { ev.stopPropagation(); testSingleProxy(p.id); };

      const tdTraf = document.createElement('td');
      tdTraf.className = 'mono';
      tdTraf.setAttribute('data-traffic-pid', p.id);
      const [u, d] = getProfileTraffic(p.id);
      tdTraf.textContent = formatTrafficPair(u, d);

      const tdAct = document.createElement('td');
      if (!lb.auto_generated && lb.proxy_ids.length > 1) {
        const btnRem = document.createElement('button');
        btnRem.className = 'btn btn-danger btn-table';
        btnRem.textContent = 'Remove';
        btnRem.onclick = async (ev) => {
          ev.stopPropagation();
          const nextIds = lb.proxy_ids.filter((id) => id !== p.id);
          await api('/api/load-balancers', {
            method: 'POST',
            body: { id: lb.id, proxy_ids: nextIds }
          });
          await refreshState();
        };
        tdAct.appendChild(btnRem);
      }

      subTr.append(tdIdx, tdGrp, tdType, tdName, tdAddr, tdLat, tdTraf, tdAct);
    }

    tbody.appendChild(subTr);
  });
}

function getGroupProxies(gid) {
  const q = $('proxy-filter').value.trim().toLowerCase();
  const list = appState.config.profiles.filter((p) => {
    if (effectiveGroupId(p) !== gid) return false;
    if (q && !`${p.name} ${p.server}:${p.port} ${p.protocol} ${p.wdns_domains || ''}`.toLowerCase().includes(q)) {
      return false;
    }
    return true;
  });

  if (sortField) {
    list.sort((a, b) => {
      let cmp = 0;
      if (sortField === 'name') cmp = a.name.localeCompare(b.name);
      else if (sortField === 'protocol') cmp = a.protocol.localeCompare(b.protocol);
      else if (sortField === 'latency') {
        const la = latencyMap.get(a.id);
        const lb = latencyMap.get(b.id);
        cmp = (la?.ok ? la.delay_ms : 999999) - (lb?.ok ? lb.delay_ms : 999999);
      }
      return sortAsc ? cmp : -cmp;
    });
  }
  return list;
}

function renderStandardGroupTable() {
  const { config } = appState;
  const tbody = $('proxies-tbody');
  tbody.innerHTML = '';

  const q = $('proxy-filter').value.trim().toLowerCase();
  const groupLbs = (config.load_balancers || [])
    .filter((lb) => lb.group_id === activeGroupTab)
    .filter((lb) => !q || lb.name.toLowerCase().includes(q) || 'load balance'.includes(q))
    .sort((a, b) => (b.auto_generated ? 1 : 0) - (a.auto_generated ? 1 : 0));

  const proxies = getGroupProxies(activeGroupTab);
  const allGroupProfileIds = proxies.map((p) => p.id);
  $('chk-select-all-group').checked =
    allGroupProfileIds.length > 0 && allGroupProfileIds.every((id) => groupSelectedIds.has(id));

  if (groupLbs.length === 0 && proxies.length === 0) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td colspan="8" style="text-align:center; padding:34px; color:var(--text-muted)">No configs in this group yet. Click "+ Add Config" or "Import URI" above.</td>`;
    tbody.appendChild(tr);
    return;
  }

  let rowNum = 1;

  // 1. Render Group Load Balancer Virtual Proxy Rows FIRST (Row #1 = Auto-LB if > 2 configs, then manual LBs!)
  for (const lb of groupLbs) {
    const isTunActive = config.mode === 'fixed' && config.active_proxy_id === lb.id;
    const isExpanded = expandedLbIds.has(lb.id);
    const tr = document.createElement('tr');
    tr.className = `lb-proxy-row${isTunActive ? ' active-row' : ''}`;
    tr.title = 'Click row to show/hide member configs · Double-click to Tunnel';
    tr.onclick = (ev) => {
      if (ev.target.closest('button, input, select')) return;
      if (isExpanded) expandedLbIds.delete(lb.id);
      else expandedLbIds.add(lb.id);
      renderStandardGroupTable();
    };
    tr.ondblclick = (ev) => {
      if (ev.target.closest('button, input, select')) return;
      activateTunnelTarget(lb.id);
    };

    const tdChk = document.createElement('td');
    tdChk.style.textAlign = 'center';
    tdChk.innerHTML = `<span class="lb-expand-caret">${isExpanded ? '▾' : '▸'}</span>`;

    const tdIdx = document.createElement('td');
    tdIdx.innerHTML = `<span class="idx-cell"><span class="dot" style="background:${lb.color}"></span><span class="mono">${isTunActive ? '✓' : rowNum++}</span></span>`;

    const tdType = document.createElement('td');
    tdType.innerHTML = `<span class="proto-tag proto-lb">${lb.auto_generated ? '⚡ Auto LB' : '⚡ Load Balance'}</span>`;

    const tdAddr = document.createElement('td');
    tdAddr.className = 'mono';
    tdAddr.textContent = `${lb.proxy_ids.length} configs · ${STRATEGY_SHORT[lb.strategy] || lb.strategy}`;

    const tdName = document.createElement('td');
    tdName.className = 'name-cell';
    const nameWrap = document.createElement('div');
    nameWrap.style.cssText = 'display:flex; align-items:center; gap:6px;';
    const nameSpan = document.createElement('span');
    nameSpan.textContent = lb.name;
    const btnRen = document.createElement('button');
    btnRen.type = 'button';
    btnRen.className = 'btn btn-ghost btn-table';
    btnRen.textContent = '✎';
    btnRen.title = 'Rename Load Balancer';
    btnRen.onclick = (ev) => {
      ev.stopPropagation();
      openRenameLbModal(lb);
    };
    nameWrap.append(nameSpan, btnRen);
    tdName.appendChild(nameWrap);

    const tdLat = document.createElement('td');
    tdLat.className = 'latency-cell mono';
    const { best, anyPending } = getLbBestLatency(lb);
    if (anyPending) {
      tdLat.classList.add('lat-idle');
      tdLat.textContent = '...';
    } else if (best !== null) {
      tdLat.classList.add(best < 260 ? 'lat-fast' : 'lat-good');
      tdLat.textContent = `${best} ms`;
    } else {
      tdLat.classList.add('lat-idle');
      tdLat.textContent = 'Test';
    }
    tdLat.onclick = (ev) => {
      ev.stopPropagation();
      testLoadBalancerMembers(lb);
    };

    const tdTraf = document.createElement('td');
    tdTraf.className = 'mono';
    tdTraf.setAttribute('data-traffic-lbid', lb.id);
    const [lu, ld] = getLbTraffic(lb);
    tdTraf.textContent = formatTrafficPair(lu, ld);

    const tdAct = document.createElement('td');
    const actWrap = document.createElement('div');
    actWrap.className = 'row-actions';

    const btnTun = document.createElement('button');
    btnTun.className = isTunActive ? 'btn btn-primary btn-table' : 'btn btn-table';
    btnTun.textContent = isTunActive ? 'Tunnel ●' : 'Tunnel';
    btnTun.onclick = (ev) => {
      ev.stopPropagation();
      activateTunnelTarget(lb.id);
    };

    const btnEdit = document.createElement('button');
    btnEdit.className = 'btn btn-table';
    btnEdit.textContent = 'Edit';
    btnEdit.onclick = (ev) => {
      ev.stopPropagation();
      openLbModal(lb);
    };

    actWrap.append(btnTun, btnEdit);

    if (!lb.auto_generated) {
      const btnDel = document.createElement('button');
      btnDel.className = 'btn btn-danger btn-table';
      btnDel.textContent = '✕';
      btnDel.onclick = async (ev) => {
        ev.stopPropagation();
        await api(`/api/load-balancers/${encodeURIComponent(lb.id)}`, { method: 'DELETE' });
        await refreshState();
      };
      actWrap.appendChild(btnDel);
    }

    tdAct.appendChild(actWrap);
    tr.append(tdChk, tdIdx, tdType, tdAddr, tdName, tdLat, tdTraf, tdAct);
    tbody.appendChild(tr);

    if (isExpanded) {
      appendExpandedLbMemberRows(tbody, lb, 8, false);
    }
  }

  // 2. Render Individual Proxy Configs in this Group
  for (const p of proxies) {
    const isTunActive = config.mode === 'fixed' && config.active_proxy_id === p.id;
    const tr = document.createElement('tr');
    tr.setAttribute('data-pid', p.id);
    tr.style.setProperty('--row-color', p.color);
    if (isTunActive) tr.classList.add('active-row');
    tr.ondblclick = (ev) => {
      if (ev.target.closest('button, input, select')) return;
      activateTunnelTarget(p.id);
    };

    const tdChk = document.createElement('td');
    tdChk.style.textAlign = 'center';
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = groupSelectedIds.has(p.id);
    chk.title = 'Select to create a Load Balancer proxy';
    chk.onchange = () => {
      if (chk.checked) groupSelectedIds.add(p.id);
      else groupSelectedIds.delete(p.id);
      updateGroupSelectionButtonLabel();
    };
    tdChk.appendChild(chk);

    const tdIdx = document.createElement('td');
    tdIdx.innerHTML = `<span class="idx-cell"><span class="dot" style="background:${p.color}"></span><span class="mono">${isTunActive ? '✓' : rowNum++}</span></span>`;

    const tdType = document.createElement('td');
    const ptag = document.createElement('span');
    let extraCls = '';
    if (p.protocol === 'white_dns') extraCls = ' proto-whitedns';
    else if (['hysteria2', 'hysteria', 'tuic'].includes(p.protocol)) extraCls = ' proto-quic';
    else if (p.protocol === 'wireguard') extraCls = ' proto-wg';
    ptag.className = `proto-tag${extraCls}`;
    ptag.textContent = protoLabel(p.protocol);
    tdType.appendChild(ptag);

    const tdAddr = document.createElement('td');
    tdAddr.className = 'mono';
    tdAddr.textContent = p.protocol === 'white_dns'
      ? (p.wdns_domains || p.server)
      : `${p.server}:${p.port}`;
    if (p.local_port_enabled && p.local_port) {
      const badge = document.createElement('span');
      badge.className = 'port-pill';
      badge.textContent = `:${p.local_port}`;
      badge.title = `Dedicated proxy listening on 127.0.0.1:${p.local_port}`;
      tdAddr.appendChild(badge);
    }

    const tdName = document.createElement('td');
    tdName.className = 'name-cell';
    tdName.textContent = p.name;

    const tdLat = document.createElement('td');
    tdLat.className = 'latency-cell mono';
    const lat = latencyMap.get(p.id);
    if (!lat) {
      tdLat.classList.add('lat-idle');
      tdLat.textContent = 'Test';
    } else if (lat.pending) {
      tdLat.classList.add('lat-idle');
      tdLat.textContent = '...';
    } else if (lat.ok) {
      tdLat.classList.add(lat.delay_ms < 260 ? 'lat-fast' : 'lat-good');
      tdLat.textContent = `${lat.delay_ms} ms`;
    } else {
      tdLat.classList.add('lat-bad');
      tdLat.textContent = 'Unavailable';
      tdLat.title = lat.error || 'Failed';
    }
    tdLat.onclick = () => testSingleProxy(p.id);

    const tdTraf = document.createElement('td');
    tdTraf.className = 'mono';
    tdTraf.setAttribute('data-traffic-pid', p.id);
    const [pu, pd] = getProfileTraffic(p.id);
    tdTraf.textContent = formatTrafficPair(pu, pd);

    const tdAct = document.createElement('td');
    const actWrap = document.createElement('div');
    actWrap.className = 'row-actions';

    const btnTun = document.createElement('button');
    btnTun.className = isTunActive ? 'btn btn-primary btn-table' : 'btn btn-table';
    btnTun.textContent = isTunActive ? 'Tunnel ●' : 'Tunnel';
    btnTun.onclick = () => activateTunnelTarget(p.id);

    const btnPort = document.createElement('button');
    btnPort.className = 'btn btn-table';
    btnPort.textContent = 'Port';
    if (p.local_port_enabled) btnPort.style.color = '#22c55e';
    btnPort.onclick = () => openPortModal(p);

    const btnCopy = document.createElement('button');
    btnCopy.className = 'btn btn-table';
    btnCopy.textContent = '📋';
    btnCopy.title = 'Copy URI';
    btnCopy.onclick = async () => {
      try {
        const res = await api(`/api/profiles/${encodeURIComponent(p.id)}/uri`);
        await navigator.clipboard.writeText(res.uri);
        showToast('Copied config URI');
      } catch (e) {
        showToast(e.message);
      }
    };

    const btnEdit = document.createElement('button');
    btnEdit.className = 'btn btn-table';
    btnEdit.textContent = 'Edit';
    btnEdit.onclick = () => openProxyModal(p);

    const btnDel = document.createElement('button');
    btnDel.className = 'btn btn-danger btn-table';
    btnDel.textContent = '✕';
    btnDel.onclick = async () => {
      await api(`/api/profiles/${p.id}`, { method: 'DELETE' });
      await refreshState();
    };

    actWrap.append(btnTun, btnPort, btnCopy, btnEdit, btnDel);
    tdAct.appendChild(actWrap);

    tr.append(tdChk, tdIdx, tdType, tdAddr, tdName, tdLat, tdTraf, tdAct);
    tbody.appendChild(tr);
  }
}

// ==========================================================================
// DEDICATED "⚡ LOAD BALANCERS" HUB VIEW (All LBs + All Configs Across Groups)
// ==========================================================================
function renderLbHubView() {
  const { config } = appState;
  const q = $('proxy-filter').value.trim().toLowerCase();
  const lbs = (config.load_balancers || []).filter(
    (lb) => !q || `${lb.name} ${getGroupName(lb.group_id)}`.toLowerCase().includes(q)
  );

  // 1. Top Table: All Load Balancer Proxies
  const lbTbody = $('all-lbs-tbody');
  lbTbody.innerHTML = '';

  if (lbs.length === 0) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td colspan="8" style="text-align:center; padding:24px; color:var(--text-muted)">No Load Balancers yet. Select configs across any groups below and click "⚡ Create Load Balancer"!</td>`;
    lbTbody.appendChild(tr);
  } else {
    lbs.forEach((lb, idx) => {
      const isTunActive = config.mode === 'fixed' && config.active_proxy_id === lb.id;
      const isExpanded = expandedLbIds.has(lb.id);
      const tr = document.createElement('tr');
      tr.className = `lb-proxy-row${isTunActive ? ' active-row' : ''}`;
      tr.onclick = (ev) => {
        if (ev.target.closest('button, input, select')) return;
        if (isExpanded) expandedLbIds.delete(lb.id);
        else expandedLbIds.add(lb.id);
        renderLbHubView();
      };
      tr.ondblclick = (ev) => {
        if (ev.target.closest('button, input, select')) return;
        activateTunnelTarget(lb.id);
      };

      const tdIdx = document.createElement('td');
      tdIdx.innerHTML = `<span class="idx-cell"><span class="lb-expand-caret">${isExpanded ? '▾' : '▸'}</span><span class="dot" style="background:${lb.color}"></span><span class="mono">${isTunActive ? '✓' : idx + 1}</span></span>`;

      const tdScope = document.createElement('td');
      const scopeBadge = document.createElement('span');
      scopeBadge.className = 'grp-badge';
      scopeBadge.textContent = lb.auto_generated
        ? `Auto · ${getGroupName(lb.group_id)}`
        : getGroupName(lb.group_id);
      tdScope.appendChild(scopeBadge);

      const tdStrat = document.createElement('td');
      const stratSel = document.createElement('select');
      stratSel.className = 'select select-sm';
      stratSel.style.height = '24px';
      stratSel.innerHTML = `
        <option value="round_robin">Round-Robin</option>
        <option value="least_connections">Least-Conns</option>
        <option value="urltest">URLTest</option>
      `;
      stratSel.value = lb.strategy;
      stratSel.onclick = (ev) => ev.stopPropagation();
      stratSel.onchange = async () => {
        await api('/api/load-balancers', {
          method: 'POST',
          body: { id: lb.id, strategy: stratSel.value, proxy_ids: lb.proxy_ids }
        });
        showToast('Strategy updated');
        await refreshState();
      };
      tdStrat.appendChild(stratSel);

      const tdName = document.createElement('td');
      tdName.className = 'name-cell';
      const nWrap = document.createElement('div');
      nWrap.style.cssText = 'display:flex; align-items:center; gap:6px;';
      const nTxt = document.createElement('span');
      nTxt.textContent = lb.name;
      const bRen = document.createElement('button');
      bRen.type = 'button';
      bRen.className = 'btn btn-ghost btn-table';
      bRen.textContent = '✎';
      bRen.title = 'Edit Load Balancer Name';
      bRen.onclick = (ev) => {
        ev.stopPropagation();
        openRenameLbModal(lb);
      };
      nWrap.append(nTxt, bRen);
      tdName.appendChild(nWrap);

      const tdMem = document.createElement('td');
      tdMem.className = 'mono';
      tdMem.textContent = `${lb.proxy_ids.length} configs`;

      const tdLat = document.createElement('td');
      tdLat.className = 'latency-cell mono';
      const { best, anyPending } = getLbBestLatency(lb);
      if (anyPending) {
        tdLat.classList.add('lat-idle');
        tdLat.textContent = '...';
      } else if (best !== null) {
        tdLat.classList.add(best < 260 ? 'lat-fast' : 'lat-good');
        tdLat.textContent = `${best} ms`;
      } else {
        tdLat.classList.add('lat-idle');
        tdLat.textContent = 'Test';
      }
      tdLat.onclick = (ev) => {
        ev.stopPropagation();
        testLoadBalancerMembers(lb);
      };

      const tdTraf = document.createElement('td');
      tdTraf.className = 'mono';
      tdTraf.setAttribute('data-traffic-lbid', lb.id);
      const [lu, ld] = getLbTraffic(lb);
      tdTraf.textContent = formatTrafficPair(lu, ld);

      const tdAct = document.createElement('td');
      const actWrap = document.createElement('div');
      actWrap.className = 'row-actions';

      const btnTun = document.createElement('button');
      btnTun.className = isTunActive ? 'btn btn-primary btn-table' : 'btn btn-table';
      btnTun.textContent = isTunActive ? 'Tunnel ●' : 'Tunnel';
      btnTun.onclick = (ev) => {
        ev.stopPropagation();
        activateTunnelTarget(lb.id);
      };

      const btnEdit = document.createElement('button');
      btnEdit.className = 'btn btn-table';
      btnEdit.textContent = 'Edit';
      btnEdit.onclick = (ev) => {
        ev.stopPropagation();
        openLbModal(lb);
      };

      actWrap.append(btnTun, btnEdit);
      if (!lb.auto_generated) {
        const btnDel = document.createElement('button');
        btnDel.className = 'btn btn-danger btn-table';
        btnDel.textContent = '✕';
        btnDel.onclick = async (ev) => {
          ev.stopPropagation();
          await api(`/api/load-balancers/${encodeURIComponent(lb.id)}`, { method: 'DELETE' });
          await refreshState();
        };
        actWrap.appendChild(btnDel);
      }
      tdAct.appendChild(actWrap);

      tr.append(tdIdx, tdScope, tdStrat, tdName, tdMem, tdLat, tdTraf, tdAct);
      lbTbody.appendChild(tr);

      if (isExpanded) {
        appendExpandedLbMemberRows(lbTbody, lb, 8, true);
      }
    });
  }

  // 2. Bottom Section: Batch Group Pills + All Configs Regardless of Group
  renderGroupTogglePills('x-group-pills', crossSelectedIds, () => {
    syncCrossAutoName();
    renderLbHubView();
  });
  syncCrossAutoName();

  const allProfiles = config.profiles.filter((p) => {
    if (!q) return true;
    return `${p.name} ${p.server}:${p.port} ${p.protocol} ${getGroupName(effectiveGroupId(p))}`
      .toLowerCase()
      .includes(q);
  });

  $('x-sel-cnt').textContent = String(crossSelectedIds.size);
  $('x-chk-all').checked =
    allProfiles.length > 0 && allProfiles.every((p) => crossSelectedIds.has(p.id));

  const xTbody = $('x-all-configs-tbody');
  xTbody.innerHTML = '';

  allProfiles.forEach((p, idx) => {
    const tr = document.createElement('tr');
    tr.setAttribute('data-pid', p.id);
    tr.style.setProperty('--row-color', p.color);
    tr.style.cursor = 'pointer';

    const checked = crossSelectedIds.has(p.id);
    if (checked) tr.style.background = 'var(--lb-soft)';

    const toggleRow = () => {
      if (crossSelectedIds.has(p.id)) crossSelectedIds.delete(p.id);
      else crossSelectedIds.add(p.id);
      syncCrossAutoName();
      renderLbHubView();
    };

    tr.onclick = (ev) => {
      if (ev.target.closest('input, button')) return;
      toggleRow();
    };

    const tdChk = document.createElement('td');
    tdChk.style.textAlign = 'center';
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = checked;
    chk.onchange = toggleRow;
    tdChk.appendChild(chk);

    const tdIdx = document.createElement('td');
    tdIdx.innerHTML = `<span class="idx-cell"><span class="dot" style="background:${p.color}"></span><span class="mono">${idx + 1}</span></span>`;

    const tdGrp = document.createElement('td');
    const gb = document.createElement('span');
    gb.className = 'grp-badge';
    gb.textContent = getGroupName(effectiveGroupId(p));
    tdGrp.appendChild(gb);

    const tdType = document.createElement('td');
    tdType.innerHTML = `<span class="proto-tag">${protoLabel(p.protocol)}</span>`;

    const tdAddr = document.createElement('td');
    tdAddr.className = 'mono';
    tdAddr.textContent = p.protocol === 'white_dns' ? (p.wdns_domains || p.server) : `${p.server}:${p.port}`;

    const tdName = document.createElement('td');
    tdName.className = 'name-cell';
    tdName.textContent = p.name;

    const tdLat = document.createElement('td');
    tdLat.className = 'latency-cell mono';
    const lat = latencyMap.get(p.id);
    if (lat?.ok) {
      tdLat.classList.add(lat.delay_ms < 260 ? 'lat-fast' : 'lat-good');
      tdLat.textContent = `${lat.delay_ms} ms`;
    } else {
      tdLat.classList.add('lat-idle');
      tdLat.textContent = lat?.pending ? '...' : 'Test';
    }
    tdLat.onclick = (ev) => {
      ev.stopPropagation();
      testSingleProxy(p.id);
    };

    const tdTraf = document.createElement('td');
    tdTraf.className = 'mono';
    tdTraf.setAttribute('data-traffic-pid', p.id);
    const [pu, pd] = getProfileTraffic(p.id);
    tdTraf.textContent = formatTrafficPair(pu, pd);

    tr.append(tdChk, tdIdx, tdGrp, tdType, tdAddr, tdName, tdLat, tdTraf);
    xTbody.appendChild(tr);
  });
}

function syncCrossAutoName() {
  if (!crossNameTouched) {
    $('x-lb-name').value = suggestSmartLbName([...crossSelectedIds]);
  }
}

function renderGroupTogglePills(containerId, targetSet, onChanged) {
  const box = $(containerId);
  box.innerHTML = '';
  for (const g of getOrderedGroups()) {
    const gIds = appState.config.profiles
      .filter((p) => effectiveGroupId(p) === g.id)
      .map((p) => p.id);
    if (gIds.length === 0) continue;
    const allSelected = gIds.every((id) => targetSet.has(id));
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `grp-pill-btn${allSelected ? ' active' : ''}`;
    btn.textContent = `${allSelected ? '✓' : '+'} ${g.name} (${gIds.length})`;
    btn.title = `Batch toggle all configs in "${g.name}"`;
    btn.onclick = () => {
      if (allSelected) {
        for (const id of gIds) targetSet.delete(id);
      } else {
        for (const id of gIds) targetSet.add(id);
      }
      onChanged();
    };
    box.appendChild(btn);
  }
}

async function testSingleProxy(id) {
  const targetId = $('test-target-select').value;
  latencyMap.set(id, { pending: true });
  renderCurrentProxiesView();
  try {
    const res = await api(`/api/profiles/${id}/test`, {
      method: 'POST',
      body: { target_id: targetId }
    });
    latencyMap.set(id, res);
  } catch (e) {
    latencyMap.set(id, { ok: false, error: e.message });
  }
  renderCurrentProxiesView();
}

function openPortModal(p) {
  portModalProxyId = p.id;
  $('ptm-title').textContent = `Dedicated Port · ${p.name}`;
  $('ptm-enabled').checked = Boolean(p.local_port_enabled);
  $('ptm-port').value = p.local_port || 2080;
  $('port-modal').classList.remove('hidden');
}

// ==========================================================================
// RENAME MODAL (For Groups, Subscriptions, and Load Balancers!)
// ==========================================================================
function openRenameGroupModal(groupId, currentName) {
  $('rn-title').textContent = 'Rename Group';
  $('rn-label').textContent = 'Group Name';
  $('rn-input').value = currentName;
  renameAction = async (newName) => {
    await api('/api/groups', { method: 'POST', body: { id: groupId, name: newName } });
    showToast(`Renamed group to "${newName}"`);
  };
  $('rename-modal').classList.remove('hidden');
  setTimeout(() => $('rn-input').select(), 30);
}

function openRenameLbModal(lb) {
  $('rn-title').textContent = 'Rename Load Balancer';
  $('rn-label').textContent = 'Load Balancer Name';
  $('rn-input').value = lb.name;
  renameAction = async (newName) => {
    await api('/api/load-balancers', {
      method: 'POST',
      body: {
        id: lb.id,
        name: newName,
        name_customized: true,
        proxy_ids: lb.proxy_ids
      }
    });
    showToast(`Renamed Load Balancer to "${newName}"`);
  };
  $('rename-modal').classList.remove('hidden');
  setTimeout(() => $('rn-input').select(), 30);
}

// ==========================================================================
// LOAD BALANCER CREATE / EDIT MODAL
// ==========================================================================
function getTakenColors(excludeId = null) {
  const taken = new Set();
  for (const p of appState.config.profiles || []) {
    if (p.id !== excludeId) taken.add(p.color.toLowerCase());
  }
  for (const lb of appState.config.load_balancers || []) {
    if (lb.id !== excludeId) taken.add(lb.color.toLowerCase());
  }
  return taken;
}

function renderSwatchesInto(containerId, inputId, selectedHex, excludeId) {
  const taken = getTakenColors(excludeId);
  const box = $(containerId);
  box.innerHTML = '';
  for (const hex of PALETTE) {
    const sw = document.createElement('button');
    sw.type = 'button';
    const isTaken = taken.has(hex.toLowerCase());
    sw.className = `swatch${isTaken ? ' taken' : ''}${
      hex.toLowerCase() === selectedHex.toLowerCase() ? ' selected' : ''
    }`;
    sw.style.background = hex;
    sw.title = isTaken ? 'Already used' : hex;
    sw.disabled = isTaken;
    sw.onclick = () => {
      $(inputId).value = hex;
      renderSwatchesInto(containerId, inputId, hex, excludeId);
    };
    box.appendChild(sw);
  }
}

function renderLbModalMembers() {
  const q = $('lbm-search').value.trim().toLowerCase();
  const list = $('lbm-member-list');
  list.innerHTML = '';
  $('lbm-sel-count').textContent = String(lbmSelectedIds.size);

  if (!editingLbId && !lbmNameTouched) {
    $('lbm-name').value = suggestSmartLbName([...lbmSelectedIds]);
  }

  renderGroupTogglePills('lbm-group-pills', lbmSelectedIds, renderLbModalMembers);

  const profiles = (appState.config.profiles || []).filter(
    (p) => !q || `${p.name} ${p.server}:${p.port} ${p.protocol} ${getGroupName(effectiveGroupId(p))}`.toLowerCase().includes(q)
  );

  if (profiles.length === 0) {
    list.innerHTML = '<div class="muted" style="text-align:center;padding:18px;margin:0">No matching proxy configs.</div>';
    return;
  }

  for (const p of profiles) {
    const checked = lbmSelectedIds.has(p.id);
    const row = document.createElement('label');
    row.className = `lbm-member-row${checked ? ' checked' : ''}`;
    const lat = latencyMap.get(p.id);
    const ping = lat?.ok ? `${lat.delay_ms} ms` : protoLabel(p.protocol);
    const gname = getGroupName(effectiveGroupId(p));
    row.innerHTML = `<span style="display:flex;align-items:center;gap:7px;overflow:hidden"><input type="checkbox"><span class="dot" style="background:${p.color}"></span><span class="grp-badge"></span><span class="pname" style="font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"></span></span><span class="mono" style="font-size:11px;color:var(--text-muted)">${ping}</span>`;
    row.querySelector('.grp-badge').textContent = gname;
    row.querySelector('.pname').textContent = p.name;
    const chk = row.querySelector('input');
    chk.checked = checked;
    chk.onchange = () => {
      if (chk.checked) lbmSelectedIds.add(p.id);
      else lbmSelectedIds.delete(p.id);
      renderLbModalMembers();
    };
    list.appendChild(row);
  }
}

function openLbModal(lb = null, presetIds = null) {
  closeAllHeaderMenus();
  if ((appState.config.profiles || []).length === 0) {
    showToast('Add or import proxy configs first');
    return;
  }
  editingLbId = lb?.id || null;
  lbmNameTouched = Boolean(lb);
  $('lbm-title').textContent = lb
    ? `⚡ Edit Load Balancer: ${lb.name}`
    : '⚡ Create Load Balancer Proxy';
  $('lbm-strategy').value = lb?.strategy || 'round_robin';
  $('lbm-search').value = '';

  if (lb) {
    lbmSelectedIds = new Set(lb.proxy_ids);
    $('lbm-name').value = lb.name;
    $('lbm-members-section').classList.toggle('hidden', Boolean(lb.auto_generated));
  } else {
    $('lbm-members-section').classList.remove('hidden');
    if (presetIds && presetIds.length > 0) {
      lbmSelectedIds = new Set(presetIds);
    } else if (activeGroupTab !== '__lbs__') {
      const grpIds = appState.config.profiles
        .filter((p) => effectiveGroupId(p) === activeGroupTab)
        .map((p) => p.id);
      lbmSelectedIds = new Set(grpIds);
    } else {
      lbmSelectedIds = new Set();
    }
    $('lbm-name').value = suggestSmartLbName([...lbmSelectedIds]);
  }

  const taken = getTakenColors(editingLbId);
  const defaultColor = lb?.color || PALETTE.find((c) => !taken.has(c.toLowerCase())) || '#8b5cf6';
  $('lbm-color').value = defaultColor;
  renderSwatchesInto('lbm-swatches', 'lbm-color', defaultColor, editingLbId);
  renderLbModalMembers();
  $('lb-modal').classList.remove('hidden');
}

// ==========================================================================
// GROUPS & SUBSCRIPTIONS MANAGER MODAL
// ==========================================================================
function renderGroupsModalList() {
  const groups = getOrderedGroups();
  const listEl = $('groups-list');
  listEl.innerHTML = '';

  for (const g of groups) {
    const gProfiles = appState.config.profiles.filter((p) => effectiveGroupId(p) === g.id);
    const card = document.createElement('div');
    card.className = 'sub-card';

    const top = document.createElement('div');
    top.style.cssText = 'display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;';

    const left = document.createElement('div');
    const kindLabel = g.kind === 'sub' ? 'Subscription' : g.kind === 'default' ? 'Default Group' : 'Local Group';
    left.innerHTML = `<div><strong></strong> <span class="mini-badge">${gProfiles.length} configs</span> <span class="mini-badge">${kindLabel}</span><div class="mono sub-url-line" style="font-size:11px;color:var(--text-muted);word-break:break-all;margin-top:2px"></div></div>`;
    left.querySelector('strong').textContent = g.name;
    if (g.kind === 'sub' && g.sub) {
      left.querySelector('.sub-url-line').textContent = g.sub.url;
    }

    const btns = document.createElement('div');
    btns.className = 'row-actions';

    const btnRen = document.createElement('button');
    btnRen.className = 'btn btn-table';
    btnRen.textContent = '✎ Rename';
    btnRen.onclick = () => openRenameGroupModal(g.id, g.name);
    btns.appendChild(btnRen);

    if (gProfiles.length > 0) {
      const btnBatchLb = document.createElement('button');
      btnBatchLb.className = 'btn btn-lb btn-table';
      btnBatchLb.textContent = '⚡ + LB';
      btnBatchLb.title = `Create a custom Load Balancer from "${g.name}"`;
      btnBatchLb.onclick = async () => {
        const res = await api('/api/load-balancers', {
          method: 'POST',
          body: {
            group_id: g.id,
            proxy_ids: gProfiles.map((p) => p.id)
          }
        });
        showToast(`Created "${res.load_balancer?.name}"`);
        await refreshState();
      };
      btns.appendChild(btnBatchLb);
    }

    if (g.kind === 'sub' && g.sub) {
      const btnUpd = document.createElement('button');
      btnUpd.className = 'btn btn-table';
      btnUpd.textContent = '↻ Update';
      btnUpd.onclick = async () => {
        btnUpd.disabled = true;
        const res = await api(`/api/subscriptions/${g.id}/refresh`, { method: 'POST' });
        btnUpd.disabled = false;
        showToast(res.ok ? `Updated (${res.nodes_count} nodes)` : res.error);
        await refreshState();
      };
      btns.appendChild(btnUpd);
    }

    if (g.kind !== 'default') {
      const btnDel = document.createElement('button');
      btnDel.className = 'btn btn-danger btn-table';
      btnDel.textContent = 'Delete';
      btnDel.onclick = async () => {
        await api(`/api/groups/${encodeURIComponent(g.id)}`, { method: 'DELETE' });
        if (activeGroupTab === g.id) activeGroupTab = 'default';
        await refreshState();
      };
      btns.appendChild(btnDel);
    }

    top.append(left, btns);
    card.appendChild(top);
    listEl.appendChild(card);
  }
}

// ==========================================================================
// AUTO-SWITCH RULES
// ==========================================================================
function fillTargetSelect(selectEl) {
  selectEl.innerHTML = '';
  const lbs = appState.config.load_balancers || [];
  if (lbs.length > 0) {
    const grpLb = document.createElement('optgroup');
    grpLb.label = '⚡ Load Balancer Proxies';
    for (const lb of lbs) {
      const opt = document.createElement('option');
      opt.value = lb.id;
      opt.textContent = `⚡ ${lb.name}`;
      grpLb.appendChild(opt);
    }
    selectEl.appendChild(grpLb);
  }

  if (appState.config.profiles.length > 0) {
    const grpPx = document.createElement('optgroup');
    grpPx.label = 'Individual Configs';
    for (const p of appState.config.profiles) {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = `[${getGroupName(effectiveGroupId(p))}] ${p.name} (${protoLabel(p.protocol)})`;
      grpPx.appendChild(opt);
    }
    selectEl.appendChild(grpPx);
  }

  const grpSys = document.createElement('optgroup');
  grpSys.label = 'System Actions';
  const d = document.createElement('option');
  d.value = 'direct';
  d.textContent = 'Direct (Bypass Proxy)';
  const r = document.createElement('option');
  r.value = 'reject';
  r.textContent = 'Block (Reject)';
  grpSys.append(d, r);
  selectEl.appendChild(grpSys);
}

function renderRules() {
  const { config } = appState;
  const lbs = config.load_balancers || [];

  fillTargetSelect($('fallback-select'));
  $('fallback-select').value = config.auto_fallback_target || 'direct';

  const prevTarget = $('nr-target').value;
  fillTargetSelect($('nr-target'));
  const allOptions = [...$('nr-target').querySelectorAll('option')];
  if (prevTarget && allOptions.some((o) => o.value === prevTarget)) {
    $('nr-target').value = prevTarget;
  } else if (config.profiles[0]) {
    $('nr-target').value = config.profiles[0].id;
  } else if (lbs[0]) {
    $('nr-target').value = lbs[0].id;
  }

  const q = $('rules-filter').value.trim().toLowerCase();
  const listEl = $('rules-list');
  listEl.innerHTML = '';

  const typeNames = {
    process_name: 'App / Process',
    process_path: 'Binary Path',
    domain_suffix: 'Domain *',
    domain_exact: 'Exact Domain',
    domain_keyword: 'Keyword',
    domain_regex: 'RegExp',
    ip_cidr: 'IP / CIDR',
    port: 'Port'
  };

  const rows = config.rules
    .map((r, i) => ({ r, i }))
    .filter(({ r }) => !q || `${r.pattern} ${r.note} ${r.match_type}`.toLowerCase().includes(q));

  if (rows.length === 0) {
    const empty = document.createElement('div');
    empty.style.cssText = 'text-align:center; padding:28px; color:var(--text-muted);';
    empty.textContent = 'No Auto-Switch rules yet. Add rules above (unmatched traffic uses Fallback).';
    listEl.appendChild(empty);
    return;
  }

  for (const { r, i } of rows) {
    const row = document.createElement('div');
    row.className = `rule-row${r.enabled ? '' : ' disabled'}`;

    const order = document.createElement('div');
    order.className = 'order-btns';
    const up = document.createElement('button');
    up.className = 'icon-btn';
    up.textContent = '↑';
    up.disabled = i === 0;
    up.onclick = () => moveRule(i, -1);

    const dn = document.createElement('button');
    dn.className = 'icon-btn';
    dn.textContent = '↓';
    dn.disabled = i === config.rules.length - 1;
    dn.onclick = () => moveRule(i, 1);
    order.append(up, dn);

    const sw = document.createElement('label');
    sw.className = 'switch';
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = r.enabled;
    chk.onchange = () => {
      const next = [...config.rules];
      next[i] = { ...r, enabled: chk.checked };
      saveRules(next);
    };
    const sl = document.createElement('span');
    sl.className = 'slider';
    sw.append(chk, sl);

    const tbadge = document.createElement('span');
    tbadge.className = 'proto-pill';
    const isMulti = r.match_type === 'process_name' && MULTI_VARIANT_APPS.has((r.pattern || '').trim().toLowerCase());
    tbadge.textContent = isMulti ? 'App · All Variants' : (typeNames[r.match_type] || r.match_type);
    if (isMulti) tbadge.style.borderColor = 'var(--accent)';

    const pat = document.createElement('input');
    pat.className = 'input input-sm mono';
    pat.value = r.pattern;
    pat.onchange = () => {
      const next = [...config.rules];
      next[i] = { ...r, pattern: pat.value.trim() };
      saveRules(next);
    };

    const tsel = document.createElement('select');
    tsel.className = 'select select-sm';
    fillTargetSelect(tsel);
    tsel.value = r.target;
    const matchLb = lbs.find((x) => x.id === r.target);
    const matchProf = config.profiles.find((p) => p.id === r.target);
    if (matchLb) tsel.style.borderLeft = `3px solid ${matchLb.color}`;
    else if (matchProf) tsel.style.borderLeft = `3px solid ${matchProf.color}`;

    tsel.onchange = () => {
      const next = [...config.rules];
      next[i] = { ...r, target: tsel.value };
      saveRules(next);
    };

    const note = document.createElement('input');
    note.className = 'input input-sm';
    note.value = r.note || '';
    note.placeholder = 'Note...';
    note.onchange = () => {
      const next = [...config.rules];
      next[i] = { ...r, note: note.value };
      saveRules(next);
    };

    const del = document.createElement('button');
    del.className = 'btn btn-danger btn-sm';
    del.textContent = '✕';
    del.onclick = () => {
      const next = config.rules.filter((_, idx) => idx !== i);
      saveRules(next);
    };

    row.append(order, sw, tbadge, pat, tsel, note, del);
    listEl.appendChild(row);
  }
}

async function saveRules(rules, fallback) {
  await api('/api/rules', {
    method: 'POST',
    body: {
      rules,
      auto_fallback_target: fallback ?? appState.config.auto_fallback_target
    }
  });
  await refreshState();
}

function moveRule(i, delta) {
  const next = [...appState.config.rules];
  const t = i + delta;
  if (t < 0 || t >= next.length) return;
  [next[i], next[t]] = [next[t], next[i]];
  saveRules(next);
}

// ==========================================================================
// ACTIVITY & LOGS
// ==========================================================================
function renderConnections() {
  const q = $('activity-filter').value.trim().toLowerCase();
  const tbody = $('logs-tbody');
  tbody.innerHTML = '';

  const filtered = q
    ? logs.filter((l) =>
        `${l.process_name} ${l.host} ${l.dst_ip} ${l.rule} ${l.outbound}`
          .toLowerCase()
          .includes(q)
      )
    : logs;

  const profMap = new Map(appState.config.profiles.map((p) => [p.id, p]));
  const lbs = appState.config.load_balancers || [];

  for (const item of filtered.slice(0, 250)) {
    const tr = document.createElement('tr');
    const outProf = profMap.get(item.outbound);
    const outLb = lbs.find((x) => x.id === item.outbound || `${x.id}-urltest` === item.outbound);

    const outLabel = outLb ? `⚡ ${outLb.name}` : outProf ? outProf.name : item.outbound;
    const outColor = outLb ? outLb.color : outProf ? outProf.color : '#64748b';

    const tdTime = document.createElement('td');
    tdTime.className = 'mono';
    tdTime.textContent = item.timestamp;

    const tdApp = document.createElement('td');
    tdApp.className = 'mono';
    tdApp.textContent = item.process_name || '—';

    const tdHost = document.createElement('td');
    tdHost.className = 'mono';
    tdHost.textContent = item.host ? `${item.host}:${item.dst_port}` : `${item.dst_ip}:${item.dst_port}`;

    const tdRule = document.createElement('td');
    tdRule.textContent = item.rule || 'final';

    const tdOut = document.createElement('td');
    tdOut.innerHTML = `<span class="mini-badge" style="border-color:${outColor}"><span class="dot" style="width:7px;height:7px;margin-right:4px;background:${outColor}"></span></span>`;
    tdOut.firstChild.append(document.createTextNode(outLabel));

    const tdQuick = document.createElement('td');
    const qWrap = document.createElement('div');
    qWrap.className = 'row-actions';
    if (item.process_name) {
      const bApp = document.createElement('button');
      bApp.className = 'btn btn-table';
      bApp.textContent = '+App';
      bApp.onclick = () => quickRule('process_name', item.process_name);
      qWrap.appendChild(bApp);
    }
    if (item.host) {
      const bDom = document.createElement('button');
      bDom.className = 'btn btn-table';
      bDom.textContent = '+Dom';
      bDom.onclick = () => quickRule('domain_suffix', item.host);
      qWrap.appendChild(bDom);
    } else if (item.dst_ip) {
      const bIp = document.createElement('button');
      bIp.className = 'btn btn-table';
      bIp.textContent = '+IP';
      bIp.onclick = () => quickRule('ip_cidr', item.dst_ip);
      qWrap.appendChild(bIp);
    }
    tdQuick.appendChild(qWrap);

    tr.append(tdTime, tdApp, tdHost, tdRule, tdOut, tdQuick);
    tbody.appendChild(tr);
  }
}

function renderCoreLogs() {
  const q = $('activity-filter').value.trim().toLowerCase();
  const box = $('core-log-view');
  box.innerHTML = '';

  const filtered = q ? coreLogs.filter((l) => l.toLowerCase().includes(q)) : coreLogs;
  if (filtered.length === 0) {
    box.textContent = 'No core or WhiteDNS logs yet.';
    return;
  }

  for (const line of filtered.slice(-220)) {
    const div = document.createElement('div');
    if (line.includes('ERROR') || line.includes('FATAL')) div.className = 'log-line-err';
    else if (line.includes('WARN')) div.className = 'log-line-warn';
    else if (line.startsWith('[WhiteDNS:')) div.className = 'log-line-wdns';
    else div.className = 'log-line-info';
    div.textContent = line;
    box.appendChild(div);
  }
  box.scrollTop = box.scrollHeight;
}

async function quickRule(matchType, pattern) {
  const target = appState.config.profiles[0]?.id || 'direct';
  await api('/api/rules/quick', {
    method: 'POST',
    body: {
      enabled: true,
      match_type: matchType,
      pattern,
      target,
      note: 'From Activity'
    }
  });
  showToast(`Added ${matchType} rule for ${pattern}`);
  await refreshState();
}

function renderTargetsModalList() {
  const targets = appState.config.test_targets || [];
  const activeId = appState.config.active_test_target_id;
  const listEl = $('targets-list');
  listEl.innerHTML = '';

  for (const t of targets) {
    const card = document.createElement('div');
    card.className = 'sub-card';
    const top = document.createElement('div');
    top.style.cssText = 'display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;';

    const left = document.createElement('div');
    const catCls = t.category === 'sensitive' ? 'cat-sensitive' : t.category === 'media' ? 'cat-media' : 'cat-normal';
    left.innerHTML = `<span class="cat-pill ${catCls}"></span> <strong></strong><div class="mono" style="font-size:11px;color:var(--text-muted);margin-top:2px;word-break:break-all"></div>`;
    left.querySelector('.cat-pill').textContent = t.category || 'normal';
    left.querySelector('strong').textContent = ` ${t.name}`;
    left.querySelector('.mono').textContent = t.url;

    const btns = document.createElement('div');
    btns.className = 'row-actions';
    const btnUse = document.createElement('button');
    btnUse.className = t.id === activeId ? 'btn btn-primary btn-table' : 'btn btn-table';
    btnUse.textContent = t.id === activeId ? 'Active ✓' : 'Select';
    btnUse.onclick = async () => {
      await api('/api/test-targets', { method: 'POST', body: { active_test_target_id: t.id } });
      await refreshState();
    };

    btns.appendChild(btnUse);
    if (targets.length > 1) {
      const btnDel = document.createElement('button');
      btnDel.className = 'btn btn-danger btn-table';
      btnDel.textContent = '✕';
      btnDel.onclick = async () => {
        const next = targets.filter((x) => x.id !== t.id);
        await api('/api/test-targets', { method: 'POST', body: { test_targets: next } });
        await refreshState();
      };
      btns.appendChild(btnDel);
    }

    top.append(left, btns);
    card.appendChild(top);
    listEl.appendChild(card);
  }
}

function renderSettings() {
  const c = appState.config;
  $('set-mixed-port').value = c.mixed_port;
  $('set-clash-port').value = c.clash_api_port;
  $('set-remote-dns').value = c.remote_dns;
  $('set-bypass-lan').checked = c.bypass_lan;
}

function updateModalProtoFields() {
  const proto = $('pm-proto').value;
  document.querySelectorAll('.proto-field').forEach((el) => {
    const allowed = el.getAttribute('data-protos').split(',');
    el.classList.toggle('hidden', !allowed.includes(proto));
  });
}

function openProxyModal(p = null) {
  closeAllHeaderMenus();
  editingProxyId = p?.id || null;
  $('pm-title').textContent = p ? `Edit: ${p.name}` : 'Add Proxy / Tunnel Config';
  $('pm-name').value = p?.name || '';
  $('pm-proto').value = p?.protocol || 'vless';

  // Populate local group selector (Default + Custom Groups)
  const grpSel = $('pm-group');
  grpSel.innerHTML = '';
  const defOpt = document.createElement('option');
  defOpt.value = '';
  defOpt.textContent = appState.config.default_group_name || 'Default';
  grpSel.appendChild(defOpt);
  for (const g of appState.config.custom_groups || []) {
    const opt = document.createElement('option');
    opt.value = g.id;
    opt.textContent = g.name;
    grpSel.appendChild(opt);
  }
  if (p?.subscription_id) {
    $('pm-group-field').classList.add('hidden');
  } else {
    $('pm-group-field').classList.remove('hidden');
    grpSel.value = p ? (p.group_id || '') : (activeGroupTab.startsWith('grp_') ? activeGroupTab : '');
  }

  $('pm-server').value = p?.server || '';
  $('pm-port').value = p?.port || 443;
  $('pm-uuid').value = p?.uuid || '';
  $('pm-ss-method').value = p?.ss_method || 'aes-256-gcm';
  $('pm-password').value = p?.password || '';
  $('pm-username').value = p?.username || '';
  $('pm-flow').value = p?.flow || '';
  $('pm-transport').value = p?.transport || 'tcp';
  $('pm-security').value = p?.security || 'none';
  $('pm-sni').value = p?.sni || '';
  $('pm-alpn').value = p?.alpn || '';
  $('pm-fp').value = p?.fingerprint || 'chrome';
  $('pm-pbk').value = p?.reality_public_key || '';
  $('pm-sid').value = p?.reality_short_id || '';
  $('pm-ws-path').value = p?.ws_path || '/';
  $('pm-ws-host').value = p?.ws_host || '';
  $('pm-obfs').value = p?.obfs || '';
  $('pm-obfs-pw').value = p?.obfs_password || '';
  $('pm-up-mbps').value = p?.up_mbps || 0;
  $('pm-down-mbps').value = p?.down_mbps || 0;
  $('pm-cc').value = p?.congestion_control || 'bbr';
  $('pm-udp-mode').value = p?.udp_relay_mode || 'native';
  $('pm-wg-addr').value = p?.wg_local_address || '172.16.0.2/32';
  $('pm-mtu').value = p?.mtu || 1280;
  $('pm-wg-priv').value = p?.private_key || '';
  $('pm-wg-pub').value = p?.wg_public_key || '';
  $('pm-wg-psk').value = p?.wg_pre_shared_key || '';
  $('pm-wg-res').value = p?.wg_reserved || '';
  $('pm-wdns-domains').value = p?.wdns_domains || '';
  $('pm-wdns-engine').value = p?.wdns_engine || 'masterdns';
  $('pm-wdns-method').value = String(p?.wdns_encryption_method ?? 1);
  $('pm-wdns-key').value = p?.protocol === 'white_dns' ? (p?.password || '') : '';
  $('pm-wdns-resolvers').value = p?.wdns_resolvers || '';
  $('pm-privkey').value = p?.protocol === 'ssh' ? (p?.private_key || '') : '';
  $('pm-insecure').checked = Boolean(p?.allow_insecure);

  const taken = getTakenColors(editingProxyId);
  const defaultColor = p?.color || PALETTE.find((c) => !taken.has(c.toLowerCase())) || '#2563eb';
  $('pm-color').value = defaultColor;
  renderSwatchesInto('pm-swatches', 'pm-color', defaultColor, editingProxyId);
  updateModalProtoFields();
  $('proxy-modal').classList.remove('hidden');
}

// ==========================================================================
// NAVIGATION & EVENT HANDLERS
// ==========================================================================
function switchPage(page) {
  activePage = page;
  document.querySelectorAll('.top-tile[data-page]').forEach((b) =>
    b.classList.toggle('active', b.getAttribute('data-page') === page)
  );
  ['proxies', 'autoswitch', 'activity', 'settings'].forEach((p) =>
    $(`page-${p}`).classList.toggle('hidden', p !== page)
  );
}

document.querySelectorAll('.top-tile[data-page]').forEach((btn) => {
  btn.onclick = () => switchPage(btn.getAttribute('data-page'));
});

$('btn-open-groups').onclick = () => $('groups-modal').classList.remove('hidden');
$('dd-tools-btn').onclick = () => toggleHeaderMenu('dd-tools-menu');
$('mp-tunnel').onclick = () => toggleHeaderMenu('dd-tunnel-menu');

$('mp-direct').onclick = async () => {
  await api('/api/mode', { method: 'POST', body: { mode: 'direct' } });
  await refreshState();
};

$('mp-autoswitch').onclick = async () => {
  try {
    const res = await api('/api/mode', { method: 'POST', body: { mode: 'auto_switch' } });
    if (res.error) showToast(res.error);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
};

$('chk-autoswitch-tun').onchange = async () => {
  try {
    const res = await api('/api/mode', {
      method: 'POST',
      body: { auto_switch_tun: $('chk-autoswitch-tun').checked }
    });
    if (res.error) showToast(res.error);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
};

$('btn-power-toggle').onclick = async () => {
  const nextMode = appState.config.mode === 'direct' ? 'auto_switch' : 'direct';
  try {
    const res = await api('/api/mode', { method: 'POST', body: { mode: nextMode } });
    if (res.error) showToast(res.error);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
};

// Select-All & Create LB from Group Selection
$('chk-select-all-group').onchange = () => {
  const proxies = getGroupProxies(activeGroupTab);
  if ($('chk-select-all-group').checked) {
    for (const p of proxies) groupSelectedIds.add(p.id);
  } else {
    for (const p of proxies) groupSelectedIds.delete(p.id);
  }
  updateGroupSelectionButtonLabel();
  renderStandardGroupTable();
};

$('btn-lb-from-selection').onclick = async () => {
  if (groupSelectedIds.size > 0) {
    const ids = [...groupSelectedIds];
    try {
      const res = await api('/api/load-balancers', {
        method: 'POST',
        body: {
          group_id: activeGroupTab,
          proxy_ids: ids
        }
      });
      groupSelectedIds.clear();
      showToast(`Created "${res.load_balancer?.name}"`);
      await refreshState();
    } catch (e) {
      showToast(e.message);
    }
  } else {
    openLbModal(null);
  }
};

// Cross-Group Builder Handlers inside "⚡ Load Balancers" Tab
$('x-lb-name').oninput = () => {
  crossNameTouched = $('x-lb-name').value.trim().length > 0;
};

$('x-chk-all').onchange = () => {
  if ($('x-chk-all').checked) {
    for (const p of appState.config.profiles) crossSelectedIds.add(p.id);
  } else {
    crossSelectedIds.clear();
  }
  syncCrossAutoName();
  renderLbHubView();
};

$('x-btn-working').onclick = () => {
  const working = appState.config.profiles.filter((p) => latencyMap.get(p.id)?.ok).map((p) => p.id);
  if (working.length === 0) {
    showToast('Run "⚡ Test" first so Xetun knows which configs are reachable');
    return;
  }
  crossSelectedIds = new Set(working);
  syncCrossAutoName();
  renderLbHubView();
};

$('x-btn-clear').onclick = () => {
  crossSelectedIds.clear();
  crossNameTouched = false;
  syncCrossAutoName();
  renderLbHubView();
};

$('btn-create-cross-lb').onclick = async () => {
  const ids = [...crossSelectedIds];
  if (ids.length === 0) {
    showToast('Select configs from the table below (or click a Group pill) first');
    return;
  }
  const enteredName = $('x-lb-name').value.trim();
  try {
    const res = await api('/api/load-balancers', {
      method: 'POST',
      body: {
        name: enteredName,
        name_customized: crossNameTouched && enteredName.length > 0,
        strategy: $('x-lb-strategy').value,
        proxy_ids: ids
      }
    });
    crossSelectedIds.clear();
    crossNameTouched = false;
    $('x-lb-name').value = '';
    showToast(`Created Load Balancer "${res.load_balancer?.name}"`);
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
};

// Sorting
document.querySelectorAll('.sortable').forEach((th) => {
  th.onclick = () => {
    const f = th.getAttribute('data-sort');
    if (sortField === f) sortAsc = !sortAsc;
    else {
      sortField = f;
      sortAsc = true;
    }
    renderCurrentProxiesView();
  };
});

// Activity Sub-tabs
document.querySelectorAll('[data-act]').forEach((btn) => {
  btn.onclick = () => {
    activeActivityTab = btn.getAttribute('data-act');
    document.querySelectorAll('[data-act]').forEach((b) =>
      b.classList.toggle('active', b === btn)
    );
    $('act-connections').classList.toggle('hidden', activeActivityTab !== 'connections');
    $('act-logs').classList.toggle('hidden', activeActivityTab !== 'logs');
  };
});

$('activity-filter').oninput = () => {
  renderConnections();
  renderCoreLogs();
};

$('btn-activity-clear').onclick = async () => {
  if (activeActivityTab === 'logs') {
    await api('/api/core-logs', { method: 'DELETE' });
    coreLogs = [];
    renderCoreLogs();
  } else {
    await api('/api/logs', { method: 'DELETE' });
    logs = [];
    renderConnections();
    $('cnt-logs').textContent = '0';
  }
};

// Toolbar & Tools Menu Triggers
[$('btn-add-proxy'), $('dd-btn-add-proxy')].forEach((b) => (b.onclick = () => openProxyModal(null)));
[$('btn-open-uri'), $('dd-btn-import-uri')].forEach((b) => (b.onclick = () => { closeAllHeaderMenus(); $('uri-modal').classList.remove('hidden'); }));
$('dd-btn-new-lb').onclick = () => openLbModal(null);
[$('btn-open-targets'), $('btn-settings-targets'), $('dd-btn-targets')].forEach(
  (b) => (b.onclick = () => { closeAllHeaderMenus(); $('targets-modal').classList.remove('hidden'); })
);

$('test-target-select').onchange = async () => {
  await api('/api/test-targets', {
    method: 'POST',
    body: { active_test_target_id: $('test-target-select').value }
  });
  await refreshState();
};

$('set-active-target').onchange = async () => {
  await api('/api/test-targets', {
    method: 'POST',
    body: { active_test_target_id: $('set-active-target').value }
  });
  await refreshState();
};

$('btn-add-target').onclick = async () => {
  const name = $('tt-name').value.trim();
  const url = $('tt-url').value.trim();
  const category = $('tt-cat').value;
  if (!name || !url.startsWith('http')) {
    showToast('Enter a target label and valid http(s):// URL');
    return;
  }
  const next = [
    ...(appState.config.test_targets || []),
    { id: '', name, url, category, timeout_ms: category === 'sensitive' ? 7000 : 5000 }
  ];
  await api('/api/test-targets', { method: 'POST', body: { test_targets: next } });
  $('tt-name').value = '';
  $('tt-url').value = '';
  showToast('Test target added');
  await refreshState();
};

$('btn-test-all').onclick = async () => {
  const toTest = activeGroupTab === '__lbs__'
    ? appState.config.profiles
    : getGroupProxies(activeGroupTab);
  const targetId = $('test-target-select').value;
  for (const p of toTest) latencyMap.set(p.id, { pending: true });
  renderCurrentProxiesView();
  await Promise.all(
    toTest.map(async (p) => {
      try {
        const res = await api(`/api/profiles/${p.id}/test`, {
          method: 'POST',
          body: { target_id: targetId }
        });
        latencyMap.set(p.id, res);
      } catch (e) {
        latencyMap.set(p.id, { ok: false, error: e.message });
      }
      renderCurrentProxiesView();
    })
  );
};

// LB Modal Handlers
[$('lbm-close'), $('lbm-cancel')].forEach((b) => (b.onclick = () => $('lb-modal').classList.add('hidden')));
$('lbm-name').oninput = () => { lbmNameTouched = $('lbm-name').value.trim().length > 0; };
$('lbm-search').oninput = renderLbModalMembers;
$('lbm-color').oninput = () => renderSwatchesInto('lbm-swatches', 'lbm-color', $('lbm-color').value, editingLbId);
$('lbm-select-working').onclick = () => {
  const working = (appState.config.profiles || [])
    .filter((p) => latencyMap.get(p.id)?.ok)
    .map((p) => p.id);
  if (working.length === 0) {
    showToast('Run "⚡ Test" first so Xetun knows which configs are reachable');
    return;
  }
  lbmSelectedIds = new Set(working);
  renderLbModalMembers();
};
$('lbm-clear-all').onclick = () => {
  lbmSelectedIds.clear();
  renderLbModalMembers();
};
$('lbm-save').onclick = async () => {
  const existing = (appState.config.load_balancers || []).find((x) => x.id === editingLbId);
  const proxyIds = existing?.auto_generated ? existing.proxy_ids : [...lbmSelectedIds];
  if (proxyIds.length === 0) {
    showToast('Select at least 1 config');
    return;
  }
  const enteredName = $('lbm-name').value.trim();
  try {
    await api('/api/load-balancers', {
      method: 'POST',
      body: {
        id: editingLbId || '',
        name: enteredName,
        name_customized: lbmNameTouched && enteredName.length > 0,
        color: $('lbm-color').value,
        strategy: $('lbm-strategy').value,
        proxy_ids: proxyIds
      }
    });
    $('lb-modal').classList.add('hidden');
    showToast('Load Balancer saved');
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
};

// Rename Modal Handlers
[$('rn-close'), $('rn-cancel')].forEach((b) => (b.onclick = () => $('rename-modal').classList.add('hidden')));
$('rn-save').onclick = async () => {
  const val = $('rn-input').value.trim();
  if (!val || !renameAction) return;
  try {
    await renameAction(val);
    $('rename-modal').classList.add('hidden');
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
};
$('rn-input').onkeydown = (e) => {
  if (e.key === 'Enter') $('rn-save').click();
};

// Groups Modal Handlers
$('gm-close').onclick = () => $('groups-modal').classList.add('hidden');
$('btn-create-group').onclick = async () => {
  const name = $('new-grp-name').value.trim();
  if (!name) return;
  const res = await api('/api/groups', { method: 'POST', body: { name } });
  $('new-grp-name').value = '';
  activeGroupTab = res.group_id || 'default';
  showToast(`Created group "${name}"`);
  await refreshState();
};

$('btn-add-sub').onclick = async () => {
  const name = $('sub-name').value.trim();
  const url = $('sub-url').value.trim();
  const auto_update_hours = Number($('sub-interval').value);
  if (!url) return;
  const btn = $('btn-add-sub');
  btn.disabled = true;
  btn.textContent = 'Fetching...';
  try {
    const res = await api('/api/subscriptions', {
      method: 'POST',
      body: { name: name || 'Subscription', url, auto_update_hours }
    });
    if (res.ok) {
      $('sub-name').value = '';
      $('sub-url').value = '';
      showToast(`Subscription added (${res.nodes_count} nodes)`);
    } else {
      showToast(res.error || 'Failed fetching subscription');
    }
  } catch (e) {
    showToast(e.message);
  }
  btn.disabled = false;
  btn.textContent = 'Add & Fetch';
  await refreshState();
};

// Appearance & Desktop Shortcut
document.querySelectorAll('[data-skin-choice]').forEach((btn) => {
  btn.onclick = async () => {
    const skin = btn.getAttribute('data-skin-choice');
    const res = await api('/api/appearance', { method: 'POST', body: { ui_skin: skin } });
    appState.config.ui_skin = res.ui_skin;
    applyAppearance(appState.config, res.system_prefers_dark);
    showToast(`Switched to ${SKIN_LABELS[skin]} theme`);
  };
});

document.querySelectorAll('[data-tmode]').forEach((btn) => {
  btn.onclick = async () => {
    const tm = btn.getAttribute('data-tmode');
    const res = await api('/api/appearance', { method: 'POST', body: { theme_mode: tm } });
    appState.config.theme_mode = res.theme_mode;
    appState.system_prefers_dark = res.system_prefers_dark;
    applyAppearance(appState.config, res.system_prefers_dark);
  };
});

async function handleCreateDesktopShortcut() {
  closeAllHeaderMenus();
  try {
    const res = await api('/api/desktop-shortcut', { method: 'POST' });
    showToast(`✓ Added to Desktop: ${res.path}`);
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
}
$('dd-btn-desktop').onclick = handleCreateDesktopShortcut;
$('btn-settings-desktop').onclick = handleCreateDesktopShortcut;

$('proxy-filter').oninput = () => {
  renderCurrentProxiesView();
  prevActiveSig = '';
  updateLiveTelemetryDom();
};
$('rules-filter').oninput = renderRules;

// Other Modals
[$('pm-close'), $('pm-cancel')].forEach((b) => (b.onclick = () => $('proxy-modal').classList.add('hidden')));
[$('ptm-close'), $('ptm-cancel')].forEach((b) => (b.onclick = () => $('port-modal').classList.add('hidden')));
[$('um-close'), $('um-cancel')].forEach((b) => (b.onclick = () => $('uri-modal').classList.add('hidden')));
$('tm-close').onclick = () => $('targets-modal').classList.add('hidden');
$('am-close').onclick = () => $('app-modal').classList.add('hidden');

$('pm-proto').onchange = updateModalProtoFields;
$('pm-color').oninput = () => renderSwatchesInto('pm-swatches', 'pm-color', $('pm-color').value, editingProxyId);

$('pm-save').onclick = async () => {
  const proto = $('pm-proto').value;
  const wdnsDomains = $('pm-wdns-domains').value.trim();
  const serverHost = proto === 'white_dns'
    ? (wdnsDomains.split(',')[0] || '').trim()
    : $('pm-server').value.trim();
  const chosenGroup = $('pm-group').value || null;

  const payload = {
    id: editingProxyId || '',
    name: $('pm-name').value.trim() || `${protoLabel(proto)} ${serverHost}`,
    protocol: proto,
    group_id: chosenGroup,
    server: serverHost,
    port: proto === 'white_dns' ? 53 : Number($('pm-port').value) || 443,
    uuid: $('pm-uuid').value.trim(),
    ss_method: $('pm-ss-method').value.trim(),
    password: proto === 'white_dns' ? $('pm-wdns-key').value.trim() : $('pm-password').value,
    username: $('pm-username').value.trim(),
    flow: $('pm-flow').value.trim(),
    transport: $('pm-transport').value,
    security: $('pm-security').value,
    sni: $('pm-sni').value.trim(),
    alpn: $('pm-alpn').value.trim(),
    fingerprint: $('pm-fp').value.trim(),
    reality_public_key: $('pm-pbk').value.trim(),
    reality_short_id: $('pm-sid').value.trim(),
    ws_path: $('pm-ws-path').value.trim(),
    ws_host: $('pm-ws-host').value.trim(),
    grpc_service_name: $('pm-transport').value === 'grpc' ? $('pm-ws-path').value.trim().replace(/^\//, '') : '',
    obfs: $('pm-obfs').value.trim(),
    obfs_password: $('pm-obfs-pw').value,
    up_mbps: Number($('pm-up-mbps').value) || 0,
    down_mbps: Number($('pm-down-mbps').value) || 0,
    congestion_control: $('pm-cc').value,
    udp_relay_mode: $('pm-udp-mode').value,
    wg_local_address: $('pm-wg-addr').value.trim(),
    mtu: Number($('pm-mtu').value) || 1280,
    private_key: proto === 'wireguard' ? $('pm-wg-priv').value.trim() : $('pm-privkey').value,
    wg_public_key: $('pm-wg-pub').value.trim(),
    wg_pre_shared_key: $('pm-wg-psk').value.trim(),
    wg_reserved: $('pm-wg-res').value.trim(),
    wdns_domains: wdnsDomains,
    wdns_engine: $('pm-wdns-engine').value,
    wdns_encryption_method: Number($('pm-wdns-method').value) || 1,
    wdns_resolvers: $('pm-wdns-resolvers').value.trim(),
    allow_insecure: $('pm-insecure').checked,
    color: $('pm-color').value
  };

  try {
    await api('/api/profiles', { method: 'POST', body: payload });
    $('proxy-modal').classList.add('hidden');
    showToast('Config saved');
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
};

$('ptm-save').onclick = async () => {
  const enabled = $('ptm-enabled').checked;
  const port = Number($('ptm-port').value);
  if (enabled && (!port || port < 1024 || port > 65535)) {
    showToast('Enter a valid port between 1024 and 65535');
    return;
  }
  try {
    const res = await api(`/api/profiles/${portModalProxyId}/port`, {
      method: 'POST',
      body: { enabled, port: port || null }
    });
    if (res.error) showToast(res.error);
    else {
      $('port-modal').classList.add('hidden');
      showToast(enabled ? `Serving on 127.0.0.1:${port}` : 'Dedicated port disabled');
    }
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
};

$('btn-import-uri').onclick = async () => {
  const uris = $('uri-input').value.trim();
  if (!uris) return;
  try {
    const res = await api('/api/profiles/import-uri', {
      method: 'POST',
      body: {
        uris,
        group_id: activeGroupTab.startsWith('grp_') ? activeGroupTab : null
      }
    });
    $('uri-input').value = '';
    $('uri-modal').classList.add('hidden');
    showToast(`Imported ${res.added_count} config(s)`);
    if (res.errors?.length) showToast(res.errors[0]);
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
};

$('btn-import-whitedns').onclick = async () => {
  try {
    const res = await api('/api/profiles/import-whitedns', { method: 'POST' });
    $('uri-modal').classList.add('hidden');
    showToast(`Imported ${res.added_count} WhiteDNS profile(s)!`);
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
};

$('btn-add-rule').onclick = async () => {
  let pat = $('nr-pattern').value.trim();
  const mtype = $('nr-type').value;
  if (!pat) return;
  if ((mtype === 'domain_suffix' || mtype === 'domain_exact') && (pat.startsWith('http://') || pat.startsWith('https://'))) {
    try { pat = new URL(pat).hostname; } catch {}
  }
  await api('/api/rules/quick', {
    method: 'POST',
    body: {
      enabled: true,
      match_type: mtype,
      pattern: pat,
      target: $('nr-target').value,
      note: $('nr-note').value.trim()
    }
  });
  $('nr-pattern').value = '';
  $('nr-note').value = '';
  showToast('Rule added');
  await refreshState();
};

$('fallback-select').onchange = () => saveRules(appState.config.rules, $('fallback-select').value);

$('btn-pick-app').onclick = async () => {
  $('app-modal').classList.remove('hidden');
  if (!appsCache) {
    const res = await api('/api/apps');
    appsCache = res.apps || [];
  }
  renderAppPicker();
};
$('am-search').oninput = renderAppPicker;

function renderAppPicker() {
  const q = $('am-search').value.trim().toLowerCase();
  const list = $('am-list');
  list.innerHTML = '';
  const items = (appsCache || [])
    .filter((a) => !q || `${a.display_name} ${a.process_name}`.toLowerCase().includes(q))
    .slice(0, 80);

  for (const a of items) {
    const row = document.createElement('div');
    row.className = 'app-row';
    row.innerHTML = `<div><strong></strong> <span class="mono" style="color:var(--text-muted)">(${a.process_name})</span></div>`;
    row.querySelector('strong').textContent = a.display_name;
    if (a.running) {
      const b = document.createElement('span');
      b.className = 'mini-badge';
      b.style.color = '#22c55e';
      b.textContent = 'Running';
      row.appendChild(b);
    }
    row.onclick = () => {
      $('nr-type').value = 'process_name';
      $('nr-pattern').value = a.process_name;
      $('app-modal').classList.add('hidden');
    };
    list.appendChild(row);
  }
}

$('btn-save-settings').onclick = async () => {
  await api('/api/settings', {
    method: 'POST',
    body: {
      mixed_port: Number($('set-mixed-port').value) || 10808,
      clash_api_port: Number($('set-clash-port').value) || 19098,
      remote_dns: $('set-remote-dns').value.trim() || '1.1.1.1',
      bypass_lan: $('set-bypass-lan').checked
    }
  });
  showToast('Network settings saved');
  await refreshState();
};

function triggerBackupExport() {
  closeAllHeaderMenus();
  window.location.href = `/api/export?token=${encodeURIComponent(TOKEN)}`;
}
$('btn-export-json').onclick = triggerBackupExport;
$('dd-btn-export').onclick = triggerBackupExport;

function loadImport(file) {
  if (!file) return;
  const r = new FileReader();
  r.onload = () => {
    pendingImportJson = String(r.result || '');
    $('import-file-name').textContent = file.name;
    $('import-actions').classList.remove('hidden');
  };
  r.readAsText(file);
}
$('import-file').onchange = (e) => loadImport(e.target.files?.[0]);
$('import-drop').ondragover = (e) => e.preventDefault();
$('import-drop').ondrop = (e) => {
  e.preventDefault();
  loadImport(e.dataTransfer?.files?.[0]);
};

async function commitImport(replace) {
  if (!pendingImportJson) return;
  try {
    const res = await api('/api/import', {
      method: 'POST',
      body: { raw_json: pendingImportJson, replace }
    });
    pendingImportJson = null;
    $('import-actions').classList.add('hidden');
    showToast(`Imported ${res.profiles_imported} proxies, ${res.rules_imported} rules (${res.format})`);
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
}
$('btn-imp-merge').onclick = () => commitImport(false);
$('btn-imp-replace').onclick = () => commitImport(true);

window.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    closeAllHeaderMenus();
    document.querySelectorAll('.modal-backdrop').forEach((m) => m.classList.add('hidden'));
  } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') {
    e.preventDefault();
    if (activePage === 'proxies') $('proxy-filter').focus();
    else if (activePage === 'autoswitch') $('rules-filter').focus();
    else if (activePage === 'activity') $('activity-filter').focus();
  }
});

function connectWs() {
  const ws = new WebSocket(`ws://${window.location.host}/ws/events?token=${encodeURIComponent(TOKEN)}`);
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'log' && msg.entry) {
        logs.unshift(msg.entry);
        if (logs.length > 1000) logs.length = 1000;
        $('cnt-logs').textContent = String(logs.length);
        if (activePage === 'activity' && activeActivityTab === 'connections') renderConnections();
      } else if (msg.type === 'telemetry' && msg.telemetry) {
        liveTelemetry = msg.telemetry;
        renderFooterTraffic();
        updateLiveTelemetryDom();
      } else if (msg.type === 'core_log' && msg.line) {
        coreLogs.push(msg.line);
        if (coreLogs.length > 250) coreLogs.shift();
        if (activePage === 'activity' && activeActivityTab === 'logs') renderCoreLogs();
      } else if (msg.type === 'state_changed') {
        refreshState();
      }
    } catch {}
  };
  ws.onclose = () => setTimeout(connectWs, 1500);
}

refreshState().then(connectWs);
