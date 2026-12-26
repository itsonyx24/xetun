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

const MULTI_VARIANT_APPS = new Set([
  'chrome', 'google-chrome', 'google-chrome-stable', 'google-chrome-beta', 'google-chrome-unstable',
  'firefox', 'firefox-bin', 'firefox-esr', 'firefox-developer-edition', 'firefox-nightly',
  'brave', 'brave-browser', 'brave-browser-stable',
  'msedge', 'microsoft-edge', 'microsoft-edge-stable',
  'chromium', 'chromium-browser', 'telegram', 'telegram-desktop',
  'antigravity', 'agy'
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
  outbound_traffic: {},
  outbound_speed: {}
};

let activePage = 'proxies';
let activeGroupTab = 'default'; // 'default', 'grp_...', 'sub_...', or '__lbs__'
let activeActivityTab = 'connections';
let latencyMap = new Map();
let expandedLbIds = new Set();
let groupSelectedIds = new Set();
let lbmSelectedIds = new Set();
let lbmNameTouched = false;

let sortField = null;
let sortAsc = true;
let editingProxyId = null;
let editingLbId = null;
let editingSubId = null;
let renameAction = null;
let pendingImportJson = null;
let pendingReadyUpdateVersion = null;
let latestAvailableUpdateInfo = null;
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

function getProfileSpeed(pid) {
  const pair = (liveTelemetry.outbound_speed || {})[pid];
  return pair ? [pair[0] || 0, pair[1] || 0] : [0, 0];
}

function getLbTraffic(lb) {
  // Strictly traffic routed through THIS Load Balancer (never inherit direct single-config traffic!)
  const direct = (liveTelemetry.outbound_traffic || {})[lb.id];
  return direct ? [direct[0] || 0, direct[1] || 0] : [0, 0];
}

function getLbSpeed(lb) {
  // Strictly live speed routed through THIS Load Balancer
  const direct = (liveTelemetry.outbound_speed || {})[lb.id];
  return direct ? [direct[0] || 0, direct[1] || 0] : [0, 0];
}

function formatBytesCompact(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = Number(bytes);
  let idx = 0;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx++;
  }
  const dec = idx === 0 ? 0 : v >= 100 ? 0 : 1;
  return `${v.toFixed(dec)} ${units[idx]}`;
}

function formatSpeedPair(upSpd, dnSpd) {
  if ((!upSpd || upSpd <= 0) && (!dnSpd || dnSpd <= 0)) return '';
  const parts = [];
  if (dnSpd > 0) parts.push(`↓${formatBytesCompact(dnSpd)}/s`);
  if (upSpd > 0) parts.push(`↑${formatBytesCompact(upSpd)}/s`);
  return parts.join(' ');
}

function updateSpeedCell(td, upSpd, dnSpd) {
  const txt = formatSpeedPair(upSpd, dnSpd);
  if (td.dataset.spdSig === txt) return;
  td.dataset.spdSig = txt;
  if (txt) {
    td.innerHTML = `<span class="speed-live-val">${txt}</span>`;
    td.title = `Live Speed: ↓ ${formatBytes(dnSpd || 0)}/s · ↑ ${formatBytes(upSpd || 0)}/s`;
  } else {
    td.innerHTML = '<span class="speed-idle-val">—</span>';
    td.title = 'Idle (0 B/s)';
  }
}

function updateTrafficCell(td, upTot, dnTot) {
  const hasTot = (upTot || 0) > 0 || (dnTot || 0) > 0;
  const totTxt = hasTot ? `↓${formatBytesCompact(dnTot || 0)} ↑${formatBytesCompact(upTot || 0)}` : '';
  if (td.dataset.trafSig === totTxt) return;
  td.dataset.trafSig = totTxt;
  if (hasTot) {
    td.innerHTML = `<span class="traf-total-only">${totTxt}</span>`;
    td.title = `Total Transferred: ↓ ${formatBytes(dnTot || 0)} · ↑ ${formatBytes(upTot || 0)}`;
  } else {
    td.innerHTML = '<span class="speed-idle-val">—</span>';
    td.title = 'No traffic yet';
  }
}

async function resetTargetTraffic(targetIds, label) {
  try {
    await api('/api/traffic/reset', {
      method: 'POST',
      body: { target_ids: targetIds }
    });
    for (const id of targetIds) {
      if (liveTelemetry.outbound_traffic) delete liveTelemetry.outbound_traffic[id];
      if (liveTelemetry.outbound_speed) delete liveTelemetry.outbound_speed[id];
    }
    updateLiveTelemetryDom();
    showToast(`↺ Reset traffic for "${label}"`);
  } catch (e) {
    showToast(e.message);
  }
}

function isProfileActive(p) {
  if (!appState?.config) return false;
  const cfg = appState.config;
  if (cfg.mode === 'fixed' && cfg.active_proxy_id === p.id) return true;
  if (p.local_port_enabled && p.local_port) return true;
  if ((liveTelemetry.active_outbounds || []).includes(p.id)) return true;
  const [su, sd] = getProfileSpeed(p.id);
  return su > 0 || sd > 0;
}

function isLbActive(lb) {
  if (!appState?.config) return false;
  const cfg = appState.config;
  if (cfg.mode === 'fixed' && cfg.active_proxy_id === lb.id) return true;
  if (lb.local_port_enabled && lb.local_port) return true;
  const ao = liveTelemetry.active_outbounds || [];
  if (ao.includes(lb.id) || ao.includes(`${lb.id}-urltest`)) return true;
  const [su, sd] = getLbSpeed(lb);
  return su > 0 || sd > 0;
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

// ==========================================================================
// CUSTOM RIGHT-CLICK CONTEXT MENU & POPOVER MENUS
// ==========================================================================
function hideHoverTip() {
  $('hover-tip')?.classList.add('hidden');
}

function bindTruncHover(el, fullText) {
  el.textContent = fullText;
  el.title = fullText;
  el.onmouseenter = () => {
    if (el.scrollWidth > el.clientWidth + 1) {
      const tip = $('hover-tip');
      tip.textContent = fullText;
      tip.classList.remove('hidden');
      const r = el.getBoundingClientRect();
      let left = r.left;
      let top = r.top - tip.offsetHeight - 6;
      if (top < 8) top = r.bottom + 6;
      if (left + tip.offsetWidth > window.innerWidth - 10) {
        left = Math.max(8, window.innerWidth - tip.offsetWidth - 10);
      }
      tip.style.left = `${left}px`;
      tip.style.top = `${top}px`;
    }
  };
  el.onmouseleave = hideHoverTip;
}

function closeContextMenu() {
  $('ctx-menu')?.classList.add('hidden');
  hideHoverTip();
}

function closeTargetPicker() {
  $('target-picker-popover')?.classList.add('hidden');
  activeTargetPickerCtx = null;
}

function closeAllHeaderMenus(exceptId = null) {
  ['dd-tunnel-menu', 'dd-tools-menu'].forEach((id) => {
    if (id !== exceptId) $(id)?.classList.add('hidden');
  });
  if (exceptId !== 'target-picker-popover') closeTargetPicker();
}

function openContextMenu(ev, items) {
  ev.preventDefault();
  ev.stopPropagation();
  closeAllHeaderMenus();

  const menu = $('ctx-menu');
  menu.innerHTML = '';

  for (const item of items) {
    if (item.sep) {
      const sep = document.createElement('div');
      sep.className = 'ctx-sep';
      menu.appendChild(sep);
      continue;
    }
    if (item.section) {
      const sec = document.createElement('div');
      sec.className = 'ctx-section-lbl';
      sec.textContent = item.section;
      menu.appendChild(sec);
      continue;
    }
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `ctx-item${item.danger ? ' danger' : ''}`;
    btn.disabled = Boolean(item.disabled);
    const left = document.createElement('span');
    left.textContent = item.label;
    btn.appendChild(left);
    if (item.check) {
      const chk = document.createElement('span');
      chk.style.cssText = 'color:var(--accent); font-weight:800;';
      chk.textContent = '✓';
      btn.appendChild(chk);
    }
    btn.onclick = () => {
      closeContextMenu();
      item.onClick?.();
    };
    menu.appendChild(btn);
  }

  menu.classList.remove('hidden');
  const rect = menu.getBoundingClientRect();
  let x = ev.clientX;
  let y = ev.clientY;
  if (x + rect.width > window.innerWidth - 8) x = Math.max(8, window.innerWidth - rect.width - 8);
  if (y + rect.height > window.innerHeight - 8) y = Math.max(8, window.innerHeight - rect.height - 8);
  menu.style.left = `${x}px`;
  menu.style.top = `${y}px`;
}

function toggleHeaderMenu(menuId) {
  closeContextMenu();
  const el = $(menuId);
  const willOpen = el.classList.contains('hidden');
  closeAllHeaderMenus(menuId);
  el.classList.toggle('hidden', !willOpen);
}

document.addEventListener('click', (e) => {
  if (!e.target.closest('.ctx-menu')) closeContextMenu();
  if (
    !e.target.closest('.dd-wrap') &&
    !e.target.closest('#target-picker-popover') &&
    !e.target.closest('.picker-trigger-btn') &&
    !e.target.closest('.activity-quick-btn') &&
    !e.target.closest('.as-used-replace-btn')
  ) {
    closeAllHeaderMenus();
  }
});
window.addEventListener('blur', closeContextMenu);

// ==========================================================================
// APPEARANCE & LIVE MULTI-COLOR RING
// ==========================================================================
const BUILTIN_THEMES = {
  emerald: 'Emerald',
  ocean: 'Ocean',
  cobalt: 'Cobalt',
  amethyst: 'Amethyst',
  crimson: 'Crimson'
};

const CUSTOM_CSS_PROPS = [
  '--bg-app', '--bg-surface', '--bg-elevated', '--bg-hover',
  '--border-subtle', '--text-main', '--text-muted',
  '--accent', '--accent-hover', '--accent-fg', '--accent-soft',
  '--opt-bg', '--opt-fg'
];

function hexToRgbTuple(hex) {
  const clean = (hex || '').replace('#', '').trim();
  if (clean.length !== 6) return [24, 184, 143];
  return [
    parseInt(clean.slice(0, 2), 16) || 0,
    parseInt(clean.slice(2, 4), 16) || 0,
    parseInt(clean.slice(4, 6), 16) || 0
  ];
}

function clearCustomThemeVars() {
  const root = document.documentElement.style;
  for (const p of CUSTOM_CSS_PROPS) root.removeProperty(p);
}

function applyCustomThemeVars(ct) {
  const root = document.documentElement.style;
  const [ar, ag, ab] = hexToRgbTuple(ct.accent);
  const [tr, tg, tb] = hexToRgbTuple(ct.text_main);
  const [er, eg, eb] = hexToRgbTuple(ct.bg_elevated);
  const accentLum = (ar * 299 + ag * 587 + ab * 114) / 1000;

  root.setProperty('--bg-app', ct.bg_app);
  root.setProperty('--bg-surface', ct.bg_surface);
  root.setProperty('--bg-elevated', ct.bg_elevated);
  root.setProperty(
    '--bg-hover',
    `rgb(${Math.min(255, er + 14)}, ${Math.min(255, eg + 14)}, ${Math.min(255, eb + 14)})`
  );
  root.setProperty('--border-subtle', ct.border_subtle);
  root.setProperty('--text-main', ct.text_main);
  root.setProperty('--text-muted', `rgba(${tr}, ${tg}, ${tb}, 0.66)`);
  root.setProperty('--accent', ct.accent);
  root.setProperty(
    '--accent-hover',
    `rgb(${Math.max(0, ar - 15)}, ${Math.max(0, ag - 15)}, ${Math.max(0, ab - 15)})`
  );
  root.setProperty('--accent-fg', accentLum > 155 ? '#081c18' : '#ffffff');
  root.setProperty('--accent-soft', `rgba(${ar}, ${ag}, ${ab}, 0.16)`);
  root.setProperty('--opt-bg', ct.bg_surface);
  root.setProperty('--opt-fg', ct.text_main);
}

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

function renderSavedCustomThemes(cfg) {
  const wrap = $('saved-custom-themes-wrap');
  const list = $('custom-themes-list');
  if (!wrap || !list) return;
  const customs = cfg.custom_themes || [];
  wrap.classList.toggle('hidden', customs.length === 0);
  list.innerHTML = '';

  for (const ct of customs) {
    const card = document.createElement('div');
    card.className = `custom-theme-card${cfg.ui_skin === ct.id ? ' active' : ''}`;
    const left = document.createElement('div');
    left.style.cssText = 'display:flex;align-items:center;gap:8px;overflow:hidden;flex:1;';
    const sw = document.createElement('span');
    sw.className = 'skin-swatch';
    sw.style.background = `linear-gradient(135deg, ${ct.accent}, ${ct.bg_elevated})`;
    const title = document.createElement('strong');
    title.style.cssText = 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12.5px;';
    title.textContent = ct.name;
    left.append(sw, title);

    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'btn btn-danger btn-table';
    del.textContent = '✕';
    del.title = 'Delete Custom Theme';
    del.onclick = async (ev) => {
      ev.stopPropagation();
      const res = await api(`/api/themes/${encodeURIComponent(ct.id)}`, { method: 'DELETE' });
      appState.config = res.config;
      applyAppearance(appState.config, res.system_prefers_dark);
      showToast(`Deleted theme "${ct.name}"`);
    };

    card.onclick = async () => {
      const res = await api('/api/appearance', { method: 'POST', body: { ui_skin: ct.id } });
      appState.config.ui_skin = res.ui_skin;
      applyAppearance(appState.config, res.system_prefers_dark);
      syncCustomColorInputsFromComputed(ct);
      showToast(`Applied "${ct.name}"`);
    };

    card.append(left, del);
    list.appendChild(card);
  }
}

function applyAppearance(cfg, sysDark) {
  const tmode = ['system', 'dark', 'light'].includes(cfg.theme_mode) ? cfg.theme_mode : 'system';
  const resolved = resolveEffectiveTheme(tmode, sysDark);
  const customMatch = (cfg.custom_themes || []).find((t) => t.id === cfg.ui_skin);

  document.documentElement.setAttribute('data-theme', resolved);

  if (customMatch) {
    document.documentElement.setAttribute('data-skin', 'emerald');
    applyCustomThemeVars(customMatch);
  } else {
    clearCustomThemeVars();
    const skin = BUILTIN_THEMES[cfg.ui_skin] ? cfg.ui_skin : 'emerald';
    document.documentElement.setAttribute('data-skin', skin);
  }

  document.querySelectorAll('[data-skin-choice]').forEach((el) => {
    el.classList.toggle('active', !customMatch && el.getAttribute('data-skin-choice') === (BUILTIN_THEMES[cfg.ui_skin] ? cfg.ui_skin : 'emerald'));
  });
  document.querySelectorAll('[data-tmode]').forEach((el) => {
    el.classList.toggle('active', el.getAttribute('data-tmode') === tmode);
  });
  renderSavedCustomThemes(cfg);
}

if (window.matchMedia) {
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', (ev) => {
    if (appState?.config?.theme_mode === 'system') {
      applyAppearance(appState.config, ev.matches);
    }
  });
}

const CUBE_GREY_LEFT = '#525860';
const CUBE_GREY_RIGHT = '#8e959e';
const CUBE_RED_LEFT = '#b8121f';
const CUBE_RED_RIGHT = '#ff1e2e';
const CUBE_GREEN_LEFT = '#069946';
const CUBE_GREEN_RIGHT = '#0ee868';

function shadeHexColor(hex, mult, lift) {
  const [r, g, b] = hexToRgbTuple(hex);
  const sr = Math.max(0, Math.min(255, Math.round(r * mult + (255 - r) * lift)));
  const sg = Math.max(0, Math.min(255, Math.round(g * mult + (255 - g) * lift)));
  const sb = Math.max(0, Math.min(255, Math.round(b * mult + (255 - b) * lift)));
  return `rgb(${sr}, ${sg}, ${sb})`;
}

function stopsToSvg(stops) {
  return stops.map(([off, col]) => `<stop offset="${off}" stop-color="${col}"/>`).join('');
}

function renderHeaderSplitCube(leftHex, rightColors) {
  const svg = $('header-cube-svg');
  if (!svg) return;
  const rlist = rightColors && rightColors.length > 0 ? rightColors : [CUBE_GREY_RIGHT];

  const ltStops = [
    ['0%', shadeHexColor(leftHex, 1.10, 0.08)],
    ['100%', shadeHexColor(leftHex, 0.98, 0.0)]
  ];
  const lfStops = [
    ['0%', shadeHexColor(leftHex, 0.90, 0.0)],
    ['100%', shadeHexColor(leftHex, 0.72, 0.0)]
  ];

  let rtStops;
  let rfStops;
  if (rlist.length === 1) {
    const c = rlist[0];
    rtStops = [
      ['0%', shadeHexColor(c, 1.06, 0.22)],
      ['100%', shadeHexColor(c, 1.02, 0.08)]
    ];
    rfStops = [
      ['0%', shadeHexColor(c, 1.0, 0.0)],
      ['100%', shadeHexColor(c, 0.84, 0.0)]
    ];
  } else {
    rtStops = [];
    rfStops = [];
    const step = 100 / rlist.length;
    rlist.forEach((c, i) => {
      const a = (i * step).toFixed(1) + '%';
      const b = ((i + 1) * step).toFixed(1) + '%';
      rtStops.push([a, shadeHexColor(c, 1.05, 0.16)], [b, shadeHexColor(c, 1.02, 0.10)]);
      rfStops.push([a, shadeHexColor(c, 1.0, 0.0)], [b, shadeHexColor(c, 0.88, 0.0)]);
    });
  }

  // Rewriting the SVG DOM guarantees instant gradient invalidation in WebKitGTK!
  // Using `gradientUnits="userSpaceOnUse"` across y=14..114 makes multi-color bands span the
  // entire right half ONCE (matching the Rust System Tray icon) instead of repeating per facet!
  svg.innerHTML = `
    <defs>
      <linearGradient id="hc-lt" x1="0%" y1="0%" x2="100%" y2="100%">${stopsToSvg(ltStops)}</linearGradient>
      <linearGradient id="hc-lf" x1="0%" y1="0%" x2="0%" y2="100%">${stopsToSvg(lfStops)}</linearGradient>
      <linearGradient id="hc-rt" gradientUnits="userSpaceOnUse" x1="0" y1="14" x2="0" y2="114">${stopsToSvg(rtStops)}</linearGradient>
      <linearGradient id="hc-rf" gradientUnits="userSpaceOnUse" x1="0" y1="14" x2="0" y2="114">${stopsToSvg(rfStops)}</linearGradient>
    </defs>
    <path d="M 59 14 L 18 37 Q 14 39.5 14 44 L 59 65 Z" fill="url(#hc-lt)"/>
    <path d="M 14 44 L 59 65 L 59 114 L 18 91 Q 14 88.5 14 84 Z" fill="url(#hc-lf)"/>
    <path d="M 69 14 L 110 37 Q 114 39.5 114 44 L 69 65 Z" fill="url(#hc-rt)"/>
    <path d="M 114 44 L 114 84 Q 114 88.5 110 91 L 69 114 L 69 65 Z" fill="url(#hc-rf)"/>
  `;
}

function updateLiveTelemetryDom() {
  if (!appState) return;
  const { config } = appState;
  const lbs = config.load_balancers || [];
  const activeProxy = config.profiles.find((p) => p.id === config.active_proxy_id);
  const activeLb = lbs.find((lb) => lb.enabled && lb.id === config.active_proxy_id);

  let leftColor = CUBE_GREY_LEFT;
  let rightColors = [CUBE_GREY_RIGHT];
  let statusText = 'Off';
  const activeOutbounds = liveTelemetry.active_outbounds || [];
  const activeProfileIds = new Set();

  $('mp-direct').className = `mode-pill${config.mode === 'direct' ? ' active-direct' : ''}`;
  $('mp-proxy').className = `mode-pill${config.mode === 'proxy_only' ? ' active-proxy' : ''}`;
  $('mp-autoswitch').className = `mode-pill${config.mode === 'auto_switch' ? ' active-auto' : ''}`;
  $('mp-tunnel').className = `mode-pill${config.mode === 'fixed' ? ' active-tunnel' : ''}`;
  $('chk-autoswitch-tun').checked = Boolean(config.auto_switch_tun);
  $('autoswitch-tun-row').classList.toggle('mode-sub-hidden', config.mode !== 'auto_switch');

  if (config.mode === 'proxy_only') {
    leftColor = CUBE_GREEN_LEFT;
    rightColors = [CUBE_GREEN_RIGHT];
    $('mp-tunnel-label').textContent = 'Tunnel ▾';
    const dedicatedCount =
      config.profiles.filter((p) => p.local_port_enabled && p.local_port).length +
      (config.load_balancers || []).filter((lb) => lb.local_port_enabled && lb.local_port).length;
    statusText = dedicatedCount > 0
      ? `Proxy Ports · Mixed + ${dedicatedCount} Dedicated`
      : `Proxy Ports · Mixed 127.0.0.1:${config.mixed_port}`;
    for (const tag of activeOutbounds) {
      if (config.profiles.some((x) => x.id === tag)) activeProfileIds.add(tag);
    }
  } else if (config.mode === 'auto_switch') {
    const flowColors = [];
    const seenFlowColors = new Set();
    const flowNames = [];

    for (const tag of activeOutbounds) {
      const p = config.profiles.find((x) => x.id === tag);
      if (p) {
        activeProfileIds.add(p.id);
        const lc = String(p.color || '').toLowerCase();
        if (lc && !seenFlowColors.has(lc) && flowColors.length < 5) {
          seenFlowColors.add(lc);
          flowColors.push(p.color);
        }
        if (!flowNames.includes(p.name)) flowNames.push(p.name);
      } else {
        const lb = lbs.find((x) => x.id === tag || `${x.id}-urltest` === tag);
        if (lb) {
          const lc = String(lb.color || '').toLowerCase();
          if (lc && !seenFlowColors.has(lc) && flowColors.length < 5) {
            seenFlowColors.add(lc);
            flowColors.push(lb.color);
          }
          const lbl = `⚡ ${lb.name}`;
          if (!flowNames.includes(lbl)) flowNames.push(lbl);
        }
      }
    }

    leftColor = config.auto_switch_tun ? CUBE_RED_LEFT : CUBE_GREEN_LEFT;
    rightColors = flowColors.length > 0 ? flowColors : [CUBE_GREY_RIGHT];
    $('mp-tunnel-label').textContent = 'Tunnel ▾';
    const baseMode = config.auto_switch_tun ? 'Auto-Switch (TUN)' : 'Auto-Switch (Proxy)';
    statusText = flowNames.length > 0
      ? `${baseMode} · Live: ${flowNames.slice(0, 3).join(' + ')}`
      : baseMode;
  } else if (config.mode === 'fixed') {
    leftColor = CUBE_RED_LEFT;
    rightColors = [CUBE_RED_RIGHT];
    if (activeLb) {
      $('mp-tunnel-label').textContent = `Tunnel: ⚡ ${activeLb.name} ▾`;
      statusText = `[Tunnel LB] ⚡ ${activeLb.name} (${activeLb.proxy_ids.length} nodes)`;
      for (const tag of activeOutbounds) {
        if (config.profiles.some((x) => x.id === tag)) activeProfileIds.add(tag);
      }
    } else if (activeProxy) {
      $('mp-tunnel-label').textContent = `Tunnel: ${activeProxy.name} ▾`;
      statusText = `[Tunnel] ${activeProxy.name}`;
      if (activeOutbounds.includes(activeProxy.id)) activeProfileIds.add(activeProxy.id);
    }
  } else {
    $('mp-tunnel-label').textContent = 'Tunnel ▾';
  }

  const cubeKey = `${leftColor}|${rightColors.join(',')}`;
  if (cubeKey !== prevRingCss) {
    prevRingCss = cubeKey;
    renderHeaderSplitCube(leftColor, rightColors);
    $('footer-dot').style.background =
      config.mode === 'auto_switch' && rightColors[0] !== CUBE_GREY_RIGHT
        ? rightColors[0]
        : leftColor;
  }
  $('footer-status').textContent = statusText;

  const sig = `${config.mode}|${[...activeProfileIds].join(',')}`;
  if (sig !== prevActiveSig) {
    const hadPrev = prevActiveSig !== '';
    prevActiveSig = sig;
    if (
      hadPrev &&
      activePage === 'proxies' &&
      !sortField &&
      !document.activeElement?.classList?.contains('port-inline-input')
    ) {
      renderCurrentProxiesView();
    }
    document.querySelectorAll('tr[data-pid]').forEach((tr) => {
      tr.classList.toggle('live-flow-row', activeProfileIds.has(tr.getAttribute('data-pid')));
    });
  }

  document.querySelectorAll('[data-speed-pid]').forEach((td) => {
    const pid = td.getAttribute('data-speed-pid');
    const [su, sd] = getProfileSpeed(pid);
    updateSpeedCell(td, su, sd);
  });
  document.querySelectorAll('[data-speed-lbid]').forEach((td) => {
    const lbid = td.getAttribute('data-speed-lbid');
    const lb = lbs.find((x) => x.id === lbid);
    if (lb) {
      const [su, sd] = getLbSpeed(lb);
      updateSpeedCell(td, su, sd);
    }
  });
  document.querySelectorAll('[data-traffic-pid]').forEach((td) => {
    const pid = td.getAttribute('data-traffic-pid');
    const [u, d] = getProfileTraffic(pid);
    updateTrafficCell(td, u, d);
  });
  document.querySelectorAll('[data-traffic-lbid]').forEach((td) => {
    const lbid = td.getAttribute('data-traffic-lbid');
    const lb = lbs.find((x) => x.id === lbid);
    if (lb) {
      const [u, d] = getLbTraffic(lb);
      updateTrafficCell(td, u, d);
    }
  });
}

async function refreshState() {
  appState = await api('/api/state');
  if (appState.telemetry) liveTelemetry = appState.telemetry;
  const validProfileIds = new Set((appState.config?.profiles || []).map((p) => p.id));
  for (const pid of [...latencyMap.keys()]) {
    if (!validProfileIds.has(pid)) latencyMap.delete(pid);
  }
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

  $('cnt-proxies').textContent = String(config.profiles.length);
  $('cnt-rules').textContent = String(config.rules.length);
  $('cnt-logs').textContent = String(logs.length);
  const appVer = appState.app_version || '2.3.1';
  const verStr = `v${appVer}`;
  document.title = `Xetun - ${appVer}`;
  if ($('about-version')) $('about-version').textContent = verStr;

  const activeBypassCount = Number(appState.bypass_countries_active || 0);
  const bypassBadge = $('dd-bypass-badge');
  if (bypassBadge) {
    bypassBadge.textContent = String(activeBypassCount);
    bypassBadge.classList.toggle('hidden', activeBypassCount <= 0);
  }
  const asBypassNote = $('as-bypass-note');
  if (asBypassNote) {
    if (activeBypassCount > 0) {
      asBypassNote.textContent = `Bypass Country (${activeBypassCount} active) takes higher priority than rules.`;
      asBypassNote.classList.remove('hidden');
    } else {
      asBypassNote.classList.add('hidden');
    }
  }

  $('desktop-btn-label').textContent = desktop_shortcut_exists
    ? '✓ Update Desktop Shortcut'
    : '+ Add Shortcut to Desktop';

  $('wdns-detect-banner').classList.toggle('hidden', !whitedns_desktop_available);

  const errEl = $('error-banner');
  if (last_error) {
    errEl.textContent = `Core Error: ${last_error}`;
    errEl.classList.remove('hidden');
  } else {
    errEl.classList.add('hidden');
  }

  const validPids = new Set(config.profiles.map((p) => p.id));
  groupSelectedIds.forEach((id) => { if (!validPids.has(id)) groupSelectedIds.delete(id); });

  prevRingCss = '';
  prevActiveSig = '';
  renderTunnelMenu(config);
  renderTestTargetSelectors();

  const dedicatedCount =
    config.profiles.filter((p) => p.local_port_enabled && p.local_port).length +
    (config.load_balancers || []).filter((lb) => lb.local_port_enabled && lb.local_port).length;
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
  renderTargetsModalList();
}

// ==========================================================================
// REUSABLE COLLAPSIBLE GROUPED CONFIG PICKER (TUNNEL + AUTO-SWITCH)
// ==========================================================================
let pickerExpandedGroups = new Set(['__lbs__', 'default']);
let activeTargetPickerCtx = null;
let nrSelectedTarget = '';
let pendingWindowsElevatePayload = null;

function openWinAdminModal(payload) {
  pendingWindowsElevatePayload = payload;
  $('wam-confirm').disabled = false;
  $('wam-confirm').textContent = 'Restart as Administrator';
  $('win-admin-modal').classList.remove('hidden');
}

function isAutoSwitchTargetBroken(config, targetId) {
  if (!config || !targetId || targetId === 'direct' || targetId === 'reject') {
    return { broken: false };
  }
  const lb = (config.load_balancers || []).find((x) => x.id === targetId);
  if (lb) {
    if (!lb.proxy_ids || lb.proxy_ids.length === 0) {
      return { broken: true, kind: 'empty_lb', lb };
    }
    return { broken: false };
  }
  const p = (config.profiles || []).find((x) => x.id === targetId);
  if (p) {
    return { broken: false };
  }
  return { broken: true, kind: 'missing' };
}

function getTargetDisplayMeta(targetId) {
  const cfg = appState?.config;
  if (!cfg || !targetId || targetId === 'direct') {
    return { label: 'Direct (Bypass Proxy)', color: '#6b7280' };
  }
  if (targetId === 'reject') {
    return { label: 'Block (Reject)', color: '#ef4444' };
  }
  const lb = (cfg.load_balancers || []).find((x) => x.id === targetId);
  if (lb) {
    if (!lb.proxy_ids || lb.proxy_ids.length === 0) {
      return { label: `⚠ ${lb.name} (Empty)`, color: '#ef4444', broken: true };
    }
    return { label: `⚡ ${lb.name}`, color: lb.color || '#8b5cf6' };
  }
  const p = (cfg.profiles || []).find((x) => x.id === targetId);
  if (p) {
    return { label: `${p.name} (${protoLabel(p.protocol)})`, color: p.color || 'var(--accent)' };
  }
  const saved = cfg.missing_target_names?.[targetId];
  return {
    label: saved ? `⚠ ${saved} (Removed)` : '⚠ Removed Config',
    color: '#ef4444',
    broken: true,
    missing: true
  };
}

function renderPickerTrigger(btnEl, labelEl, targetId) {
  const meta = getTargetDisplayMeta(targetId);
  if (btnEl) {
    btnEl.style.borderLeft = targetId && targetId !== 'direct' ? `3px solid ${meta.color}` : '';
  }
  if (labelEl) {
    labelEl.innerHTML = '';
    const dot = document.createElement('span');
    dot.className = 'dot';
    dot.style.background = meta.color;
    const span = document.createElement('span');
    span.textContent = meta.label;
    labelEl.append(dot, span);
  }
}

function formatPickerPingHtml(pid) {
  const lat = latencyMap.get(pid);
  if (!lat) return '<span class="picker-ping picker-ping-none mono">—</span>';
  if (lat.pending) return '<span class="picker-ping picker-ping-none mono">...</span>';
  if (lat.ok) {
    const cls = lat.delay_ms < 260 ? 'picker-ping-good' : 'picker-ping-warn';
    return `<span class="picker-ping ${cls} mono">${lat.delay_ms} ms</span>`;
  }
  if (lat.blocked) return '<span class="picker-ping picker-ping-bad mono">Blocked</span>';
  return `<span class="picker-ping picker-ping-bad mono">${lat.error === 'Timeout' ? 'Timeout' : 'Fail'}</span>`;
}

function formatLbPickerPingHtml(lb) {
  let best = null;
  let anyPending = false;
  for (const pid of lb.proxy_ids || []) {
    const lat = latencyMap.get(pid);
    if (lat?.pending) anyPending = true;
    if (lat?.ok && (best === null || lat.delay_ms < best)) best = lat.delay_ms;
  }
  if (anyPending && best === null) return '<span class="picker-ping picker-ping-none mono">...</span>';
  if (best !== null) {
    const cls = best < 260 ? 'picker-ping-good' : 'picker-ping-warn';
    return `<span class="picker-ping ${cls} mono">${best} ms</span>`;
  }
  return `<span class="picker-ping picker-ping-none mono">${(lb.proxy_ids || []).length} nodes</span>`;
}

function renderGroupedConfigTree(containerEl, opts) {
  const { config } = appState;
  const {
    search = '',
    selectedId = '',
    includeSystemActions = false,
    onSelect,
    onToggleExpand
  } = opts;

  containerEl.innerHTML = '';
  const q = search.trim().toLowerCase();

  if (includeSystemActions) {
    const sysActions = [
      { id: 'direct', name: 'Direct (Bypass Proxy)', color: '#6b7280' },
      { id: 'reject', name: 'Block (Reject)', color: '#ef4444' }
    ].filter((a) => !q || a.name.toLowerCase().includes(q));
    if (sysActions.length > 0) {
      const sec = document.createElement('div');
      sec.className = 'dd-section-title';
      sec.textContent = 'System Actions';
      containerEl.appendChild(sec);
      for (const act of sysActions) {
        const active = selectedId === act.id;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `dd-item${active ? ' active' : ''}`;
        btn.innerHTML = `<span style="display:flex;align-items:center;gap:6px;overflow:hidden;text-overflow:ellipsis"><span class="dot" style="background:${act.color}"></span><span class="pname"></span></span><span class="mono" style="font-size:11px;color:var(--accent)">${active ? '✓' : ''}</span>`;
        btn.querySelector('.pname').textContent = act.name;
        btn.onclick = (ev) => {
          ev.stopPropagation();
          onSelect(act.id);
        };
        containerEl.appendChild(btn);
      }
      const div = document.createElement('div');
      div.className = 'dd-divider';
      containerEl.appendChild(div);
    }
  }

  const makeCollapsibleGroup = (groupKey, titleText, count, itemsBuilder, hasActiveChild) => {
    const isExpanded = q.length > 0 || pickerExpandedGroups.has(groupKey) || hasActiveChild;
    const grp = document.createElement('div');
    grp.className = 'picker-group';

    const hdr = document.createElement('button');
    hdr.type = 'button';
    hdr.className = 'picker-group-hdr';
    hdr.innerHTML = `<span class="picker-group-hdr-left"><span class="picker-chevron">${isExpanded ? '▾' : '▸'}</span><span class="pg-title"></span></span><span class="mono" style="font-size:10.5px;opacity:.8">${count}</span>`;
    hdr.querySelector('.pg-title').textContent = titleText;
    hdr.onclick = (ev) => {
      ev.stopPropagation();
      if (pickerExpandedGroups.has(groupKey)) pickerExpandedGroups.delete(groupKey);
      else pickerExpandedGroups.add(groupKey);
      onToggleExpand();
    };

    const listWrap = document.createElement('div');
    listWrap.className = `picker-group-items${isExpanded ? '' : ' collapsed'}`;
    itemsBuilder(listWrap);

    grp.append(hdr, listWrap);
    containerEl.appendChild(grp);
  };

  // 1. Load Balancers group
  const enabledLbs = (config.load_balancers || [])
    .filter((lb) => lb.enabled && lb.proxy_ids.length > 0)
    .filter((lb) => !q || `${lb.name} ${getGroupName(lb.group_id)} load balance`.toLowerCase().includes(q));

  if (enabledLbs.length > 0) {
    const hasActiveLb = enabledLbs.some((lb) => lb.id === selectedId);
    makeCollapsibleGroup(
      '__lbs__',
      '⚡ Load Balancers',
      enabledLbs.length,
      (wrap) => {
        for (const lb of enabledLbs) {
          const active = selectedId === lb.id;
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = `dd-item${active ? ' active' : ''}`;
          btn.innerHTML = `<span style="display:flex;align-items:center;gap:6px;overflow:hidden;text-overflow:ellipsis"><span class="dot" style="background:${lb.color}"></span><span class="pname"></span></span><span style="display:inline-flex;align-items:center;gap:4px">${formatLbPickerPingHtml(lb)}${active ? '<span style="color:var(--accent);font-weight:800">✓</span>' : ''}</span>`;
          btn.querySelector('.pname').textContent = `⚡ ${lb.name}`;
          btn.onclick = (ev) => {
            ev.stopPropagation();
            onSelect(lb.id);
          };
          wrap.appendChild(btn);
        }
      },
      hasActiveLb
    );
  }

  // 2. Config Groups (Default + Subscriptions + Custom Groups)
  const orderedGroups = getOrderedGroups();
  let totalRendered = enabledLbs.length;
  const anyMatchInTree =
    enabledLbs.some((lb) => lb.id === selectedId) ||
    (config.profiles || []).some((p) => p.id === selectedId);
  let autoExpandedFirstGroup = false;

  for (const g of orderedGroups) {
    const members = (config.profiles || [])
      .filter((p) => effectiveGroupId(p) === g.id)
      .filter((p) => !q || `${p.name} ${p.server} ${p.protocol} ${g.name}`.toLowerCase().includes(q));
    if (members.length === 0) continue;
    totalRendered += members.length;

    const hasActive =
      members.some((p) => p.id === selectedId) ||
      (!anyMatchInTree && !autoExpandedFirstGroup && (autoExpandedFirstGroup = true));
    makeCollapsibleGroup(
      g.id,
      g.name,
      members.length,
      (wrap) => {
        for (const p of members) {
          const active = selectedId === p.id;
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = `dd-item${active ? ' active' : ''}`;
          btn.innerHTML = `<span style="display:flex;align-items:center;gap:6px;overflow:hidden;text-overflow:ellipsis"><span class="dot" style="background:${p.color}"></span><span class="pname"></span></span><span style="display:inline-flex;align-items:center;gap:4px">${formatPickerPingHtml(p.id)}${active ? '<span style="color:var(--accent);font-weight:800">✓</span>' : ''}</span>`;
          btn.querySelector('.pname').textContent = p.name;
          btn.title = `${p.name} (${protoLabel(p.protocol)}) · ${p.server}:${p.port}`;
          btn.onclick = (ev) => {
            ev.stopPropagation();
            onSelect(p.id);
          };
          wrap.appendChild(btn);
        }
      },
      hasActive
    );
  }

  if (totalRendered === 0 && !includeSystemActions) {
    const empty = document.createElement('div');
    empty.style.cssText = 'padding:18px; text-align:center; color:var(--text-muted); font-size:12px;';
    empty.textContent = 'No matching configs found.';
    containerEl.appendChild(empty);
  }
}

async function testAllPickerConfigs(btnEl, rerenderFn) {
  const allProfiles = appState?.config?.profiles || [];
  if (allProfiles.length === 0) return;
  const orig = btnEl.textContent;
  btnEl.disabled = true;
  btnEl.textContent = '...';
  const targetId = $('test-target-select').value;
  for (const p of allProfiles) latencyMap.set(p.id, { pending: true });
  rerenderFn();
  const queue = allProfiles.map((p) => p.id);
  const workers = Array.from({ length: Math.min(8, queue.length) }, async () => {
    while (queue.length > 0) {
      const id = queue.shift();
      try {
        const res = await api(`/api/profiles/${id}/test`, {
          method: 'POST',
          body: { target_id: targetId }
        });
        latencyMap.set(id, res);
      } catch (e) {
        latencyMap.set(id, { ok: false, error: e.message });
      }
      rerenderFn();
      renderCurrentProxiesView();
    }
  });
  await Promise.all(workers);
  btnEl.disabled = false;
  btnEl.textContent = orig;
}

function renderTunnelMenu(config) {
  const tree = $('dd-tunnel-tree');
  if (!tree) return;
  const activeTunId = config.mode === 'fixed' ? config.active_proxy_id : '';
  renderGroupedConfigTree(tree, {
    search: $('dd-tunnel-search')?.value || '',
    selectedId: activeTunId,
    includeSystemActions: false,
    onSelect: async (id) => {
      closeAllHeaderMenus();
      await activateTunnelTarget(id);
    },
    onToggleExpand: () => renderTunnelMenu(appState.config)
  });
}

function openTargetPicker(anchorEl, selectedId, includeSystemActions, onSelectCb, headerTitle = '') {
  closeContextMenu();
  ['dd-tunnel-menu', 'dd-tools-menu'].forEach((id) => $(id)?.classList.add('hidden'));
  activeTargetPickerCtx = { anchorEl, selectedId, includeSystemActions, onSelectCb };
  const pop = $('target-picker-popover');
  const titleEl = $('tp-title');
  if (titleEl) {
    if (headerTitle) {
      titleEl.textContent = headerTitle;
      titleEl.classList.remove('hidden');
    } else {
      titleEl.textContent = '';
      titleEl.classList.add('hidden');
    }
  }
  $('tp-search').value = '';
  renderActiveTargetPicker();
  pop.classList.remove('hidden');

  const r = anchorEl.getBoundingClientRect();
  const popW = pop.offsetWidth || 340;
  const popH = pop.offsetHeight || 360;
  let left = r.left;
  let top = r.bottom + 4;
  if (left + popW > window.innerWidth - 10) left = Math.max(8, window.innerWidth - popW - 10);
  if (top + popH > window.innerHeight - 12 && r.top > popH) top = r.top - popH - 4;
  pop.style.left = `${left}px`;
  pop.style.top = `${top}px`;
  setTimeout(() => $('tp-search').focus(), 20);
}

function renderActiveTargetPicker() {
  if (!activeTargetPickerCtx) return;
  renderGroupedConfigTree($('tp-tree'), {
    search: $('tp-search').value || '',
    selectedId: activeTargetPickerCtx.selectedId,
    includeSystemActions: activeTargetPickerCtx.includeSystemActions,
    onSelect: (id) => {
      const cb = activeTargetPickerCtx?.onSelectCb;
      closeTargetPicker();
      if (cb) cb(id);
    },
    onToggleExpand: renderActiveTargetPicker
  });
}

async function activateTunnelTarget(targetId) {
  try {
    const isAlreadyActive = appState.config.mode === 'fixed' && appState.config.active_proxy_id === targetId;
    if (isAlreadyActive) {
      await api('/api/mode', { method: 'POST', body: { mode: 'direct' } });
    } else {
      const payload = { mode: 'fixed', active_proxy_id: targetId };
      const res = await api('/api/mode', { method: 'POST', body: payload });
      if (res.needs_windows_admin) {
        openWinAdminModal(payload);
        return;
      }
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
  const sel = $('test-target-select');
  if (!sel) return;
  sel.innerHTML = '';
  for (const t of targets) {
    const opt = document.createElement('option');
    opt.value = t.id;
    opt.textContent = t.name;
    sel.appendChild(opt);
  }
  if (activeId) sel.value = activeId;
}

function renderFooterTraffic() {
  const dnSpeed = formatBytes(liveTelemetry.down_bytes_per_sec || 0);
  const upSpeed = formatBytes(liveTelemetry.up_bytes_per_sec || 0);
  const dnTot = formatBytes(liveTelemetry.total_download || 0);
  const upTot = formatBytes(liveTelemetry.total_upload || 0);
  $('footer-traffic').textContent = `↑ ${upSpeed}/s  ↓ ${dnSpeed}/s   |   Session: ↑ ${upTot}  ↓ ${dnTot}`;
}

// ==========================================================================
// GROUP TABS (With Right-Click Context Menu: New Group, Add Sub, Rename, Delete!)
// ==========================================================================
function renderGroupTabs() {
  const groups = getOrderedGroups();
  const lbs = appState.config.load_balancers || [];

  const validIds = new Set([...groups.map((g) => g.id), '__lbs__']);
  if (!validIds.has(activeGroupTab)) activeGroupTab = 'default';

  const tabsEl = $('group-tabs');
  tabsEl.innerHTML = '';

  for (const g of groups) {
    const gProfiles = appState.config.profiles.filter((p) => effectiveGroupId(p) === g.id);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `group-tab${activeGroupTab === g.id ? ' active' : ''}`;
    btn.textContent = `${g.name} (${gProfiles.length})`;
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
    btn.oncontextmenu = (ev) => {
      const menuItems = [];
      if (g.kind === 'sub' && g.sub) {
        menuItems.push({ label: '✎ Edit Subscription...', onClick: () => openEditSubModal(g.sub) });
      }
      menuItems.push(
        { label: 'Rename Group...', onClick: () => openRenameGroupModal(g.id, g.name) },
        { sep: true },
        { label: 'New Group...', onClick: openCreateGroupModal },
        { label: 'Add Subscription URL...', onClick: () => openSubModal() }
      );
      if (gProfiles.length >= 2) {
        menuItems.push({
          sep: true
        }, {
          label: `⚡ Load Balance "${g.name}" (${gProfiles.length})`,
          onClick: async () => {
            const res = await api('/api/load-balancers', {
              method: 'POST',
              body: { group_id: g.id, proxy_ids: gProfiles.map((p) => p.id) }
            });
            showToast(`Created "${res.load_balancer?.name}"`);
            await refreshState();
          }
        });
      }
      if (g.kind === 'sub' && g.sub) {
        menuItems.push({
          sep: true
        }, {
          label: '↻ Update Subscription',
          onClick: async () => {
            showToast(`Updating "${g.name}"...`);
            const res = await api(`/api/subscriptions/${g.id}/refresh`, { method: 'POST' });
            await refreshState();
            if (res.ok) {
              const warn = lastSeenAutoSwitchIssueCount > 0
                ? ` · ⚠ ${lastSeenAutoSwitchIssueCount} Auto-Switch config(s) missing`
                : '';
              showToast(`Updated (${res.nodes_count} nodes)${warn}`);
            } else {
              showToast(res.error || 'Update failed');
            }
          }
        });
      }
      if (g.kind !== 'default') {
        menuItems.push({
          sep: true
        }, {
          label: `Delete "${g.name}"`,
          danger: true,
          onClick: async () => {
            await api(`/api/groups/${encodeURIComponent(g.id)}`, { method: 'DELETE' });
            if (activeGroupTab === g.id) activeGroupTab = 'default';
            await refreshState();
          }
        });
      }
      openContextMenu(ev, menuItems);
    };
    tabsEl.appendChild(btn);
  }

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
  lbTab.oncontextmenu = (ev) => {
    openContextMenu(ev, [
      { label: 'New Group...', onClick: openCreateGroupModal },
      { label: 'Add Subscription URL...', onClick: () => openSubModal() }
    ]);
  };
  tabsEl.appendChild(lbTab);

  // Quick "+" tab button so new users immediately discover Group & Subscription creation
  const addGrpBtn = document.createElement('button');
  addGrpBtn.type = 'button';
  addGrpBtn.className = 'group-tab group-tab-add';
  addGrpBtn.title = 'Add New Group or Subscription';
  addGrpBtn.textContent = '+';
  addGrpBtn.onclick = (ev) => {
    const r = addGrpBtn.getBoundingClientRect();
    openContextMenu(
      {
        preventDefault() { ev.preventDefault(); },
        stopPropagation() { ev.stopPropagation(); },
        clientX: r.left,
        clientY: r.bottom + 4
      },
      [
        { label: '📁 New Group...', onClick: openCreateGroupModal },
        { label: '📡 Add Subscription URL...', onClick: () => openSubModal() }
      ]
    );
  };
  tabsEl.appendChild(addGrpBtn);
}

// Right-click anywhere on the empty tabs bar area -> New Group / Add Subscription!
$('tabs-bar-area').oncontextmenu = (ev) => {
  if (ev.target.closest('.group-tab') || ev.target.closest('.tabs-right-tools')) return;
  openContextMenu(ev, [
    { label: 'New Group...', onClick: openCreateGroupModal },
    { label: 'Add Subscription URL...', onClick: () => openSubModal() }
  ]);
};

// ==========================================================================
// UNIFIED SINGLE-TABLE PROXIES & LOAD BALANCERS VIEW
// ==========================================================================
function renderCurrentProxiesView() {
  const isLbHub = activeGroupTab === '__lbs__';
  hideHoverTip();

  $('gis-standard-left').classList.toggle('hidden', isLbHub);
  $('gis-standard-right').classList.toggle('hidden', isLbHub);
  $('gis-lb-left').classList.toggle('hidden', !isLbHub);
  $('gis-lb-right').classList.toggle('hidden', !isLbHub);
  $('th-group-col').classList.toggle('hidden', !isLbHub);
  $('chk-select-all').classList.toggle('hidden', isLbHub);

  if (!isLbHub) {
    renderStandardGroupInfoStrip();
  }
  updateLbSelectionButtons();
  renderUnifiedTable(isLbHub);
}

function renderStandardGroupInfoStrip() {
  const groups = getOrderedGroups();
  const cur = groups.find((g) => g.id === activeGroupTab) || groups[0];
  $('gis-name').textContent = cur.name;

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
      await refreshState();
      if (res.ok) {
        const warn = lastSeenAutoSwitchIssueCount > 0
          ? ` · ⚠ ${lastSeenAutoSwitchIssueCount} Auto-Switch config(s) missing`
          : '';
        showToast(`Updated (${res.nodes_count} nodes)${warn}`);
      } else {
        showToast(res.error || 'Update failed');
      }
    };
  } else {
    subMeta.classList.add('hidden');
  }
}

// Strictly disable Load Balancer creation unless >= 2 configs are selected!
function updateLbSelectionButtons() {
  const grpCnt = groupSelectedIds.size;
  const grpBtn = $('btn-lb-from-selection');
  grpBtn.disabled = grpCnt < 2;
  $('lbl-lb-selection').textContent =
    grpCnt >= 2
      ? `⚡ + Load Balance (${grpCnt})`
      : grpCnt === 1
      ? '⚡ + Load Balance (Select 2+)'
      : '⚡ + Load Balance';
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

async function runBoundedBatchPing(ids, targetId, onEachDone) {
  const queue = [...ids];
  const workers = Array.from({ length: Math.min(8, queue.length) }, async () => {
    while (queue.length > 0) {
      const pid = queue.shift();
      try {
        const res = await api(`/api/profiles/${pid}/test`, {
          method: 'POST',
          body: { target_id: targetId }
        });
        latencyMap.set(pid, res);
      } catch (e) {
        latencyMap.set(pid, { ok: false, error: e.message });
      }
      if (onEachDone) onEachDone();
    }
  });
  await Promise.all(workers);
}

async function testLoadBalancerMembers(lb) {
  const targetId = $('test-target-select').value;
  for (const pid of lb.proxy_ids) {
    latencyMap.set(pid, { pending: true });
  }
  renderCurrentProxiesView();
  await runBoundedBatchPing(lb.proxy_ids, targetId, () => {
    renderCurrentProxiesView();
  });
}

async function toggleDedicatedProxyMode(entity, apiUrl, entityLabel) {
  const nextEnabled = !Boolean(entity.local_port_enabled);
  let portNum = Number(entity.local_port) || 0;
  if (nextEnabled && (!portNum || portNum < 1024 || portNum > 65535)) {
    portNum = suggestNextFreePort();
  }
  try {
    const res = await api(apiUrl, {
      method: 'POST',
      body: {
        enabled: nextEnabled,
        port: portNum >= 1024 && portNum <= 65535 ? portNum : (entity.local_port || null)
      }
    });
    if (res.error) showToast(res.error);
    else showToast(nextEnabled ? `✓ Proxy Mode active for "${entityLabel}" on 127.0.0.1:${portNum}` : `Stopped Proxy Mode for "${entityLabel}"`);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
}

function openLbRowContextMenu(ev, lb) {
  const isTunActive = appState.config.mode === 'fixed' && appState.config.active_proxy_id === lb.id;
  const isProxyActive = Boolean(lb.local_port_enabled);
  const items = [
    {
      label: isTunActive ? 'Stop Tunnel Mode' : 'Start Tunnel Mode',
      onClick: () => activateTunnelTarget(lb.id)
    },
    {
      label: isProxyActive ? `Stop Proxy Mode (:${lb.local_port})` : 'Start Proxy Mode',
      onClick: () => toggleDedicatedProxyMode(lb, `/api/load-balancers/${encodeURIComponent(lb.id)}/port`, lb.name)
    },
    { sep: true },
    { label: 'Rename...', onClick: () => openRenameLbModal(lb) },
    { label: 'Edit Load Balancer...', onClick: () => openLbModal(lb) },
    { label: 'Test Latency', onClick: () => testLoadBalancerMembers(lb) },
    {
      label: '↺ Reset Traffic',
      onClick: () => resetTargetTraffic([lb.id], lb.name)
    },
    { sep: true },
    { section: 'Strategy' },
    {
      label: 'Round-Robin (Speed Boost)',
      check: lb.strategy === 'round_robin',
      onClick: () => updateLbStrategyQuick(lb, 'round_robin')
    },
    {
      label: 'Least Connections',
      check: lb.strategy === 'least_connections',
      onClick: () => updateLbStrategyQuick(lb, 'least_connections')
    },
    {
      label: 'URLTest (Lowest Ping)',
      check: lb.strategy === 'urltest',
      onClick: () => updateLbStrategyQuick(lb, 'urltest')
    }
  ];
  if (!lb.auto_generated) {
    items.push({ sep: true }, {
      label: 'Delete Load Balancer',
      danger: true,
      onClick: async () => {
        await api(`/api/load-balancers/${encodeURIComponent(lb.id)}`, { method: 'DELETE' });
        await refreshState();
      }
    });
  }
  openContextMenu(ev, items);
}

async function updateLbStrategyQuick(lb, strategy) {
  await api('/api/load-balancers', {
    method: 'POST',
    body: { id: lb.id, strategy, proxy_ids: lb.proxy_ids }
  });
  showToast(`Strategy: ${STRATEGY_SHORT[strategy] || strategy}`);
  await refreshState();
}

function openProxyRowContextMenu(ev, p, parentLb = null) {
  const isTunActive = appState.config.mode === 'fixed' && appState.config.active_proxy_id === p.id;
  const isProxyActive = Boolean(p.local_port_enabled);
  const items = [
    {
      label: isTunActive ? 'Stop Tunnel Mode' : 'Start Tunnel Mode',
      onClick: () => activateTunnelTarget(p.id)
    },
    {
      label: isProxyActive ? `Stop Proxy Mode (:${p.local_port})` : 'Start Proxy Mode',
      onClick: () => toggleDedicatedProxyMode(p, `/api/profiles/${encodeURIComponent(p.id)}/port`, p.name)
    },
    { sep: true },
    { label: 'Rename...', onClick: () => openRenameProxyModal(p) },
    { label: 'Edit Config...', onClick: () => openProxyModal(p) },
    {
      label: 'Copy URI',
      onClick: async () => {
        const res = await api(`/api/profiles/${encodeURIComponent(p.id)}/uri`);
        await navigator.clipboard.writeText(res.uri);
        showToast('Copied config URI');
      }
    },
    { label: 'Test Latency', onClick: () => testSingleProxy(p.id) },
    {
      label: '↺ Reset Traffic',
      onClick: () => resetTargetTraffic([p.id], p.name)
    }
  ];
  if (parentLb && !parentLb.auto_generated && parentLb.proxy_ids.length > 2) {
    items.push({ sep: true }, {
      label: `Remove from "${parentLb.name}"`,
      danger: true,
      onClick: async () => {
        const nextIds = parentLb.proxy_ids.filter((id) => id !== p.id);
        await api('/api/load-balancers', {
          method: 'POST',
          body: { id: parentLb.id, proxy_ids: nextIds }
        });
        await refreshState();
      }
    });
  }
  items.push({ sep: true }, {
    label: 'Delete Config',
    danger: true,
    onClick: async () => {
      await api(`/api/profiles/${p.id}`, { method: 'DELETE' });
      await refreshState();
    }
  });
  openContextMenu(ev, items);
}

function appendExpandedLbMemberRows(tbody, lb, showGroupCol) {
  const profMap = new Map(appState.config.profiles.map((p) => [p.id, p]));
  lb.proxy_ids.forEach((pid, mIdx) => {
    const p = profMap.get(pid);
    if (!p) return;
    const subTr = document.createElement('tr');
    subTr.className = 'lb-sub-row';
    subTr.setAttribute('data-pid', p.id);
    subTr.style.setProperty('--row-color', p.color);
    subTr.oncontextmenu = (ev) => openProxyRowContextMenu(ev, p, lb);

    const tdIdx = document.createElement('td');
    tdIdx.innerHTML = `<span class="idx-cell"><span class="muted-inline">↳</span><span class="dot" style="background:${p.color}"></span><span class="mono">${mIdx + 1}</span></span>`;

    const tdType = document.createElement('td');
    tdType.innerHTML = `<span class="proto-tag">${protoLabel(p.protocol)}</span>`;

    const tdAddr = document.createElement('td');
    tdAddr.className = 'mono';
    const addrSpan = document.createElement('span');
    addrSpan.className = 'cell-trunc';
    bindTruncHover(addrSpan, p.protocol === 'white_dns' ? (p.wdns_domains || p.server) : `${p.server}:${p.port}`);
    tdAddr.appendChild(addrSpan);

    const tdName = document.createElement('td');
    const gname = getGroupName(effectiveGroupId(p));
    const nameSpan = document.createElement('span');
    nameSpan.className = 'cell-trunc';
    if (showGroupCol) {
      bindTruncHover(nameSpan, p.name);
      tdName.appendChild(nameSpan);
    } else {
      bindTruncHover(nameSpan, `[${gname}] ${p.name}`);
      tdName.appendChild(nameSpan);
    }

    const tdLat = document.createElement('td');
    tdLat.className = 'latency-cell mono';
    const lat = latencyMap.get(p.id);
    if (lat?.ok) {
      tdLat.classList.add(lat.delay_ms < 260 ? 'lat-fast' : 'lat-good');
      tdLat.textContent = `${lat.delay_ms} ms`;
    } else if (lat?.blocked) {
      tdLat.classList.add('lat-bad');
      tdLat.textContent = 'Blocked';
      tdLat.title = lat.error || 'Region Blocked';
    } else {
      tdLat.classList.add('lat-idle');
      tdLat.textContent = lat?.pending ? '...' : 'Test';
    }
    tdLat.onclick = (ev) => { ev.stopPropagation(); testSingleProxy(p.id); };

    const tdSpeed = document.createElement('td');
    tdSpeed.className = 'mono';
    tdSpeed.setAttribute('data-speed-pid', p.id);
    const [su, sd] = getProfileSpeed(p.id);
    updateSpeedCell(tdSpeed, su, sd);

    const tdTraf = document.createElement('td');
    tdTraf.className = 'mono';
    tdTraf.setAttribute('data-traffic-pid', p.id);
    const [u, d] = getProfileTraffic(p.id);
    updateTrafficCell(tdTraf, u, d);

    const tdPortNum = document.createElement('td');
    tdPortNum.className = 'mono';
    tdPortNum.innerHTML = p.local_port_enabled && p.local_port
      ? `<span style="color:var(--accent)">:${p.local_port}</span>`
      : '<span class="muted-inline">—</span>';

    if (showGroupCol) {
      const tdGrp = document.createElement('td');
      const gb = document.createElement('span');
      gb.className = 'grp-badge';
      gb.textContent = gname;
      tdGrp.appendChild(gb);
      subTr.append(tdIdx, tdGrp, tdType, tdAddr, tdName, tdLat, tdSpeed, tdTraf, tdPortNum);
    } else {
      subTr.append(tdIdx, tdType, tdAddr, tdName, tdLat, tdSpeed, tdTraf, tdPortNum);
    }

    tbody.appendChild(subTr);
  });
}

function getFilteredProfiles(isLbHub) {
  const q = $('proxy-filter').value.trim().toLowerCase();
  const list = appState.config.profiles.filter((p) => {
    if (!isLbHub && effectiveGroupId(p) !== activeGroupTab) return false;
    if (q) {
      const hay = `${p.name} ${p.server}:${p.port} ${p.protocol} ${p.wdns_domains || ''} ${getGroupName(effectiveGroupId(p))}`.toLowerCase();
      if (!hay.includes(q)) return false;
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
  } else {
    // Always float active proxies (Tunnel, live traffic, or Started Dedicated Port) to the top of their group
    list.sort((a, b) => (isProfileActive(b) ? 1 : 0) - (isProfileActive(a) ? 1 : 0));
  }
  return list;
}

function buildLocalPortCell(entity, apiUrl, entityLabel) {
  const isEnabled = Boolean(entity.local_port_enabled);

  const tdPortNum = document.createElement('td');
  tdPortNum.className = 'col-port-num';
  const inpPort = document.createElement('input');
  inpPort.type = 'number';
  inpPort.min = '1024';
  inpPort.max = '65535';
  inpPort.placeholder = '—';
  inpPort.value = entity.local_port ? String(entity.local_port) : '';
  inpPort.disabled = !isEnabled;
  inpPort.className = `port-inline-input mono${isEnabled ? ' port-active-inp' : ''}`;
  inpPort.title = isEnabled
    ? `Proxy Mode active on 127.0.0.1:${entity.local_port} (edit & press Enter to change port, or right-click → Stop Proxy Mode)`
    : 'Right-click row → Start Proxy Mode to serve a dedicated 127.0.0.1 port';
  inpPort.onclick = (ev) => ev.stopPropagation();
  inpPort.ondblclick = (ev) => ev.stopPropagation();
  inpPort.onkeydown = (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      inpPort.blur();
    }
  };
  tdPortNum.appendChild(inpPort);

  inpPort.onchange = async () => {
    if (!isEnabled) return;
    const portNum = Number(inpPort.value);
    if (!Number.isInteger(portNum) || portNum < 1024 || portNum > 65535) {
      showToast('Enter a valid port between 1024 and 65535');
      await refreshState();
      return;
    }
    try {
      const res = await api(apiUrl, {
        method: 'POST',
        body: { enabled: true, port: portNum }
      });
      if (res.error) showToast(res.error);
      else showToast(`✓ Serving "${entityLabel}" on 127.0.0.1:${portNum}`);
    } catch (e) {
      showToast(e.message);
    }
    await refreshState();
  };

  return tdPortNum;
}

function updateConfigsTableOverflowHint() {
  const wrap = $('configs-table-wrap');
  const sc = $('configs-table-scroll');
  if (!wrap || !sc) return;
  const hasMoreRight = sc.scrollWidth - sc.clientWidth - sc.scrollLeft > 4;
  wrap.classList.toggle('has-overflow-right', hasMoreRight);
}

function renderUnifiedTable(isLbHub) {
  const { config } = appState;
  const tbody = $('proxies-tbody');
  tbody.innerHTML = '';

  const q = $('proxy-filter').value.trim().toLowerCase();
  const colSpan = isLbHub ? 9 : 8;
  const selSet = groupSelectedIds;

  const lbs = (config.load_balancers || [])
    .filter((lb) => isLbHub || lb.group_id === activeGroupTab)
    .filter((lb) => !q || `${lb.name} ${getGroupName(lb.group_id)} load balance`.toLowerCase().includes(q))
    .sort((a, b) => {
      const actDiff = (isLbActive(b) ? 1 : 0) - (isLbActive(a) ? 1 : 0);
      if (actDiff !== 0) return actDiff;
      return (b.auto_generated ? 1 : 0) - (a.auto_generated ? 1 : 0);
    });

  // In the Load Balancers tab, ONLY show Load Balancers (normal configs appear only when clicking "+ Add Load Balancer"!)
  const proxies = isLbHub ? [] : getFilteredProfiles(false);
  const allVisibleIds = proxies.map((p) => p.id);
  $('chk-select-all').checked =
    allVisibleIds.length > 0 && allVisibleIds.every((id) => selSet.has(id));

  if (lbs.length === 0 && proxies.length === 0) {
    const tr = document.createElement('tr');
    const emptyMsg = isLbHub
      ? 'No Load Balancers yet. Click "⚡ + Add Load Balancer" above to create one.'
      : 'No configs in this group yet. Press Ctrl+V to paste configs / subscription links, or click "+ Add Config" above.';
    tr.innerHTML = `<td colspan="${colSpan}" style="text-align:center; padding:34px; color:var(--text-muted)">${emptyMsg}</td>`;
    tbody.appendChild(tr);
    return;
  }

  let rowNum = 1;

  // 1. Load Balancer Virtual Proxy Rows
  for (const lb of lbs) {
    const isTunActive = config.mode === 'fixed' && config.active_proxy_id === lb.id;
    const isExpanded = expandedLbIds.has(lb.id);
    const tr = document.createElement('tr');
    tr.className = `lb-proxy-row${isTunActive ? ' active-row' : ''}`;
    tr.onclick = (ev) => {
      if (ev.target.closest('button, input, select')) return;
      if (isExpanded) expandedLbIds.delete(lb.id);
      else expandedLbIds.add(lb.id);
      renderUnifiedTable(isLbHub);
    };
    tr.ondblclick = (ev) => {
      if (ev.target.closest('button, input, select')) return;
      activateTunnelTarget(lb.id);
    };
    tr.oncontextmenu = (ev) => openLbRowContextMenu(ev, lb);

    const tdIdx = document.createElement('td');
    tdIdx.innerHTML = `<span class="idx-cell"><span class="lb-expand-caret">${isExpanded ? '▾' : '▸'}</span><span class="dot" style="background:${lb.color}"></span><span class="mono">${isTunActive ? '✓' : rowNum++}</span></span>`;

    const tdType = document.createElement('td');
    tdType.innerHTML = `<span class="proto-tag proto-lb">${lb.auto_generated ? '⚡ Auto LB' : '⚡ Load Balance'}</span>`;

    const tdAddr = document.createElement('td');
    tdAddr.className = 'mono';
    const lbAddrSpan = document.createElement('span');
    lbAddrSpan.className = 'cell-trunc';
    bindTruncHover(lbAddrSpan, `${lb.proxy_ids.length} configs · ${STRATEGY_SHORT[lb.strategy] || lb.strategy}`);
    tdAddr.appendChild(lbAddrSpan);

    const tdName = document.createElement('td');
    const lbNameSpan = document.createElement('span');
    lbNameSpan.className = 'cell-trunc';
    bindTruncHover(lbNameSpan, lb.name);
    tdName.appendChild(lbNameSpan);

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
      const allBlocked = lb.proxy_ids.length > 0 && lb.proxy_ids.every((id) => latencyMap.get(id)?.blocked);
      if (allBlocked) {
        tdLat.classList.add('lat-bad');
        tdLat.textContent = 'Blocked';
      } else {
        tdLat.classList.add('lat-idle');
        tdLat.textContent = 'Test';
      }
    }
    tdLat.onclick = (ev) => {
      ev.stopPropagation();
      testLoadBalancerMembers(lb);
    };

    const tdSpeed = document.createElement('td');
    tdSpeed.className = 'mono';
    tdSpeed.setAttribute('data-speed-lbid', lb.id);
    const [lsu, lsd] = getLbSpeed(lb);
    updateSpeedCell(tdSpeed, lsu, lsd);

    const tdTraf = document.createElement('td');
    tdTraf.className = 'mono';
    tdTraf.setAttribute('data-traffic-lbid', lb.id);
    const [lu, ld] = getLbTraffic(lb);
    updateTrafficCell(tdTraf, lu, ld);

    const tdPortNum = buildLocalPortCell(
      lb,
      `/api/load-balancers/${encodeURIComponent(lb.id)}/port`,
      lb.name
    );

    if (isLbHub) {
      const tdGrp = document.createElement('td');
      const gb = document.createElement('span');
      gb.className = 'grp-badge';
      gb.textContent = lb.auto_generated
        ? `Auto · ${getGroupName(lb.group_id)}`
        : getGroupName(lb.group_id);
      tdGrp.appendChild(gb);
      tr.append(tdIdx, tdGrp, tdType, tdAddr, tdName, tdLat, tdSpeed, tdTraf, tdPortNum);
    } else {
      tr.append(tdIdx, tdType, tdAddr, tdName, tdLat, tdSpeed, tdTraf, tdPortNum);
    }
    tbody.appendChild(tr);

    if (isExpanded) {
      appendExpandedLbMemberRows(tbody, lb, isLbHub);
    }
  }

  // 2. Individual Proxy Config Rows (Only in Group Tabs)
  for (const p of proxies) {
    const isTunActive = config.mode === 'fixed' && config.active_proxy_id === p.id;
    const isSelected = selSet.has(p.id);
    const tr = document.createElement('tr');
    tr.setAttribute('data-pid', p.id);
    tr.style.setProperty('--row-color', p.color);
    if (isTunActive) tr.classList.add('active-row');
    else if (isSelected) tr.style.background = 'var(--lb-soft)';

    const toggleSelect = () => {
      if (selSet.has(p.id)) selSet.delete(p.id);
      else selSet.add(p.id);
      updateLbSelectionButtons();
      renderUnifiedTable(false);
    };

    tr.ondblclick = (ev) => {
      if (ev.target.closest('button, input')) return;
      activateTunnelTarget(p.id);
    };
    tr.oncontextmenu = (ev) => openProxyRowContextMenu(ev, p);

    const tdIdx = document.createElement('td');
    const idxCell = document.createElement('span');
    idxCell.className = 'idx-cell';
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = isSelected;
    chk.onclick = (ev) => ev.stopPropagation();
    chk.onchange = toggleSelect;
    const dot = document.createElement('span');
    dot.className = 'dot';
    dot.style.background = p.color;
    const numSpan = document.createElement('span');
    numSpan.className = 'mono';
    numSpan.textContent = isTunActive ? '✓' : String(rowNum++);
    idxCell.append(chk, dot, numSpan);
    tdIdx.appendChild(idxCell);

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
    const addrWrap = document.createElement('span');
    addrWrap.className = 'cell-trunc';
    const addrTxt = p.protocol === 'white_dns' ? (p.wdns_domains || p.server) : `${p.server}:${p.port}`;
    bindTruncHover(addrWrap, addrTxt);
    tdAddr.appendChild(addrWrap);

    const tdName = document.createElement('td');
    const nameSpan = document.createElement('span');
    nameSpan.className = 'cell-trunc';
    bindTruncHover(nameSpan, p.name);
    tdName.appendChild(nameSpan);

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
    } else if (lat.blocked) {
      tdLat.classList.add('lat-bad');
      tdLat.textContent = 'Blocked';
      tdLat.title = lat.error || 'Region / IP Blocked';
    } else {
      tdLat.classList.add('lat-bad');
      tdLat.textContent = lat.error === 'Timeout' ? 'Timeout' : 'Unavailable';
      tdLat.title = lat.error || 'Failed';
    }
    tdLat.onclick = (ev) => {
      ev.stopPropagation();
      testSingleProxy(p.id);
    };

    const tdSpeed = document.createElement('td');
    tdSpeed.className = 'mono';
    tdSpeed.setAttribute('data-speed-pid', p.id);
    const [psu, psd] = getProfileSpeed(p.id);
    updateSpeedCell(tdSpeed, psu, psd);

    const tdTraf = document.createElement('td');
    tdTraf.className = 'mono';
    tdTraf.setAttribute('data-traffic-pid', p.id);
    const [pu, pd] = getProfileTraffic(p.id);
    updateTrafficCell(tdTraf, pu, pd);

    const tdPortNum = buildLocalPortCell(
      p,
      `/api/profiles/${encodeURIComponent(p.id)}/port`,
      p.name
    );

    tr.append(tdIdx, tdType, tdAddr, tdName, tdLat, tdSpeed, tdTraf, tdPortNum);
    tbody.appendChild(tr);
  }
  requestAnimationFrame(updateConfigsTableOverflowHint);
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
  if (activePage === 'autoswitch') renderRules();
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
  if (activePage === 'autoswitch') renderRules();
}

function suggestNextFreePort() {
  const used = new Set([
    appState?.config?.mixed_port || 10808,
    appState?.config?.clash_api_port || 19098
  ]);
  for (const pr of appState?.config?.profiles || []) {
    if (pr.local_port) used.add(pr.local_port);
  }
  for (const lb of appState?.config?.load_balancers || []) {
    if (lb.local_port) used.add(lb.local_port);
  }
  let candidate = 2080;
  while (used.has(candidate) && candidate < 65000) candidate++;
  return candidate;
}

// ==========================================================================
// NEW GROUP & RENAME MODALS (Triggered via Right-Click!)
// ==========================================================================
function openCreateGroupModal() {
  closeAllHeaderMenus();
  $('rn-title').textContent = 'New Group';
  $('rn-label').textContent = 'Group Name';
  $('rn-input').value = '';
  renameAction = async (name) => {
    const res = await api('/api/groups', { method: 'POST', body: { name } });
    activeGroupTab = res.group_id || 'default';
    showToast(`Created group "${name}"`);
  };
  $('rename-modal').classList.remove('hidden');
  setTimeout(() => $('rn-input').focus(), 30);
}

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

function openRenameProxyModal(p) {
  $('rn-title').textContent = 'Rename Config';
  $('rn-label').textContent = 'Config Name';
  $('rn-input').value = p.name;
  renameAction = async (newName) => {
    await api('/api/profiles', {
      method: 'POST',
      body: { ...p, name: newName }
    });
    showToast(`Renamed config to "${newName}"`);
  };
  $('rename-modal').classList.remove('hidden');
  setTimeout(() => $('rn-input').select(), 30);
}

// ==========================================================================
// LOAD BALANCER EDIT MODAL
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

const RESERVED_MODE_COLORS = new Set(['#dc2626', '#3f3f46', '#52525b', '#b8121f', '#ff1e2e']);

function hslToHex(h, s, l) {
  const sn = s / 100;
  const ln = l / 100;
  const c = (1 - Math.abs(2 * ln - 1)) * sn;
  const x = c * (1 - Math.abs(((h / 60) % 2) - 1));
  const m = ln - c / 2;
  let r = 0, g = 0, b = 0;
  if (h < 60) { r = c; g = x; }
  else if (h < 120) { r = x; g = c; }
  else if (h < 180) { g = c; b = x; }
  else if (h < 240) { g = x; b = c; }
  else if (h < 300) { r = x; b = c; }
  else { r = c; b = x; }
  const toHex = (v) => Math.round((v + m) * 255).toString(16).padStart(2, '0');
  return `#${toHex(r)}${toHex(g)}${toHex(b)}`;
}

function pickUniqueAutoColor(excludeId = null) {
  const taken = getTakenColors(excludeId);
  for (const hex of PALETTE) {
    const low = hex.toLowerCase();
    if (!taken.has(low) && !RESERVED_MODE_COLORS.has(low)) return low;
  }
  // Golden-angle vivid color generator guarantees a unique color for any number of configs (15, 50, 500+)
  for (let i = 1; i < 600; i++) {
    const hue = (i * 137.508 + 25) % 360;
    const hex = hslToHex(hue, 72 + (i % 3) * 6, 48 + (i % 2) * 6).toLowerCase();
    if (!taken.has(hex) && !RESERVED_MODE_COLORS.has(hex)) return hex;
  }
  return '#14b8a6';
}

function renderSwatchesInto(containerId, inputId, selectedHex, excludeId) {
  const taken = getTakenColors(excludeId);
  const box = $(containerId);
  box.innerHTML = '';
  const selLow = (selectedHex || '').toLowerCase();
  const paletteSet = new Set(PALETTE.map((c) => c.toLowerCase()));
  const list = selLow && !paletteSet.has(selLow) ? [selLow, ...PALETTE] : PALETTE;

  for (const hex of list) {
    const low = hex.toLowerCase();
    const sw = document.createElement('button');
    sw.type = 'button';
    const isTaken = taken.has(low);
    sw.className = `swatch${isTaken ? ' taken' : ''}${low === selLow ? ' selected' : ''}`;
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

  const existing = (appState.config.load_balancers || []).find((x) => x.id === editingLbId);
  $('lbm-save').disabled = !existing?.auto_generated && lbmSelectedIds.size < 2;

  if (!editingLbId && !lbmNameTouched) {
    $('lbm-name').value = lbmSelectedIds.size >= 2 ? suggestSmartLbName([...lbmSelectedIds]) : '';
  }

  renderGroupTogglePills('lbm-group-pills', lbmSelectedIds, renderLbModalMembers);

  const profiles = (appState.config.profiles || []).filter(
    (p) => !q || `${p.name} ${p.server}:${p.port} ${p.protocol} ${getGroupName(effectiveGroupId(p))}`.toLowerCase().includes(q)
  );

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

function openLbModal(lb) {
  closeAllHeaderMenus();
  editingLbId = lb?.id || null;
  lbmNameTouched = Boolean(lb);
  $('lbm-title').textContent = lb ? `⚡ Edit Load Balancer: ${lb.name}` : '⚡ Create Load Balancer';
  $('lbm-strategy').value = lb?.strategy || 'round_robin';
  $('lbm-search').value = '';

  lbmSelectedIds = new Set(lb?.proxy_ids || []);
  $('lbm-name').value = lb?.name || '';
  $('lbm-members-section').classList.toggle('hidden', Boolean(lb?.auto_generated));

  const defaultColor = lb?.color || pickUniqueAutoColor(editingLbId);
  $('lbm-color').value = defaultColor;
  renderSwatchesInto('lbm-swatches', 'lbm-color', defaultColor, editingLbId);
  renderLbModalMembers();
  $('lb-modal').classList.remove('hidden');
}

// ==========================================================================
// AUTO-SWITCH RULES (Simplified App / Domain / IP + Collapsible Target Picker)
// ==========================================================================
function normalizeDomainInput(raw, autoAppendStar) {
  let s = (raw || '').trim();
  if (!s) return '';
  const hadLeadingStar = s.startsWith('*http://') || s.startsWith('*https://');
  if (hadLeadingStar) s = s.replace(/^\*+/, '');
  s = s.replace(/^(https?|wss?):\/\//i, '');
  if (hadLeadingStar && !s.startsWith('*')) s = `*${s}`;
  // Strip trailing slashes if there's no meaningful path
  s = s.replace(/\/+$/, '');
  if (autoAppendStar && s && !s.endsWith('*') && !s.includes('*')) {
    s = `${s}*`;
  }
  return s;
}

function updateRuleBuilderHints() {
  const mtype = $('nr-type').value;
  const pat = $('nr-pattern');
  const pickBtn = $('btn-pick-app');
  const hint = $('nr-hint');
  if (mtype === 'process_name') {
    pat.placeholder = 'chrome, firefox, telegram, code...';
    pickBtn.classList.remove('hidden');
    hint.classList.add('hidden');
  } else if (mtype === 'domain_suffix') {
    pat.placeholder = 'youtube.com*  (or *.google.com, *openai*)';
    pickBtn.classList.add('hidden');
    hint.innerHTML = 'Matches both <code>http</code> &amp; <code>https</code> automatically. Add <code>*</code> at the end (auto-added when leaving field) to match subdomains &amp; paths, e.g. <code>youtube.com*</code> or <code>*google*</code>. Remove <code>*</code> for exact domain only.';
    hint.classList.remove('hidden');
  } else {
    pat.placeholder = '1.1.1.1 or 192.168.1.0/24';
    pickBtn.classList.add('hidden');
    hint.innerHTML = 'Enter a single IP (e.g. <code>1.1.1.1</code>) or a CIDR subnet range (e.g. <code>185.143.232.0/22</code> or <code>192.168.1.0/24</code>).';
    hint.classList.remove('hidden');
  }
}

function getTargetLatencyStatus(targetId) {
  const cfg = appState?.config;
  if (!cfg || !targetId || targetId === 'direct' || targetId === 'reject') return null;
  const lb = (cfg.load_balancers || []).find((x) => x.id === targetId);
  if (lb) {
    if (!lb.proxy_ids || lb.proxy_ids.length === 0) {
      return {
        text: 'Empty',
        cls: 'lat-bad',
        failed: true,
        broken: true,
        title: 'All configs in this Load Balancer were removed — click to replace'
      };
    }
    let best = null;
    let anyPending = false;
    let anyTested = false;
    for (const pid of lb.proxy_ids || []) {
      const lat = latencyMap.get(pid);
      if (!lat) continue;
      anyTested = true;
      if (lat.pending) anyPending = true;
      if (lat.ok && (best === null || lat.delay_ms < best)) best = lat.delay_ms;
    }
    if (anyPending && best === null) return { text: '...', cls: 'lat-idle', failed: false };
    if (best !== null) return { text: `${best} ms`, cls: best < 260 ? 'lat-fast' : 'lat-good', failed: false };
    if (anyTested) return { text: 'Down', cls: 'lat-bad', failed: true };
    return { text: 'Test', cls: 'lat-idle', failed: false };
  }
  const p = (cfg.profiles || []).find((x) => x.id === targetId);
  if (!p) {
    return {
      text: 'Removed',
      cls: 'lat-bad',
      failed: true,
      broken: true,
      title: 'This config was removed — click to replace'
    };
  }
  const lat = latencyMap.get(p.id);
  if (!lat) return { text: 'Test', cls: 'lat-idle', failed: false };
  if (lat.pending) return { text: '...', cls: 'lat-idle', failed: false };
  if (lat.ok) return { text: `${lat.delay_ms} ms`, cls: lat.delay_ms < 260 ? 'lat-fast' : 'lat-good', failed: false };
  if (lat.blocked) return { text: 'Blocked', cls: 'lat-bad', failed: true, title: lat.error || 'Blocked' };
  return { text: lat.error === 'Timeout' ? 'Timeout' : 'Fail', cls: 'lat-bad', failed: true, title: lat.error || 'Failed' };
}

async function testAutoSwitchTarget(targetId) {
  const cfg = appState?.config;
  if (!cfg || !targetId || targetId === 'direct' || targetId === 'reject') return;
  const lb = (cfg.load_balancers || []).find((x) => x.id === targetId);
  if (lb) {
    await testLoadBalancerMembers(lb);
    renderRules();
  } else if ((cfg.profiles || []).some((p) => p.id === targetId)) {
    await testSingleProxy(targetId);
  }
}

async function bulkReplaceAutoSwitchTarget(oldTargetId, newTargetId) {
  if (!oldTargetId || !newTargetId || oldTargetId === newTargetId) return;
  const cfg = appState.config;
  let replacedCount = 0;
  const nextRules = cfg.rules.map((r) => {
    if (r.target === oldTargetId) {
      replacedCount++;
      return { ...r, target: newTargetId };
    }
    return r;
  });
  let nextFallback = cfg.auto_fallback_target || 'direct';
  const replacedFallback = nextFallback === oldTargetId;
  if (replacedFallback) {
    nextFallback = newTargetId;
  }
  const oldMeta = getTargetDisplayMeta(oldTargetId);
  const newMeta = getTargetDisplayMeta(newTargetId);
  await saveRules(nextRules, nextFallback);
  const parts = [];
  if (replacedCount > 0) parts.push(`${replacedCount} rule(s)`);
  if (replacedFallback) parts.push('Fallback');
  showToast(`✓ Replaced "${oldMeta.label}" → "${newMeta.label}" in ${parts.join(' + ')}`);
}

let lastSeenAutoSwitchIssueCount = 0;

function collectUsedAutoSwitchTargets(config) {
  const usageMap = new Map();
  const ensureSlot = (tid) => {
    if (!tid || tid === 'direct' || tid === 'reject') return null;
    if (!usageMap.has(tid)) {
      usageMap.set(tid, {
        id: tid,
        ruleCount: 0,
        isFallback: false,
        broken: isAutoSwitchTargetBroken(config, tid).broken
      });
    }
    return usageMap.get(tid);
  };
  for (const r of config.rules || []) {
    const slot = ensureSlot(r.target);
    if (slot) slot.ruleCount++;
  }
  const fbSlot = ensureSlot(config.auto_fallback_target);
  if (fbSlot) fbSlot.isFallback = true;
  return [...usageMap.values()].sort((a, b) => {
    const brokenDiff = Number(b.broken) - Number(a.broken);
    if (brokenDiff !== 0) return brokenDiff;
    return b.ruleCount - a.ruleCount;
  });
}

function updateAutoSwitchIssueBadges(issueCount) {
  const topTile = $('nav-tile-autoswitch');
  const topBadge = $('badge-autoswitch-issues');
  if (topBadge) {
    topBadge.textContent = String(issueCount);
    topBadge.classList.toggle('hidden', issueCount === 0);
    topBadge.title =
      issueCount > 0
        ? `${issueCount} config(s) used in Auto-Switch rules were removed and need editing`
        : '';
  }
  if (topTile) {
    topTile.classList.toggle('has-alert', issueCount > 0);
  }

  const panel = $('as-used-targets-panel');
  const secBadge = $('as-used-issue-badge');
  const subtitle = $('as-used-subtitle');
  if (secBadge) {
    secBadge.textContent = String(issueCount);
    secBadge.classList.toggle('hidden', issueCount === 0);
    secBadge.title =
      issueCount > 0
        ? `${issueCount} config(s) in Active Configs in Rules were removed`
        : '';
  }
  if (panel) {
    panel.classList.toggle('has-issues', issueCount > 0);
  }
  if (subtitle) {
    subtitle.classList.toggle('has-issues', issueCount > 0);
    subtitle.textContent =
      issueCount > 0
        ? `${issueCount} config(s) removed — click Replace to update rules`
        : 'Test health or replace a config across all its rules in 1 click';
  }

  if (issueCount > lastSeenAutoSwitchIssueCount && typeof setUsedTargetsExpanded === 'function') {
    setUsedTargetsExpanded(true);
  }
  lastSeenAutoSwitchIssueCount = issueCount;
}

function renderAutoSwitchUsedTargets(config) {
  const panel = $('as-used-targets-panel');
  const listEl = $('as-used-targets-list');
  const cntEl = $('as-used-count');

  const used = collectUsedAutoSwitchTargets(config);
  const issueCount = used.filter((u) => u.broken).length;
  updateAutoSwitchIssueBadges(issueCount);

  if (!panel || !listEl) return;
  if (used.length === 0) {
    panel.classList.add('hidden');
    return;
  }
  panel.classList.remove('hidden');
  cntEl.textContent = String(used.length);
  listEl.innerHTML = '';

  for (const u of used) {
    const meta = getTargetDisplayMeta(u.id);
    const lat = getTargetLatencyStatus(u.id);
    const card = document.createElement('div');
    card.className = `as-used-card${lat?.failed ? ' as-used-bad' : ''}${u.broken ? ' as-used-missing' : ''}`;
    card.style.borderLeft = `3px solid ${meta.color}`;

    const dot = document.createElement('span');
    dot.className = 'dot';
    dot.style.background = meta.color;

    const name = document.createElement('span');
    name.className = 'as-used-name';
    name.textContent = meta.label;
    name.title = meta.label;

    const cntBadge = document.createElement('button');
    cntBadge.type = 'button';
    cntBadge.className = 'as-used-cnt mono';
    const parts = [];
    if (u.ruleCount > 0) parts.push(`${u.ruleCount} ${u.ruleCount === 1 ? 'rule' : 'rules'}`);
    if (u.isFallback) parts.push('Fallback');
    cntBadge.textContent = parts.join(' + ');
    cntBadge.title = `Click to filter rules using "${meta.label}"`;
    cntBadge.onclick = () => {
      const cur = $('rules-filter').value.trim();
      const targetName = meta.label
        .replace(/^(?:⚡|⚠)\s*/, '')
        .replace(/\s*\((?:Removed|Empty)\)$/i, '')
        .replace(/\s*\([^)]*\)$/, '')
        .trim();
      $('rules-filter').value = cur.toLowerCase() === targetName.toLowerCase() ? '' : targetName;
      renderRules();
    };

    const swapBtn = document.createElement('button');
    swapBtn.type = 'button';
    swapBtn.className = 'btn btn-table as-used-replace-btn';
    swapBtn.textContent = '⇄ Replace';
    swapBtn.title = `Replace "${meta.label}" in all ${parts.join(' + ')} with another config`;
    swapBtn.onclick = (ev) => {
      ev.stopPropagation();
      openTargetPicker(
        swapBtn,
        u.id,
        true,
        (pickedId) => bulkReplaceAutoSwitchTarget(u.id, pickedId),
        `Replace "${meta.label}" with:`
      );
    };

    const pingBtn = document.createElement('button');
    pingBtn.type = 'button';
    pingBtn.className = `rule-ping-btn mono ${lat?.cls || 'lat-idle'}`;
    pingBtn.textContent = lat?.text || 'Test';
    if (u.broken) {
      pingBtn.title = lat?.title || 'This config was removed — click to replace';
      pingBtn.onclick = (ev) => {
        ev.stopPropagation();
        swapBtn.click();
      };
    } else {
      pingBtn.title = lat?.title ? `${lat.title} (click to re-test)` : `Click to test "${meta.label}"`;
      pingBtn.onclick = () => testAutoSwitchTarget(u.id);
    }

    card.append(dot, name, cntBadge, pingBtn, swapBtn);
    listEl.appendChild(card);
  }
}

function isAppRuleMatchType(matchType) {
  return matchType === 'process_name' || matchType === 'process_path';
}

function renderRules() {
  const { config } = appState;
  const priorityMode = config.rule_priority_mode === 'manual' ? 'manual' : 'domains_first';
  const btnDomFirst = $('btn-prio-domains-first');
  const btnManual = $('btn-prio-manual');
  if (btnDomFirst) btnDomFirst.classList.toggle('active', priorityMode === 'domains_first');
  if (btnManual) btnManual.classList.toggle('active', priorityMode === 'manual');

  const lbs = config.load_balancers || [];
  const validLbs = lbs.filter((lb) => lb.enabled && (lb.proxy_ids || []).length > 0);
  const validTargets = new Set([
    'direct',
    'reject',
    ...validLbs.map((lb) => lb.id),
    ...config.profiles.map((p) => p.id)
  ]);

  renderPickerTrigger($('fallback-picker-btn'), $('fallback-picker-label'), config.auto_fallback_target || 'direct');

  if (!nrSelectedTarget || !validTargets.has(nrSelectedTarget)) {
    nrSelectedTarget = config.profiles[0]?.id || validLbs[0]?.id || 'direct';
  }
  renderPickerTrigger($('nr-target-picker-btn'), $('nr-target-picker-label'), nrSelectedTarget);
  updateRuleBuilderHints();
  renderAutoSwitchUsedTargets(config);

  const q = $('rules-filter').value.trim().toLowerCase();
  const listEl = $('rules-list');
  listEl.innerHTML = '';

  const typeNames = {
    process_name: 'App',
    process_path: 'App Path',
    domain_suffix: 'Domain',
    domain_exact: 'Domain',
    domain_keyword: 'Domain',
    domain_regex: 'Domain',
    ip_cidr: 'IP',
    port: 'Port'
  };

  const matchesFilter = (r) => {
    if (!q) return true;
    const tlabel = getTargetDisplayMeta(r.target).label;
    return `${r.pattern} ${r.note} ${r.match_type} ${tlabel}`.toLowerCase().includes(q);
  };

  const allIndexed = config.rules.map((r, i) => ({ r, i }));

  if (allIndexed.length === 0) {
    const empty = document.createElement('div');
    empty.style.cssText = 'text-align:center; padding:28px; color:var(--text-muted);';
    empty.textContent = 'No Auto-Switch rules yet. Add rules above (unmatched traffic uses Fallback).';
    listEl.appendChild(empty);
    return;
  }

  const buildRuleRowEl = (r, i, groupIndices, posInGroup) => {
    const rowBroken = isAutoSwitchTargetBroken(config, r.target).broken;
    const row = document.createElement('div');
    row.className = `rule-row${r.enabled ? '' : ' disabled'}${rowBroken ? ' rule-row-missing' : ''}`;

    const order = document.createElement('div');
    order.className = 'order-btns';
    const up = document.createElement('button');
    up.className = 'icon-btn';
    up.textContent = '↑';
    up.disabled = posInGroup <= 0;
    up.title = priorityMode === 'domains_first' ? 'Move up within this priority level' : 'Move rule up';
    up.onclick = () => moveRuleWithinGroup(groupIndices, posInGroup, -1);

    const dn = document.createElement('button');
    dn.className = 'icon-btn';
    dn.textContent = '↓';
    dn.disabled = posInGroup >= groupIndices.length - 1;
    dn.title = priorityMode === 'domains_first' ? 'Move down within this priority level' : 'Move rule down';
    dn.onclick = () => moveRuleWithinGroup(groupIndices, posInGroup, 1);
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
    tbadge.textContent = typeNames[r.match_type] || r.match_type;

    const pat = document.createElement('input');
    pat.className = 'input input-sm mono';
    pat.value = r.pattern;
    pat.onchange = () => {
      const next = [...config.rules];
      let val = pat.value.trim();
      if (r.match_type === 'domain_suffix') val = normalizeDomainInput(val, false);
      next[i] = { ...r, pattern: val };
      saveRules(next);
    };

    const targetWrap = document.createElement('div');
    targetWrap.className = 'rule-target-cell';

    const tbtn = document.createElement('button');
    tbtn.type = 'button';
    tbtn.className = 'picker-trigger-btn';
    tbtn.style.height = '28px';
    const tlbl = document.createElement('span');
    tlbl.className = 'picker-trigger-label';
    const tcar = document.createElement('span');
    tcar.className = 'picker-trigger-caret';
    tcar.textContent = '▾';
    tbtn.append(tlbl, tcar);
    renderPickerTrigger(tbtn, tlbl, r.target);
    tbtn.onclick = (ev) => {
      ev.stopPropagation();
      openTargetPicker(tbtn, r.target, true, (pickedId) => {
        const next = [...config.rules];
        next[i] = { ...r, target: pickedId };
        saveRules(next);
      });
    };
    targetWrap.appendChild(tbtn);

    const tlat = getTargetLatencyStatus(r.target);
    if (tlat) {
      const tping = document.createElement('button');
      tping.type = 'button';
      tping.className = `rule-ping-btn mono ${tlat.cls}`;
      tping.textContent = tlat.text;
      if (tlat.broken) {
        tping.title = tlat.title || 'This config was removed — click to choose another config';
        tping.onclick = (ev) => {
          ev.stopPropagation();
          tbtn.click();
        };
      } else {
        tping.title = tlat.title ? `${tlat.title} (click to test)` : 'Click to test this config';
        tping.onclick = (ev) => {
          ev.stopPropagation();
          testAutoSwitchTarget(r.target);
        };
      }
      targetWrap.appendChild(tping);
    }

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

    row.append(order, sw, tbadge, pat, targetWrap, note, del);
    return row;
  };

  if (priorityMode === 'manual') {
    const manualGroupIndices = allIndexed.map((x) => x.i);
    const visible = allIndexed
      .map((item, pos) => ({ ...item, pos }))
      .filter(({ r }) => matchesFilter(r));

    if (visible.length === 0) {
      const empty = document.createElement('div');
      empty.style.cssText = 'text-align:center; padding:28px; color:var(--text-muted);';
      empty.textContent = 'No rules match your search filter.';
      listEl.appendChild(empty);
      return;
    }

    for (const { r, i, pos } of visible) {
      listEl.appendChild(buildRuleRowEl(r, i, manualGroupIndices, pos));
    }
    return;
  }

  // Priority Mode: "domains_first" — Tier 1: Domains & IPs together, Tier 2: Apps
  const tier1All = allIndexed.filter(({ r }) => !isAppRuleMatchType(r.match_type));
  const tier2All = allIndexed.filter(({ r }) => isAppRuleMatchType(r.match_type));
  const tier1Indices = tier1All.map((x) => x.i);
  const tier2Indices = tier2All.map((x) => x.i);

  const tier1Visible = tier1All
    .map((item, pos) => ({ ...item, pos }))
    .filter(({ r }) => matchesFilter(r));
  const tier2Visible = tier2All
    .map((item, pos) => ({ ...item, pos }))
    .filter(({ r }) => matchesFilter(r));

  if (tier1Visible.length === 0 && tier2Visible.length === 0) {
    const empty = document.createElement('div');
    empty.style.cssText = 'text-align:center; padding:28px; color:var(--text-muted);';
    empty.textContent = 'No rules match your search filter.';
    listEl.appendChild(empty);
    return;
  }

  const appendTierHeader = (badgeText, isSecondary, titleText, totalCount, hintText) => {
    const hdr = document.createElement('div');
    hdr.className = 'as-tier-header';
    const left = document.createElement('div');
    left.className = 'as-tier-left';

    const badge = document.createElement('span');
    badge.className = `as-tier-badge${isSecondary ? ' as-tier-secondary' : ''}`;
    badge.textContent = badgeText;

    const strong = document.createElement('strong');
    strong.textContent = `${titleText} (${totalCount})`;

    const hint = document.createElement('span');
    hint.className = 'muted-inline';
    hint.textContent = hintText;

    left.append(badge, strong, hint);
    hdr.appendChild(left);
    listEl.appendChild(hdr);
  };

  if (tier1Visible.length > 0) {
    appendTierHeader(
      'Priority 1',
      false,
      'Domains & IPs',
      tier1All.length,
      'Matched first · use ↑↓ to order among Domains & IPs'
    );
    for (const { r, i, pos } of tier1Visible) {
      listEl.appendChild(buildRuleRowEl(r, i, tier1Indices, pos));
    }
  }

  if (tier2Visible.length > 0) {
    appendTierHeader(
      'Priority 2',
      true,
      'Apps',
      tier2All.length,
      'Matched after Domains & IPs · use ↑↓ to order among Apps'
    );
    for (const { r, i, pos } of tier2Visible) {
      listEl.appendChild(buildRuleRowEl(r, i, tier2Indices, pos));
    }
  }
}

async function saveRules(rules, fallback, priorityMode) {
  await api('/api/rules', {
    method: 'POST',
    body: {
      rules,
      auto_fallback_target: fallback ?? appState.config.auto_fallback_target,
      rule_priority_mode: priorityMode ?? appState.config.rule_priority_mode ?? 'domains_first'
    }
  });
  await refreshState();
}

function moveRuleWithinGroup(groupIndices, posInGroup, delta) {
  const targetPos = posInGroup + delta;
  if (targetPos < 0 || targetPos >= groupIndices.length) return;
  const idxA = groupIndices[posInGroup];
  const idxB = groupIndices[targetPos];
  const next = [...appState.config.rules];
  [next[idxA], next[idxB]] = [next[idxB], next[idxA]];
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
    if (item.process_path) tdApp.title = item.process_path;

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
    const defaultQuickTarget =
      (outLb ? outLb.id : outProf ? outProf.id : '') ||
      appState.config.profiles[0]?.id ||
      'direct';
    if (item.process_name) {
      const bApp = document.createElement('button');
      bApp.type = 'button';
      bApp.className = 'btn btn-table activity-quick-btn';
      bApp.textContent = '+App';
      bApp.title = `Choose config for App "${item.process_name}"`;
      bApp.onclick = (ev) => {
        ev.stopPropagation();
        openTargetPicker(
          bApp,
          defaultQuickTarget,
          true,
          (pickedId) => quickRule('process_name', item.process_name, pickedId),
          `Route App "${item.process_name}" via:`
        );
      };
      qWrap.appendChild(bApp);
    }
    if (item.host) {
      const domPat = normalizeDomainInput(item.host, true);
      const bDom = document.createElement('button');
      bDom.type = 'button';
      bDom.className = 'btn btn-table activity-quick-btn';
      bDom.textContent = '+Dom';
      bDom.title = `Choose config for Domain "${domPat}"`;
      bDom.onclick = (ev) => {
        ev.stopPropagation();
        openTargetPicker(
          bDom,
          defaultQuickTarget,
          true,
          (pickedId) => quickRule('domain_suffix', domPat, pickedId),
          `Route Domain "${domPat}" via:`
        );
      };
      qWrap.appendChild(bDom);
    } else if (item.dst_ip) {
      const bIp = document.createElement('button');
      bIp.type = 'button';
      bIp.className = 'btn btn-table activity-quick-btn';
      bIp.textContent = '+IP';
      bIp.title = `Choose config for IP "${item.dst_ip}"`;
      bIp.onclick = (ev) => {
        ev.stopPropagation();
        openTargetPicker(
          bIp,
          defaultQuickTarget,
          true,
          (pickedId) => quickRule('ip_cidr', item.dst_ip, pickedId),
          `Route IP "${item.dst_ip}" via:`
        );
      };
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

async function quickRule(matchType, pattern, chosenTarget) {
  const target = chosenTarget || appState.config.profiles[0]?.id || 'direct';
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
  const typeLbl = matchType === 'process_name' ? 'App' : matchType === 'ip_cidr' ? 'IP' : 'Domain';
  const targetLbl = getTargetDisplayMeta(target).label;
  showToast(`✓ Added ${typeLbl} rule: ${pattern} → ${targetLbl}`);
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
    left.innerHTML = `<strong></strong><div class="mono" style="font-size:11px;color:var(--text-muted);margin-top:2px;word-break:break-all"></div>`;
    left.querySelector('strong').textContent = t.name;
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
  if (p?.transport === 'grpc') {
    $('pm-ws-path').value = p.grpc_service_name || (p.ws_path && p.ws_path !== '/' ? p.ws_path.replace(/^\//, '') : '') || '';
  } else if (p?.transport === 'ws' && p?.ws_early_data > 0 && !(p?.ws_path || '').includes('ed=')) {
    const baseP = p.ws_path || '/';
    $('pm-ws-path').value = `${baseP}${baseP.includes('?') ? '&' : '?'}ed=${p.ws_early_data}`;
  } else {
    $('pm-ws-path').value = p?.ws_path || '/';
  }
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

  const defaultColor = p?.color || pickUniqueAutoColor(editingProxyId);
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
  ['proxies', 'autoswitch', 'activity'].forEach((p) =>
    $(`page-${p}`).classList.toggle('hidden', p !== page)
  );
  if (page === 'autoswitch' && lastSeenAutoSwitchIssueCount > 0 && !usedTargetsExpanded) {
    setUsedTargetsExpanded(true);
  }
}

document.querySelectorAll('.top-tile[data-page]').forEach((btn) => {
  btn.onclick = () => switchPage(btn.getAttribute('data-page'));
});

// Clean Dedicated Settings Modals
$('dd-btn-bypass-country').onclick = openBypassCountryModal;
$('dd-btn-network').onclick = openMixedPortModal;
$('dd-btn-backup').onclick = () => {
  closeAllHeaderMenus();
  $('export-status-msg').classList.add('hidden');
  $('backup-modal').classList.remove('hidden');
};
$('dd-btn-about').onclick = () => {
  closeAllHeaderMenus();
  $('about-modal').classList.remove('hidden');
};
[$('bkm-close'), $('bkm-done')].forEach((b) => (b.onclick = () => $('backup-modal').classList.add('hidden')));
[$('abm-close'), $('abm-done')].forEach((b) => (b.onclick = () => $('about-modal').classList.add('hidden')));
[$('bcm-close'), $('bcm-done')].forEach((b) => (b.onclick = () => $('bypass-country-modal').classList.add('hidden')));
[$('wam-close'), $('wam-cancel')].forEach((b) => (b.onclick = () => {
  $('win-admin-modal').classList.add('hidden');
  pendingWindowsElevatePayload = null;
}));

$('wam-confirm').onclick = async () => {
  const btn = $('wam-confirm');
  btn.disabled = true;
  btn.textContent = 'Requesting Administrator...';
  try {
    const res = await api('/api/windows/elevate', {
      method: 'POST',
      body: pendingWindowsElevatePayload || {}
    });
    if (res.ok) {
      showToast('Restarting Xetun as Administrator...');
      $('win-admin-modal').classList.add('hidden');
    } else {
      showToast(res.error || 'Elevation canceled');
      btn.disabled = false;
      btn.textContent = 'Restart as Administrator';
    }
  } catch (e) {
    showToast(e.message || 'Elevation canceled');
    btn.disabled = false;
    btn.textContent = 'Restart as Administrator';
  }
};

// Bypass Country Modal Controller
let bypassCountriesCache = [];
const downloadingCountries = new Set();

async function openBypassCountryModal() {
  closeAllHeaderMenus();
  $('bc-search').value = '';
  $('bypass-country-modal').classList.remove('hidden');
  $('bc-list').innerHTML = '<div style="padding:24px;text-align:center;color:var(--text-muted)">Loading countries...</div>';
  try {
    const res = await api('/api/bypass/countries');
    bypassCountriesCache = res.countries || [];
    $('bc-auto-update').checked = Boolean(res.auto_update);
    renderBypassCountryList();
  } catch (e) {
    $('bc-list').innerHTML = `<div style="padding:24px;text-align:center;color:var(--danger)">${e.message}</div>`;
  }
}

function renderBypassCountryList() {
  const q = ($('bc-search').value || '').trim().toLowerCase();
  const list = $('bc-list');
  list.innerHTML = '';

  const filtered = bypassCountriesCache.filter(
    (c) => !q || `${c.name} ${c.code}`.toLowerCase().includes(q)
  );
  // Show enabled first, then downloaded, then remaining catalog order
  filtered.sort((a, b) => {
    const eDiff = (b.enabled ? 1 : 0) - (a.enabled ? 1 : 0);
    if (eDiff !== 0) return eDiff;
    return (b.downloaded ? 1 : 0) - (a.downloaded ? 1 : 0);
  });

  if (filtered.length === 0) {
    list.innerHTML = '<div style="padding:24px;text-align:center;color:var(--text-muted)">No matching countries.</div>';
    return;
  }

  for (const c of filtered) {
    const isBusy = downloadingCountries.has(c.code);
    const row = document.createElement('div');
    row.className = `bc-row${c.enabled ? ' bc-enabled' : ''}`;

    const left = document.createElement('div');
    left.className = 'bc-left';
    const flag = document.createElement('span');
    flag.className = 'bc-flag';
    flag.textContent = c.flag;

    const info = document.createElement('div');
    info.className = 'bc-info';
    const title = document.createElement('div');
    title.className = 'bc-title';
    title.innerHTML = `<span></span> <span class="mono" style="font-size:11px;color:var(--text-muted)">${c.code.toUpperCase()}</span>`;
    title.querySelector('span').textContent = c.name;

    const meta = document.createElement('div');
    meta.className = 'bc-meta mono';
    if (isBusy) {
      meta.textContent = 'Downloading rule-set...';
    } else if (c.downloaded) {
      const kind = c.has_geosite ? 'GeoIP + GeoSite' : `GeoIP + .${c.code}`;
      const dt = c.updated_at ? ` · ${new Date(c.updated_at * 1000).toLocaleDateString()}` : '';
      meta.textContent = `✓ ${kind} · ${formatBytes(c.size_bytes)}${dt}`;
    } else {
      meta.textContent = c.has_geosite ? 'Not downloaded (GeoIP + GeoSite)' : `Not downloaded (GeoIP + .${c.code})`;
    }
    info.append(title, meta);
    left.append(flag, info);

    const actions = document.createElement('div');
    actions.className = 'bc-actions';

    const btnDl = document.createElement('button');
    btnDl.type = 'button';
    btnDl.className = c.downloaded ? 'btn btn-table' : 'btn btn-primary btn-table';
    btnDl.disabled = isBusy;
    btnDl.textContent = isBusy ? 'Downloading...' : (c.downloaded ? '↻ Update' : '⬇ Download');
    btnDl.onclick = async () => {
      downloadingCountries.add(c.code);
      renderBypassCountryList();
      try {
        const res = await api(`/api/bypass/countries/${encodeURIComponent(c.code)}/download`, { method: 'POST' });
        bypassCountriesCache = res.countries || bypassCountriesCache;
        showToast(`✓ Downloaded ${c.name} bypass list`);
      } catch (e) {
        showToast(e.message);
      } finally {
        downloadingCountries.delete(c.code);
        renderBypassCountryList();
        await refreshState();
      }
    };
    actions.appendChild(btnDl);

    if (c.downloaded) {
      const btnDel = document.createElement('button');
      btnDel.type = 'button';
      btnDel.className = 'btn btn-danger btn-table';
      btnDel.title = `Remove downloaded ${c.name} list`;
      btnDel.textContent = '✕';
      btnDel.disabled = isBusy;
      btnDel.onclick = async () => {
        try {
          const res = await api(`/api/bypass/countries/${encodeURIComponent(c.code)}`, { method: 'DELETE' });
          bypassCountriesCache = res.countries || bypassCountriesCache;
          renderBypassCountryList();
          await refreshState();
        } catch (e) {
          showToast(e.message);
        }
      };
      actions.appendChild(btnDel);
    }

    const sw = document.createElement('label');
    sw.className = `switch${c.downloaded ? '' : ' bc-switch-disabled'}`;
    sw.title = c.downloaded
      ? (c.enabled ? `Disable ${c.name} bypass` : `Enable ${c.name} bypass (Direct)`)
      : 'Download the list first to enable bypass';
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = Boolean(c.enabled);
    chk.disabled = !c.downloaded || isBusy;
    chk.onchange = async () => {
      try {
        const res = await api(`/api/bypass/countries/${encodeURIComponent(c.code)}/toggle`, {
          method: 'POST',
          body: { enabled: chk.checked }
        });
        bypassCountriesCache = res.countries || bypassCountriesCache;
        if (res.error) showToast(res.error);
        else showToast(chk.checked ? `✓ Bypass ${c.name} enabled (priority over Auto-Switch)` : `Bypass ${c.name} disabled`);
        renderBypassCountryList();
        await refreshState();
      } catch (e) {
        showToast(e.message);
        chk.checked = !chk.checked;
      }
    };
    const sl = document.createElement('span');
    sl.className = 'slider';
    sw.append(chk, sl);
    actions.appendChild(sw);

    row.append(left, actions);
    list.appendChild(row);
  }
}

$('bc-search').oninput = renderBypassCountryList;
$('bc-auto-update').onchange = async () => {
  try {
    await api('/api/bypass/settings', {
      method: 'POST',
      body: { auto_update: $('bc-auto-update').checked }
    });
    showToast($('bc-auto-update').checked ? 'Auto-update on startup enabled' : 'Auto-update on startup disabled');
  } catch (e) {
    showToast(e.message);
  }
};

$('dd-tools-btn').onclick = () => toggleHeaderMenu('dd-tools-menu');
$('mp-tunnel').onclick = () => {
  toggleHeaderMenu('dd-tunnel-menu');
  if (!$('dd-tunnel-menu').classList.contains('hidden')) {
    $('dd-tunnel-search').value = '';
    renderTunnelMenu(appState.config);
    setTimeout(() => $('dd-tunnel-search').focus(), 20);
  }
};
$('dd-tunnel-search').oninput = () => renderTunnelMenu(appState.config);
$('dd-tunnel-test-btn').onclick = (ev) => {
  ev.stopPropagation();
  testAllPickerConfigs($('dd-tunnel-test-btn'), () => renderTunnelMenu(appState.config));
};
$('tp-search').oninput = renderActiveTargetPicker;
$('tp-test-btn').onclick = (ev) => {
  ev.stopPropagation();
  testAllPickerConfigs($('tp-test-btn'), renderActiveTargetPicker);
};

$('mp-direct').onclick = async () => {
  await api('/api/mode', { method: 'POST', body: { mode: 'direct' } });
  await refreshState();
};

$('mp-proxy').onclick = async () => {
  try {
    const res = await api('/api/mode', { method: 'POST', body: { mode: 'proxy_only' } });
    if (res.error) showToast(res.error);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
};

$('mp-autoswitch').onclick = async () => {
  try {
    const payload = { mode: 'auto_switch' };
    const res = await api('/api/mode', { method: 'POST', body: payload });
    if (res.needs_windows_admin) {
      openWinAdminModal({ mode: 'auto_switch', auto_switch_tun: true });
      return;
    }
    if (res.error) showToast(res.error);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
};

$('chk-autoswitch-tun').onchange = async () => {
  const wantTun = $('chk-autoswitch-tun').checked;
  try {
    const payload = { auto_switch_tun: wantTun };
    const res = await api('/api/mode', {
      method: 'POST',
      body: payload
    });
    if (res.needs_windows_admin) {
      $('chk-autoswitch-tun').checked = false;
      openWinAdminModal({ mode: 'auto_switch', auto_switch_tun: true });
      return;
    }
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
    if (res.needs_windows_admin) {
      openWinAdminModal({ mode: 'auto_switch', auto_switch_tun: true });
      return;
    }
    if (res.error) showToast(res.error);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
};

// Select-All Checkbox & Create Load Balancer Buttons (Strictly Require >= 2!)
$('chk-select-all').onchange = () => {
  if (activeGroupTab === '__lbs__') return;
  const visible = getFilteredProfiles(false);
  if ($('chk-select-all').checked) {
    for (const p of visible) groupSelectedIds.add(p.id);
  } else {
    for (const p of visible) groupSelectedIds.delete(p.id);
  }
  renderCurrentProxiesView();
};

$('btn-lb-from-selection').onclick = async () => {
  if (groupSelectedIds.size < 2) return;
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
};

$('btn-open-add-lb').onclick = () => openLbModal(null);

let justResizedColAt = 0;

// Sorting
document.querySelectorAll('.sortable').forEach((th) => {
  th.onclick = () => {
    if (Date.now() - justResizedColAt < 250) return;
    const f = th.getAttribute('data-sort');
    if (sortField === f) sortAsc = !sortAsc;
    else {
      sortField = f;
      sortAsc = true;
    }
    renderCurrentProxiesView();
  };
});

// Interactive Draggable Column Resizing (persisted in localStorage + double-click to reset!)
function initResizableTables() {
  const STORAGE_KEY = 'xetun_col_widths_v3';
  let savedWidths = {};
  try {
    savedWidths = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}') || {};
  } catch {}

  const saveWidths = () => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(savedWidths));
    } catch {}
  };

  document.querySelectorAll('table.proxy-main-table, #act-connections table.data-table').forEach((table, tIdx) => {
    const thead = table.querySelector('thead');
    if (!thead) return;
    const ths = [...thead.querySelectorAll('th')];

    const colKey = (th, i) => {
      const cls = [...th.classList].find((c) => c.startsWith('col-'));
      return `t${tIdx}:${cls || i}`;
    };

    const recalcTableWidth = () => {
      const hasCustom = ths.some((th, i) => savedWidths[colKey(th, i)]);
      if (!hasCustom) {
        table.style.width = '';
        updateConfigsTableOverflowHint();
        return;
      }
      let sum = 0;
      for (const th of ths) {
        if (th.classList.contains('hidden')) continue;
        sum += th.getBoundingClientRect().width || parseFloat(th.style.width) || 90;
      }
      const parentW = table.parentElement?.clientWidth || 0;
      table.style.width = sum > parentW ? `${Math.round(sum)}px` : '100%';
      updateConfigsTableOverflowHint();
    };

    const resetAllColumns = () => {
      ths.forEach((th, i) => {
        delete savedWidths[colKey(th, i)];
        th.style.width = '';
      });
      table.style.width = '';
      saveWidths();
      showToast('Column widths reset to default');
    };

    thead.oncontextmenu = (ev) => {
      openContextMenu(ev, [
        { label: '↺ Reset Column Widths', onClick: resetAllColumns }
      ]);
    };

    ths.forEach((th, i) => {
      const key = colKey(th, i);
      if (savedWidths[key]) {
        th.style.width = `${savedWidths[key]}px`;
      }

      const handle = document.createElement('span');
      handle.className = 'col-resizer';
      handle.title = 'Drag to resize column · Double-click to reset widths';
      handle.onclick = (e) => e.stopPropagation();
      handle.ondblclick = (e) => {
        e.stopPropagation();
        resetAllColumns();
      };

      handle.onmousedown = (e) => {
        e.preventDefault();
        e.stopPropagation();
        // Lock current rendered widths of all visible columns first so dragging one
        // column expands/shrinks cleanly without jumping neighbors
        ths.forEach((other, j) => {
          if (other.classList.contains('hidden')) return;
          if (!other.style.width) {
            other.style.width = `${Math.round(other.getBoundingClientRect().width)}px`;
          }
          savedWidths[colKey(other, j)] = Math.round(parseFloat(other.style.width));
        });

        const startX = e.clientX;
        const startW = th.getBoundingClientRect().width;
        const minW = th.classList.contains('col-chk') ? 30 : th.classList.contains('col-idx') ? 44 : 52;
        handle.classList.add('resizing');
        document.body.classList.add('col-resizing');

        const onMove = (ev) => {
          const nextW = Math.max(minW, Math.min(700, Math.round(startW + (ev.clientX - startX))));
          th.style.width = `${nextW}px`;
          savedWidths[key] = nextW;
          recalcTableWidth();
        };

        const onUp = () => {
          window.removeEventListener('mousemove', onMove);
          window.removeEventListener('mouseup', onUp);
          handle.classList.remove('resizing');
          document.body.classList.remove('col-resizing');
          justResizedColAt = Date.now();
          saveWidths();
        };

        window.addEventListener('mousemove', onMove);
        window.addEventListener('mouseup', onUp);
      };

      th.appendChild(handle);
    });

    recalcTableWidth();
  });
}

initResizableTables();
if ($('configs-table-scroll')) {
  $('configs-table-scroll').addEventListener('scroll', updateConfigsTableOverflowHint, { passive: true });
  window.addEventListener('resize', updateConfigsTableOverflowHint);
  if (typeof ResizeObserver !== 'undefined') {
    new ResizeObserver(updateConfigsTableOverflowHint).observe($('configs-table-scroll'));
  }
}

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
$('btn-add-proxy').onclick = () => openProxyModal(null);
$('btn-open-uri').onclick = () => { closeAllHeaderMenus(); $('uri-modal').classList.remove('hidden'); };
[$('btn-open-targets'), $('dd-btn-targets')].forEach(
  (b) => (b.onclick = () => { closeAllHeaderMenus(); $('targets-modal').classList.remove('hidden'); })
);

$('test-target-select').onchange = async () => {
  await api('/api/test-targets', {
    method: 'POST',
    body: { active_test_target_id: $('test-target-select').value }
  });
  await refreshState();
};

$('btn-add-target').onclick = async () => {
  const name = $('tt-name').value.trim();
  const url = $('tt-url').value.trim();
  if (!name || !url.startsWith('http')) {
    showToast('Enter a test name and valid http(s):// URL');
    return;
  }
  const next = [
    ...(appState.config.test_targets || []),
    { id: '', name, url, category: '', timeout_ms: 7000 }
  ];
  await api('/api/test-targets', { method: 'POST', body: { test_targets: next } });
  $('tt-name').value = '';
  $('tt-url').value = '';
  showToast('Test target added');
  await refreshState();
};

$('btn-test-all').onclick = async () => {
  const isLbHub = activeGroupTab === '__lbs__';
  let toTest;
  if (isLbHub) {
    const memberIds = new Set();
    for (const lb of appState?.config?.load_balancers || []) {
      for (const pid of lb.proxy_ids || []) memberIds.add(pid);
    }
    toTest = (appState?.config?.profiles || []).filter((p) => memberIds.has(p.id));
  } else {
    toTest = getFilteredProfiles(false);
  }
  const targetId = $('test-target-select').value;
  for (const p of toTest) latencyMap.set(p.id, { pending: true });
  renderCurrentProxiesView();
  await runBoundedBatchPing(
    toTest.map((p) => p.id),
    targetId,
    () => renderCurrentProxiesView()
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
  if (proxyIds.length < 2) {
    showToast('Select at least 2 configs for a Load Balancer');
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

// Rename / New Group Modal Handlers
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

// Subscription Modal Handlers (Add & Edit)
let subNameTouched = false;
function openSubModal(prefillUrl = '', suggestedName = '', fromPaste = false) {
  closeAllHeaderMenus();
  closeContextMenu();
  editingSubId = null;
  $('sm-title').textContent = 'Add Subscription Group';
  $('btn-add-sub').textContent = 'Add & Fetch';
  subNameTouched = Boolean(suggestedName);
  const banner = $('sub-paste-banner');
  if (fromPaste && prefillUrl) {
    const existing = (appState?.config?.subscriptions || []).find(
      (s) => s.url.trim().toLowerCase() === prefillUrl.trim().toLowerCase()
    );
    banner.textContent = existing
      ? `📡 Subscription link detected! (Matches "${existing.name}" — confirm below to add as a new group or cancel)`
      : '📡 Subscription link detected from clipboard! Create a new Subscription group for it:';
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }
  $('sub-url').value = prefillUrl;
  $('sub-name').value = suggestedName;
  $('sub-interval').value = '0';
  $('sub-modal').classList.remove('hidden');
  setTimeout(() => {
    if (prefillUrl && suggestedName) {
      $('sub-name').select();
    } else {
      $('sub-name').focus();
    }
  }, 30);
}

function openEditSubModal(sub) {
  closeAllHeaderMenus();
  closeContextMenu();
  editingSubId = sub.id;
  subNameTouched = true;
  $('sm-title').textContent = `Edit Subscription · ${sub.name}`;
  $('btn-add-sub').textContent = 'Save & Update';
  $('sub-paste-banner').classList.add('hidden');
  $('sub-name').value = sub.name || '';
  $('sub-url').value = sub.url || '';
  $('sub-interval').value = String(sub.auto_update_hours || 0);
  $('sub-modal').classList.remove('hidden');
  setTimeout(() => $('sub-url').select(), 30);
}

$('sub-name').oninput = () => {
  subNameTouched = $('sub-name').value.trim().length > 0;
};
$('sub-url').oninput = () => {
  if (subNameTouched) return;
  const raw = $('sub-url').value.trim();
  if (/^https?:\/\//i.test(raw)) {
    try {
      $('sub-name').value = suggestSubNameFromUrl(new URL(raw));
    } catch {}
  }
};

[$('sm-close'), $('sm-cancel')].forEach((b) => (b.onclick = () => {
  editingSubId = null;
  $('sub-paste-banner').classList.add('hidden');
  $('sub-modal').classList.add('hidden');
}));
[$('sub-name'), $('sub-url')].forEach((inp) => {
  inp.onkeydown = (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      $('btn-add-sub').click();
    }
  };
});
$('btn-add-sub').onclick = async () => {
  const name = $('sub-name').value.trim();
  const url = $('sub-url').value.trim();
  const auto_update_hours = Number($('sub-interval').value);
  if (!url) {
    showToast('Please enter a Subscription URL');
    return;
  }
  const isEdit = Boolean(editingSubId);
  const btn = $('btn-add-sub');
  btn.disabled = true;
  btn.textContent = isEdit ? 'Saving & Updating...' : 'Fetching...';
  try {
    const res = await api('/api/subscriptions', {
      method: 'POST',
      body: {
        id: editingSubId || null,
        name: name || 'Subscription',
        url,
        auto_update_hours
      }
    });
    if (res.ok) {
      editingSubId = null;
      $('sub-name').value = '';
      $('sub-url').value = '';
      $('sub-paste-banner').classList.add('hidden');
      $('sub-modal').classList.add('hidden');
      if (res.sub_id) activeGroupTab = res.sub_id;
      showToast(
        isEdit
          ? `Subscription updated (${res.nodes_count} nodes)`
          : `Subscription added (${res.nodes_count} nodes)`
      );
    } else {
      showToast(res.error || 'Failed fetching subscription');
    }
  } catch (e) {
    showToast(e.message);
  }
  btn.disabled = false;
  btn.textContent = editingSubId ? 'Save & Update' : 'Add & Fetch';
  await refreshState();
};

// Quick Mixed Port & Network Modal (Triggered by clicking "Mixed: 127.0.0.1:..." in Status Bar!)
function openMixedPortModal() {
  closeAllHeaderMenus();
  closeContextMenu();
  const cfg = appState?.config || {};
  $('mpm-mixed-port').value = cfg.mixed_port || 10808;
  $('mpm-remote-dns').value = cfg.remote_dns || '1.1.1.1';
  $('mpm-bypass-lan').checked = Boolean(cfg.bypass_lan);
  $('mixed-port-modal').classList.remove('hidden');
  setTimeout(() => $('mpm-mixed-port').select(), 30);
}

$('footer-ports').onclick = openMixedPortModal;
[$('mpm-close'), $('mpm-cancel')].forEach((b) => {
  b.onclick = () => $('mixed-port-modal').classList.add('hidden');
});
$('mpm-save').onclick = async () => {
  const mixedPort = Number($('mpm-mixed-port').value);
  if (!mixedPort || mixedPort < 1024 || mixedPort > 65535) {
    showToast('Mixed Port must be between 1024 and 65535');
    return;
  }
  try {
    const res = await api('/api/settings', {
      method: 'POST',
      body: {
        mixed_port: mixedPort,
        remote_dns: $('mpm-remote-dns').value.trim() || '1.1.1.1',
        bypass_lan: $('mpm-bypass-lan').checked
      }
    });
    $('mixed-port-modal').classList.add('hidden');
    showToast(res.error || `✓ Mixed Port saved (127.0.0.1:${mixedPort})`);
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
};

// Theme Studio Modal, Web UI Launcher & Desktop Shortcut
let editingCustomThemeId = null;

function rgbCssToHex(val, fallback) {
  if (!val) return fallback;
  const v = val.trim();
  if (/^#[0-9a-f]{6}$/i.test(v)) return v.toLowerCase();
  const m = v.match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/i);
  if (!m) return fallback;
  return '#' + [m[1], m[2], m[3]].map((n) => Number(n).toString(16).padStart(2, '0')).join('');
}

function syncCustomColorInputsFromComputed(customTheme = null) {
  if (customTheme) {
    editingCustomThemeId = customTheme.id;
    $('ctm-name').value = customTheme.name;
    $('ctm-accent').value = rgbCssToHex(customTheme.accent, '#18b88f');
    $('ctm-bg-app').value = rgbCssToHex(customTheme.bg_app, '#1b2023');
    $('ctm-bg-surface').value = rgbCssToHex(customTheme.bg_surface, '#232a2e');
    $('ctm-bg-elevated').value = rgbCssToHex(customTheme.bg_elevated, '#2c353a');
    $('ctm-text-main').value = rgbCssToHex(customTheme.text_main, '#edf2f4');
    $('ctm-border').value = rgbCssToHex(customTheme.border_subtle, '#425057');
    return;
  }
  editingCustomThemeId = null;
  $('ctm-name').value = '';
  const cs = getComputedStyle(document.documentElement);
  $('ctm-accent').value = rgbCssToHex(cs.getPropertyValue('--accent'), '#18b88f');
  $('ctm-bg-app').value = rgbCssToHex(cs.getPropertyValue('--bg-app'), '#1b2023');
  $('ctm-bg-surface').value = rgbCssToHex(cs.getPropertyValue('--bg-surface'), '#232a2e');
  $('ctm-bg-elevated').value = rgbCssToHex(cs.getPropertyValue('--bg-elevated'), '#2c353a');
  $('ctm-text-main').value = rgbCssToHex(cs.getPropertyValue('--text-main'), '#edf2f4');
  $('ctm-border').value = rgbCssToHex(cs.getPropertyValue('--border-subtle'), '#425057');
}

function openThemeModal() {
  closeAllHeaderMenus();
  closeContextMenu();
  const activeCustom = (appState?.config?.custom_themes || []).find(
    (t) => t.id === appState?.config?.ui_skin
  );
  syncCustomColorInputsFromComputed(activeCustom || null);
  $('theme-modal').classList.remove('hidden');
}

function closeThemeModal() {
  $('theme-modal').classList.add('hidden');
  if (appState?.config) {
    applyAppearance(appState.config, appState.system_prefers_dark);
  }
}

$('dd-btn-themes').onclick = openThemeModal;
[$('thm-close'), $('thm-done')].forEach((b) => {
  if (b) b.onclick = closeThemeModal;
});

[
  'ctm-accent', 'ctm-bg-app', 'ctm-bg-surface',
  'ctm-bg-elevated', 'ctm-text-main', 'ctm-border'
].forEach((id) => {
  $(id).oninput = () => {
    applyCustomThemeVars({
      accent: $('ctm-accent').value,
      bg_app: $('ctm-bg-app').value,
      bg_surface: $('ctm-bg-surface').value,
      bg_elevated: $('ctm-bg-elevated').value,
      text_main: $('ctm-text-main').value,
      border_subtle: $('ctm-border').value
    });
  };
});

$('btn-save-custom-theme').onclick = async () => {
  const name = $('ctm-name').value.trim();
  if (!name) {
    showToast('Enter a name for your custom theme first');
    $('ctm-name').focus();
    return;
  }
  const existingSameName = (appState?.config?.custom_themes || []).find(
    (t) => t.name.toLowerCase() === name.toLowerCase()
  );
  try {
    const res = await api('/api/themes', {
      method: 'POST',
      body: {
        id: existingSameName ? existingSameName.id : null,
        name,
        accent: $('ctm-accent').value,
        bg_app: $('ctm-bg-app').value,
        bg_surface: $('ctm-bg-surface').value,
        bg_elevated: $('ctm-bg-elevated').value,
        text_main: $('ctm-text-main').value,
        border_subtle: $('ctm-border').value
      }
    });
    appState.config = res.config;
    appState.system_prefers_dark = res.system_prefers_dark;
    applyAppearance(appState.config, res.system_prefers_dark);
    editingCustomThemeId = res.theme_id;
    showToast(`✓ Saved & applied theme "${name}"`);
  } catch (e) {
    showToast(e.message);
  }
};

document.querySelectorAll('[data-skin-choice]').forEach((btn) => {
  btn.onclick = async () => {
    const skin = btn.getAttribute('data-skin-choice');
    const res = await api('/api/appearance', { method: 'POST', body: { ui_skin: skin } });
    appState.config.ui_skin = res.ui_skin;
    applyAppearance(appState.config, res.system_prefers_dark);
    syncCustomColorInputsFromComputed(null);
    showToast(`Theme set to ${BUILTIN_THEMES[skin] || skin}`);
  };
});

document.querySelectorAll('[data-tmode]').forEach((btn) => {
  btn.onclick = async () => {
    const tm = btn.getAttribute('data-tmode');
    const res = await api('/api/appearance', { method: 'POST', body: { theme_mode: tm } });
    appState.config.theme_mode = res.theme_mode;
    appState.system_prefers_dark = res.system_prefers_dark;
    applyAppearance(appState.config, res.system_prefers_dark);
    const activeCustom = (appState.config.custom_themes || []).find(
      (t) => t.id === appState.config.ui_skin
    );
    if (!activeCustom) syncCustomColorInputsFromComputed(null);
  };
});

async function handleCheckUpdate(_unused = false) {
  closeAllHeaderMenus();
  const topBtn = $('btn-top-update');
  const topLbl = $('lbl-top-update');
  if (topBtn) topBtn.disabled = true;
  if (topLbl) topLbl.textContent = 'Checking...';
  try {
    const info = await api('/api/update/check');
    showToast(info.message);
    if (info.update_available && info.asset_url) {
      latestAvailableUpdateInfo = info;
      if (topBtn) topBtn.classList.add('has-update');
      if (topLbl) topLbl.textContent = `⬇ v${info.latest_version}`;
    } else {
      latestAvailableUpdateInfo = null;
      if (topBtn) topBtn.classList.remove('has-update');
      if (topLbl) topLbl.textContent = 'Update';
    }
  } catch (e) {
    showToast(e.message);
    if (topLbl) topLbl.textContent = 'Update';
  }
  if (topBtn) topBtn.disabled = false;
}

function openUpdateConfirmModal(version) {
  const v = version || pendingReadyUpdateVersion || 'latest';
  $('ucm-message').textContent = `Xetun v${v} has finished downloading and passed verification. Close Xetun, install the update, and relaunch now?`;
  $('ucm-install').disabled = false;
  $('ucm-install').textContent = 'Restart & Install Now';
  $('update-confirm-modal').classList.remove('hidden');
}

function handleUpdateProgressEvent(msg) {
  const wrap = $('footer-update-wrap');
  const txt = $('footer-update-text');
  const fill = $('footer-update-fill');

  const stage = msg.stage || '';
  const ver = msg.version || '';
  const pct = Math.max(0, Math.min(100, Number(msg.percent) || 0));

  if (stage === 'downloading') {
    wrap.classList.remove('hidden');
    fill.style.width = `${pct}%`;
    const dlStr = msg.total > 0
      ? `${pct}% (${formatBytes(msg.downloaded || 0)} / ${formatBytes(msg.total)})`
      : formatBytes(msg.downloaded || 0);
    txt.textContent = `⬇ v${ver} · ${dlStr}`;
  } else if (stage === 'verifying') {
    wrap.classList.remove('hidden');
    fill.style.width = '99%';
    txt.textContent = `⬇ Verifying v${ver}...`;
  } else if (stage === 'ready') {
    pendingReadyUpdateVersion = ver;
    wrap.classList.remove('hidden');
    fill.style.width = '100%';
    txt.textContent = `✓ v${ver} ready — click to install`;
    openUpdateConfirmModal(ver);
  } else if (stage === 'error') {
    wrap.classList.add('hidden');
    pendingReadyUpdateVersion = null;
    const errMsg = msg.error || msg.message || 'Update download failed';
    showToast(errMsg);
  }
}

async function handleInstallUpdate() {
  if (pendingReadyUpdateVersion) {
    openUpdateConfirmModal(pendingReadyUpdateVersion);
    return;
  }
  $('footer-update-wrap').classList.remove('hidden');
  $('footer-update-fill').style.width = '0%';
  $('footer-update-text').textContent = '⬇ Starting download...';
  try {
    const res = await api('/api/update/download', { method: 'POST' });
    showToast(res.message || 'Downloading update in background...');
  } catch (e) {
    $('footer-update-wrap').classList.add('hidden');
    showToast(e.message);
  }
}

$('footer-update-wrap').onclick = () => {
  if (pendingReadyUpdateVersion) {
    openUpdateConfirmModal(pendingReadyUpdateVersion);
  }
};

[$('ucm-close'), $('ucm-later')].forEach((b) => {
  b.onclick = () => $('update-confirm-modal').classList.add('hidden');
});

$('ucm-install').onclick = async () => {
  const btn = $('ucm-install');
  btn.disabled = true;
  btn.textContent = 'Installing & Restarting...';
  try {
    const res = await api('/api/update/apply', { method: 'POST' });
    showToast(res.message || 'Applying update and restarting Xetun...');
    $('update-confirm-modal').classList.add('hidden');
  } catch (e) {
    showToast(e.message);
    btn.disabled = false;
    btn.textContent = 'Restart & Install Now';
  }
};

$('dd-btn-check-update').onclick = () => handleCheckUpdate(true);
$('btn-top-update').onclick = () => {
  if (pendingReadyUpdateVersion) {
    openUpdateConfirmModal(pendingReadyUpdateVersion);
  } else if (latestAvailableUpdateInfo?.update_available && latestAvailableUpdateInfo?.asset_url) {
    handleInstallUpdate();
  } else {
    handleCheckUpdate(true);
  }
};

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

$('proxy-filter').oninput = () => {
  renderCurrentProxiesView();
  prevActiveSig = '';
  updateLiveTelemetryDom();
};
$('rules-filter').oninput = renderRules;

// Other Modals
[$('pm-close'), $('pm-cancel')].forEach((b) => (b.onclick = () => $('proxy-modal').classList.add('hidden')));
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
    ws_path: $('pm-transport').value === 'grpc' ? '/' : ($('pm-ws-path').value.trim() || '/'),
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

$('btn-import-uri').onclick = async () => {
  const uris = $('uri-input').value.trim();
  if (!uris) return;
  const classified = classifyClipboardPayload(uris);
  if (classified.kind === 'subscription') {
    $('uri-input').value = '';
    $('uri-modal').classList.add('hidden');
    openSubModal(classified.url, classified.suggestedName, true);
    return;
  }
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

$('nr-type').onchange = updateRuleBuilderHints;

// When leaving Domain input, strip http(s):// and auto-append `*` if user didn't add `*`
$('nr-pattern').addEventListener('blur', () => {
  if ($('nr-type').value === 'domain_suffix') {
    const cur = $('nr-pattern').value.trim();
    if (cur) {
      $('nr-pattern').value = normalizeDomainInput(cur, true);
    }
  }
});

$('btn-add-rule').onclick = async () => {
  let pat = $('nr-pattern').value.trim();
  const mtype = $('nr-type').value;
  if (!pat) return;
  if (mtype === 'domain_suffix') {
    pat = normalizeDomainInput(pat, false);
  }
  await api('/api/rules/quick', {
    method: 'POST',
    body: {
      enabled: true,
      match_type: mtype,
      pattern: pat,
      target: nrSelectedTarget || 'direct',
      note: $('nr-note').value.trim()
    }
  });
  $('nr-pattern').value = '';
  $('nr-note').value = '';
  showToast('Rule added');
  await refreshState();
};

// Collapsible "Add New Rule" & "Active Configs in Rules" toggles (both collapsed by default)
let addRuleExpanded = false;
let usedTargetsExpanded = false;

function setAddRuleExpanded(open) {
  addRuleExpanded = Boolean(open);
  $('add-rule-body').classList.toggle('hidden', !addRuleExpanded);
  $('add-rule-caret').textContent = addRuleExpanded ? '▾' : '▸';
  $('btn-toggle-add-rule').setAttribute('aria-expanded', String(addRuleExpanded));
  const pill = $('btn-toggle-add-rule').querySelector('.as-collapse-pill');
  if (pill) pill.textContent = addRuleExpanded ? 'Hide' : 'Expand';
  if (addRuleExpanded) {
    updateRuleBuilderHints();
    setTimeout(() => $('nr-pattern').focus(), 20);
  }
}

function setUsedTargetsExpanded(open) {
  usedTargetsExpanded = Boolean(open);
  $('as-used-targets-list').classList.toggle('hidden', !usedTargetsExpanded);
  $('as-used-caret').textContent = usedTargetsExpanded ? '▾' : '▸';
  $('btn-toggle-used-targets').setAttribute('aria-expanded', String(usedTargetsExpanded));
  $('as-used-pill-lbl').textContent = usedTargetsExpanded ? 'Hide' : 'Replace / Manage';
}

$('btn-toggle-add-rule').onclick = () => setAddRuleExpanded(!addRuleExpanded);
$('btn-toggle-used-targets').onclick = (ev) => {
  if (ev.target.closest('#btn-as-test-used')) return;
  setUsedTargetsExpanded(!usedTargetsExpanded);
};

async function setAutoSwitchPriorityMode(mode) {
  const current = appState?.config?.rule_priority_mode === 'manual' ? 'manual' : 'domains_first';
  if (current === mode) return;
  await saveRules(
    appState.config.rules,
    appState.config.auto_fallback_target,
    mode
  );
  showToast(
    mode === 'domains_first'
      ? 'Priority Mode: Domains & IPs First (evaluated before Apps)'
      : 'Priority Mode: Manual Order (strict top-to-bottom list order)'
  );
}
$('btn-prio-domains-first').onclick = () => setAutoSwitchPriorityMode('domains_first');
$('btn-prio-manual').onclick = () => setAutoSwitchPriorityMode('manual');
$('btn-toggle-used-targets').onkeydown = (ev) => {
  if (ev.key === 'Enter' || ev.key === ' ') {
    ev.preventDefault();
    setUsedTargetsExpanded(!usedTargetsExpanded);
  }
};

$('btn-as-test-used').onclick = async (ev) => {
  ev.stopPropagation();
  setUsedTargetsExpanded(true);
  const used = collectUsedAutoSwitchTargets(appState.config);
  const uniquePids = new Set();
  for (const u of used) {
    const lb = (appState.config.load_balancers || []).find((x) => x.id === u.id);
    if (lb) {
      for (const pid of lb.proxy_ids || []) uniquePids.add(pid);
    } else if ((appState.config.profiles || []).some((p) => p.id === u.id)) {
      uniquePids.add(u.id);
    }
  }
  const queue = [...uniquePids];
  if (queue.length === 0) return;

  const btn = $('btn-as-test-used');
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = `Testing ${queue.length}...`;
  const targetId = $('test-target-select').value;
  for (const id of queue) latencyMap.set(id, { pending: true });
  renderRules();

  const workers = Array.from({ length: Math.min(8, queue.length) }, async () => {
    while (queue.length > 0) {
      const id = queue.shift();
      try {
        const res = await api(`/api/profiles/${id}/test`, {
          method: 'POST',
          body: { target_id: targetId }
        });
        latencyMap.set(id, res);
      } catch (e) {
        latencyMap.set(id, { ok: false, error: e.message });
      }
      renderRules();
      renderCurrentProxiesView();
    }
  });
  await Promise.all(workers);
  btn.disabled = false;
  btn.textContent = orig;
};

$('fallback-picker-btn').onclick = (ev) => {
  ev.stopPropagation();
  openTargetPicker(
    $('fallback-picker-btn'),
    appState.config.auto_fallback_target || 'direct',
    true,
    (pickedId) => saveRules(appState.config.rules, pickedId)
  );
};

$('nr-target-picker-btn').onclick = (ev) => {
  ev.stopPropagation();
  openTargetPicker(
    $('nr-target-picker-btn'),
    nrSelectedTarget || 'direct',
    true,
    (pickedId) => {
      nrSelectedTarget = pickedId;
      renderPickerTrigger($('nr-target-picker-btn'), $('nr-target-picker-label'), nrSelectedTarget);
    }
  );
};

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
      updateRuleBuilderHints();
      $('app-modal').classList.add('hidden');
    };
    list.appendChild(row);
  }
}

async function triggerBackupExport() {
  closeAllHeaderMenus();
  const statusEl = $('export-status-msg');
  try {
    const res = await api('/api/export/save', { method: 'POST' });
    if (res.ok && res.path) {
      const msg = `✓ Backup saved to: ${res.path}`;
      showToast(msg);
      if (statusEl) {
        statusEl.textContent = msg;
        statusEl.classList.remove('hidden');
      }
    } else if (res.canceled) {
      showToast('Export canceled');
    } else {
      showToast(res.error || 'Export failed');
    }
  } catch (e) {
    showToast(e.message || 'Export failed');
  }
}
$('btn-export-json').onclick = triggerBackupExport;
$('btn-import-json').onclick = () => {
  $('import-file').value = '';
  $('import-file').click();
};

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
$('import-file').onchange = (e) => {
  loadImport(e.target.files?.[0]);
  e.target.value = '';
};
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
    $('backup-modal').classList.add('hidden');
    showToast(`Imported ${res.profiles_imported} configs, ${res.rules_imported} rules (${res.format})`);
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
}
$('btn-imp-merge').onclick = () => commitImport(false);
$('btn-imp-replace').onclick = () => commitImport(true);

function isEditableElement(el) {
  if (!el || el.id === 'paste-catcher') return false;
  if (el.isContentEditable) return true;
  const tag = (el.tagName || '').toUpperCase();
  if (tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (tag === 'INPUT') {
    const t = (el.type || 'text').toLowerCase();
    return !['checkbox', 'radio', 'button', 'submit', 'reset', 'color', 'file'].includes(t);
  }
  return false;
}

function suggestSubNameFromUrl(u) {
  if (u.hash && u.hash.length > 1) {
    try {
      const dec = decodeURIComponent(u.hash.slice(1)).trim();
      if (dec) return dec.slice(0, 36);
    } catch {}
  }
  const cleanHost = (u.hostname || '')
    .replace(/^(www\.|sub\.|subs\.|panel\.|api\.|client\.)/i, '')
    .trim();
  return cleanHost ? `Sub · ${cleanHost}` : 'Subscription';
}

function classifyClipboardPayload(raw) {
  const trimmed = (raw || '').trim();
  if (!trimmed) return { kind: 'empty' };

  // Single-line http(s):// check: distinguish Subscription URL vs explicit HTTP/HTTPS proxy URI
  if (!/[\r\n\s]/.test(trimmed) && /^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      const hasSubPathOrQuery =
        (u.pathname && u.pathname !== '/') || Boolean(u.search);
      const hasExplicitProxyPortAndAuth =
        !hasSubPathOrQuery && Boolean(u.port) && (Boolean(u.username) || Boolean(u.hash));
      if (!hasExplicitProxyPortAndAuth) {
        return {
          kind: 'subscription',
          url: trimmed,
          suggestedName: suggestSubNameFromUrl(u)
        };
      }
    } catch {}
  }

  return { kind: 'configs', text: trimmed };
}

let lastGlobalPasteAt = 0;
let pendingClipboardFallbackTimer = null;

async function handleGlobalPasteText(rawText) {
  const now = Date.now();
  if (now - lastGlobalPasteAt < 250) return;
  lastGlobalPasteAt = now;

  const parsed = classifyClipboardPayload(rawText);
  if (parsed.kind === 'empty') {
    showToast('Clipboard is empty');
    return;
  }

  if (parsed.kind === 'subscription') {
    if (activePage !== 'proxies') switchPage('proxies');
    openSubModal(parsed.url, parsed.suggestedName, true);
    return;
  }

  const targetGroupId = activeGroupTab.startsWith('grp_') ? activeGroupTab : null;
  const targetLabel = targetGroupId ? getGroupName(targetGroupId) : getGroupName('default');

  try {
    const res = await api('/api/profiles/import-uri', {
      method: 'POST',
      body: { uris: parsed.text, group_id: targetGroupId }
    });
    if (res.added_count > 0) {
      if (activePage !== 'proxies') switchPage('proxies');
      if (!targetGroupId) activeGroupTab = 'default';
      showToast(`✓ Pasted ${res.added_count} config(s) into "${targetLabel}"`);
      await refreshState();
    } else {
      showToast(res.errors?.[0] || 'No valid proxy config or subscription link found in clipboard');
    }
  } catch (e) {
    showToast(e.message);
  }
}

window.addEventListener('paste', (e) => {
  if (isEditableElement(document.activeElement)) return;
  if (pendingClipboardFallbackTimer) {
    clearTimeout(pendingClipboardFallbackTimer);
    pendingClipboardFallbackTimer = null;
  }
  const text = e.clipboardData?.getData('text/plain') || '';
  e.preventDefault();
  handleGlobalPasteText(text);
});

window.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    closeContextMenu();
    closeAllHeaderMenus();
    closeThemeModal();
    document.querySelectorAll('.modal-backdrop').forEach((m) => m.classList.add('hidden'));
  } else if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'f') {
    e.preventDefault();
    if (activePage === 'proxies') $('proxy-filter').focus();
    else if (activePage === 'autoswitch') $('rules-filter').focus();
    else if (activePage === 'activity') $('activity-filter').focus();
  } else if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.key.toLowerCase() === 'v' || e.code === 'KeyV')) {
    if (isEditableElement(document.activeElement)) return;
    const catcher = $('paste-catcher');
    if (catcher) {
      catcher.value = '';
      catcher.focus({ preventScroll: true });
    }
    if (pendingClipboardFallbackTimer) clearTimeout(pendingClipboardFallbackTimer);
    pendingClipboardFallbackTimer = setTimeout(async () => {
      pendingClipboardFallbackTimer = null;
      if (Date.now() - lastGlobalPasteAt < 250) return;
      try {
        const res = await api('/api/clipboard');
        if (res.text) await handleGlobalPasteText(res.text);
      } catch {}
    }, 130);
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
      } else if (msg.type === 'update_progress') {
        handleUpdateProgressEvent(msg);
      } else if (msg.type === 'state_changed') {
        refreshState();
      }
    } catch {}
  };
  ws.onclose = () => setTimeout(connectWs, 1500);
}

refreshState().then(connectWs);
