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
  active_outbounds: []
};
let activePage = 'proxies';
let activeGroupTab = 'all';
let activeActivityTab = 'connections';
let latencyMap = new Map();
let sortField = null;
let sortAsc = true;
let editingProxyId = null;
let editingLbId = null;
let lbmSelectedIds = new Set();
let portModalProxyId = null;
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
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = Number(bytes);
  let idx = 0;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx++;
  }
  return `${v.toFixed(v >= 10 || idx === 0 ? 1 : 2)} ${units[idx]}`;
}

function protoLabel(proto) {
  return PROTO_LABELS[proto] || String(proto || '').toUpperCase();
}

function closeAllHeaderMenus(exceptId = null) {
  ['dd-mode-menu', 'dd-tools-menu'].forEach((id) => {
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

// Ultra-lightweight real-time outer ring & live flow updater (<0.05ms DOM touch)
function updateLiveRingAndStatus() {
  if (!appState) return;
  const { config, last_error } = appState;
  const lbs = config.load_balancers || [];
  const activeProxy = config.profiles.find((p) => p.id === config.active_proxy_id);
  const activeLb = lbs.find((lb) => lb.enabled && lb.id === config.active_proxy_id);

  let outerColors = ['#3f3f46'];
  let innerColor = '#52525b';
  let statusText = 'Direct (Off)';
  let modeShort = 'Direct';
  const activeOutbounds = liveTelemetry.active_outbounds || [];
  const activeProfileIds = new Set();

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
    modeShort = config.auto_switch_tun ? 'Auto-Switch (TUN)' : 'Auto-Switch (Sys)';
    const baseMode = config.auto_switch_tun ? 'Auto-Switch (TUN)' : 'Auto-Switch (SysProxy)';
    statusText = flowNames.length > 0
      ? `${baseMode} · Live: ${flowNames.slice(0, 3).join(' + ')}`
      : baseMode;
  } else if (config.mode === 'fixed') {
    innerColor = last_error ? '#f59e0b' : '#10b981';
    if (activeLb) {
      outerColors = [activeLb.color];
      modeShort = `Tunnel: ⚡ ${activeLb.name}`;
      statusText = `Tunnel (TUN) → ⚡ ${activeLb.name} (${activeLb.proxy_ids.length} nodes)`;
      for (const tag of activeOutbounds) {
        if (config.profiles.some((x) => x.id === tag)) activeProfileIds.add(tag);
      }
    } else if (activeProxy) {
      outerColors = [activeProxy.color];
      modeShort = `Tunnel: ${activeProxy.name}`;
      statusText = `Tunnel (TUN) → ${activeProxy.name}`;
      if (activeOutbounds.includes(activeProxy.id)) activeProfileIds.add(activeProxy.id);
    }
  }

  const ringCss = buildRingCss(outerColors);
  if (ringCss !== prevRingCss) {
    prevRingCss = ringCss;
    $('tray-preview').style.background = ringCss;
    $('dd-mode-dot').style.background = outerColors[0] || '#52525b';
    $('footer-dot').style.background = outerColors[0] || '#52525b';
  }
  $('tray-preview-inner').style.background = innerColor;
  $('dd-mode-label').textContent = modeShort;
  $('footer-status').textContent = statusText;

  const sig = `${config.mode}|${[...activeProfileIds].join(',')}`;
  if (sig !== prevActiveSig) {
    prevActiveSig = sig;
    document.querySelectorAll('#proxies-tbody tr[data-pid]').forEach((tr) => {
      tr.classList.toggle('live-flow-row', activeProfileIds.has(tr.getAttribute('data-pid')));
    });
  }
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

  $('cnt-proxies').textContent = String(config.profiles.length);
  $('cnt-subs').textContent = String((config.subscriptions || []).length);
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

  prevRingCss = '';
  prevActiveSig = '';
  renderModeMenu(config);
  renderTestTargetSelectors();

  const dedicatedCount = config.profiles.filter((p) => p.local_port_enabled && p.local_port).length;
  $('footer-ports').textContent =
    dedicatedCount > 0
      ? `Mixed: 127.0.0.1:${config.mixed_port} · Dedicated: ${dedicatedCount}`
      : `Mixed: 127.0.0.1:${config.mixed_port}`;

  renderFooterTraffic();
  renderGroupTabs();
  renderGroupStrips();
  renderProxyTable();
  updateLiveRingAndStatus();
  renderRules();
  renderConnections();
  renderCoreLogs();
  renderSubsModalList();
  renderTargetsModalList();
  renderSettings();
}

function renderModeMenu(config) {
  const isDirect = config.mode === 'direct';
  const isAutoSys = config.mode === 'auto_switch' && !config.auto_switch_tun;
  const isAutoTun = config.mode === 'auto_switch' && config.auto_switch_tun;

  $('mi-mode-direct').classList.toggle('active', isDirect);
  $('chk-mi-direct').textContent = isDirect ? '✓' : '';

  $('mi-mode-auto-sys').classList.toggle('active', isAutoSys);
  $('chk-mi-auto-sys').textContent = isAutoSys ? '✓' : '';

  $('mi-mode-auto-tun').classList.toggle('active', isAutoTun);
  $('chk-mi-auto-tun').textContent = isAutoTun ? '✓' : '';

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
        try {
          const res = await api('/api/mode', { method: 'POST', body: { mode: 'fixed', active_proxy_id: lb.id } });
          if (res.error) showToast(res.error);
        } catch (e) {
          showToast(e.message);
        }
        await refreshState();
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
      try {
        const res = await api('/api/mode', { method: 'POST', body: { mode: 'fixed', active_proxy_id: p.id } });
        if (res.error) showToast(res.error);
      } catch (e) {
        showToast(e.message);
      }
      await refreshState();
    };
    list.appendChild(btn);
  }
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
  $('footer-traffic').textContent = `↓ ${dnSpeed}/s  ↑ ${upSpeed}/s   |   Session: ↓ ${dnTot}  ↑ ${upTot}`;
}

function renderGroupTabs() {
  const subs = appState.config.subscriptions || [];
  const lbs = appState.config.load_balancers || [];

  const isValid =
    activeGroupTab === 'all' ||
    activeGroupTab === 'manual' ||
    subs.some((s) => s.id === activeGroupTab) ||
    lbs.some((lb) => lb.id === activeGroupTab);
  if (!isValid) activeGroupTab = 'all';

  const tabsEl = $('group-tabs');
  tabsEl.innerHTML = '';

  const defs = [
    { id: 'all', label: `All (${appState.config.profiles.length})`, kind: 'std' },
    { id: 'manual', label: 'Manual', kind: 'std' },
    ...subs.map((s) => ({ id: s.id, label: s.name, kind: 'sub' })),
    ...lbs.map((lb) => ({
      id: lb.id,
      label: `⚡ ${lb.name} (${lb.proxy_ids.length})`,
      color: lb.color,
      enabled: lb.enabled,
      kind: 'lb'
    }))
  ];

  for (const d of defs) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `group-tab${d.kind === 'lb' ? ' lb-tab' : ''}${activeGroupTab === d.id ? ' active' : ''}`;
    if (d.kind === 'lb') {
      const dot = document.createElement('span');
      dot.className = 'dot';
      dot.style.background = d.enabled ? d.color : '#52525b';
      dot.style.width = '8px';
      dot.style.height = '8px';
      btn.appendChild(dot);
    }
    btn.appendChild(document.createTextNode(d.label));
    btn.onclick = () => {
      activeGroupTab = d.id;
      renderGroupTabs();
      renderGroupStrips();
      renderProxyTable();
      prevActiveSig = '';
      updateLiveRingAndStatus();
    };
    tabsEl.appendChild(btn);
  }

  const addLbBtn = document.createElement('button');
  addLbBtn.type = 'button';
  addLbBtn.className = 'group-tab group-tab-add';
  addLbBtn.title = 'Create a new Load Balancer group';
  addLbBtn.textContent = '+ LB Group';
  addLbBtn.onclick = () => openLbModal(null);
  tabsEl.appendChild(addLbBtn);
}

function renderGroupStrips() {
  const subs = appState.config.subscriptions || [];
  const lbs = appState.config.load_balancers || [];
  const sub = subs.find((s) => s.id === activeGroupTab);
  const lb = lbs.find((x) => x.id === activeGroupTab);

  // 1. Subscription Strip
  const subStrip = $('sub-strip');
  if (sub) {
    subStrip.classList.remove('hidden');
    $('sub-strip-name').textContent = sub.name;

    const used = (sub.upload_bytes || 0) + (sub.download_bytes || 0);
    const barWrap = $('sub-strip-bar-wrap');
    if (sub.total_bytes && sub.total_bytes > 0) {
      const pct = Math.min(100, (used / sub.total_bytes) * 100);
      barWrap.classList.remove('hidden');
      $('sub-strip-bar-fill').style.width = `${pct.toFixed(1)}%`;
      $('sub-strip-usage').textContent = `${formatBytes(used)} / ${formatBytes(sub.total_bytes)} · ${pct.toFixed(0)}%`;
    } else {
      barWrap.classList.add('hidden');
      $('sub-strip-usage').textContent = used > 0 ? `Used: ${formatBytes(used)}` : 'Traffic: N/A';
    }

    if (sub.expire_timestamp) {
      const diffMs = sub.expire_timestamp * 1000 - Date.now();
      const days = Math.floor(diffMs / 86400000);
      const hours = Math.max(0, Math.floor((diffMs % 86400000) / 3600000));
      $('sub-strip-expire').textContent = diffMs >= 0 ? `⏳ ${days}d ${hours}h left` : 'Expired';
    } else {
      $('sub-strip-expire').textContent = 'Unlimited';
    }

    $('sub-strip-interval').value = String(sub.auto_update_hours ?? 0);
    $('sub-strip-interval').onchange = async () => {
      await api('/api/subscriptions', {
        method: 'POST',
        body: {
          id: sub.id,
          name: sub.name,
          url: sub.url,
          auto_update_hours: Number($('sub-strip-interval').value)
        }
      });
      showToast('Auto-update interval saved');
      await refreshState();
    };

    $('sub-strip-refresh').onclick = async () => {
      $('sub-strip-refresh').disabled = true;
      const res = await api(`/api/subscriptions/${sub.id}/refresh`, { method: 'POST' });
      $('sub-strip-refresh').disabled = false;
      showToast(res.ok ? `Updated (${res.nodes_count} nodes)` : res.error || 'Update failed');
      await refreshState();
    };

    $('sub-strip-delete').onclick = async () => {
      await api(`/api/subscriptions/${sub.id}`, { method: 'DELETE' });
      activeGroupTab = 'all';
      showToast('Subscription deleted');
      await refreshState();
    };
  } else {
    subStrip.classList.add('hidden');
  }

  // 2. Load Balancer Group Strip
  const lbStrip = $('lb-strip');
  if (lb) {
    lbStrip.classList.remove('hidden');
    $('lb-strip-enabled').checked = Boolean(lb.enabled);
    $('lb-strip-dot').style.background = lb.color;
    $('lb-strip-name').textContent = `⚡ ${lb.name}`;
    $('lb-strip-count').textContent = `${lb.proxy_ids.length} nodes`;
    $('lb-strip-strategy').value = lb.strategy || 'round_robin';

    const isTunActive = appState.config.mode === 'fixed' && appState.config.active_proxy_id === lb.id;
    const tunBtn = $('lb-strip-tunnel');
    tunBtn.className = isTunActive ? 'btn btn-primary btn-sm' : 'btn btn-sm';
    tunBtn.textContent = isTunActive ? 'Tunnel ●' : 'Activate Tunnel';

    $('lb-strip-enabled').onchange = async () => {
      await api('/api/load-balancers', {
        method: 'POST',
        body: {
          id: lb.id,
          name: lb.name,
          color: lb.color,
          enabled: $('lb-strip-enabled').checked,
          strategy: lb.strategy,
          proxy_ids: lb.proxy_ids
        }
      });
      showToast($('lb-strip-enabled').checked ? `${lb.name} enabled` : `${lb.name} paused`);
      await refreshState();
    };

    $('lb-strip-strategy').onchange = async () => {
      await api('/api/load-balancers', {
        method: 'POST',
        body: {
          id: lb.id,
          name: lb.name,
          color: lb.color,
          enabled: lb.enabled,
          strategy: $('lb-strip-strategy').value,
          proxy_ids: lb.proxy_ids
        }
      });
      showToast('Balancing strategy updated');
      await refreshState();
    };

    $('lb-strip-edit').onclick = () => openLbModal(lb);

    tunBtn.onclick = async () => {
      try {
        if (isTunActive) {
          await api('/api/mode', { method: 'POST', body: { mode: 'direct' } });
        } else {
          const res = await api('/api/load-balancers', {
            method: 'POST',
            body: {
              id: lb.id,
              name: lb.name,
              color: lb.color,
              enabled: true,
              strategy: lb.strategy,
              proxy_ids: lb.proxy_ids,
              activate_tunnel: true
            }
          });
          if (res.error) showToast(res.error);
          else showToast(`⚡ Tunneling via ${lb.name}`);
        }
      } catch (e) {
        showToast(e.message);
      }
      await refreshState();
    };

    $('lb-strip-delete').onclick = async () => {
      await api(`/api/load-balancers/${encodeURIComponent(lb.id)}`, { method: 'DELETE' });
      activeGroupTab = 'all';
      showToast(`Deleted Load Balancer "${lb.name}"`);
      await refreshState();
    };
  } else {
    lbStrip.classList.add('hidden');
  }
}

function getVisibleProxies() {
  const q = $('proxy-filter').value.trim().toLowerCase();
  const lbs = appState.config.load_balancers || [];
  const activeLb = lbs.find((x) => x.id === activeGroupTab);

  let baseList = appState.config.profiles;
  if (activeLb) {
    const profMap = new Map(appState.config.profiles.map((p) => [p.id, p]));
    baseList = activeLb.proxy_ids.map((id) => profMap.get(id)).filter(Boolean);
  } else if (activeGroupTab === 'manual') {
    baseList = baseList.filter((p) => !p.subscription_id);
  } else if (activeGroupTab !== 'all') {
    baseList = baseList.filter((p) => p.subscription_id === activeGroupTab);
  }

  const filtered = baseList.filter((p) => {
    if (q && !`${p.name} ${p.server}:${p.port} ${p.protocol} ${p.wdns_domains || ''}`.toLowerCase().includes(q)) {
      return false;
    }
    return true;
  });

  if (sortField) {
    filtered.sort((a, b) => {
      let cmp = 0;
      if (sortField === 'name') {
        cmp = a.name.localeCompare(b.name);
      } else if (sortField === 'protocol') {
        cmp = a.protocol.localeCompare(b.protocol);
      } else if (sortField === 'latency') {
        const la = latencyMap.get(a.id);
        const lb = latencyMap.get(b.id);
        const va = la?.ok ? la.delay_ms : 999999;
        const vb = lb?.ok ? lb.delay_ms : 999999;
        cmp = va - vb;
      }
      return sortAsc ? cmp : -cmp;
    });
  }

  return filtered;
}

function renderProxyTable() {
  const { config } = appState;
  const tbody = $('proxies-tbody');
  tbody.innerHTML = '';

  const activeLb = (config.load_balancers || []).find((x) => x.id === activeGroupTab);
  const visible = getVisibleProxies();

  if (visible.length === 0) {
    const tr = document.createElement('tr');
    const msg = activeLb
      ? 'No configs in this Load Balancer group yet. Click "Edit Group / Members" above.'
      : 'No configs in this view. Click "+ Add Config", "Import URI", or "Subscriptions".';
    tr.innerHTML = `<td colspan="6" style="text-align:center; padding:34px; color:var(--text-muted)">${msg}</td>`;
    tbody.appendChild(tr);
    return;
  }

  visible.forEach((p, idx) => {
    const isTunnelActive = config.mode === 'fixed' && config.active_proxy_id === p.id;
    const tr = document.createElement('tr');
    tr.setAttribute('data-pid', p.id);
    tr.style.setProperty('--row-color', p.color);
    if (isTunnelActive) tr.classList.add('active-row');

    const tdIdx = document.createElement('td');
    tdIdx.innerHTML = `<span class="idx-cell"><span class="dot" style="background:${p.color}"></span><span class="mono">${isTunnelActive ? '✓' : idx + 1}</span></span>`;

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
      if (lat.target_name) tdLat.title = `Tested via: ${lat.target_name}`;
    } else {
      tdLat.classList.add('lat-bad');
      tdLat.textContent = 'Timeout';
      tdLat.title = lat.error || 'Failed';
    }
    tdLat.onclick = () => testSingleProxy(p.id);

    const tdAct = document.createElement('td');
    const actWrap = document.createElement('div');
    actWrap.className = 'row-actions';

    const btnTun = document.createElement('button');
    btnTun.className = isTunnelActive ? 'btn btn-primary btn-table' : 'btn btn-table';
    btnTun.textContent = isTunnelActive ? 'Tunnel ●' : 'Tunnel';
    btnTun.onclick = async () => {
      try {
        if (isTunnelActive) {
          await api('/api/mode', { method: 'POST', body: { mode: 'direct' } });
        } else {
          const res = await api('/api/mode', {
            method: 'POST',
            body: { mode: 'fixed', active_proxy_id: p.id }
          });
          if (res.error) showToast(res.error);
        }
      } catch (e) {
        showToast(e.message);
      }
      await refreshState();
    };

    const btnPort = document.createElement('button');
    btnPort.className = 'btn btn-table';
    btnPort.textContent = 'Port';
    if (p.local_port_enabled) btnPort.style.color = '#10b981';
    btnPort.onclick = () => openPortModal(p);

    const btnCopy = document.createElement('button');
    btnCopy.className = 'btn btn-table';
    btnCopy.textContent = '📋';
    btnCopy.title = 'Copy shareable URI link';
    btnCopy.onclick = async () => {
      try {
        const res = await api(`/api/profiles/${encodeURIComponent(p.id)}/uri`);
        await navigator.clipboard.writeText(res.uri);
        showToast('Copied config URI to clipboard');
      } catch (e) {
        showToast(e.message);
      }
    };

    const btnEdit = document.createElement('button');
    btnEdit.className = 'btn btn-table';
    btnEdit.textContent = 'Edit';
    btnEdit.onclick = () => openProxyModal(p);

    actWrap.append(btnTun, btnPort, btnCopy, btnEdit);

    if (activeLb) {
      const btnRem = document.createElement('button');
      btnRem.className = 'btn btn-danger btn-table';
      btnRem.textContent = '− LB';
      btnRem.title = `Remove from ${activeLb.name}`;
      btnRem.onclick = async () => {
        const nextIds = activeLb.proxy_ids.filter((id) => id !== p.id);
        if (nextIds.length === 0) {
          showToast('A Load Balancer group needs at least 1 config (or Delete the group)');
          return;
        }
        await api('/api/load-balancers', {
          method: 'POST',
          body: {
            id: activeLb.id,
            name: activeLb.name,
            color: activeLb.color,
            enabled: activeLb.enabled,
            strategy: activeLb.strategy,
            proxy_ids: nextIds
          }
        });
        await refreshState();
      };
      actWrap.appendChild(btnRem);
    } else {
      const btnDel = document.createElement('button');
      btnDel.className = 'btn btn-danger btn-table';
      btnDel.textContent = '✕';
      btnDel.onclick = async () => {
        await api(`/api/profiles/${p.id}`, { method: 'DELETE' });
        await refreshState();
      };
      actWrap.appendChild(btnDel);
    }

    tdAct.appendChild(actWrap);
    tr.append(tdIdx, tdType, tdAddr, tdName, tdLat, tdAct);
    tbody.appendChild(tr);
  });
}

async function testSingleProxy(id) {
  const targetId = $('test-target-select').value;
  latencyMap.set(id, { pending: true });
  renderProxyTable();
  try {
    const res = await api(`/api/profiles/${id}/test`, {
      method: 'POST',
      body: { target_id: targetId }
    });
    latencyMap.set(id, res);
  } catch (e) {
    latencyMap.set(id, { ok: false, error: e.message });
  }
  renderProxyTable();
}

function openPortModal(p) {
  portModalProxyId = p.id;
  $('ptm-title').textContent = `Dedicated Port · ${p.name}`;
  $('ptm-enabled').checked = Boolean(p.local_port_enabled);
  $('ptm-port').value = p.local_port || 2080;
  $('port-modal').classList.remove('hidden');
}

// ==========================================================================
// LOAD BALANCER GROUP MODAL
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

  const profiles = (appState.config.profiles || []).filter(
    (p) => !q || `${p.name} ${p.server}:${p.port} ${p.protocol}`.toLowerCase().includes(q)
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
    row.innerHTML = `<span style="display:flex;align-items:center;gap:8px;overflow:hidden"><input type="checkbox"><span class="dot" style="background:${p.color}"></span><span class="pname" style="font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"></span></span><span class="mono" style="font-size:11px;color:var(--text-muted)">${ping}</span>`;
    row.querySelector('.pname').textContent = p.name;
    const chk = row.querySelector('input');
    chk.checked = checked;
    chk.onchange = () => {
      if (chk.checked) lbmSelectedIds.add(p.id);
      else lbmSelectedIds.delete(p.id);
      row.classList.toggle('checked', chk.checked);
      $('lbm-sel-count').textContent = String(lbmSelectedIds.size);
    };
    list.appendChild(row);
  }
}

function openLbModal(lb = null) {
  closeAllHeaderMenus();
  if ((appState.config.profiles || []).length === 0) {
    showToast('Add or import proxy configs first before creating a Load Balancer group');
    return;
  }
  editingLbId = lb?.id || null;
  const lbIdx = (appState.config.load_balancers || []).length + 1;
  $('lbm-title').textContent = lb ? `⚡ Edit Load Balancer: ${lb.name}` : '⚡ New Load Balancer Group';
  $('lbm-name').value = lb?.name || `Load Balancer ${lbIdx}`;
  $('lbm-strategy').value = lb?.strategy || 'round_robin';
  $('lbm-search').value = '';

  if (lb) {
    lbmSelectedIds = new Set(lb.proxy_ids);
  } else {
    const working = appState.config.profiles.filter((p) => latencyMap.get(p.id)?.ok).map((p) => p.id);
    lbmSelectedIds = new Set(working);
  }

  const taken = getTakenColors(editingLbId);
  const defaultColor = lb?.color || PALETTE.find((c) => !taken.has(c.toLowerCase())) || '#8b5cf6';
  $('lbm-color').value = defaultColor;
  renderSwatchesInto('lbm-swatches', 'lbm-color', defaultColor, editingLbId);
  renderLbModalMembers();
  $('lb-modal').classList.remove('hidden');
}

async function saveLbModal(activateTunnel) {
  const proxyIds = [...lbmSelectedIds];
  if (proxyIds.length === 0) {
    showToast('Select at least 1 config for this Load Balancer group');
    return;
  }
  const existing = (appState.config.load_balancers || []).find((x) => x.id === editingLbId);
  try {
    const res = await api('/api/load-balancers', {
      method: 'POST',
      body: {
        id: editingLbId || '',
        name: $('lbm-name').value.trim() || 'Load Balancer',
        color: $('lbm-color').value,
        enabled: existing ? existing.enabled : true,
        strategy: $('lbm-strategy').value,
        proxy_ids: proxyIds,
        activate_tunnel: activateTunnel
      }
    });
    $('lb-modal').classList.add('hidden');
    if (res.load_balancer?.id && activePage === 'proxies') {
      activeGroupTab = res.load_balancer.id;
    }
    if (res.error) showToast(res.error);
    else showToast(activateTunnel ? `⚡ Tunneling via ${res.load_balancer.name}` : `Saved group "${res.load_balancer.name}"`);
    await refreshState();
  } catch (e) {
    showToast(e.message);
  }
}

// ==========================================================================
// AUTO-SWITCH RULES (With Named Load Balancer Groups + Individual Proxies)
// ==========================================================================
function fillTargetSelect(selectEl) {
  selectEl.innerHTML = '';
  const lbs = appState.config.load_balancers || [];
  if (lbs.length > 0) {
    const grpLb = document.createElement('optgroup');
    grpLb.label = '⚡ Load Balancer Groups';
    for (const lb of lbs) {
      const opt = document.createElement('option');
      opt.value = lb.id;
      opt.textContent = `⚡ ${lb.name} (${lb.proxy_ids.length} nodes${lb.enabled ? '' : ' · Paused'})`;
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
      opt.textContent = `${p.name} (${protoLabel(p.protocol)})`;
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
  } else if (lbs[0]) {
    $('nr-target').value = lbs[0].id;
  } else if (config.profiles[0]) {
    $('nr-target').value = config.profiles[0].id;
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
    if (matchLb) {
      tsel.style.borderLeft = `3px solid ${matchLb.color}`;
    } else if (matchProf) {
      tsel.style.borderLeft = `3px solid ${matchProf.color}`;
    }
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

    const outLabel = outLb
      ? `⚡ ${outLb.name}`
      : outProf
      ? outProf.name
      : item.outbound;
    const outColor = outLb
      ? outLb.color
      : outProf
      ? outProf.color
      : '#64748b';

    const tdTime = document.createElement('td');
    tdTime.className = 'mono';
    tdTime.textContent = item.timestamp;

    const tdApp = document.createElement('td');
    tdApp.className = 'mono';
    tdApp.textContent = item.process_name || '—';

    const tdHost = document.createElement('td');
    tdHost.className = 'mono';
    tdHost.textContent = item.host
      ? `${item.host}:${item.dst_port}`
      : `${item.dst_ip}:${item.dst_port}`;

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
  const firstLb = (appState.config.load_balancers || []).find((x) => x.enabled);
  const target = firstLb?.id || appState.config.profiles[0]?.id || 'direct';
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

function renderSubsModalList() {
  const subs = appState.config.subscriptions || [];
  const profiles = appState.config.profiles || [];
  const listEl = $('subs-list');
  listEl.innerHTML = '';

  if (subs.length === 0) {
    listEl.innerHTML = '<div class="muted" style="text-align:center;padding:18px">No subscriptions added yet.</div>';
    return;
  }

  for (const s of subs) {
    const card = document.createElement('div');
    card.className = 'sub-card';
    const nodeCount = profiles.filter((p) => p.subscription_id === s.id).length;

    const top = document.createElement('div');
    top.style.cssText = 'display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;';
    top.innerHTML = `<div><strong></strong> <span class="mini-badge">${nodeCount} nodes</span><div class="mono" style="font-size:11px;color:var(--text-muted);word-break:break-all"></div></div>`;
    top.querySelector('strong').textContent = s.name;
    top.querySelector('.mono').textContent = s.url;

    const btns = document.createElement('div');
    btns.className = 'row-actions';
    const btnUpd = document.createElement('button');
    btnUpd.className = 'btn btn-table';
    btnUpd.textContent = 'Update';
    btnUpd.onclick = async () => {
      btnUpd.disabled = true;
      const res = await api(`/api/subscriptions/${s.id}/refresh`, { method: 'POST' });
      btnUpd.disabled = false;
      showToast(res.ok ? `Updated (${res.nodes_count} nodes)` : res.error);
      await refreshState();
    };
    const btnDel = document.createElement('button');
    btnDel.className = 'btn btn-danger btn-table';
    btnDel.textContent = 'Delete';
    btnDel.onclick = async () => {
      await api(`/api/subscriptions/${s.id}`, { method: 'DELETE' });
      await refreshState();
    };
    btns.append(btnUpd, btnDel);
    top.appendChild(btns);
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
  editingProxyId = p?.id || null;
  $('pm-title').textContent = p ? `Edit: ${p.name}` : 'Add Proxy / Tunnel Config';
  $('pm-name').value = p?.name || '';
  $('pm-proto').value = p?.protocol || 'vless';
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

// Navigation
function switchPage(page) {
  activePage = page;
  document.querySelectorAll('.nav-tab').forEach((b) =>
    b.classList.toggle('active', b.getAttribute('data-page') === page)
  );
  ['proxies', 'autoswitch', 'activity', 'settings'].forEach((p) =>
    $(`page-${p}`).classList.toggle('hidden', p !== page)
  );
}

document.querySelectorAll('.nav-tab').forEach((btn) => {
  btn.onclick = () => switchPage(btn.getAttribute('data-page'));
});

// Header Dropdown Triggers
$('dd-mode-btn').onclick = () => toggleHeaderMenu('dd-mode-menu');
$('dd-tools-btn').onclick = () => toggleHeaderMenu('dd-tools-menu');

$('mi-mode-direct').onclick = async () => {
  closeAllHeaderMenus();
  await api('/api/mode', { method: 'POST', body: { mode: 'direct' } });
  await refreshState();
};

$('mi-mode-auto-sys').onclick = async () => {
  closeAllHeaderMenus();
  const res = await api('/api/mode', { method: 'POST', body: { mode: 'auto_switch', auto_switch_tun: false } });
  if (res.error) showToast(res.error);
  await refreshState();
};

$('mi-mode-auto-tun').onclick = async () => {
  closeAllHeaderMenus();
  try {
    const res = await api('/api/mode', { method: 'POST', body: { mode: 'auto_switch', auto_switch_tun: true } });
    if (res.error) showToast(res.error);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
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
    renderProxyTable();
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

// Proxies, LB Groups & Test Controls
$('btn-add-proxy').onclick = () => openProxyModal(null);
$('btn-open-uri').onclick = () => $('uri-modal').classList.remove('hidden');
$('btn-open-subs').onclick = () => $('subs-modal').classList.remove('hidden');
[$('btn-new-lb'), $('btn-autoswitch-new-lb'), $('dd-btn-new-lb')].forEach(
  (b) => (b.onclick = () => openLbModal(null))
);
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
  const visible = getVisibleProxies();
  const targetId = $('test-target-select').value;
  for (const p of visible) latencyMap.set(p.id, { pending: true });
  renderProxyTable();
  await Promise.all(
    visible.map(async (p) => {
      try {
        const res = await api(`/api/profiles/${p.id}/test`, {
          method: 'POST',
          body: { target_id: targetId }
        });
        latencyMap.set(p.id, res);
      } catch (e) {
        latencyMap.set(p.id, { ok: false, error: e.message });
      }
      renderProxyTable();
    })
  );
};

// LB Modal Handlers
[$('lbm-close'), $('lbm-cancel')].forEach((b) => (b.onclick = () => $('lb-modal').classList.add('hidden')));
$('lbm-search').oninput = renderLbModalMembers;
$('lbm-color').oninput = () => renderSwatchesInto('lbm-swatches', 'lbm-color', $('lbm-color').value, editingLbId);
$('lbm-select-working').onclick = () => {
  const working = (appState.config.profiles || [])
    .filter((p) => latencyMap.get(p.id)?.ok)
    .sort((a, b) => latencyMap.get(a.id).delay_ms - latencyMap.get(b.id).delay_ms)
    .map((p) => p.id);
  if (working.length === 0) {
    showToast('Run "⚡ Test All" first so Xetun knows which configs are reachable');
    return;
  }
  lbmSelectedIds = new Set(working);
  renderLbModalMembers();
};
$('lbm-select-all').onclick = () => {
  for (const p of appState.config.profiles || []) lbmSelectedIds.add(p.id);
  renderLbModalMembers();
};
$('lbm-clear-all').onclick = () => {
  lbmSelectedIds.clear();
  renderLbModalMembers();
};
$('lbm-save').onclick = () => saveLbModal(false);
$('lbm-save-tunnel').onclick = () => saveLbModal(true);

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

// Power Ring Toggle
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

$('proxy-filter').oninput = () => {
  renderProxyTable();
  prevActiveSig = '';
  updateLiveRingAndStatus();
};
$('rules-filter').oninput = renderRules;

// Modals
[$('pm-close'), $('pm-cancel')].forEach((b) => (b.onclick = () => $('proxy-modal').classList.add('hidden')));
[$('ptm-close'), $('ptm-cancel')].forEach((b) => (b.onclick = () => $('port-modal').classList.add('hidden')));
[$('um-close'), $('um-cancel')].forEach((b) => (b.onclick = () => $('uri-modal').classList.add('hidden')));
$('sm-close').onclick = () => $('subs-modal').classList.add('hidden');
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

  const payload = {
    id: editingProxyId || '',
    name: $('pm-name').value.trim() || `${protoLabel(proto)} ${serverHost}`,
    protocol: proto,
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
    const res = await api('/api/profiles/import-uri', { method: 'POST', body: { uris } });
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
      b.style.color = '#10b981';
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
        updateLiveRingAndStatus();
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
