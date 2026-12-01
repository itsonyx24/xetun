const TOKEN = new URLSearchParams(window.location.search).get('token') || '';
const PALETTE = [
  '#2563eb', '#0891b2', '#059669', '#ea580c', '#d97706',
  '#db2777', '#4f46e5', '#65a30d', '#0d9488', '#c026d3',
  '#0284c7', '#e11d48', '#9333ea', '#ca8a04'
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
let liveTelemetry = { active_connections: 0, total_upload: 0, total_download: 0, up_bytes_per_sec: 0, down_bytes_per_sec: 0 };
let activePage = 'proxies';
let activeGroupTab = 'all';
let activeActivityTab = 'connections';
let latencyMap = new Map();
let sortField = null;
let sortAsc = true;
let editingProxyId = null;
let portModalProxyId = null;
let pendingImportJson = null;
let appsCache = null;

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
  ['dd-mode-menu', 'dd-lb-menu', 'dd-tools-menu'].forEach((id) => {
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
  if (!e.target.closest('.dd-wrap') && !e.target.closest('#btn-autoswitch-lb-cfg')) {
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

  const lbIds = config.load_balance_ids || [];
  const lbActive = Boolean(config.load_balance_enabled && lbIds.length > 0);
  const activeProxy = config.profiles.find((p) => p.id === config.active_proxy_id);
  let outerColor = '#3f3f46';
  let innerColor = '#52525b';
  let statusText = 'Direct (Off)';
  let modeShort = 'Direct';

  if (config.mode === 'auto_switch') {
    outerColor = '#dc2626';
    innerColor = last_error ? '#f59e0b' : '#10b981';
    modeShort = config.auto_switch_tun ? 'Auto-Switch (TUN)' : 'Auto-Switch (Sys)';
    statusText = config.auto_switch_tun
      ? `Auto-Switch (TUN)${lbActive ? ` · LB (${lbIds.length})` : ''}`
      : `Auto-Switch (SysProxy)${lbActive ? ` · LB (${lbIds.length})` : ''}`;
  } else if (config.mode === 'fixed') {
    if (lbActive && config.active_proxy_id === 'load_balance') {
      outerColor = '#8b5cf6';
      innerColor = last_error ? '#f59e0b' : '#10b981';
      modeShort = `Tunnel: ⚡ LB (${lbIds.length})`;
      statusText = `Tunnel (TUN) → ⚡ Load Balance (${lbIds.length} nodes)`;
    } else if (activeProxy) {
      outerColor = activeProxy.color;
      innerColor = last_error ? '#f59e0b' : '#10b981';
      modeShort = `Tunnel: ${activeProxy.name}`;
      statusText = `Tunnel (TUN) → ${activeProxy.name}`;
    }
  }

  $('tray-preview').style.borderColor = outerColor;
  $('tray-preview-inner').style.background = innerColor;
  $('dd-mode-dot').style.background = outerColor;
  $('dd-mode-label').textContent = modeShort;
  $('footer-dot').style.background = outerColor;
  $('footer-status').textContent = statusText;

  // Render Mode Popover Menu
  renderModeMenu(config, lbIds, lbActive);

  // Render LB Popover Menu & Proxies LB Bar
  $('dd-lb-label').textContent = lbActive ? `⚡ LB: ON (${lbIds.length})` : '⚡ LB: Off';
  $('dd-chk-lb').checked = Boolean(config.load_balance_enabled);
  $('dd-lb-strategy').value = config.load_balance_strategy || 'round_robin';
  $('chk-lb-enabled').checked = Boolean(config.load_balance_enabled);
  $('lb-bar').classList.toggle('lb-active', lbActive);
  $('lb-count-badge').textContent = `${lbIds.length} selected`;
  $('as-lb-cnt').textContent = String(lbIds.length);
  $('lb-strategy-select').value = config.load_balance_strategy || 'round_robin';
  renderLbMenuProxies(config, lbIds);

  renderTestTargetSelectors();

  const dedicatedCount = config.profiles.filter((p) => p.local_port_enabled && p.local_port).length;
  $('footer-ports').textContent =
    dedicatedCount > 0
      ? `Mixed: 127.0.0.1:${config.mixed_port} · Dedicated: ${dedicatedCount}`
      : `Mixed: 127.0.0.1:${config.mixed_port}`;

  renderFooterTraffic();
  renderGroupTabs();
  renderSubStrip();
  renderProxyTable();
  renderRules();
  renderConnections();
  renderCoreLogs();
  renderSubsModalList();
  renderTargetsModalList();
  renderSettings();
}

function renderModeMenu(config, lbIds, lbActive) {
  const isDirect = config.mode === 'direct';
  const isAutoSys = config.mode === 'auto_switch' && !config.auto_switch_tun;
  const isAutoTun = config.mode === 'auto_switch' && config.auto_switch_tun;
  const isLbTun = config.mode === 'fixed' && lbActive && config.active_proxy_id === 'load_balance';

  $('mi-mode-direct').classList.toggle('active', isDirect);
  $('chk-mi-direct').textContent = isDirect ? '✓' : '';

  $('mi-mode-auto-sys').classList.toggle('active', isAutoSys);
  $('chk-mi-auto-sys').textContent = isAutoSys ? '✓' : '';

  $('mi-mode-auto-tun').classList.toggle('active', isAutoTun);
  $('chk-mi-auto-tun').textContent = isAutoTun ? '✓' : '';

  $('mi-mode-lb-tun').classList.toggle('active', isLbTun);
  $('chk-mi-lb-tun').textContent = isLbTun ? '✓' : '';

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

function renderLbMenuProxies(config, lbIds) {
  const lbSet = new Set(lbIds);
  const box = $('dd-lb-proxies');
  box.innerHTML = '';
  if (config.profiles.length === 0) {
    box.innerHTML = '<div class="muted" style="padding:8px 10px;margin:0">No configs added yet.</div>';
    return;
  }
  for (const p of config.profiles) {
    const lbl = document.createElement('label');
    lbl.className = 'dd-item';
    lbl.style.cursor = 'pointer';
    const lat = latencyMap.get(p.id);
    const ping = lat?.ok ? `${lat.delay_ms}ms` : '';
    lbl.innerHTML = `<span style="display:flex;align-items:center;gap:7px;overflow:hidden"><input type="checkbox"><span class="dot" style="background:${p.color}"></span><span class="pname"></span></span><span class="mono" style="font-size:11px;color:var(--text-muted)">${ping}</span>`;
    lbl.querySelector('.pname').textContent = p.name;
    const chk = lbl.querySelector('input');
    chk.checked = lbSet.has(p.id);
    chk.onchange = () => toggleProfileInLb(p.id, chk.checked);
    box.appendChild(lbl);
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
  const validSpecial = ['all', 'manual', 'lb'];
  if (!validSpecial.includes(activeGroupTab) && !subs.some((s) => s.id === activeGroupTab)) {
    activeGroupTab = 'all';
  }

  const tabsEl = $('group-tabs');
  tabsEl.innerHTML = '';

  const lbCount = (appState.config.load_balance_ids || []).length;
  const defs = [
    { id: 'all', label: `All (${appState.config.profiles.length})` },
    { id: 'manual', label: 'Manual' },
    { id: 'lb', label: `⚡ LB Pool (${lbCount})` },
    ...subs.map((s) => ({ id: s.id, label: s.name }))
  ];

  for (const d of defs) {
    const btn = document.createElement('button');
    btn.className = `group-tab${activeGroupTab === d.id ? ' active' : ''}`;
    btn.textContent = d.label;
    btn.onclick = () => {
      activeGroupTab = d.id;
      renderGroupTabs();
      renderSubStrip();
      renderProxyTable();
    };
    tabsEl.appendChild(btn);
  }
}

function renderSubStrip() {
  const subs = appState.config.subscriptions || [];
  const sub = subs.find((s) => s.id === activeGroupTab);
  const strip = $('sub-strip');
  if (!sub) {
    strip.classList.add('hidden');
    return;
  }
  strip.classList.remove('hidden');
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
}

function getVisibleProxies() {
  const q = $('proxy-filter').value.trim().toLowerCase();
  const lbSet = new Set(appState.config.load_balance_ids || []);
  const filtered = appState.config.profiles.filter((p) => {
    if (activeGroupTab === 'manual' && p.subscription_id) return false;
    if (activeGroupTab === 'lb' && !lbSet.has(p.id)) return false;
    if (!['all', 'manual', 'lb'].includes(activeGroupTab) && p.subscription_id !== activeGroupTab) {
      return false;
    }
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

  const lbSet = new Set(config.load_balance_ids || []);
  const visible = getVisibleProxies();

  if (visible.length === 0) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td colspan="7" style="text-align:center; padding:34px; color:var(--text-muted)">No configs in this view. Click "+ Add Config", "Import URI / Conf", or "Subscriptions".</td>`;
    tbody.appendChild(tr);
    return;
  }

  visible.forEach((p, idx) => {
    const isTunnelActive = config.mode === 'fixed' && config.active_proxy_id === p.id;
    const inLb = lbSet.has(p.id);
    const tr = document.createElement('tr');
    if (isTunnelActive) tr.classList.add('active-row');
    if (inLb) tr.classList.add('lb-member-row');

    const tdIdx = document.createElement('td');
    tdIdx.innerHTML = `<span class="dot" style="background:${p.color}; margin-right:6px"></span><span class="mono">${isTunnelActive ? '✓' : idx + 1}</span>`;

    const tdLb = document.createElement('td');
    const lbChk = document.createElement('input');
    lbChk.type = 'checkbox';
    lbChk.checked = inLb;
    lbChk.title = 'Include this config in Load Balancer pool';
    lbChk.onchange = () => toggleProfileInLb(p.id, lbChk.checked);
    tdLb.appendChild(lbChk);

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
    tdAct.style.cssText = 'display:flex; gap:4px; align-items:center;';

    const btnTun = document.createElement('button');
    btnTun.className = isTunnelActive ? 'btn btn-primary btn-xs' : 'btn btn-xs';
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
    btnPort.className = 'btn btn-xs';
    btnPort.textContent = 'Port';
    if (p.local_port_enabled) btnPort.style.color = '#10b981';
    btnPort.onclick = () => openPortModal(p);

    const btnCopy = document.createElement('button');
    btnCopy.className = 'btn btn-xs';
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
    btnEdit.className = 'btn btn-xs';
    btnEdit.textContent = 'Edit';
    btnEdit.onclick = () => openProxyModal(p);

    const btnDel = document.createElement('button');
    btnDel.className = 'btn btn-danger btn-xs';
    btnDel.textContent = '✕';
    btnDel.onclick = async () => {
      await api(`/api/profiles/${p.id}`, { method: 'DELETE' });
      await refreshState();
    };

    tdAct.append(btnTun, btnPort, btnCopy, btnEdit, btnDel);
    tr.append(tdIdx, tdLb, tdType, tdAddr, tdName, tdLat, tdAct);
    tbody.appendChild(tr);
  });
}

async function toggleProfileInLb(id, checked) {
  const cur = new Set(appState.config.load_balance_ids || []);
  if (checked) cur.add(id);
  else cur.delete(id);
  const ids = [...cur];
  await api('/api/load-balance', {
    method: 'POST',
    body: {
      ids,
      enabled: ids.length > 0 ? true : false
    }
  });
  await refreshState();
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

// Always offer ⚡ Load Balance Pool in Auto-Switch target selects!
function fillTargetSelect(selectEl) {
  selectEl.innerHTML = '';
  const lbIds = appState.config.load_balance_ids || [];
  if (appState.config.profiles.length > 0) {
    const lbOpt = document.createElement('option');
    lbOpt.value = 'load_balance';
    lbOpt.textContent = lbIds.length > 0
      ? `⚡ Load Balance Pool (${lbIds.length} nodes)`
      : '⚡ Load Balance Pool (Auto)';
    selectEl.appendChild(lbOpt);
  }
  for (const p of appState.config.profiles) {
    const opt = document.createElement('option');
    opt.value = p.id;
    opt.textContent = `${p.name} (${protoLabel(p.protocol)})`;
    selectEl.appendChild(opt);
  }
  const d = document.createElement('option');
  d.value = 'direct';
  d.textContent = 'Direct';
  const r = document.createElement('option');
  r.value = 'reject';
  r.textContent = 'Block (Reject)';
  selectEl.append(d, r);
}

function renderRules() {
  const { config } = appState;
  fillTargetSelect($('fallback-select'));
  $('fallback-select').value = config.auto_fallback_target || 'direct';

  const prevTarget = $('nr-target').value;
  fillTargetSelect($('nr-target'));
  if (prevTarget && [...$('nr-target').options].some((o) => o.value === prevTarget)) {
    $('nr-target').value = prevTarget;
  } else if (config.profiles[0]) {
    $('nr-target').value = config.load_balance_enabled ? 'load_balance' : config.profiles[0].id;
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
    tbadge.style.textAlign = 'center';
    const isMulti = r.match_type === 'process_name' && MULTI_VARIANT_APPS.has((r.pattern || '').trim().toLowerCase());
    tbadge.textContent = isMulti ? 'App · All Variants' : (typeNames[r.match_type] || r.match_type);
    if (isMulti) tbadge.style.borderColor = 'var(--accent)';

    const pat = document.createElement('input');
    pat.className = 'input input-xs mono';
    pat.value = r.pattern;
    pat.onchange = () => {
      const next = [...config.rules];
      next[i] = { ...r, pattern: pat.value.trim() };
      saveRules(next);
    };

    const tsel = document.createElement('select');
    tsel.className = 'select select-xs';
    fillTargetSelect(tsel);
    tsel.value = r.target;
    if (r.target === 'load_balance') {
      tsel.style.borderLeft = '3px solid #8b5cf6';
    } else {
      const prof = config.profiles.find((p) => p.id === r.target);
      if (prof) tsel.style.borderLeft = `3px solid ${prof.color}`;
    }
    tsel.onchange = () => {
      const next = [...config.rules];
      next[i] = { ...r, target: tsel.value };
      if (tsel.value === 'load_balance') showToast('Rule routed to ⚡ Load Balance Pool');
      saveRules(next);
    };

    const note = document.createElement('input');
    note.className = 'input input-xs';
    note.value = r.note || '';
    note.placeholder = 'Note...';
    note.onchange = () => {
      const next = [...config.rules];
      next[i] = { ...r, note: note.value };
      saveRules(next);
    };

    const del = document.createElement('button');
    del.className = 'btn btn-danger btn-xs';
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

  for (const item of filtered.slice(0, 250)) {
    const tr = document.createElement('tr');
    const outProf = profMap.get(item.outbound);
    const outLabel = item.outbound === 'load_balance' || item.outbound === 'lb-urltest'
      ? '⚡ Load Balance'
      : outProf
      ? outProf.name
      : item.outbound;
    const outColor = item.outbound === 'load_balance' || item.outbound === 'lb-urltest'
      ? '#8b5cf6'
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
    tdQuick.style.cssText = 'display:flex; gap:4px;';
    if (item.process_name) {
      const bApp = document.createElement('button');
      bApp.className = 'btn btn-xs';
      bApp.textContent = '+App';
      bApp.onclick = () => quickRule('process_name', item.process_name);
      tdQuick.appendChild(bApp);
    }
    if (item.host) {
      const bDom = document.createElement('button');
      bDom.className = 'btn btn-xs';
      bDom.textContent = '+Dom';
      bDom.onclick = () => quickRule('domain_suffix', item.host);
      tdQuick.appendChild(bDom);
    } else if (item.dst_ip) {
      const bIp = document.createElement('button');
      bIp.className = 'btn btn-xs';
      bIp.textContent = '+IP';
      bIp.onclick = () => quickRule('ip_cidr', item.dst_ip);
      tdQuick.appendChild(bIp);
    }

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
  const lbOn = appState.config.load_balance_enabled && (appState.config.load_balance_ids || []).length > 0;
  const target = lbOn ? 'load_balance' : appState.config.profiles[0]?.id || 'direct';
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
    btns.style.cssText = 'display:flex; gap:6px; align-items:center;';
    const btnUse = document.createElement('button');
    btnUse.className = t.id === activeId ? 'btn btn-primary btn-xs' : 'btn btn-xs';
    btnUse.textContent = t.id === activeId ? 'Active ✓' : 'Select';
    btnUse.onclick = async () => {
      await api('/api/test-targets', { method: 'POST', body: { active_test_target_id: t.id } });
      await refreshState();
    };

    btns.appendChild(btnUse);
    if (targets.length > 1) {
      const btnDel = document.createElement('button');
      btnDel.className = 'btn btn-danger btn-xs';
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
    btns.style.cssText = 'display:flex; gap:6px; align-items:center;';
    const btnUpd = document.createElement('button');
    btnUpd.className = 'btn btn-xs';
    btnUpd.textContent = 'Update';
    btnUpd.onclick = async () => {
      btnUpd.disabled = true;
      const res = await api(`/api/subscriptions/${s.id}/refresh`, { method: 'POST' });
      btnUpd.disabled = false;
      showToast(res.ok ? `Updated (${res.nodes_count} nodes)` : res.error);
      await refreshState();
    };
    const btnDel = document.createElement('button');
    btnDel.className = 'btn btn-danger btn-xs';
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

function renderColorSwatches(selectedHex) {
  const taken = new Set(
    appState.config.profiles
      .filter((p) => p.id !== editingProxyId)
      .map((p) => p.color.toLowerCase())
  );
  const box = $('pm-swatches');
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
      $('pm-color').value = hex;
      renderColorSwatches(hex);
    };
    box.appendChild(sw);
  }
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

  const taken = new Set(
    appState.config.profiles
      .filter((x) => x.id !== editingProxyId)
      .map((x) => x.color.toLowerCase())
  );
  const defaultColor = p?.color || PALETTE.find((c) => !taken.has(c.toLowerCase())) || '#2563eb';
  $('pm-color').value = defaultColor;
  renderColorSwatches(defaultColor);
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
$('dd-lb-btn').onclick = () => toggleHeaderMenu('dd-lb-menu');
$('dd-tools-btn').onclick = () => toggleHeaderMenu('dd-tools-menu');
$('btn-autoswitch-lb-cfg').onclick = () => toggleHeaderMenu('dd-lb-menu');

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

$('mi-mode-lb-tun').onclick = async () => {
  closeAllHeaderMenus();
  await activateLbTunnel();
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

// Proxies & Test Controls
$('btn-add-proxy').onclick = () => openProxyModal(null);
$('btn-open-uri').onclick = () => $('uri-modal').classList.remove('hidden');
$('btn-open-subs').onclick = () => $('subs-modal').classList.remove('hidden');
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

// Load Balancer Controls
async function setLbEnabled(want) {
  if (want && appState.config.profiles.length === 0) {
    showToast('Add at least one proxy config first');
    await refreshState();
    return;
  }
  await api('/api/load-balance', { method: 'POST', body: { enabled: want } });
  showToast(want ? 'Load Balancer enabled' : 'Load Balancer disabled');
  await refreshState();
}

$('chk-lb-enabled').onchange = () => setLbEnabled($('chk-lb-enabled').checked);
$('dd-chk-lb').onchange = () => setLbEnabled($('dd-chk-lb').checked);

async function setLbStrategy(val) {
  await api('/api/load-balance', { method: 'POST', body: { strategy: val } });
  showToast('Load Balance strategy updated');
  await refreshState();
}

$('lb-strategy-select').onchange = () => setLbStrategy($('lb-strategy-select').value);
$('dd-lb-strategy').onchange = () => setLbStrategy($('dd-lb-strategy').value);

async function selectWorkingIntoLb() {
  const working = appState.config.profiles
    .filter((p) => latencyMap.get(p.id)?.ok)
    .sort((a, b) => latencyMap.get(a.id).delay_ms - latencyMap.get(b.id).delay_ms)
    .map((p) => p.id);

  if (working.length === 0) {
    showToast('Run "⚡ Test All" first so Xetun knows which configs are reachable');
    return;
  }
  await api('/api/load-balance', {
    method: 'POST',
    body: { ids: working, enabled: true }
  });
  showToast(`Added ${working.length} working configs into Load Balancer`);
  await refreshState();
}

$('btn-lb-select-fast').onclick = selectWorkingIntoLb;
$('dd-btn-lb-fast').onclick = selectWorkingIntoLb;

$('btn-lb-clear').onclick = async () => {
  await api('/api/load-balance', { method: 'POST', body: { ids: [], enabled: false } });
  await refreshState();
};

async function activateLbTunnel() {
  let ids = appState.config.load_balance_ids || [];
  if (ids.length === 0) {
    ids = appState.config.profiles.filter((p) => latencyMap.get(p.id)?.ok).map((p) => p.id);
    if (ids.length === 0) {
      ids = appState.config.profiles.slice(0, 3).map((p) => p.id);
    }
    if (ids.length === 0) {
      showToast('Add proxy configs first');
      return;
    }
  }
  try {
    const res = await api('/api/load-balance', {
      method: 'POST',
      body: { ids, enabled: true, activate_tunnel: true }
    });
    if (res.error) showToast(res.error);
    else showToast(`⚡ Tunneling through Load Balance Pool (${ids.length} nodes)`);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
}

$('btn-lb-tunnel').onclick = activateLbTunnel;
$('dd-btn-lb-tun').onclick = () => { closeAllHeaderMenus(); activateLbTunnel(); };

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

$('proxy-filter').oninput = renderProxyTable;
$('rules-filter').oninput = renderRules;

// Modals
[$('pm-close'), $('pm-cancel')].forEach((b) => (b.onclick = () => $('proxy-modal').classList.add('hidden')));
[$('ptm-close'), $('ptm-cancel')].forEach((b) => (b.onclick = () => $('port-modal').classList.add('hidden')));
[$('um-close'), $('um-cancel')].forEach((b) => (b.onclick = () => $('uri-modal').classList.add('hidden')));
$('sm-close').onclick = () => $('subs-modal').classList.add('hidden');
$('tm-close').onclick = () => $('targets-modal').classList.add('hidden');
$('am-close').onclick = () => $('app-modal').classList.add('hidden');

$('pm-proto').onchange = updateModalProtoFields;
$('pm-color').oninput = () => renderColorSwatches($('pm-color').value);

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
