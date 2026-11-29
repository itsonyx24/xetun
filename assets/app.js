const TOKEN = new URLSearchParams(window.location.search).get('token') || '';
const PALETTE = [
  '#2563eb', '#0891b2', '#7c3aed', '#ea580c', '#d97706',
  '#059669', '#db2777', '#4f46e5', '#65a30d', '#0d9488',
  '#c026d3', '#0284c7', '#e11d48', '#9333ea'
];

let appState = null;
let logs = [];
let coreLogs = [];
let activePage = 'proxies'; // 'proxies' | 'autoswitch' | 'activity' | 'settings'
let activeGroupTab = 'all'; // 'all' | 'manual' | sub.id
let activeActivityTab = 'connections'; // 'connections' | 'logs'
let latencyMap = new Map();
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
  showToast._t = setTimeout(() => el.classList.add('hidden'), 2600);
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
  if (bytes === null || bytes === undefined) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = Number(bytes);
  let idx = 0;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx++;
  }
  return `${v.toFixed(v >= 10 || idx === 0 ? 1 : 2)} ${units[idx]}`;
}

function applyTheme(theme) {
  const mode = theme === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', mode);
  $('theme-label').textContent = mode === 'light' ? 'Light' : 'Dark';
}

async function refreshState() {
  appState = await api('/api/state');
  const [logRes, coreRes] = await Promise.all([api('/api/logs'), api('/api/core-logs')]);
  logs = logRes.logs || [];
  coreLogs = coreRes.lines || [];
  renderAll();
}

function renderAll() {
  const { config, last_error, tun_capable } = appState;
  applyTheme(config.theme);

  $('cnt-proxies').textContent = String(config.profiles.length);
  $('cnt-subs').textContent = String((config.subscriptions || []).length);
  $('cnt-rules').textContent = String(config.rules.length);
  $('cnt-logs').textContent = String(logs.length);

  const errEl = $('error-banner');
  if (last_error) {
    errEl.textContent = `Core Error: ${last_error}`;
    errEl.classList.remove('hidden');
  } else {
    errEl.classList.add('hidden');
  }

  // Dual-color indicator
  const activeProxy = config.profiles.find((p) => p.id === config.active_proxy_id);
  let outerColor = '#3f3f46';
  let innerColor = '#52525b';
  let statusText = 'Direct (Off)';

  if (config.mode === 'auto_switch') {
    outerColor = '#dc2626';
    innerColor = last_error ? '#f59e0b' : '#10b981';
    statusText = config.auto_switch_tun
      ? 'Auto-Switch (TUN · Force All Apps)'
      : 'Auto-Switch (System Proxy)';
  } else if (config.mode === 'fixed' && activeProxy) {
    outerColor = activeProxy.color;
    innerColor = last_error ? '#f59e0b' : '#10b981';
    statusText = `Tunnel (TUN) → ${activeProxy.name}`;
  }

  $('tray-preview').style.borderColor = outerColor;
  $('tray-preview-inner').style.background = innerColor;
  $('footer-dot').style.background = outerColor;
  $('footer-status').textContent = statusText;

  $('btn-mode-direct').classList.toggle('active', config.mode === 'direct');
  $('btn-mode-auto').classList.toggle('active', config.mode === 'auto_switch');
  $('btn-mode-fixed').classList.toggle('active', config.mode === 'fixed');

  $('chk-auto-tun').checked = Boolean(config.auto_switch_tun);
  const authBadge = $('tun-auth-badge');
  authBadge.textContent = tun_capable ? 'Ready' : '1x auth';
  authBadge.style.color = tun_capable ? '#10b981' : '#f59e0b';

  const fixedSel = $('fixed-proxy-select');
  fixedSel.innerHTML = '';
  for (const p of config.profiles) {
    const opt = document.createElement('option');
    opt.value = p.id;
    opt.textContent = `${p.name} (${p.protocol.toUpperCase()})`;
    fixedSel.appendChild(opt);
  }
  if (activeProxy) fixedSel.value = activeProxy.id;
  fixedSel.classList.toggle('invisible-slot', config.mode !== 'fixed' || config.profiles.length === 0);

  const dedicatedCount = config.profiles.filter((p) => p.local_port_enabled && p.local_port).length;
  $('footer-ports').textContent =
    dedicatedCount > 0
      ? `Mixed: 127.0.0.1:${config.mixed_port} · Dedicated Ports: ${dedicatedCount}`
      : `Mixed: 127.0.0.1:${config.mixed_port}`;

  renderFooterTraffic();
  renderGroupTabs();
  renderSubStrip();
  renderProxyTable();
  renderRules();
  renderConnections();
  renderCoreLogs();
  renderSubsModalList();
  renderSettings();
}

function renderFooterTraffic() {
  let pUp = 0, pDn = 0, dUp = 0, dDn = 0;
  for (const l of logs) {
    if (l.outbound === 'direct' || l.outbound === 'reject') {
      dUp += l.upload || 0;
      dDn += l.download || 0;
    } else {
      pUp += l.upload || 0;
      pDn += l.download || 0;
    }
  }
  $('footer-traffic').textContent =
    `Proxy: ${formatBytes(pUp)}↑ ${formatBytes(pDn)}↓  |  Direct: ${formatBytes(dUp)}↑ ${formatBytes(dDn)}↓`;
}

function renderGroupTabs() {
  const subs = appState.config.subscriptions || [];
  if (activeGroupTab !== 'all' && activeGroupTab !== 'manual' && !subs.some((s) => s.id === activeGroupTab)) {
    activeGroupTab = 'all';
  }

  const tabsEl = $('group-tabs');
  tabsEl.innerHTML = '';

  const defs = [
    { id: 'all', label: `All (${appState.config.profiles.length})` },
    { id: 'manual', label: 'Manual' },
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
  return appState.config.profiles.filter((p) => {
    if (activeGroupTab === 'manual' && p.subscription_id) return false;
    if (activeGroupTab !== 'all' && activeGroupTab !== 'manual' && p.subscription_id !== activeGroupTab) {
      return false;
    }
    if (q && !`${p.name} ${p.server}:${p.port} ${p.protocol}`.toLowerCase().includes(q)) {
      return false;
    }
    return true;
  });
}

function renderProxyTable() {
  const { config } = appState;
  const tbody = $('proxies-tbody');
  tbody.innerHTML = '';

  const visible = getVisibleProxies();
  if (visible.length === 0) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td colspan="6" style="text-align:center; padding:32px; color:var(--text-muted)">No proxies here. Click "+ Add Proxy", "Import URI", or "Subscriptions".</td>`;
    tbody.appendChild(tr);
    return;
  }

  visible.forEach((p, idx) => {
    const isTunnelActive = config.mode === 'fixed' && config.active_proxy_id === p.id;
    const tr = document.createElement('tr');
    if (isTunnelActive) {
      tr.className = 'active-row';
      tr.style.setProperty('--row-color', p.color);
    }

    const tdIdx = document.createElement('td');
    tdIdx.innerHTML = `<span class="dot" style="background:${p.color}; margin-right:6px"></span><span class="mono">${isTunnelActive ? '✓' : idx + 1}</span>`;

    const tdType = document.createElement('td');
    tdType.textContent = p.protocol === 'shadowsocks' ? 'Shadowsocks' : p.protocol.toUpperCase();

    const tdAddr = document.createElement('td');
    tdAddr.className = 'mono';
    tdAddr.textContent = `${p.server}:${p.port}`;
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
      tdLat.classList.add(lat.delay_ms < 250 ? 'lat-fast' : 'lat-good');
      tdLat.textContent = `${lat.delay_ms} ms`;
    } else {
      tdLat.classList.add('lat-bad');
      tdLat.textContent = 'Unavailable';
      tdLat.title = lat.error || 'Failed';
    }
    tdLat.onclick = () => testSingleProxy(p.id);

    const tdAct = document.createElement('td');
    tdAct.style.cssText = 'display:flex; gap:5px; align-items:center;';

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

    tdAct.append(btnTun, btnPort, btnEdit, btnDel);
    tr.append(tdIdx, tdType, tdAddr, tdName, tdLat, tdAct);
    tbody.appendChild(tr);
  });
}

async function testSingleProxy(id) {
  latencyMap.set(id, { pending: true });
  renderProxyTable();
  try {
    const res = await api(`/api/profiles/${id}/test`, { method: 'POST' });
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

function fillTargetSelect(selectEl) {
  selectEl.innerHTML = '';
  for (const p of appState.config.profiles) {
    const opt = document.createElement('option');
    opt.value = p.id;
    opt.textContent = `${p.name} (${p.protocol.toUpperCase()})`;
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
  if (prevTarget) $('nr-target').value = prevTarget;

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
    empty.textContent = 'No Auto-Switch rules yet. Add rules above (unmatched traffic defaults to Direct).';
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
    tbadge.textContent = typeNames[r.match_type] || r.match_type;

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
    const prof = config.profiles.find((p) => p.id === r.target);
    if (prof) tsel.style.borderLeft = `3px solid ${prof.color}`;
    tsel.onchange = () => {
      const next = [...config.rules];
      next[i] = { ...r, target: tsel.value };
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
    const outLabel = outProf ? outProf.name : item.outbound;
    const outColor = outProf ? outProf.color : '#64748b';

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
    box.textContent = 'No core logs yet (core starts when Auto-Switch, Tunnel, or a Dedicated Port is active).';
    return;
  }

  for (const line of filtered.slice(-200)) {
    const div = document.createElement('div');
    if (line.includes('ERROR') || line.includes('FATAL')) div.className = 'log-line-err';
    else if (line.includes('WARN')) div.className = 'log-line-warn';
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
  $('pm-title').textContent = p ? `Edit: ${p.name}` : 'New Proxy Profile';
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
  $('pm-fp').value = p?.fingerprint || 'chrome';
  $('pm-pbk').value = p?.reality_public_key || '';
  $('pm-sid').value = p?.reality_short_id || '';
  $('pm-ws-path').value = p?.ws_path || '/';
  $('pm-ws-host').value = p?.ws_host || '';
  $('pm-privkey').value = p?.private_key || '';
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

// 4-Page Navigation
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
    renderFooterTraffic();
    $('cnt-logs').textContent = '0';
  }
};

// Proxies Toolbar
$('btn-add-proxy').onclick = () => openProxyModal(null);
$('btn-open-uri').onclick = () => $('uri-modal').classList.remove('hidden');
$('btn-open-subs').onclick = () => $('subs-modal').classList.remove('hidden');

$('btn-test-all').onclick = async () => {
  const visible = getVisibleProxies();
  for (const p of visible) latencyMap.set(p.id, { pending: true });
  renderProxyTable();
  await Promise.all(
    visible.map(async (p) => {
      try {
        const res = await api(`/api/profiles/${p.id}/test`, { method: 'POST' });
        latencyMap.set(p.id, res);
      } catch (e) {
        latencyMap.set(p.id, { ok: false, error: e.message });
      }
      renderProxyTable();
    })
  );
};

$('btn-toggle-theme').onclick = async () => {
  const next = appState.config.theme === 'light' ? 'dark' : 'light';
  applyTheme(next);
  appState.config.theme = next;
  await api('/api/theme', { method: 'POST', body: { theme: next } });
};

// Mode Controls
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

$('btn-mode-direct').onclick = async () => {
  await api('/api/mode', { method: 'POST', body: { mode: 'direct' } });
  await refreshState();
};

$('btn-mode-auto').onclick = async () => {
  try {
    const res = await api('/api/mode', { method: 'POST', body: { mode: 'auto_switch' } });
    if (res.error) showToast(res.error);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
};

$('btn-mode-fixed').onclick = async () => {
  if (appState.config.profiles.length === 0) {
    showToast('Add a proxy profile first');
    return;
  }
  const pid = appState.config.active_proxy_id || appState.config.profiles[0].id;
  try {
    const res = await api('/api/mode', { method: 'POST', body: { mode: 'fixed', active_proxy_id: pid } });
    if (res.error) showToast(res.error);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
};

$('fixed-proxy-select').onchange = async () => {
  try {
    const res = await api('/api/mode', {
      method: 'POST',
      body: { mode: 'fixed', active_proxy_id: $('fixed-proxy-select').value }
    });
    if (res.error) showToast(res.error);
  } catch (e) {
    showToast(e.message);
  }
  await refreshState();
};

$('chk-auto-tun').onchange = async () => {
  const wantTun = $('chk-auto-tun').checked;
  try {
    const res = await api('/api/mode', {
      method: 'POST',
      body: { mode: 'auto_switch', auto_switch_tun: wantTun }
    });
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
$('am-close').onclick = () => $('app-modal').classList.add('hidden');

$('pm-proto').onchange = updateModalProtoFields;
$('pm-color').oninput = () => renderColorSwatches($('pm-color').value);

$('pm-save').onclick = async () => {
  const payload = {
    id: editingProxyId || '',
    name: $('pm-name').value.trim() || 'Unnamed Proxy',
    protocol: $('pm-proto').value,
    server: $('pm-server').value.trim(),
    port: Number($('pm-port').value) || 443,
    uuid: $('pm-uuid').value.trim(),
    ss_method: $('pm-ss-method').value.trim(),
    password: $('pm-password').value,
    username: $('pm-username').value.trim(),
    flow: $('pm-flow').value.trim(),
    transport: $('pm-transport').value,
    security: $('pm-security').value,
    sni: $('pm-sni').value.trim(),
    fingerprint: $('pm-fp').value.trim(),
    reality_public_key: $('pm-pbk').value.trim(),
    reality_short_id: $('pm-sid').value.trim(),
    ws_path: $('pm-ws-path').value.trim(),
    ws_host: $('pm-ws-host').value.trim(),
    private_key: $('pm-privkey').value,
    allow_insecure: $('pm-insecure').checked,
    color: $('pm-color').value
  };
  try {
    await api('/api/profiles', { method: 'POST', body: payload });
    $('proxy-modal').classList.add('hidden');
    showToast('Proxy saved');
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
    showToast(`Imported ${res.added_count} proxy profile(s)`);
    if (res.errors?.length) showToast(res.errors[0]);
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

$('btn-export-json').onclick = () => {
  window.location.href = `/api/export?token=${encodeURIComponent(TOKEN)}`;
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

function connectWs() {
  const ws = new WebSocket(`ws://${window.location.host}/ws/events?token=${encodeURIComponent(TOKEN)}`);
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'log' && msg.entry) {
        logs.unshift(msg.entry);
        if (logs.length > 1000) logs.length = 1000;
        $('cnt-logs').textContent = String(logs.length);
        renderFooterTraffic();
        if (activePage === 'activity' && activeActivityTab === 'connections') renderConnections();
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
