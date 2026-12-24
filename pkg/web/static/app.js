(() => {
  'use strict';

  const TAB_META = {
    overview: {
      title: 'Tổng quan hệ thống',
      subtitle: 'Giám sát lưu lượng thời gian thực, trạng thái XDP/Kernel và thao tác nhanh'
    },
    endpoints: {
      title: 'Cổng & Máy chủ',
      subtitle: 'Gán IP/Port tùy chỉnh (1–65535), liên kết máy chủ gốc và cấu hình PROXY Protocol'
    },
    switchboard: {
      title: 'Phòng thủ & Cấu hình',
      subtitle: 'Bật/tắt 10 lớp bảo vệ và tinh chỉnh tham số TCP-Amp, GeoIP, giới hạn kết nối'
    },
    acl: {
      title: 'Nhật ký & ACL',
      subtitle: 'Theo dõi luồng chặn thời gian thực và quản lý danh sách Whitelist / Blacklist'
    }
  };

  const state = {
    overview: null,
    history: [],
    routes: [],
    events: [],
    layerCounts: {},
    config: {},
    unit: 'mbps',
    sevFilter: 'ALL',
    hoverIndex: -1,
    editingRouteId: 0,
    formDirty: false,
    lastRoutesHash: '',
    lastEventsHash: '',
    authPromptOpen: false
  };

  async function ensureAuthPrompt() {
    if (state.authPromptOpen) return false;
    state.authPromptOpen = true;
    try {
      const pass = window.prompt('Nhập mật khẩu quản trị Web Control Plane (web_admin_pass trong config.txt):', '');
      if (pass === null) return false;
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ password: pass })
      });
      const data = await res.json();
      if (data.ok) {
        showToast('Đăng nhập quản trị thành công');
        return true;
      }
      showToast(data.error || 'Sai mật khẩu quản trị', true);
      return false;
    } catch {
      return false;
    } finally {
      state.authPromptOpen = false;
    }
  }

  async function apiFetch(url, options = {}) {
    const opts = Object.assign({ credentials: 'same-origin' }, options);
    const res = await fetch(url, opts);
    if (res.status === 401 && url !== '/api/auth/login') {
      const ok = await ensureAuthPrompt();
      if (ok) {
        return fetch(url, opts);
      }
    }
    return res;
  }

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showToast(msg, isError = false) {
    const container = $('#toastContainer');
    if (!container) return;
    const el = document.createElement('div');
    el.className = 'toast' + (isError ? ' error' : '');
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1073741824) return `${(n / 1048576).toFixed(2)} MB`;
    return `${(n / 1073741824).toFixed(2)} GB`;
  }

  function formatNumber(val) {
    return (Number(val) || 0).toLocaleString('vi-VN');
  }

  function formatDuration(sec) {
    const s = Math.max(0, Number(sec) || 0);
    const hrs = String(Math.floor(s / 3600)).padStart(2, '0');
    const mins = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    const secs = String(s % 60).padStart(2, '0');
    return `${hrs}:${mins}:${secs}`;
  }

  function copyText(text) {
    if (!text || text === '--') return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        showToast(`Đã sao chép: ${text}`);
      });
    } else {
      const inp = document.createElement('input');
      inp.value = text;
      document.body.appendChild(inp);
      inp.select();
      document.execCommand('copy');
      inp.remove();
      showToast(`Đã sao chép: ${text}`);
    }
  }

  // Navigation Tabs
  function switchTab(target) {
    $$('.nav-item').forEach((b) => b.classList.toggle('active', b.getAttribute('data-tab') === target));
    $$('.tab-pane').forEach((p) => p.classList.toggle('active', p.id === `tab-${target}`));

    const meta = TAB_META[target];
    if (meta) {
      if ($('#pageTitle')) $('#pageTitle').textContent = meta.title;
      if ($('#pageSubtitle')) $('#pageSubtitle').textContent = meta.subtitle;
    }
    if (target === 'overview') {
      requestAnimationFrame(drawTrafficChart);
    }
    if (target === 'acl') {
      loadACL();
    }
  }

  function initTabs() {
    $$('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => {
        switchTab(btn.getAttribute('data-tab'));
      });
    });

    $('#btnJumpAddRoute')?.addEventListener('click', () => {
      switchTab('endpoints');
      $('#routeFormCard')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      $('#routeNameInput')?.focus();
    });

    $('#btnFocusCreateRoute')?.addEventListener('click', () => {
      resetRouteForm();
      $('#routeFormCard')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      $('#routeNameInput')?.focus();
    });

    $('#btnJumpSettings')?.addEventListener('click', () => {
      switchTab('switchboard');
    });

    $('#hudPrimaryEndpoint')?.addEventListener('click', () => {
      copyText($('#hudPrimaryEndpoint')?.textContent?.trim());
    });
  }

  // Chart unit & Threat severity segmented controls
  function initSegmentedControls() {
    $$('[data-unit]').forEach((btn) => {
      btn.addEventListener('click', () => {
        $$('[data-unit]').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        state.unit = btn.getAttribute('data-unit') || 'mbps';
        drawTrafficChart();
      });
    });

    $$('[data-sev-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        $$('[data-sev-filter]').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        state.sevFilter = btn.getAttribute('data-sev-filter') || 'ALL';
        state.lastEventsHash = '';
        renderThreatStream(state.events);
      });
    });
  }

  // Toggle switches & Configuration form
  function setFormDirty(dirty) {
    state.formDirty = dirty;
    $('#unsavedBadge')?.classList.toggle('hidden', !dirty);
  }

  function initConfigControls() {
    $$('input[data-cfg-toggle]').forEach((chk) => {
      chk.addEventListener('change', async () => {
        const key = chk.getAttribute('data-cfg-toggle');
        const val = chk.checked;
        $$(`input[data-cfg-toggle="${key}"]`).forEach((other) => {
          other.checked = val;
        });

        try {
          const res = await apiFetch('/api/config', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ [key]: val })
          });
          const data = await res.json();
          if (data.ok) {
            showToast(`Đã ${val ? 'bật' : 'tắt'}: ${key}`);
            fetchOverview();
          } else {
            $$(`input[data-cfg-toggle="${key}"]`).forEach((other) => { other.checked = !val; });
            showToast(data.error || 'Cập nhật thất bại', true);
          }
        } catch {
          $$(`input[data-cfg-toggle="${key}"]`).forEach((other) => { other.checked = !val; });
          showToast('Lỗi kết nối tới API điều khiển', true);
        }
      });
    });

    $$('[data-geo-preset]').forEach((chip) => {
      chip.addEventListener('click', () => {
        const preset = chip.getAttribute('data-geo-preset');
        if ($('#cfgAllowedCountries')) {
          $('#cfgAllowedCountries').value = preset;
          setFormDirty(true);
        }
      });
    });

    $$('#fullConfigForm input, #fullConfigForm select').forEach((el) => {
      el.addEventListener('input', () => setFormDirty(true));
      el.addEventListener('change', () => setFormDirty(true));
    });

    $('#fullConfigForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const payload = {
        firewall_host: ($('#cfgFirewallHost')?.value || '').trim(),
        firewall_port: Number($('#cfgFirewallPort')?.value || 0),
        web_public_domain: ($('#cfgPublicDomain')?.value || '').trim(),
        geoip_allowed_countries: $('#cfgAllowedCountries')?.value || '',
        geoip_blocked_countries: $('#cfgBlockedCountries')?.value || '',
        geoip_direction: $('#cfgGeoDirection')?.value || 'both',
        proxy_protocol: $('#cfgProxyProtocol')?.value || 'off',
        tcpamp_syn_limit_per_sec: Number($('#cfgTcpAmpSyn')?.value || 0),
        tcpamp_synack_global_pps: Number($('#cfgTcpAmpSynAck')?.value || 0),
        tcpamp_rst_global_pps: Number($('#cfgTcpAmpRst')?.value || 0),
        udp_default_policy: $('#cfgUdpDefaultPolicy')?.value || 'ratelimit',
        udp_per_ip_pps: Number($('#cfgUdpPerIpPps')?.value || 300),
        udp_global_pps: Number($('#cfgUdpGlobalPps')?.value || 5000),
        udp_port_limits: ($('#cfgUdpPortLimits')?.value || '').trim(),
        icmp_global_pps: Number($('#cfgIcmpGlobalPps')?.value || 50),
        max_conn_per_external_ip: Number($('#cfgMaxConnExt')?.value || 5),
        max_conn_rate_external: Number($('#cfgMaxRateExt')?.value || 3),
        max_msgs_per_sec_external: Number($('#cfgMaxMsgsExt')?.value || 50),
        max_global_active: Number($('#cfgMaxGlobalActive')?.value || 2000),
        max_global_conn_rate: Number($('#cfgMaxGlobalRate')?.value || 500),
        http_challenge_mode: $('#cfgHttpMode')?.value || 'auto',
        http_challenge_rps: Number($('#cfgHttpRps')?.value || 0),
        http_max_rps_per_ip: Number($('#cfgHttpMaxRps')?.value || 0),
        http_challenge_global_rps: Number($('#cfgHttpGlobalRps')?.value || 0),
        http_challenge_paths: ($('#cfgHttpPaths')?.value || '').trim()
      };

      const ok = await saveConfigPayload(payload, 'Đã lưu và áp dụng toàn bộ cấu hình');
      if (ok) setFormDirty(false);
    });
  }

  async function saveConfigPayload(payload, successMsg) {
    try {
      const res = await apiFetch('/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (data.ok) {
        showToast(successMsg);
        fetchOverview();
        return true;
      }
      showToast(data.error || 'Không thể lưu cấu hình', true);
      return false;
    } catch {
      showToast('Không thể kết nối tới API điều khiển', true);
      return false;
    }
  }

  // Telemetry Polling
  async function fetchOverview() {
    try {
      const res = await apiFetch('/api/overview');
      const data = await res.json();
      if (!data.ok) return;

      state.overview = data;
      state.history = data.history || [];
      state.routes = data.routes || [];
      state.events = data.events || [];
      state.layerCounts = data.layer_counts || {};
      state.config = data.config || {};

      renderHeaderAndKPIs(data);
      syncSwitchesAndInputs(data.config);
      renderXDPAndLayers(data.layer_counts, data.system && data.system.xdp);
      renderRoutesTable(data.routes);
      renderThreatStream(data.events);
      drawTrafficChart();
    } catch {
      // silent retry on next poll
    }
  }

  function renderHeaderAndKPIs(data) {
    const sys = data.system || {};
    const m = data.metrics || {};
    const cfg = data.config || {};
    const xdp = sys.xdp || {};

    if ($('#sysClock')) $('#sysClock').textContent = data.timestamp || new Date().toTimeString().slice(0, 8);
    if ($('#sysVersion')) $('#sysVersion').textContent = sys.version || 'v3.9.2';
    if ($('#uptimeLabel')) $('#uptimeLabel').textContent = formatDuration(sys.uptime_sec);
    if ($('#sysOsArch')) $('#sysOsArch').textContent = `${sys.os || '--'}/${sys.arch || '--'}`;
    if ($('#sysKernelRules')) $('#sysKernelRules').textContent = formatNumber(sys.kernel_rules || 0);

    if ($('#sysKernelMode')) {
      if (xdp.active) {
        $('#sysKernelMode').textContent = `XDP ${xdp.mode || 'active'} (${xdp.interface || 'nic'})`;
      } else if (sys.has_admin_rights) {
        $('#sysKernelMode').textContent = 'Kernel OS (Root/Admin)';
      } else {
        $('#sysKernelMode').textContent = 'Socket Proxy';
      }
    }

    // Sidebar badges
    if ($('#navRouteBadge')) $('#navRouteBadge').textContent = String((data.routes || []).length);
    if ($('#navEventBadge')) $('#navEventBadge').textContent = String((data.events || []).length);

    // Defense Mode Pill
    const mode = sys.defense_mode || 'NORMAL';
    const modeLabel = mode === 'NORMAL' ? 'Bình thường' : mode === 'ELEVATED' ? 'Cảnh báo cao' : 'Khẩn cấp';
    const modeDot = $('#defenseModeChip .status-dot');
    if ($('#defenseModeText')) $('#defenseModeText').textContent = `Phòng thủ: ${modeLabel}`;
    if (modeDot) {
      modeDot.className = 'status-dot ' + (mode === 'NORMAL' ? 'dot-green' : mode === 'ELEVATED' ? 'dot-amber' : 'dot-red');
    }

    // XDP Pill
    const xdpDot = $('#xdpHeaderChip .status-dot');
    if ($('#xdpHeaderText')) {
      $('#xdpHeaderText').textContent = xdp.active
        ? `XDP: ${xdp.mode || 'on'} (${xdp.interface || 'nic'})`
        : 'XDP: Tắt';
    }
    if (xdpDot) {
      xdpDot.className = 'status-dot ' + (xdp.active ? 'dot-green' : 'dot-muted');
    }

    // GeoIP Pill
    const geoDot = $('#geoStatusChip .status-dot');
    if ($('#geoHeaderText')) {
      if (cfg.geoip_enabled) {
        $('#geoHeaderText').textContent = `GeoIP: ${cfg.geoip_allowed_countries || 'VN'} (${(cfg.geoip_direction || 'both').toUpperCase()})`;
        if (geoDot) geoDot.className = 'status-dot dot-green';
      } else {
        $('#geoHeaderText').textContent = 'GeoIP: Mở toàn cầu';
        if (geoDot) geoDot.className = 'status-dot dot-blue';
      }
    }

    // KPI Strip
    if ($('#kpiMbpsIn')) $('#kpiMbpsIn').innerHTML = `${Number(m.cur_mbps_in || 0).toFixed(2)} <span class="kpi-unit">Mbps</span>`;
    if ($('#kpiPeakMbps')) $('#kpiPeakMbps').textContent = `${Number(m.peak_mbps_in || 0).toFixed(2)} Mbps`;
    if ($('#kpiBytesIn')) $('#kpiBytesIn').textContent = formatBytes(m.bytes_in);

    if ($('#kpiPpsIn')) $('#kpiPpsIn').innerHTML = `${formatNumber(m.cur_pps_in)} <span class="kpi-unit">pkt/s</span>`;
    if ($('#kpiMbpsOut')) $('#kpiMbpsOut').textContent = `${Number(m.cur_mbps_out || 0).toFixed(2)} Mbps`;
    if ($('#kpiPpsOut')) $('#kpiPpsOut').textContent = `${formatNumber(m.cur_pps_out)}/s`;

    if ($('#kpiActiveConns')) $('#kpiActiveConns').textContent = formatNumber(m.active_conns);
    if ($('#kpiMaxConns')) $('#kpiMaxConns').textContent = formatNumber(m.max_global_conns || 2000);
    if ($('#kpiTotalConns')) $('#kpiTotalConns').textContent = formatNumber(m.total_conns);
    if ($('#kpiRouteCount')) $('#kpiRouteCount').textContent = String((data.routes || []).length);

    if ($('#kpiBlockedConns')) $('#kpiBlockedConns').innerHTML = `${formatNumber(m.blocked_conns)} <span class="kpi-unit">lượt</span>`;
    if ($('#kpiBlockedSubnets')) $('#kpiBlockedSubnets').textContent = formatNumber(m.blocked_subnets);
    if ($('#kpiBlacklistCount')) $('#kpiBlacklistCount').textContent = formatNumber(m.blacklist_count);

    // Primary Route Snapshot on Overview
    const primary = (data.routes || [])[0];
    if (primary) {
      if ($('#hudPrimaryEndpoint')) $('#hudPrimaryEndpoint').textContent = primary.endpoint;
      if ($('#hudPrimaryOrigin')) $('#hudPrimaryOrigin').textContent = `${primary.origin_ip}:${primary.origin_port}`;
    }
    if ($('#hudProxyProto')) {
      const pp = (cfg.proxy_protocol || 'off').toUpperCase();
      $('#hudProxyProto').textContent = pp;
      $('#hudProxyProto').className = 'pill-tag mono ' + (pp === 'OFF' ? '' : 'pill-blue');
    }
    if ($('#hudGeoStatus')) {
      $('#hudGeoStatus').textContent = cfg.geoip_enabled
        ? `Đang bật — ${cfg.geoip_allowed_countries || 'VN'} (${(cfg.geoip_direction || 'both').toUpperCase()})`
        : 'Đang tắt (Mở toàn cầu)';
    }
    if ($('#quickGeoDesc')) {
      $('#quickGeoDesc').textContent = cfg.geoip_enabled
        ? `Chỉ cho phép ${cfg.geoip_allowed_countries || 'VN'} (${(cfg.geoip_direction || 'both').toUpperCase()})`
        : 'Chặn kết nối quốc tế cả chiều vào/ra, chỉ mở cho quốc gia chỉ định';
    }
  }

  function syncSwitchesAndInputs(cfg) {
    if (!cfg) return;
    $$('input[data-cfg-toggle]').forEach((chk) => {
      const key = chk.getAttribute('data-cfg-toggle');
      if (key in cfg) chk.checked = Boolean(cfg[key]);
    });

    if (!state.formDirty) {
      if ($('#cfgFirewallHost')) $('#cfgFirewallHost').value = cfg.firewall_host || '0.0.0.0';
      if ($('#cfgFirewallPort')) $('#cfgFirewallPort').value = cfg.firewall_port || 9999;
      if ($('#cfgPublicDomain')) $('#cfgPublicDomain').value = cfg.web_public_domain || '';
      if ($('#cfgAllowedCountries')) $('#cfgAllowedCountries').value = cfg.geoip_allowed_countries || '';
      if ($('#cfgBlockedCountries')) $('#cfgBlockedCountries').value = cfg.geoip_blocked_countries || '';
      if ($('#cfgGeoDirection')) $('#cfgGeoDirection').value = cfg.geoip_direction || 'both';
      if ($('#cfgProxyProtocol')) $('#cfgProxyProtocol').value = cfg.proxy_protocol || 'off';
      if ($('#cfgTcpAmpSyn')) $('#cfgTcpAmpSyn').value = cfg.tcpamp_syn_limit_per_sec ?? 1000;
      if ($('#cfgTcpAmpSynAck')) $('#cfgTcpAmpSynAck').value = cfg.tcpamp_synack_global_pps ?? 500;
      if ($('#cfgTcpAmpRst')) $('#cfgTcpAmpRst').value = cfg.tcpamp_rst_global_pps ?? 500;
      if ($('#cfgUdpDefaultPolicy')) $('#cfgUdpDefaultPolicy').value = cfg.udp_default_policy || 'ratelimit';
      if ($('#cfgUdpPerIpPps')) $('#cfgUdpPerIpPps').value = cfg.udp_per_ip_pps ?? 300;
      if ($('#cfgUdpGlobalPps')) $('#cfgUdpGlobalPps').value = cfg.udp_global_pps ?? 5000;
      if ($('#cfgUdpPortLimits')) $('#cfgUdpPortLimits').value = cfg.udp_port_limits || '';
      if ($('#cfgIcmpGlobalPps')) $('#cfgIcmpGlobalPps').value = cfg.icmp_global_pps ?? 50;
      if ($('#cfgMaxConnExt')) $('#cfgMaxConnExt').value = cfg.max_conn_per_external_ip || 5;
      if ($('#cfgMaxRateExt')) $('#cfgMaxRateExt').value = cfg.max_conn_rate_external || 3;
      if ($('#cfgMaxMsgsExt')) $('#cfgMaxMsgsExt').value = cfg.max_msgs_per_sec_external || 50;
      if ($('#cfgMaxGlobalActive')) $('#cfgMaxGlobalActive').value = cfg.max_global_active || 2000;
      if ($('#cfgMaxGlobalRate')) $('#cfgMaxGlobalRate').value = cfg.max_global_conn_rate || 500;
      if ($('#cfgHttpMode')) $('#cfgHttpMode').value = cfg.http_challenge_mode || 'auto';
      if ($('#cfgHttpRps')) $('#cfgHttpRps').value = cfg.http_challenge_rps ?? 20;
      if ($('#cfgHttpMaxRps')) $('#cfgHttpMaxRps').value = cfg.http_max_rps_per_ip ?? 50;
      if ($('#cfgHttpGlobalRps')) $('#cfgHttpGlobalRps').value = cfg.http_challenge_global_rps ?? 200;
      if ($('#cfgHttpPaths')) $('#cfgHttpPaths').value = cfg.http_challenge_paths || '';
    }
  }

  function renderXDPAndLayers(counts, xdp) {
    const x = xdp || {};
    const badge = $('#xdpPanelBadge');
    if (badge) {
      if (x.active) {
        badge.textContent = `XDP ${x.mode || 'active'} @ ${x.interface || 'nic'}`;
        badge.className = 'pill-tag pill-green mono';
      } else {
        badge.textContent = 'Proxy + Kernel OS';
        badge.className = 'pill-tag';
      }
    }

    if ($('#xdpSynAck')) $('#xdpSynAck').textContent = formatNumber(x.tcp_synack_dropped);
    if ($('#xdpInvalidTcp')) $('#xdpInvalidTcp').textContent = formatNumber(x.invalid_tcp);
    if ($('#xdpSynRate')) $('#xdpSynRate').textContent = formatNumber(x.tcp_syn_rate_limited);
    if ($('#xdpRstRate')) $('#xdpRstRate').textContent = formatNumber(x.tcp_rst_rate_limited);
    if ($('#xdpUdpDrops')) $('#xdpUdpDrops').textContent = formatNumber((x.invalid_udp || 0) + (x.udp_rate_limited || 0));
    if ($('#xdpBanned')) $('#xdpBanned').textContent = formatNumber(x.banned);

    const container = $('#layerBarsContainer');
    if (!container) return;

    const knownKeys = new Set([
      'GEOIP_BLOCK_IN', 'GEOIP_BLOCK_OUT',
      'RATE_LIMIT_EXCEEDED', 'PACKET_FLOOD',
      'HALFOPEN_FLOOD', 'HALFOPEN_TIMEOUT',
      'BLACKLISTED_IP', 'AUTO_BLACKLIST',
      'SUBNET_BLOCKED', 'CLUSTER_ATTACK',
      'SURGE_THROTTLED', 'LOCKDOWN_DROP',
      'HTTP_CHALLENGE', 'HTTP_RATE_LIMIT', 'HTTP_BAD_POW', 'HTTP_SLOW_BODY'
    ]);

    let sigHits = 0;
    Object.keys(counts || {}).forEach((k) => {
      if (!knownKeys.has(k)) sigHits += Number(counts[k] || 0);
    });

    const sum = (a, b) => Number((counts && counts[a]) || 0) + Number((counts && counts[b]) || 0);

    const rows = [
      { label: 'L1 · ACL Blacklist & Tự động khóa', value: sum('BLACKLISTED_IP', 'AUTO_BLACKLIST') },
      { label: 'L1.5 · Chặn Quốc tế GeoIP (IN/OUT)', value: sum('GEOIP_BLOCK_IN', 'GEOIP_BLOCK_OUT') },
      { label: 'L2 · Giới hạn kết nối & Gói tin (Rate Limit)', value: sum('RATE_LIMIT_EXCEEDED', 'PACKET_FLOOD') },
      { label: 'L3 · Half-Open SYN & Treo handshake', value: sum('HALFOPEN_FLOOD', 'HALFOPEN_TIMEOUT') },
      { label: 'L4 · Quét 29 mẫu tấn công L7 (DPI)', value: sigHits },
      { label: 'L7 · HTTP flood: thử thách đã gửi', value: sum('HTTP_CHALLENGE') },
      { label: 'L7 · HTTP flood: request bị chặn', value: sum('HTTP_RATE_LIMIT', 'HTTP_BAD_POW') + sum('HTTP_SLOW_BODY') },
      { label: 'L7 · Gom cụm Botnet Subnet /24, /16', value: sum('SUBNET_BLOCKED', 'CLUSTER_ATTACK') },
      { label: 'L8 · Đột biến lưu lượng & Khóa khẩn cấp', value: sum('SURGE_THROTTLED', 'LOCKDOWN_DROP') }
    ];

    if (x.active) {
      const xdpTotal =
        Number(x.tcp_synack_dropped || 0) +
        Number(x.invalid_tcp || 0) +
        Number(x.tcp_syn_rate_limited || 0) +
        Number(x.tcp_rst_rate_limited || 0) +
        Number(x.udp_rate_limited || 0) +
        Number(x.invalid_udp || 0) +
        Number(x.banned || 0);
      rows.unshift({ label: `L0 · XDP Card mạng (${x.interface || 'nic'})`, value: xdpTotal });
    }

    const maxVal = Math.max(1, ...rows.map((r) => r.value));
    container.innerHTML = rows.map((r) => {
      const pct = r.value > 0 ? Math.max(4, Math.min(100, Math.round((r.value / maxVal) * 100))) : 2;
      return `
        <div class="layer-bar-row">
          <div class="layer-bar-head">
            <span class="layer-bar-name">${escapeHtml(r.label)}</span>
            <span class="layer-bar-val mono">${formatNumber(r.value)}</span>
          </div>
          <div class="layer-bar-track">
            <div class="layer-bar-fill ${r.value === 0 ? 'fill-zero' : ''}" style="width:${pct}%"></div>
          </div>
        </div>
      `;
    }).join('');
  }

  // Routes Table
  function renderRoutesTable(routes) {
    const tbody = $('#fullRoutesTableBody');
    if (!tbody || !routes) return;

    const hash = JSON.stringify(routes);
    if (hash === state.lastRoutesHash) return;
    state.lastRoutesHash = hash;

    if (routes.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">Chưa có Endpoint nào. Hãy tạo Endpoint đầu tiên ở biểu mẫu bên trái.</td></tr>`;
      return;
    }

    tbody.innerHTML = routes.map((r) => {
      const healthHtml = r.origin_status === 'OFFLINE'
        ? `<span class="pill-tag pill-red">Offline</span>`
        : `<span class="pill-tag pill-green">Online${r.last_latency_ms > 0 ? ` · ${r.last_latency_ms}ms` : ''}</span>`;
      const bindSub = r.listen_host && r.listen_host !== '0.0.0.0'
        ? `<span class="cell-sub mono">Bind: ${escapeHtml(r.listen_host)}:${r.listen_port}</span>`
        : `<span class="cell-sub mono">Bind: 0.0.0.0:${r.listen_port}</span>`;
      const ppLabel = (r.proxy_protocol || 'inherit').toUpperCase();

      return `
        <tr>
          <td>
            <div class="cell-stack">
              <span class="cell-title">#${r.id} · ${escapeHtml(r.name)}</span>
              ${r.is_primary ? '<span class="pill-tag pill-blue" style="width:fit-content">Cổng chính</span>' : ''}
            </div>
          </td>
          <td>
            <div class="cell-stack">
              <button type="button" class="copy-chip mono" data-copy="${escapeHtml(r.endpoint)}" title="Bấm để sao chép">
                ${escapeHtml(r.endpoint)}
              </button>
              ${bindSub}
            </div>
          </td>
          <td>
            <div class="cell-stack">
              <span class="mono">${escapeHtml(r.origin_ip)}:${r.origin_port}</span>
              ${healthHtml}
            </div>
          </td>
          <td>
            <div class="cell-stack">
              <span class="cell-sub">${escapeHtml(r.protocol || 'TCP+SYN')} · ${escapeHtml(r.inspection_mode || 'strict_game')}</span>
              <span class="cell-sub mono">PROXY: ${escapeHtml(ppLabel)}</span>
            </div>
          </td>
          <td>
            <div class="cell-stack mono">
              <span>${formatNumber(r.active_conns)} phiên · <span style="color:#f87171">${formatNumber(r.blocked_conns)} chặn</span></span>
              <span class="cell-sub">RX ${formatBytes(r.bytes_in)} / TX ${formatBytes(r.bytes_out)}</span>
            </div>
          </td>
          <td>
            <label class="toggle" aria-label="Bật tắt route #${r.id}">
              <input type="checkbox" data-route-toggle="${r.id}" ${r.enabled ? 'checked' : ''} />
              <span class="toggle-track"></span>
            </label>
          </td>
          <td class="col-right">
            <div class="action-group">
              <button type="button" class="btn btn-secondary btn-xs" data-ping-route="${r.id}">Ping</button>
              <button type="button" class="btn btn-secondary btn-xs" data-edit-route="${r.id}">Sửa</button>
              ${!r.is_primary ? `<button type="button" class="btn btn-danger btn-xs" data-del-route="${r.id}">Xóa</button>` : ''}
            </div>
          </td>
        </tr>
      `;
    }).join('');

    tbody.querySelectorAll('[data-copy]').forEach((el) => {
      el.addEventListener('click', () => copyText(el.getAttribute('data-copy')));
    });

    tbody.querySelectorAll('[data-route-toggle]').forEach((chk) => {
      chk.addEventListener('change', async () => {
        const id = Number(chk.getAttribute('data-route-toggle'));
        const enabled = chk.checked;
        const res = await apiFetch('/api/routes', {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id, enabled })
        });
        const data = await res.json();
        if (data.ok) {
          showToast(`Route #${id}: đã ${enabled ? 'bật' : 'tạm dừng'}`);
          state.lastRoutesHash = '';
          fetchOverview();
        } else {
          chk.checked = !enabled;
          showToast(data.error || 'Không thể đổi trạng thái route', true);
        }
      });
    });

    tbody.querySelectorAll('[data-ping-route]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = Number(btn.getAttribute('data-ping-route'));
        btn.textContent = '...';
        const res = await apiFetch('/api/routes/ping', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id })
        });
        const data = await res.json();
        btn.textContent = 'Ping';
        if (data.ok && data.route) {
          showToast(`Origin ${data.route.origin_ip}:${data.route.origin_port} -> ${data.route.origin_status} (${data.route.last_latency_ms}ms)`);
          state.lastRoutesHash = '';
          fetchOverview();
        } else {
          showToast(data.error || 'Ping thất bại', true);
        }
      });
    });

    tbody.querySelectorAll('[data-edit-route]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = Number(btn.getAttribute('data-edit-route'));
        const r = state.routes.find((x) => x.id === id);
        if (!r) return;
        state.editingRouteId = r.id;
        $('#routeIdInput').value = String(r.id);
        $('#routeNameInput').value = r.name || '';
        $('#routeOriginIPInput').value = r.origin_ip || '';
        $('#routeOriginPortInput').value = r.origin_port || '';
        $('#routeDomainInput').value = r.domain || '';
        if ($('#routeListenHostInput')) $('#routeListenHostInput').value = r.listen_host || '';
        $('#routeListenPortInput').value = r.listen_port || '';
        $('#routeProtocolInput').value = r.protocol || 'TCP+SYN';
        $('#routeProxyProtoInput').value = r.proxy_protocol || 'inherit';
        $('#routeInspectInput').value = r.inspection_mode || 'strict_game';
        $('#routeFormTitle').textContent = `Chỉnh sửa Route #${r.id}`;
        $('#btnSubmitRoute').textContent = `Lưu thay đổi Route #${r.id}`;
        $('#btnCancelEditRoute')?.classList.remove('hidden');
        updateTunnelPreview();
        $('#routeFormCard')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        $('#routeNameInput')?.focus();
      });
    });

    tbody.querySelectorAll('[data-del-route]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = Number(btn.getAttribute('data-del-route'));
        const res = await apiFetch(`/api/routes?id=${id}`, { method: 'DELETE' });
        const data = await res.json();
        if (data.ok) {
          showToast(`Đã xóa Route #${id}`);
          if (state.editingRouteId === id) resetRouteForm();
          state.lastRoutesHash = '';
          fetchOverview();
        } else {
          showToast(data.error || 'Không thể xóa route', true);
        }
      });
    });
  }

  function initRouteProvisioningForm() {
    ['routeDomainInput', 'routeListenHostInput', 'routeListenPortInput', 'routeOriginIPInput', 'routeOriginPortInput'].forEach((id) => {
      $(`#${id}`)?.addEventListener('input', updateTunnelPreview);
    });

    $('#btnCancelEditRoute')?.addEventListener('click', resetRouteForm);

    $('#routeForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = Number($('#routeIdInput')?.value || 0);
      const payload = {
        id,
        name: ($('#routeNameInput')?.value || '').trim(),
        origin_ip: ($('#routeOriginIPInput')?.value || '').trim(),
        origin_port: Number($('#routeOriginPortInput')?.value || 0),
        domain: ($('#routeDomainInput')?.value || '').trim(),
        listen_host: ($('#routeListenHostInput')?.value || '').trim(),
        listen_port: Number($('#routeListenPortInput')?.value || 0),
        protocol: $('#routeProtocolInput')?.value || 'TCP+SYN',
        proxy_protocol: $('#routeProxyProtoInput')?.value || 'inherit',
        inspection_mode: $('#routeInspectInput')?.value || 'strict_game'
      };

      const method = id > 0 ? 'PATCH' : 'POST';
      const res = await apiFetch('/api/routes', {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (data.ok && data.route) {
        showToast(`${id > 0 ? 'Đã cập nhật' : 'Đã tạo'} Endpoint ${data.route.endpoint} -> ${data.route.origin_ip}:${data.route.origin_port}`);
        resetRouteForm();
        state.lastRoutesHash = '';
        fetchOverview();
      } else {
        showToast(data.error || 'Không thể lưu Endpoint', true);
      }
    });
  }

  function resetRouteForm() {
    state.editingRouteId = 0;
    if ($('#routeIdInput')) $('#routeIdInput').value = '0';
    $('#routeForm')?.reset();
    if ($('#routeFormTitle')) $('#routeFormTitle').textContent = 'Tạo Endpoint mới';
    if ($('#btnSubmitRoute')) $('#btnSubmitRoute').textContent = 'Tạo & Liên kết Endpoint';
    $('#btnCancelEditRoute')?.classList.add('hidden');
    updateTunnelPreview();
  }

  function updateTunnelPreview() {
    const lhost = $('#routeListenHostInput')?.value?.trim();
    const dom = $('#routeDomainInput')?.value?.trim() || (lhost && lhost !== '0.0.0.0' && lhost !== '::' ? lhost : '') || state.config.web_public_domain || 'fw';
    const lport = $('#routeListenPortInput')?.value?.trim() || 'AUTO';
    const oip = $('#routeOriginIPInput')?.value?.trim() || '127.0.0.1';
    const oport = $('#routeOriginPortInput')?.value?.trim() || '14445';
    if ($('#previewFwEndpoint')) $('#previewFwEndpoint').textContent = `${dom}:${lport}`;
    if ($('#previewOriginTarget')) $('#previewOriginTarget').textContent = `${oip}:${oport}`;
  }

  function initLookupForm() {
    $('#lookupForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const origin_ip = $('#lookupOriginIP')?.value?.trim() || '';
      const origin_port = Number($('#lookupOriginPort')?.value || 0);
      const box = $('#lookupResultBox');
      if (!box) return;

      const res = await apiFetch('/api/lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ origin_ip, origin_port })
      });
      const data = await res.json();
      box.classList.remove('hidden');
      if (!data.ok) {
        box.innerHTML = `<span style="color:#f87171;font-weight:600;">Không tìm thấy: ${escapeHtml(data.error || 'Không có route phù hợp')}</span>`;
        return;
      }
      const r = data.route;
      box.innerHTML = `
        <div class="cell-stack">
          <span class="cell-sub">Route #${r.id} · ${escapeHtml(r.name)}</span>
          <span class="mono" style="font-size:14px;font-weight:700;color:#e0f2fe;">Endpoint: ${escapeHtml(r.endpoint)}</span>
          <span class="cell-sub mono">Origin: ${escapeHtml(r.origin_ip)}:${r.origin_port} · ${escapeHtml(r.origin_status)} (${r.last_latency_ms}ms)</span>
        </div>
        <button type="button" class="btn btn-primary btn-sm" id="btnCopyLookupEp">Sao chép Endpoint</button>
      `;
      $('#btnCopyLookupEp')?.addEventListener('click', () => copyText(r.endpoint));
    });
  }

  // Threat Stream & ACL
  function renderThreatStream(events) {
    const tbody = $('#threatStreamBody');
    if (!tbody) return;
    const filter = ($('#eventFilterInput')?.value || '').toLowerCase().trim();
    const list = (events || []).slice().reverse().filter((ev) => {
      if (state.sevFilter !== 'ALL' && (ev.level || '').toUpperCase() !== state.sevFilter) {
        return false;
      }
      if (!filter) return true;
      return (
        (ev.ip || '').toLowerCase().includes(filter) ||
        (ev.signature || '').toLowerCase().includes(filter) ||
        (ev.details || '').toLowerCase().includes(filter)
      );
    });

    const hash = `${state.sevFilter}|${filter}|${list.length}|${list[0]?.ts || 0}|${list[0]?.ip || ''}`;
    if (hash === state.lastEventsHash) return;
    state.lastEventsHash = hash;

    if (list.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Chưa ghi nhận sự kiện chặn nào phù hợp với bộ lọc hiện tại.</td></tr>`;
      return;
    }

    tbody.innerHTML = list.map((ev) => {
      const sevClass = ev.level === 'CRITICAL' || ev.level === 'HIGH' ? 'pill-red' : 'pill-amber';
      return `
        <tr>
          <td class="mono cell-sub">${escapeHtml(ev.timestamp)}</td>
          <td><span class="pill-tag ${sevClass}">${escapeHtml(ev.level)}</span></td>
          <td class="mono" style="font-weight:600;">${escapeHtml(ev.ip)}</td>
          <td><span class="pill-tag pill-blue mono">${escapeHtml(ev.signature)}</span></td>
          <td class="cell-sub">${escapeHtml(ev.details)}</td>
          <td class="col-right">
            <button type="button" class="btn btn-danger btn-xs" data-quick-ban="${escapeHtml(ev.ip)}">Chặn IP</button>
          </td>
        </tr>
      `;
    }).join('');

    tbody.querySelectorAll('[data-quick-ban]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const ip = btn.getAttribute('data-quick-ban');
        await updateACL('blacklist', 'add', ip, 'Chặn nhanh từ Nhật ký');
      });
    });
  }

  async function loadACL() {
    try {
      const res = await apiFetch('/api/acl');
      const data = await res.json();
      if (!data.ok) return;
      renderACLLists(data.whitelist || [], data.blacklist || []);
    } catch {}
  }

  function renderACLLists(wl, bl) {
    if ($('#wlBadgeCount')) $('#wlBadgeCount').textContent = String(wl.length);
    if ($('#blBadgeCount')) $('#blBadgeCount').textContent = String(bl.length);

    const wlBox = $('#whitelistContainer');
    if (wlBox) {
      wlBox.innerHTML = wl.length === 0
        ? `<div class="empty-state" style="padding:18px;">Danh sách Whitelist đang trống.</div>`
        : wl.map((ip) => `
          <div class="acl-row">
            <span class="acl-target mono">${escapeHtml(ip)}</span>
            ${ip !== '127.0.0.1' && ip !== '::1'
              ? `<button type="button" class="btn btn-secondary btn-xs" data-remove-wl="${escapeHtml(ip)}">Gỡ</button>`
              : `<span class="pill-tag">Hệ thống</span>`}
          </div>
        `).join('');
    }

    const blBox = $('#blacklistContainer');
    if (blBox) {
      blBox.innerHTML = bl.length === 0
        ? `<div class="empty-state" style="padding:18px;">Chưa có IP nào trong danh sách cấm.</div>`
        : bl.map((item) => `
          <div class="acl-row">
            <div class="acl-info">
              <span class="acl-target mono">${escapeHtml(item.target)}</span>
              ${item.reason ? `<span class="acl-reason">${escapeHtml(item.reason)}</span>` : ''}
            </div>
            <button type="button" class="btn btn-secondary btn-xs" data-remove-bl="${escapeHtml(item.target)}">Gỡ chặn</button>
          </div>
        `).join('');
    }

    $$('[data-remove-wl]').forEach((b) => {
      b.addEventListener('click', () => updateACL('whitelist', 'remove', b.getAttribute('data-remove-wl')));
    });
    $$('[data-remove-bl]').forEach((b) => {
      b.addEventListener('click', () => updateACL('blacklist', 'remove', b.getAttribute('data-remove-bl')));
    });
  }

  async function updateACL(list, action, target, reason = '') {
    const res = await apiFetch('/api/acl', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ list, action, target, reason })
    });
    const data = await res.json();
    if (data.ok) {
      showToast(`${action === 'remove' ? 'Đã gỡ' : 'Đã thêm'} ${target} (${list})`);
      renderACLLists(data.whitelist || [], data.blacklist || []);
      fetchOverview();
    } else {
      showToast(data.error || 'Thao tác ACL thất bại', true);
    }
  }

  function initACLControls() {
    $('#addWhitelistForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const target = $('#wlTargetInput')?.value?.trim();
      if (!target) return;
      await updateACL('whitelist', 'add', target);
      $('#wlTargetInput').value = '';
    });

    $('#addBlacklistForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const target = $('#blTargetInput')?.value?.trim();
      const reason = $('#blReasonInput')?.value?.trim();
      if (!target) return;
      await updateACL('blacklist', 'add', target, reason);
      $('#blTargetInput').value = '';
      $('#blReasonInput').value = '';
    });

    $('#btnClearEvents')?.addEventListener('click', async () => {
      await apiFetch('/api/events/clear', { method: 'POST' });
      state.lastEventsHash = '';
      showToast('Đã xóa nhật ký sự kiện');
      fetchOverview();
    });

    $('#eventFilterInput')?.addEventListener('input', () => {
      state.lastEventsHash = '';
      renderThreatStream(state.events);
    });
  }

  // HiDPI 180-Second Traffic Chart
  function initTrafficChartEvents() {
    const canvas = $('#trafficCanvas');
    const tooltip = $('#chartTooltip');
    if (!canvas || !tooltip) return;

    canvas.addEventListener('mousemove', (e) => {
      const rect = canvas.getBoundingClientRect();
      const pts = state.history || [];
      if (!pts.length || rect.width <= 0) return;
      const relX = Math.min(1, Math.max(0, (e.clientX - rect.left - 58) / Math.max(1, rect.width - 76)));
      const idx = Math.min(pts.length - 1, Math.max(0, Math.round(relX * (pts.length - 1))));
      state.hoverIndex = idx;
      drawTrafficChart();

      const pt = pts[idx];
      if (pt) {
        tooltip.classList.remove('hidden');
        tooltip.style.left = `${Math.min(rect.width - 175, Math.max(12, e.clientX - rect.left + 14))}px`;
        tooltip.style.top = '12px';
        tooltip.innerHTML = `
          <div class="tt-time mono">${escapeHtml(pt.time)}</div>
          <div class="tt-row"><span>Vào (RX)</span><strong class="mono" style="color:#4ade80">${formatUnitValue(pt, 'in')}</strong></div>
          <div class="tt-row"><span>Ra (TX)</span><strong class="mono" style="color:#38bdf8">${formatUnitValue(pt, 'out')}</strong></div>
          <div class="tt-row"><span>Chặn</span><strong class="mono" style="color:#f87171">${formatNumber(pt.blocked)}/s</strong></div>
        `;
      }
    });

    canvas.addEventListener('mouseleave', () => {
      state.hoverIndex = -1;
      tooltip.classList.add('hidden');
      drawTrafficChart();
    });

    window.addEventListener('resize', drawTrafficChart);
  }

  function formatUnitValue(pt, dir) {
    if (state.unit === 'pps') {
      return `${formatNumber(dir === 'in' ? pt.pps_in : pt.pps_out)} pkt/s`;
    }
    const mbps = Number(dir === 'in' ? pt.mbps_in : pt.mbps_out) || 0;
    if (state.unit === 'gbps') return `${(mbps / 1000).toFixed(4)} Gbps`;
    return `${mbps.toFixed(2)} Mbps`;
  }

  function getPointScalar(pt, dir) {
    if (state.unit === 'pps') return dir === 'in' ? (pt.pps_in || 0) : (pt.pps_out || 0);
    const mbps = dir === 'in' ? (pt.mbps_in || 0) : (pt.mbps_out || 0);
    return state.unit === 'gbps' ? mbps / 1000 : mbps;
  }

  function drawTrafficChart() {
    const canvas = $('#trafficCanvas');
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.round(rect.width);
    const h = Math.round(rect.height);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }

    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const padL = 56;
    const padR = 20;
    const padT = 18;
    const padB = 28;
    const plotW = Math.max(1, w - padL - padR);
    const plotH = Math.max(1, h - padT - padB);

    const pts = state.history || [];
    let maxVal = 1;
    pts.forEach((p) => {
      maxVal = Math.max(maxVal, getPointScalar(p, 'in'), getPointScalar(p, 'out'));
    });
    maxVal *= 1.15;

    // Horizontal grid + Y labels
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.1)';
    ctx.lineWidth = 1;
    ctx.fillStyle = '#64748b';
    ctx.font = '11px "JetBrains Mono", monospace';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';

    for (let i = 0; i <= 4; i++) {
      const y = Math.round(padT + (plotH * i) / 4) + 0.5;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(w - padR, y);
      ctx.stroke();

      const labelVal = maxVal * (1 - i / 4);
      const txt = state.unit === 'pps'
        ? String(Math.round(labelVal))
        : (state.unit === 'gbps' ? labelVal.toFixed(3) : labelVal.toFixed(1));
      ctx.fillText(txt, padL - 10, y);
    }

    if (pts.length < 2) return;

    // Responsive X-axis time ticks (prevents label collisions on mobile & right-edge clipping)
    ctx.textBaseline = 'top';
    const maxTicks = w < 460 ? 3 : (w < 760 ? 4 : 6);
    const tickCount = Math.min(maxTicks, pts.length);
    for (let i = 0; i < tickCount; i++) {
      const idx = Math.round((i / (tickCount - 1)) * (pts.length - 1));
      const x = padL + (idx / (pts.length - 1)) * plotW;
      ctx.textAlign = i === 0 ? 'left' : (i === tickCount - 1 ? 'right' : 'center');
      ctx.fillText(pts[idx].time || '', x, padT + plotH + 8);
    }

    const plotCurve = (dir, stroke, fillTop) => {
      ctx.beginPath();
      pts.forEach((p, idx) => {
        const x = padL + (idx / (pts.length - 1)) * plotW;
        const y = padT + plotH - (getPointScalar(p, dir) / maxVal) * plotH;
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 2;
      ctx.lineJoin = 'round';
      ctx.stroke();

      ctx.lineTo(padL + plotW, padT + plotH);
      ctx.lineTo(padL, padT + plotH);
      ctx.closePath();
      const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
      grad.addColorStop(0, fillTop);
      grad.addColorStop(1, 'rgba(13, 18, 29, 0)');
      ctx.fillStyle = grad;
      ctx.fill();
    };

    plotCurve('out', '#38bdf8', 'rgba(56, 189, 248, 0.16)');
    plotCurve('in', '#22c55e', 'rgba(34, 197, 94, 0.22)');

    // Hover crosshair & point markers
    if (state.hoverIndex >= 0 && state.hoverIndex < pts.length) {
      const pt = pts[state.hoverIndex];
      const hx = padL + (state.hoverIndex / (pts.length - 1)) * plotW;
      ctx.strokeStyle = 'rgba(148, 163, 184, 0.4)';
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 4]);
      ctx.beginPath();
      ctx.moveTo(hx, padT);
      ctx.lineTo(hx, padT + plotH);
      ctx.stroke();
      ctx.setLineDash([]);

      [
        { dir: 'out', color: '#38bdf8' },
        { dir: 'in', color: '#22c55e' }
      ].forEach(({ dir, color }) => {
        const py = padT + plotH - (getPointScalar(pt, dir) / maxVal) * plotH;
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(hx, py, 4, 0, Math.PI * 2);
        ctx.fill();
        ctx.strokeStyle = '#0d121d';
        ctx.lineWidth = 1.5;
        ctx.stroke();
      });
    }
  }

  window.addEventListener('DOMContentLoaded', () => {
    initTabs();
    initSegmentedControls();
    initConfigControls();
    initRouteProvisioningForm();
    initLookupForm();
    initACLControls();
    initTrafficChartEvents();
    updateTunnelPreview();
    fetchOverview();
    setInterval(fetchOverview, 1200);
  });
})();
