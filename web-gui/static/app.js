/* ==========================================================================
   WEB-XPLOIT // RED TEAM WORKSTATION v3.1.0 — app.js
   Full auto-recon (subdomains, CDN/proxy, owner/WHOIS, open ports),
   3-pane vertical split console, parallel automated/manual execution,
   CLI interface prompt before full auto, past attacks & backdoor memory.
   ========================================================================== */

(() => {
  if (window.__WIRED_INITIALIZED__) return;
  window.__WIRED_INITIALIZED__ = true;

  const $ = (id) => document.getElementById(id);

  const PAGE_TITLES = {
    recon: 'Recon & Auto-Scan',
    history: 'Past Attacks',
    attacks: 'Exploit Suite',
    parallel: 'Parallel Runner',
    dirmap: 'Directory Spider',
    origin: 'CDN Bypass',
    backdoors: 'Backdoor Memory',
    postaccess: 'Post-Access Control',
    artifacts: 'Artifacts & File Intel',
    terminal: '3-Pane Console',
    about: 'System Specs',
  };

  const state = {
    activePage: 'recon',
    target: { host: 'localhost', port: 80, service: 'http', is_cdn: false, discoveredPorts: 0 },
    allAttacks: {},
    currentCategory: 'all',
    currentSeverity: 'all',
    paneLines: [[], [], []],
    activeFilter: 'all',
    dirmapHits: [],
    dirmapStatusFilter: 'all',
    subdomains: [],
    historyCache: [],
    backdoorsCache: [],
    autoScroll: true,
    isBusy: false,
    downloads: {},
    currentDownloadHost: '',
    currentDownloadSubdir: 'all',
    activeAccessPoint: null,
    accessPointsCache: [],
    slots: [
      { busy: false },
      { busy: false },
      { busy: false },
    ],
  };

  /* ========================================================================
     Utilities
     ======================================================================== */
  function escapeHtml(str) {
    if (str == null) return '';
    return String(str)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
  }

  function showToast(message, type = 'info') {
    const stack = $('toastStack');
    if (!stack) return;
    const t = document.createElement('div');
    t.className = `toast ${type}`;
    t.textContent = message;
    stack.appendChild(t);
    setTimeout(() => { t.style.opacity = '0'; t.style.transition = 'opacity 0.2s ease'; setTimeout(() => t.remove(), 220); }, 3200);
  }

  function openSidebar() { document.body.classList.add('sidebar-open'); }
  function closeSidebar() { document.body.classList.remove('sidebar-open'); }

  /* ========================================================================
     Navigation
     ======================================================================== */
  function initNavigation() {
    document.querySelectorAll('.nav-tab').forEach((tab) => {
      tab.addEventListener('click', () => navigateToPage(tab.getAttribute('data-page')));
    });
  }

  function navigateToPage(pageId) {
    if (!pageId) return;
    state.activePage = pageId;
    closeSidebar();

    document.querySelectorAll('.nav-tab').forEach((t) => {
      const active = t.getAttribute('data-page') === pageId;
      t.classList.toggle('active', active);
      t.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    document.querySelectorAll('.page-view').forEach((v) => {
      v.classList.toggle('active', v.id === `view-${pageId}`);
    });
    if ($('pageTitleCrumb')) $('pageTitleCrumb').textContent = PAGE_TITLES[pageId] || pageId;

    if (pageId === 'attacks' && !Object.keys(state.allAttacks).length) loadAttacksList();
    else if (pageId === 'artifacts') loadDownloadsList();
    else if (pageId === 'history') loadHistory();
    else if (pageId === 'backdoors') loadBackdoors();
    else if (pageId === 'parallel') initParallelSlotAttacks();
    else if (pageId === 'postaccess') {
      if ($('paHost') && !$('paHost').value && state.target.host) $('paHost').value = state.target.host;
      if ($('paHost') && $('paHost').value) paLoadPoints();
    } else if (pageId === 'dirmap') {
      if ($('dirmapUrlInput') && !$('dirmapUrlInput').value) {
        $('dirmapUrlInput').value = `http://${state.target.host || 'localhost'}`;
      }
    } else if (pageId === 'origin') {
      if ($('originDomainInput') && !$('originDomainInput').value) {
        $('originDomainInput').value = state.target.host || 'localhost';
      }
    }
  }

  /* ========================================================================
     Boot Overlay
     ======================================================================== */
  function initWiredIntro() {
    const loader = $('wiredLoader');
    const pBar = $('wiredProgressBar');
    const pPercent = $('wiredPercent');
    const pMsg = $('wiredStatusMsg');
    const bootLog = $('wiredBootLog');
    const btnSkip = $('btnSkipWired');
    let timer = null;

    function dismissLoader() {
      if (timer) clearInterval(timer);
      if (loader) {
        loader.classList.add('fade-out');
        setTimeout(() => { if (loader) loader.style.display = 'none'; }, 420);
      }
    }

    function runSequence() {
      if (!loader) return;
      loader.style.display = 'flex';
      loader.classList.remove('fade-out');
      if (bootLog) bootLog.innerHTML = '';
      let progress = 0, lineIdx = 0;
      const lines = ['> INITIATING WIRED PROTOCOL LINK...', '> MOUNTING 3-PANE DISPATCH STREAM...', '> SYNCHRONIZING TARGET MEMORY...', '> WORKSTATION READY.'];
      timer = setInterval(() => {
        progress = Math.min(100, progress + 18);
        if (pBar) pBar.style.width = `${progress}%`;
        if (pPercent) pPercent.textContent = `${progress}%`;
        if (progress >= (lineIdx + 1) * 24 && lineIdx < lines.length && bootLog) {
          const item = document.createElement('div');
          item.textContent = lines[lineIdx++];
          bootLog.appendChild(item);
        }
        if (progress >= 100) {
          if (pMsg) pMsg.textContent = 'ACCESS GRANTED';
          clearInterval(timer);
          setTimeout(dismissLoader, 300);
        }
      }, 65);
    }

    if (btnSkip) btnSkip.onclick = dismissLoader;
    window._runBootSequence = runSequence;
  }

  /* ========================================================================
     Telemetry
     ======================================================================== */
  function updateTelemetry() {
    const host = state.target.host || 'localhost';
    if ($('hudTargetVal')) $('hudTargetVal').textContent = host;
    if ($('sidebarTargetDisplay')) $('sidebarTargetDisplay').textContent = host;
    if ($('reconHostInput') && !$('reconHostInput').matches(':focus')) $('reconHostInput').value = host;
    if ($('attackTargetHostVal')) $('attackTargetHostVal').textContent = host;
    if ($('statTargetVal')) $('statTargetVal').textContent = host;
    if ($('statTargetStatus')) {
      $('statTargetStatus').textContent = state.isBusy ? 'TASK ACTIVE' : 'ONLINE / READY';
      $('statTargetStatus').style.color = state.isBusy ? 'var(--crimson)' : 'var(--emerald)';
    }
    if ($('statCdnVal')) {
      $('statCdnVal').textContent = state.target.is_cdn ? 'PROXIED / CDN' : 'DIRECT TARGET';
      $('statCdnVal').style.color = state.target.is_cdn ? 'var(--amber)' : 'var(--cyan)';
    }
    if ($('statPortsVal')) {
      const n = state.target.discoveredPorts;
      $('statPortsVal').textContent = `${n} PORT${n === 1 ? '' : 'S'} OPEN`;
    }
  }

  function setTargetHost(h, runAuto = true) {
    const cleaned = String(h || '').replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].trim();
    if (!cleaned) return;
    state.target.host = cleaned;
    state.target.is_cdn = false;
    state.target.discoveredPorts = 0;
    if ($('dirmapUrlInput')) $('dirmapUrlInput').value = `http://${cleaned}`;
    if ($('originDomainInput')) $('originDomainInput').value = cleaned;
    if ($('paHost')) $('paHost').value = cleaned;
    if ($('parallelTargetHost')) $('parallelTargetHost').value = cleaned;
    if ($('fullAutoTarget')) $('fullAutoTarget').textContent = cleaned;
    updateTelemetry();
    renderDiscoveredServices([]);
    renderSubdomains([]);
    appendTerminalLine(`[+] Active target set to: ${cleaned}`, 'info', 0);
    showToast(`Target → ${cleaned}`, 'success');
    if (runAuto) triggerAutoRecon(cleaned);
  }

  function setHostPreset(h) { setTargetHost(h, true); }

  /* ========================================================================
     Auto-Recon Pipeline (Subdomains + CDN/Proxy + Domain/Owner + Ports)
     ======================================================================== */
  async function triggerAutoRecon(host) {
    const panel = $('autoReconPanel');
    if (panel) panel.classList.remove('hidden');

    ['step-cdn', 'step-whois', 'step-subdomain', 'step-ports'].forEach((id) => setStepState(id, 'running'));
    [0, 1, 2].forEach((s) => setSlotStatus(s, 'BUSY'));
    setBusy(true, 'AUTO-RECON');

    const profile = document.querySelector('input[name="scanProfile"]:checked')?.value || 'all';
    try {
      const res = await fetch('/api/auto_recon', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host, profile }),
      });
      const data = await res.json();
      if (data.error) {
        showToast(data.error, 'error');
        ['step-cdn', 'step-whois', 'step-subdomain', 'step-ports'].forEach((id) => setStepState(id, 'fail'));
        onTaskFinished();
      } else {
        appendTerminalLine(`[recon] Auto-recon started (3 parallel workers) for ${host}`, 'system', 0);
      }
    } catch (err) {
      showToast(`Auto-recon error: ${err.message}`, 'error');
      onTaskFinished();
    }
  }

  function setStepState(stepId, stepState) {
    const el = $(stepId);
    if (!el) return;
    el.classList.remove('done', 'running', 'fail');
    const icon = el.querySelector('.step-icon');
    if (stepState === 'done') { el.classList.add('done'); if (icon) icon.textContent = '✓'; }
    else if (stepState === 'running') { el.classList.add('running'); if (icon) icon.textContent = '⟳'; }
    else if (stepState === 'fail') { el.classList.add('fail'); if (icon) icon.textContent = '✗'; }
  }

  function renderDomainInfoCard(data) {
    const card = $('domainInfoCard');
    if (!card) return;
    card.classList.remove('hidden');

    if ($('dciIp')) $('dciIp').textContent = (data.all_ips && data.all_ips.length > 1) ? `${data.ip} (+${data.all_ips.length - 1})` : (data.ip || '—');

    const cdnBadge = $('dciCdnBadge');
    const isProxied = Boolean(data.proxied || data.is_cdn);
    state.target.is_cdn = isProxied;
    if (cdnBadge) {
      cdnBadge.classList.toggle('proxied', isProxied);
      cdnBadge.textContent = isProxied ? `PROXIED (${data.cdn_name || 'CDN'})` : 'DIRECT / UNPROXIED';
    }
    if ($('cdnAlert')) $('cdnAlert').classList.toggle('hidden', !isProxied);

    const w = data.whois || {};
    if ($('dciOwnerChip')) {
      $('dciOwnerChip').textContent = `Owner: ${w.owner || w.registrar || 'Private / Redacted'}`;
    }

    const whoisGrid = $('dciWhois');
    if (whoisGrid) {
      const cells = [
        { k: 'Domain Owner / Org', v: w.owner || 'Private / Redacted' },
        { k: 'Registrar', v: w.registrar || 'Unknown' },
        { k: 'Created', v: w.creation_date ? String(w.creation_date).slice(0, 10) : '—' },
        { k: 'Expires', v: w.expiry_date ? String(w.expiry_date).slice(0, 10) : '—' },
        { k: 'Country', v: w.country || '—' },
        { k: 'CDN / Proxy', v: isProxied ? (data.cdn_name || 'Proxied') : 'Direct Host' },
      ];
      whoisGrid.innerHTML = cells.map((c) => `
        <div class="domain-meta-item">
          <div class="domain-meta-k">${escapeHtml(c.k)}</div>
          <div class="domain-meta-v">${escapeHtml(c.v)}</div>
        </div>
      `).join('');
    }

    const dnsEl = $('dciDns');
    if (dnsEl) {
      const dns = data.dns || {};
      const parts = [];
      if (w.name_servers && w.name_servers.length) parts.push(`NS: ${w.name_servers.slice(0, 3).map(escapeHtml).join(', ')}`);
      else if (dns.ns && dns.ns.length) parts.push(`NS: ${dns.ns.slice(0, 3).map(escapeHtml).join(', ')}`);
      if (dns.mx && dns.mx.length) parts.push(`MX: ${dns.mx.slice(0, 2).map(escapeHtml).join(', ')}`);
      if (data.cdn_evidence && data.cdn_evidence.length) parts.push(`Proof: ${escapeHtml(data.cdn_evidence[0])}`);
      dnsEl.textContent = parts.join('   |   ') || 'No additional DNS records returned';
    }

    setStepState('step-cdn', 'done');
    setStepState('step-whois', 'done');
    updateTelemetry();
  }

  function renderSubdomains(items) {
    state.subdomains = Array.isArray(items) ? items : [];
    const card = $('subdomainsCard');
    const tbody = $('subdomainsTbody');
    const badge = $('subdomainCountBadge');
    if (!tbody) return;

    if (card && state.subdomains.length > 0) card.classList.remove('hidden');
    if (badge) badge.textContent = `${state.subdomains.length} FOUND`;

    const q = ($('subdomainSearchInput')?.value || '').toLowerCase().trim();
    const filtered = state.subdomains.filter((s) => !q || (s.subdomain || '').toLowerCase().includes(q) || (s.ip || '').includes(q));

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No subdomains matched or domain has none.</td></tr>';
      return;
    }

    tbody.innerHTML = '';
    filtered.forEach((s) => {
      const st = s.http_status || 0;
      const cls = st >= 200 && st < 300 ? 'ok' : st >= 300 && st < 400 ? 'redirect' : st >= 400 ? 'warn' : '';
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><strong style="font-family:var(--font-mono); color:var(--cyan);">${escapeHtml(s.subdomain)}</strong></td>
        <td style="font-family:var(--font-mono);">${escapeHtml(s.ip || '—')}</td>
        <td>${st ? `<span class="status-tag ${cls}">${st}</span>` : '<span class="sub-hint">—</span>'}</td>
        <td><span class="badge badge-purple">${escapeHtml(s.source || 'dns')}</span></td>
        <td><button class="btn btn-mini btn-cyan" onclick="window.setTargetHost('${escapeHtml(s.subdomain)}')">Scan Subdomain</button></td>
      `;
      tbody.appendChild(tr);
    });
  }

  /* ========================================================================
     Target Management & Manual Scanner
     ======================================================================== */
  function initTargetManagement() {
    const hostInput = $('reconHostInput');
    const btnSet = $('btnSetTarget');
    const targetChip = $('hudTargetChip');
    const subSearch = $('subdomainSearchInput');

    if (btnSet) btnSet.onclick = () => { const v = (hostInput?.value || '').trim(); if (v) setTargetHost(v, true); };
    if (hostInput) hostInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { const v = (hostInput.value || '').trim(); if (v) setTargetHost(v, true); } });
    if (targetChip) targetChip.onclick = () => { navigateToPage('recon'); if (hostInput) { hostInput.focus(); hostInput.select(); } };
    if (subSearch) subSearch.addEventListener('input', () => renderSubdomains(state.subdomains));
  }

  function initScanner() {
    const btnScan = $('btnStartScan');
    if (btnScan) {
      btnScan.onclick = async () => {
        const host = ($('reconHostInput')?.value || state.target.host || '').trim();
        if (!host) { showToast('Please enter a target hostname or IP.', 'warn'); return; }
        if (host !== state.target.host) setTargetHost(host, false);
        const profile = document.querySelector('input[name="scanProfile"]:checked')?.value || 'all';
        setBusy(true, 'PORT SCAN');
        setStepState('step-ports', 'running');
        btnScan.disabled = true;
        btnScan.textContent = 'Scanning...';
        appendTerminalLine(`[>] Initiating port probe on ${state.target.host} (${profile})...`, 'info', 2);
        try {
          const res = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ host: state.target.host, profile }),
          });
          const data = await res.json();
          if (data.error) { appendTerminalLine(`[-] Scan error: ${data.error}`, 'error'); showToast(data.error, 'error'); onTaskFinished(); }
          else { showToast(`Port scan started on ${state.target.host}`, 'info'); }
        } catch (err) { appendTerminalLine(`[-] Scan failed: ${err.message}`, 'error'); onTaskFinished(); }
      };
    }
    renderDiscoveredServices([]);
  }

  function renderDiscoveredServices(targets, is_cdn = false) {
    const container = $('serviceCardsContainer');
    const badge = $('serviceCountBadge');
    const cdnAlert = $('cdnAlert');
    if (is_cdn) state.target.is_cdn = true;
    state.target.discoveredPorts = targets ? targets.length : 0;
    updateTelemetry();
    if (cdnAlert && state.target.is_cdn) cdnAlert.classList.remove('hidden');
    if (badge) badge.textContent = `${state.target.discoveredPorts} SERVICE${state.target.discoveredPorts === 1 ? '' : 'S'}`;
    if (!container) return;

    if (!targets || !targets.length) {
      container.innerHTML = `<div class="empty-state"><p style="color:var(--text-primary);font-weight:600;">Target Surface Standby: ${escapeHtml(state.target.host)}</p><p class="sub-hint">Enter a domain above to auto-run subdomains, CDN check, owner WHOIS &amp; port scan.</p><div class="common-ports-preview"><div class="preview-grid"><div class="preview-port-chip"><strong>80/443</strong><span class="sub-hint">HTTP/S</span></div><div class="preview-port-chip"><strong>3306</strong><span class="sub-hint">MySQL</span></div><div class="preview-port-chip"><strong>22</strong><span class="sub-hint">SSH</span></div><div class="preview-port-chip"><strong>21</strong><span class="sub-hint">FTP</span></div><div class="preview-port-chip"><strong>6379</strong><span class="sub-hint">Redis</span></div><div class="preview-port-chip"><strong>5432</strong><span class="sub-hint">PostgreSQL</span></div></div></div></div>`;
      return;
    }

    container.innerHTML = '';
    targets.forEach((t) => {
      const card = document.createElement('div');
      card.className = 'service-card';
      const ver = t.version && t.version !== 'Unknown' ? t.version : 'Service online';
      const isWeb = t.service.toLowerCase().includes('http') || [80, 443, 8080, 8443, 8000, 5000].includes(t.port);
      card.innerHTML = `<div class="service-card-top"><span class="service-name">${escapeHtml(t.service.toUpperCase())}</span><span class="service-port">PORT ${t.port}</span></div><div class="service-banner" title="${escapeHtml(ver)}">${escapeHtml(ver)}</div><div class="service-actions"><button class="btn btn-mini btn-cyan" onclick="window.quickAttackService('${escapeHtml(t.service)}', ${t.port})">Attack</button>${isWeb ? `<button class="btn btn-mini btn-outline" onclick="window.quickDirMapService('${escapeHtml(t.service)}', ${t.port})">Dir Map</button>` : ''}</div>`;
      container.appendChild(card);
    });
    setStepState('step-ports', 'done');
  }

  function quickDirMapService(service, port) {
    state.target.service = service; state.target.port = port;
    const scheme = service.toLowerCase() === 'https' || port === 443 ? 'https' : 'http';
    const portSuffix = port === 80 || port === 443 ? '' : `:${port}`;
    if ($('dirmapUrlInput')) $('dirmapUrlInput').value = `${scheme}://${state.target.host}${portSuffix}`;
    navigateToPage('dirmap');
  }

  function quickAttackService(service, port) {
    state.target.service = service; state.target.port = port;
    navigateToPage('attacks');
    if (service.includes('http') || port === 80 || port === 443) selectCategoryTab('web');
    else if (['mysql', 'redis', 'postgres', 'mssql'].some((s) => service.includes(s)) || [3306, 6379, 5432, 1433].includes(port)) selectCategoryTab('db');
    else if (service.includes('ssh') || service.includes('ftp')) selectCategoryTab('auth');
  }

  /* ========================================================================
     Exploit Suite
     ======================================================================== */
  function initAttacksSuite() {
    document.querySelectorAll('.cat-tab').forEach((tab) => {
      tab.addEventListener('click', () => selectCategoryTab(tab.getAttribute('data-cat')));
    });
    document.querySelectorAll('#severityFilters .filter-pill').forEach((pill) => {
      pill.addEventListener('click', () => {
        document.querySelectorAll('#severityFilters .filter-pill').forEach((p) => p.classList.remove('active'));
        pill.classList.add('active');
        state.currentSeverity = pill.getAttribute('data-sev');
        renderAttacksList();
      });
    });
    const searchInput = $('attackSearchInput');
    if (searchInput) searchInput.addEventListener('input', renderAttacksList);
    loadAttacksList();
  }

  function selectCategoryTab(cat) {
    state.currentCategory = cat || 'all';
    document.querySelectorAll('.cat-tab').forEach((t) => { t.classList.toggle('active', t.getAttribute('data-cat') === state.currentCategory); });
    renderAttacksList();
  }

  async function loadAttacksList() {
    try {
      const res = await fetch('/api/all_attacks');
      const data = await res.json();
      state.allAttacks = data.categories || {};
      let totalCount = 0;
      Object.keys(state.allAttacks).forEach((catKey) => {
        const len = (state.allAttacks[catKey].items || state.allAttacks[catKey].attacks || []).length;
        totalCount += len;
        if ($(`catCount-${catKey}`)) $(`catCount-${catKey}`).textContent = len;
      });
      if ($('catCount-all')) $('catCount-all').textContent = totalCount;
      if ($('navAttackCountBadge')) $('navAttackCountBadge').textContent = totalCount;
      if ($('statAttacksVal')) $('statAttacksVal').textContent = `${data.total || totalCount} READY`;
      renderAttacksList();
      populateSlotAttackDropdowns();
    } catch (err) { appendTerminalLine(`[-] Failed to load exploit catalog: ${err.message}`, 'error'); }
  }

  function renderAttacksList() {
    const container = $('attacksCardsGrid');
    if (!container) return;
    const query = ($('attackSearchInput')?.value || '').toLowerCase().trim();
    container.innerHTML = '';
    let count = 0;

    Object.keys(state.allAttacks).forEach((catKey) => {
      if (state.currentCategory !== 'all' && state.currentCategory !== catKey) return;
      const items = state.allAttacks[catKey].items || state.allAttacks[catKey].attacks || [];
      items.forEach((item) => {
        const name = item.name || item.label || '';
        const id = item.id || item.value || '';
        const desc = item.desc || item.brief || '';
        const sev = item.severity || 'Info';
        if (state.currentSeverity !== 'all' && sev !== state.currentSeverity) return;
        if (query && !name.toLowerCase().includes(query) && !desc.toLowerCase().includes(query) && !id.toLowerCase().includes(query)) return;
        count++;
        const bc = sev === 'Critical' ? 'badge-red' : sev === 'High' ? 'badge-amber' : sev === 'Medium' ? 'badge-cyan' : 'badge-purple';
        const card = document.createElement('div');
        card.className = 'attack-card';
        card.innerHTML = `<div class="attack-card-header"><span class="attack-name">${escapeHtml(name)}</span><span class="badge ${bc}">${escapeHtml(sev)}</span></div><p class="attack-desc">${escapeHtml(desc)}</p><div class="attack-meta"><span class="attack-id-tag">${escapeHtml(id)}</span><button class="btn btn-mini btn-outline" onclick="window.openAttackModal('${escapeHtml(id)}', '${escapeHtml(name)}')">Configure &amp; Run</button></div>`;
        container.appendChild(card);
      });
    });

    if (count === 0) container.innerHTML = '<p class="sub-hint" style="grid-column:1/-1; text-align:center; padding:36px;">No exploit modules match your current filter.</p>';
  }

  let currentSelectedAttack = null;

  function openAttackModal(attackId, attackName) {
    currentSelectedAttack = attackId;
    const modal = $('attackModal');
    if (!modal) return;
    if ($('modalAttackTitle')) $('modalAttackTitle').textContent = `Launch: ${attackName}`;
    if ($('modalTargetHost')) $('modalTargetHost').value = state.target.host || 'localhost';
    if ($('modalTargetPort')) $('modalTargetPort').value = state.target.port || 80;
    if ($('modalTargetService')) $('modalTargetService').value = state.target.service || 'http';
    modal.classList.remove('hidden');
    if ($('modalHttpPath')) $('modalHttpPath').focus();
  }

  function closeAttackModal() {
    if ($('attackModal')) $('attackModal').classList.add('hidden');
    currentSelectedAttack = null;
  }

  async function executeModalAttack() {
    if (!currentSelectedAttack) return;
    const atkId = currentSelectedAttack;
    const host = ($('modalTargetHost')?.value || state.target.host || 'localhost').trim();
    const port = parseInt($('modalTargetPort')?.value || '0', 10);
    const service = ($('modalTargetService')?.value || 'http').trim();
    const httpPath = ($('modalHttpPath')?.value || '').trim();
    const customParam = ($('modalCustomParam')?.value || '').trim();
    const slotVal = $('modalSlotSelect')?.value;
    const slotIdx = slotVal !== '' && slotVal != null ? parseInt(slotVal, 10) : 0;
    closeAttackModal();

    setSlotStatus(slotIdx, 'BUSY');
    setBusy(true, atkId.toUpperCase());
    appendTerminalLine(`\n[>] EXECUTING: ${atkId} → ${host}:${port}`, 'system', slotIdx);
    showToast(`Started ${atkId} in Section ${slotIdx + 1}`, 'info');

    try {
      const res = await fetch('/api/attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host, port, service, attack: atkId, slot: slotIdx, config: { http_path: httpPath, http_params: customParam } }),
      });
      const data = await res.json();
      if (data.error) { appendTerminalLine(`[-] Exploit failed: ${data.error}`, 'error', slotIdx); showToast(data.error, 'error'); onTaskFinished(slotIdx); }
    } catch (err) { appendTerminalLine(`[-] Request error: ${err.message}`, 'error', slotIdx); onTaskFinished(slotIdx); }
  }

  /* ========================================================================
     Full Auto Confirm Modal (CLI Interface vs Parallel Web GUI)
     ======================================================================== */
  async function openFullAutoConfirm() {
    const host = state.target.host || 'localhost';
    if ($('fullAutoTarget')) $('fullAutoTarget').textContent = host;
    if ($('fullAutoModal')) $('fullAutoModal').classList.remove('hidden');
    if ($('fullAutoConfirmInput')) {
      $('fullAutoConfirmInput').value = '';
      setTimeout(() => $('fullAutoConfirmInput').focus(), 50);
    }
    onFullAutoModeChange();
    // Pre-fetch CLI command preview
    try {
      const res = await fetch('/api/launch_cli', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host, dry_run: true }),
      });
      const data = await res.json();
      if (data.command && $('fullAutoCliCommandText')) $('fullAutoCliCommandText').textContent = data.command;
    } catch (e) {}
  }

  function closeFullAutoConfirm() {
    if ($('fullAutoModal')) $('fullAutoModal').classList.add('hidden');
  }

  function onFullAutoModeChange() {
    const mode = document.querySelector('input[name="fullAutoMode"]:checked')?.value || 'gui_parallel';
    const workersBox = $('fullAutoParallelWorkersBox');
    const cliBox = $('fullAutoCliPreviewBox');
    const btn = $('btnConfirmFullAuto');
    if (workersBox) workersBox.classList.toggle('hidden', mode !== 'gui_parallel');
    if (cliBox) cliBox.classList.toggle('hidden', mode !== 'cli');
    if (btn) btn.textContent = mode === 'cli' ? '⌨ Launch CLI Interface' : '🔥 Launch Parallel Full Auto';
  }

  function copyFullAutoCliCmd() {
    const cmd = $('fullAutoCliCommandText')?.textContent || 'python3 main.py';
    navigator.clipboard.writeText(cmd).then(() => showToast('CLI command copied!', 'success'));
  }

  async function confirmFullAuto() {
    const input = ($('fullAutoConfirmInput')?.value || 'Y').trim().toUpperCase();
    if (input === 'N' || input === 'NO') { closeFullAutoConfirm(); return; }
    const mode = document.querySelector('input[name="fullAutoMode"]:checked')?.value || 'gui_parallel';
    const workers = parseInt(document.querySelector('input[name="fullAutoWorkers"]:checked')?.value || '3', 10);
    closeFullAutoConfirm();

    const host = (state.target.host || 'localhost').trim();

    if (mode === 'cli') {
      try {
        const res = await fetch('/api/launch_cli', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ host, dry_run: false }),
        });
        const data = await res.json();
        appendTerminalLine(`[CLI] Command: ${data.command}`, 'system', 0);
        if (data.launched) {
          showToast('Launched interactive CLI in Terminal!', 'success');
        } else {
          showToast('CLI command ready — see 3-Pane Console to copy.', 'info');
          navigateToPage('terminal');
        }
      } catch (err) {
        showToast(`CLI launch error: ${err.message}`, 'error');
      }
      return;
    }

    // Parallel GUI Execution across 1, 2, or 3 workers -> 3-pane vertical console
    navigateToPage('terminal');
    if (workers === 1) {
      triggerFullAutoShortcut();
      return;
    }

    setBusy(true, `FULL AUTO (${workers} WORKERS)`);
    for (let i = 0; i < workers; i++) {
      setSlotStatus(i, 'BUSY');
      state.slots[i].busy = true;
      appendTerminalLine(`[Worker ${i + 1}] Initializing parallel Full Auto shard on ${host}...`, 'system', i);
    }

    try {
      const res = await fetch('/api/parallel_attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          host,
          port: state.target.port || 80,
          service: state.target.service || 'http',
          workers,
        }),
      });
      const data = await res.json();
      if (data.error) {
        appendTerminalLine(`[-] Parallel Full Auto error: ${data.error}`, 'error', 0);
        showToast(data.error, 'error');
        onTaskFinished();
      } else {
        showToast(`Parallel Full Auto active across ${data.workers} vertical console panes!`, 'success');
      }
    } catch (err) {
      appendTerminalLine(`[-] Request failed: ${err.message}`, 'error', 0);
      onTaskFinished();
    }
  }

  function triggerFullAutoShortcut() {
    const host = (state.target.host || 'localhost').trim();
    const btnAuto = $('btnQuickFullAuto');
    if (btnAuto) { btnAuto.textContent = 'Running Full Auto...'; btnAuto.disabled = true; }
    setBusy(true, 'FULL AUTO AUDIT');
    setSlotStatus(0, 'BUSY');
    appendTerminalLine(`\n[>] Launching Full Auto Audit against ${host}...`, 'system', 0);
    showToast(`Full Auto Audit launched for ${host}`, 'info');
    fetch('/api/attack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host, port: state.target.port || 80, service: state.target.service || 'http', attack: 'full_auto', slot: 0 }),
    }).catch((err) => { appendTerminalLine(`[-] Full Auto error: ${err.message}`, 'error', 0); onTaskFinished(0); });
  }

  /* ========================================================================
     Parallel Runner (3 Concurrent Attack Slots)
     ======================================================================== */
  function populateSlotAttackDropdowns() {
    [0, 1, 2].forEach((i) => {
      const sel = $(`slot-${i}-attack`);
      if (!sel) return;
      const prev = sel.value;
      sel.innerHTML = '<option value="">— Pick Exploit —</option>';
      Object.keys(state.allAttacks).forEach((catKey) => {
        const items = state.allAttacks[catKey].items || state.allAttacks[catKey].attacks || [];
        const og = document.createElement('optgroup');
        og.label = state.allAttacks[catKey].title || catKey;
        items.forEach((item) => {
          const opt = document.createElement('option');
          opt.value = item.id || item.value;
          opt.textContent = item.name || item.label;
          og.appendChild(opt);
        });
        sel.appendChild(og);
      });
      if (prev) sel.value = prev;
    });
  }

  function initParallelSlotAttacks() {
    if ($('parallelTargetHost') && !$('parallelTargetHost').value) $('parallelTargetHost').value = state.target.host;
    if (!Object.keys(state.allAttacks).length) loadAttacksList();
    else populateSlotAttackDropdowns();
  }

  function syncParallelTarget() {
    const v = ($('parallelTargetHost')?.value || '').trim();
    if (v) setTargetHost(v, false);
    else if ($('parallelTargetHost')) $('parallelTargetHost').value = state.target.host;
    showToast('Target synced to all 3 workers', 'success');
  }

  async function fireSlot(slotIdx) {
    const attackId = $(`slot-${slotIdx}-attack`)?.value;
    if (!attackId) { showToast(`Pick an exploit for Worker ${slotIdx + 1} first.`, 'warn'); return; }
    const port = parseInt($(`slot-${slotIdx}-port`)?.value || '80', 10);
    const service = $(`slot-${slotIdx}-service`)?.value || 'http';
    const host = ($('parallelTargetHost')?.value || state.target.host || 'localhost').trim();

    setSlotStatus(slotIdx, 'BUSY');
    state.slots[slotIdx].busy = true;
    setBusy(true, 'PARALLEL WORKER');
    appendTerminalLine(`[>] WORKER ${slotIdx + 1}: ${attackId.toUpperCase()} → ${host}:${port}`, 'system', slotIdx);

    try {
      const res = await fetch('/api/attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host, port, service, attack: attackId, slot: slotIdx }),
      });
      const data = await res.json();
      if (data.error) { appendTerminalLine(`[-] Error: ${data.error}`, 'error', slotIdx); setSlotStatus(slotIdx, 'IDLE'); state.slots[slotIdx].busy = false; }
    } catch (err) {
      appendTerminalLine(`[-] Request failed: ${err.message}`, 'error', slotIdx);
      setSlotStatus(slotIdx, 'IDLE');
      state.slots[slotIdx].busy = false;
    }
  }

  async function fireAllSelectedSlots() {
    const host = ($('parallelTargetHost')?.value || state.target.host || 'localhost').trim();
    const tasks = [];
    [0, 1, 2].forEach((i) => {
      const atk = $(`slot-${i}-attack`)?.value;
      if (atk) {
        tasks.push({
          host,
          attack: atk,
          port: parseInt($(`slot-${i}-port`)?.value || '80', 10),
          service: $(`slot-${i}-service`)?.value || 'http',
          slot: i,
        });
      }
    });
    if (!tasks.length) { showToast('Select exploits in 2 or 3 workers first.', 'warn'); return; }

    setBusy(true, `PARALLEL (${tasks.length} TASKS)`);
    tasks.forEach((t) => {
      setSlotStatus(t.slot, 'BUSY');
      state.slots[t.slot].busy = true;
      appendTerminalLine(`[>] WORKER ${t.slot + 1}: ${t.attack.toUpperCase()} → ${t.host}:${t.port}`, 'system', t.slot);
    });

    try {
      const res = await fetch('/api/parallel_attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tasks }),
      });
      const data = await res.json();
      if (data.error) { showToast(data.error, 'error'); onTaskFinished(); }
      else { showToast(`Launched ${tasks.length} parallel processes!`, 'success'); }
    } catch (err) {
      showToast(`Parallel launch failed: ${err.message}`, 'error');
      onTaskFinished();
    }
  }

  function clearSlot(slotIdx) {
    state.slots[slotIdx].busy = false;
    state.paneLines[slotIdx] = [];
    if ($(`slot-${slotIdx}-output`)) $(`slot-${slotIdx}-output`).innerHTML = '';
    if ($(`terminalOutput-${slotIdx}`)) $(`terminalOutput-${slotIdx}`).innerHTML = '';
    setSlotStatus(slotIdx, 'IDLE');
  }

  function clearAllSlots() { [0, 1, 2].forEach(clearSlot); }

  function setSlotStatus(slotIdx, status) {
    const upper = String(status).toUpperCase();
    [$(`slot-${slotIdx}-status`), $(`pane-${slotIdx}-status`)].forEach((el) => {
      if (!el) return;
      el.textContent = upper;
      el.className = 'slot-status' + (upper === 'BUSY' ? ' busy' : upper === 'DONE' ? ' done' : '');
    });
  }

  /* ========================================================================
     Past Attacks Memory
     ======================================================================== */
  async function loadHistory() {
    const tbody = $('historyTbody');
    if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Loading past attacks...</td></tr>';
    try {
      const res = await fetch('/api/attack_history');
      const data = await res.json();
      state.historyCache = data.history || [];
      if ($('historyCountBadge')) $('historyCountBadge').textContent = state.historyCache.length;
      renderHistory(state.historyCache);
    } catch (err) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">Error: ${escapeHtml(err.message)}</td></tr>`;
    }
  }

  function renderHistory(history) {
    const tbody = $('historyTbody');
    if (!tbody) return;
    const q = ($('historySearchInput')?.value || '').toLowerCase().trim();
    const filtered = history.filter((h) => !q || h.host.toLowerCase().includes(q) || (h.attack_types || []).join(' ').toLowerCase().includes(q));

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">No past attacks found yet.</td></tr>';
      return;
    }

    tbody.innerHTML = '';
    filtered.forEach((h) => {
      const tr = document.createElement('tr');
      const types = (h.attack_types || []).map((t) => `<span class="badge badge-cyan" style="font-size:9px;">${escapeHtml(t)}</span>`).join(' ');
      tr.innerHTML = `
        <td><strong style="font-family:var(--font-mono); color:var(--cyan);">${escapeHtml(h.host)}</strong></td>
        <td style="font-size:11px; color:var(--text-secondary);">${escapeHtml(h.last_seen || '—')}</td>
        <td>${types || '<span class="sub-hint">—</span>'}</td>
        <td style="font-family:var(--font-mono); font-size:11px;">${h.file_count || 0}</td>
        <td>${h.access_points > 0 ? `<span style="color:var(--crimson); font-weight:700;">${h.access_points} ACCESS POINT${h.access_points > 1 ? 'S' : ''}</span>` : '<span class="sub-hint">0</span>'}</td>
        <td><div style="display:flex; gap:6px; flex-wrap:wrap;">
          <button class="btn btn-mini btn-cyan" onclick="window.restoreHistoryHost('${escapeHtml(h.host)}', 'recon')">Restore</button>
          <button class="btn btn-mini ${h.access_points > 0 ? 'btn-danger' : 'btn-outline'}" onclick="window.restoreHistoryHost('${escapeHtml(h.host)}', 'postaccess')">Access</button>
          <button class="btn btn-mini btn-ghost" onclick="window.restoreHistoryHost('${escapeHtml(h.host)}', 'artifacts')">Artifacts</button>
        </div></td>
      `;
      tbody.appendChild(tr);
    });
  }

  function restoreHistoryHost(host, destPage) {
    setTargetHost(host, false);
    navigateToPage(destPage || 'recon');
  }

  /* ========================================================================
     Backdoor & Access Point Memory
     ======================================================================== */
  async function loadBackdoors() {
    const container = $('backdoorCardsContainer');
    if (container) container.innerHTML = '<p class="sub-hint" style="grid-column:1/-1; padding:24px;">Loading saved backdoors...</p>';
    try {
      const res = await fetch('/api/backdoors');
      const data = await res.json();
      state.backdoorsCache = data.backdoors || [];
      if ($('backdoorCountBadge')) $('backdoorCountBadge').textContent = state.backdoorsCache.length;
      if ($('backdoorTotalBadge')) $('backdoorTotalBadge').textContent = `${state.backdoorsCache.length} SAVED`;
      renderBackdoors(state.backdoorsCache);
    } catch (err) {
      if (container) container.innerHTML = `<p class="sub-hint" style="grid-column:1/-1; padding:24px;">Error: ${escapeHtml(err.message)}</p>`;
    }
  }

  function renderBackdoors(backdoors) {
    const container = $('backdoorCardsContainer');
    if (!container) return;
    const q = ($('backdoorSearchInput')?.value || '').toLowerCase().trim();
    const filtered = backdoors.filter((b) => {
      if (!q) return true;
      const hay = `${b._host || ''} ${b.host || ''} ${b.method || ''} ${JSON.stringify(b.evidence || {})}`.toLowerCase();
      return hay.includes(q);
    });

    if (!filtered.length) {
      container.innerHTML = '<p class="sub-hint" style="grid-column:1/-1; text-align:center; padding:40px;">No backdoors or access points saved yet. Successful shell/JWT/bypass exploits automatically persist here.</p>';
      return;
    }

    container.innerHTML = '';
    filtered.forEach((b, idx) => {
      const card = document.createElement('div');
      card.className = 'backdoor-card';
      const ev = b.evidence || {};
      const host = b._host || b.host || '—';
      const evPreview = ev.shell_path || ev.path || (ev.token ? `JWT ${String(ev.token).slice(0, 24)}...` : '');
      card.innerHTML = `
        <div class="backdoor-card-host">${escapeHtml(host)} : ${escapeHtml(b.port || 80)}</div>
        <div class="backdoor-card-method">${escapeHtml(b.method || 'Access Point')}</div>
        ${evPreview ? `<div class="sub-hint" style="font-family:var(--font-mono); color:var(--text-secondary);">${escapeHtml(evPreview)}</div>` : ''}
        <div class="backdoor-card-ts">${escapeHtml((b.timestamp || '').slice(0, 19))}</div>
        <div class="backdoor-card-actions">
          <button class="btn btn-mini btn-danger" onclick="window.activateBackdoorIndex(${idx})">Activate Shell</button>
          <button class="btn btn-mini btn-cyan" onclick="window.restoreHistoryHost('${escapeHtml(host)}', 'postaccess')">Post-Access</button>
          <button class="btn btn-mini btn-ghost" onclick="window.restoreHistoryHost('${escapeHtml(host)}', 'artifacts')">Artifacts</button>
        </div>
      `;
      container.appendChild(card);
    });
  }

  function activateBackdoorIndex(idx) {
    const b = state.backdoorsCache[idx];
    if (!b) return;
    const host = b._host || b.host || '';
    setTargetHost(host, false);
    state.activeAccessPoint = b;
    navigateToPage('postaccess');
    if ($('paHost')) $('paHost').value = host;
    if ($('paPort') && b.port) $('paPort').value = String(b.port);
    const ev = b.evidence || {};
    if ($('paShellPath') && ev.shell_path) $('paShellPath').value = ev.shell_path;
    if ($('paActiveCard')) $('paActiveCard').style.display = 'block';
    if ($('paActiveInfo')) $('paActiveInfo').textContent = `Method: ${b.method} | Target: ${host}:${b.port} | Evidence: ${JSON.stringify(ev)}`;
    showToast(`Activated backdoor for ${host}`, 'success');
  }

  /* ========================================================================
     Directory Spider
     ======================================================================== */
  function initDirMapper() {
    const btnStart = $('btnStartDirMap');
    const searchInput = $('dirmapSearchInput');

    document.querySelectorAll('#dirmapStatusFilters .filter-pill').forEach((pill) => {
      pill.addEventListener('click', () => {
        document.querySelectorAll('#dirmapStatusFilters .filter-pill').forEach((p) => p.classList.remove('active'));
        pill.classList.add('active');
        state.dirmapStatusFilter = pill.getAttribute('data-status');
        renderDirMapHits(state.dirmapHits);
      });
    });

    if (searchInput) searchInput.addEventListener('input', () => renderDirMapHits(state.dirmapHits));

    fetch('/api/wordlists').then((r) => r.json()).then((d) => {
      const sel = $('dirmapWordlistSelect');
      if (sel && Array.isArray(d.wordlists) && d.wordlists.length) {
        const prev = sel.value;
        sel.innerHTML = '';
        d.wordlists.forEach((wl) => {
          const opt = document.createElement('option');
          opt.value = wl.name;
          opt.textContent = `${wl.name} (${(wl.size / 1024).toFixed(1)} KB)`;
          sel.appendChild(opt);
        });
        if (d.wordlists.some((w) => w.name === prev)) sel.value = prev;
      }
    }).catch(() => {});

    if (!btnStart) return;
    btnStart.onclick = async () => {
      let url = ($('dirmapUrlInput')?.value || '').trim();
      if (!url) { url = `http://${state.target.host || 'localhost'}`; if ($('dirmapUrlInput')) $('dirmapUrlInput').value = url; }
      if (!/^https?:\/\//i.test(url)) { url = `http://${url}`; if ($('dirmapUrlInput')) $('dirmapUrlInput').value = url; }
      const wordlist = $('dirmapWordlistSelect')?.value || 'directories.txt';
      const host_header = ($('dirmapHostHeaderInput')?.value || '').trim();
      state.dirmapHits = [];
      renderDirMapHits([]);
      if ($('dirmapProgressBar')) $('dirmapProgressBar').style.width = '8%';
      if ($('dirmapProgressText')) $('dirmapProgressText').textContent = 'Probing endpoints...';
      setBusy(true, 'DIR SPIDER');
      btnStart.disabled = true; btnStart.textContent = 'Scanning...';
      appendTerminalLine(`[>] Directory spider started on ${url} (${wordlist})`, 'info', 0);
      try {
        const res = await fetch('/api/dir_map', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url, wordlist, host_header }) });
        const data = await res.json();
        if (data.error) { appendTerminalLine(`[-] Dir map error: ${data.error}`, 'error'); showToast(data.error, 'error'); onTaskFinished(); }
        else { showToast(`Directory spider scanning ${url}`, 'info'); }
      } catch (err) { appendTerminalLine(`[-] Failed to launch dir map: ${err.message}`, 'error'); onTaskFinished(); }
    };
  }

  function _matchesStatusBucket(status, bucket) {
    if (bucket === 'all') return true;
    if (bucket === '2xx') return status >= 200 && status < 300;
    if (bucket === '3xx') return status >= 300 && status < 400;
    if (bucket === '403') return status === 403;
    if (bucket === '5xx') return status >= 500;
    return true;
  }

  function appendSingleDirMapHit(hit) { if (!hit) return; state.dirmapHits.push(hit); renderDirMapHits(state.dirmapHits); }

  function renderDirMapHits(hits) {
    const tbody = $('dirmapHitsBody');
    const countBadge = $('dirmapCountBadge');
    if (!tbody) return;
    const list = Array.isArray(hits) ? hits : [];
    state.dirmapHits = list;
    const query = ($('dirmapSearchInput')?.value || '').toLowerCase().trim();
    const filtered = list.filter((hit) => {
      if (!_matchesStatusBucket(hit.status || 200, state.dirmapStatusFilter)) return false;
      if (query) { const hay = `${hit.path || ''} ${hit.title || ''} ${hit.url || ''}`.toLowerCase(); if (!hay.includes(query)) return false; }
      return true;
    });
    if (countBadge) countBadge.textContent = `${filtered.length} FOUND`;
    tbody.innerHTML = '';
    if (!filtered.length) { tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No matching endpoints discovered.</td></tr>'; return; }
    filtered.forEach((hit) => {
      const status = hit.status || 200;
      const tagClass = status >= 200 && status < 300 ? 'ok' : status >= 300 && status < 400 ? 'redirect' : status === 403 ? 'warn' : 'error';
      let displayPath = hit.path || '';
      if (!displayPath && hit.url) { try { displayPath = new URL(hit.url).pathname; } catch (e) { displayPath = hit.url; } }
      const displaySize = hit.length != null ? `${hit.length} B` : hit.size != null ? `${hit.size} B` : '—';
      const directUrl = hit.url || hit.path || '#';
      const tr = document.createElement('tr');
      tr.innerHTML = `<td><span class="status-tag ${tagClass}">${status}</span></td><td><strong>${escapeHtml(displayPath)}</strong>${hit.title ? ` <span class="sub-hint">[${escapeHtml(hit.title)}]</span>` : ''}${hit.redirect ? ` <span style="color:var(--cyan); font-size:11px;">→ ${escapeHtml(hit.redirect)}</span>` : ''}</td><td>${displaySize}</td><td><a href="${escapeHtml(directUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-mini btn-ghost">Open</a></td>`;
      tbody.appendChild(tr);
    });
  }

  /* ========================================================================
     CDN Origin Resolver
     ======================================================================== */
  function initOriginResolver() {
    const btnRun = $('btnStartOriginResolve');
    if (!btnRun) return;
    btnRun.onclick = async () => {
      let domain = ($('originDomainInput')?.value || state.target.host || '').trim().replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
      if (!domain) { showToast('Enter a proxied domain to check.', 'warn'); return; }
      setBusy(true, 'ORIGIN RESOLVER');
      btnRun.disabled = true; btnRun.textContent = 'Resolving...';
      appendTerminalLine(`[>] Resolving real origin IP for: ${domain}`, 'info', 0);
      try {
        const res = await fetch('/api/origin', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain }) });
        const data = await res.json();
        if (data.error) { appendTerminalLine(`[-] Origin error: ${data.error}`, 'error'); onTaskFinished(); }
      } catch (err) { appendTerminalLine(`[-] Origin request failed: ${err.message}`, 'error'); onTaskFinished(); }
    };
  }

  function renderOriginCandidates(candidates, edgeIp) {
    const container = $('originCandidatesContainer');
    if ($('originEdgeIpDisplay')) $('originEdgeIpDisplay').textContent = edgeIp || 'Proxied Edge';
    if (!container) return;
    container.innerHTML = '';
    if (!candidates || !candidates.length) { container.innerHTML = '<p class="sub-hint">No direct origin candidates leaked via DNS history or subdomains.</p>'; return; }
    if ($('originRealIpDisplay')) $('originRealIpDisplay').textContent = candidates[0].ip;
    candidates.forEach((c) => {
      const div = document.createElement('div');
      div.className = 'service-card';
      div.innerHTML = `<div class="service-card-top"><span class="service-name">${escapeHtml(c.method || 'DNS Leak')}</span><span class="service-port">${escapeHtml(c.ip)}</span></div><p class="sub-hint">${escapeHtml(c.domain || '')}</p><button class="btn btn-mini btn-cyan" onclick="window.setOriginAsTarget('${escapeHtml(c.ip)}')">Use as Target</button>`;
      container.appendChild(div);
    });
  }

  function setOriginAsTarget(ip) { setTargetHost(ip, true); navigateToPage('recon'); }

  /* ========================================================================
     3-Pane Vertical Split Terminal & Shared Stream
     ======================================================================== */
  function initTerminal() {
    const cmdInput = $('terminalCommandInput');
    const searchInput = $('terminalSearchInput');
    if (cmdInput) cmdInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { const cmd = (cmdInput.value || '').trim(); cmdInput.value = ''; if (cmd) executeTerminalCommand(cmd); } });
    if (searchInput) searchInput.addEventListener('input', renderAllTerminalPanes);

    document.querySelectorAll('#consoleFilters .filter-pill').forEach((pill) => {
      pill.addEventListener('click', () => {
        document.querySelectorAll('#consoleFilters .filter-pill').forEach((p) => { p.classList.toggle('active', p.getAttribute('data-filter') === pill.getAttribute('data-filter')); });
        state.activeFilter = pill.getAttribute('data-filter');
        renderAllTerminalPanes();
      });
    });
  }

  function toggleExpandPane(paneIdx) {
    const pane = $(`termPane-${paneIdx}`);
    if (!pane) return;
    const isExpanded = pane.classList.contains('expanded');
    [0, 1, 2].forEach((i) => {
      const p = $(`termPane-${i}`);
      if (!p) return;
      p.classList.remove('expanded', 'collapsed-by-expand');
      if (!isExpanded && i !== paneIdx) p.classList.add('collapsed-by-expand');
    });
    if (!isExpanded) pane.classList.add('expanded');
  }

  function clearPaneOutput(paneIdx) {
    state.paneLines[paneIdx] = [];
    if ($(`terminalOutput-${paneIdx}`)) $(`terminalOutput-${paneIdx}`).innerHTML = '';
    if ($(`slot-${paneIdx}-output`)) $(`slot-${paneIdx}-output`).innerHTML = '';
    setSlotStatus(paneIdx, 'IDLE');
  }

  function clearConsoleOutput() { [0, 1, 2].forEach(clearPaneOutput); }

  function exportConsoleLogs() {
    const sections = [0, 1, 2].map((i) => {
      const lines = state.paneLines[i].map((l) => `[${l.timestamp}] [${l.level.toUpperCase()}] ${l.text}`).join('\n');
      return `=== SECTION ${i + 1} ===\n${lines || '(empty)'}`;
    }).join('\n\n');
    const blob = new Blob([sections], { type: 'text/plain;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `web-xploit-console-${state.target.host || 'session'}.log`;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast('Exported all 3 console panes', 'success');
  }

  function executeTerminalCommand(cmd) {
    appendTerminalLine(`web-xploit@wired:~$ ${cmd}`, 'system', 0);
    const parts = cmd.trim().split(/\s+/);
    const action = parts[0].toLowerCase();
    if (action === 'help') {
      appendTerminalLine('Commands:\n  target <host>  - Set target & run auto-recon\n  autorecon      - Re-run auto-recon on current target\n  scan           - Run port scan\n  dirmap         - Open directory spider\n  fullauto       - Prompt & launch Full Auto Audit\n  parallel       - Open 3-worker parallel runner\n  history        - Past attacks memory\n  backdoors      - Backdoor memory\n  postaccess     - Post-access control\n  downloads      - Artifacts explorer\n  clear          - Clear all 3 console sections', 'info', 0);
    } else if (action === 'clear') { clearConsoleOutput(); }
    else if (action === 'target' && parts[1]) { setTargetHost(parts[1], true); }
    else if (action === 'autorecon') { triggerAutoRecon(state.target.host); }
    else if (action === 'scan') { navigateToPage('recon'); $('btnStartScan')?.click(); }
    else if (action === 'dirmap') { navigateToPage('dirmap'); }
    else if (action === 'fullauto') { openFullAutoConfirm(); }
    else if (action === 'history') { navigateToPage('history'); }
    else if (action === 'backdoors') { navigateToPage('backdoors'); }
    else if (action === 'parallel') { navigateToPage('parallel'); }
    else if (action === 'postaccess') { navigateToPage('postaccess'); }
    else if (action === 'downloads' || action === 'artifacts') { navigateToPage('artifacts'); }
    else { appendTerminalLine(`Unknown command: ${action}. Type 'help' for commands.`, 'warn', 0); }
  }

  function appendTerminalLine(text, level = 'info', slot = 0) {
    const normLevel = level === 'warning' ? 'warn' : level;
    const paneIdx = (slot === 0 || slot === 1 || slot === 2) ? slot : 0;
    const lineObj = { text: String(text), level: normLevel, timestamp: new Date().toLocaleTimeString() };
    state.paneLines[paneIdx].push(lineObj);
    if (state.paneLines[paneIdx].length > 800) state.paneLines[paneIdx].shift();

    const search = ($('terminalSearchInput')?.value || '').toLowerCase().trim();
    if (state.activeFilter !== 'all' && normLevel !== state.activeFilter) return;
    if (search && !lineObj.text.toLowerCase().includes(search)) return;

    const targets = [$(`terminalOutput-${paneIdx}`), $(`slot-${paneIdx}-output`)];
    if (paneIdx === 0) targets.push($('reconTerminalOutput'), $('dirmapTerminalOutput'), $('originTerminalOutput'));
    else targets.push($('reconTerminalOutput'));

    targets.forEach((container) => {
      if (!container) return;
      const div = document.createElement('div');
      div.className = `line ${normLevel}`;
      div.textContent = lineObj.text;
      container.appendChild(div);
      if (state.autoScroll) container.scrollTop = container.scrollHeight;
    });
  }

  function renderAllTerminalPanes() {
    const search = ($('terminalSearchInput')?.value || '').toLowerCase().trim();
    [0, 1, 2].forEach((paneIdx) => {
      const containers = [$(`terminalOutput-${paneIdx}`), $(`slot-${paneIdx}-output`)];
      containers.forEach((container) => {
        if (!container) return;
        container.innerHTML = '';
        state.paneLines[paneIdx].forEach((l) => {
          if (state.activeFilter !== 'all' && l.level !== state.activeFilter) return;
          if (search && !l.text.toLowerCase().includes(search)) return;
          const div = document.createElement('div');
          div.className = `line ${l.level}`;
          div.textContent = l.text;
          container.appendChild(div);
        });
        if (state.autoScroll) container.scrollTop = container.scrollHeight;
      });
    });
  }

  function setBusy(busy, label = '') {
    state.isBusy = busy;
    const statusText = $('statusText');
    const dot = $('bottomPulseDot');
    if (statusText) statusText.textContent = busy ? (label || 'ACTIVE') : 'IDLE';
    if (dot) {
      dot.style.background = busy ? 'var(--amber)' : 'var(--emerald)';
      dot.style.boxShadow = busy ? '0 0 6px var(--amber)' : '0 0 6px var(--emerald)';
    }
    updateTelemetry();
  }

  function onTaskFinished(slot = null) {
    if (slot === 0 || slot === 1 || slot === 2) {
      state.slots[slot].busy = false;
      setSlotStatus(slot, 'DONE');
    } else {
      state.slots.forEach((s, i) => { if (s.busy) { s.busy = false; setSlotStatus(i, 'DONE'); } });
    }
    const anyStillBusy = state.slots.some((s) => s.busy);
    if (!anyStillBusy) {
      setBusy(false);
      if ($('btnStartScan')) { $('btnStartScan').disabled = false; $('btnStartScan').textContent = 'Port Scan Only'; }
      if ($('btnQuickFullAuto')) { $('btnQuickFullAuto').disabled = false; $('btnQuickFullAuto').textContent = '🔥 Full Auto Audit'; }
      if ($('btnStartDirMap')) { $('btnStartDirMap').disabled = false; $('btnStartDirMap').textContent = '▶ Launch Spider'; }
      if ($('dirmapProgressBar')) $('dirmapProgressBar').style.width = '100%';
      if ($('dirmapProgressText') && $('dirmapHitsBody')) $('dirmapProgressText').textContent = `Completed — ${state.dirmapHits.length} endpoint(s) mapped`;
      if ($('btnStartOriginResolve')) { $('btnStartOriginResolve').disabled = false; $('btnStartOriginResolve').textContent = 'Discover Origin IP'; }
    }
  }

  /* ========================================================================
     SSE Stream (Slot-Routed Multiplexer)
     ======================================================================== */
  function connectEventStream() {
    if (window.__wiredEventSource) { try { window.__wiredEventSource.close(); } catch (e) {} }
    const source = new EventSource('/stream');
    window.__wiredEventSource = source;

    source.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        const slot = (data.slot === 0 || data.slot === 1 || data.slot === 2) ? data.slot : 0;

        if (data.type === 'log' || (data.line && data.type !== 'end')) {
          const line = data.line || data.msg || '';
          if (line === '__END__') { onTaskFinished(data.slot); return; }
          appendTerminalLine(line, data.level || 'info', slot);

          const m = line.match(/Progress:\s*(\d+)\/(\d+)/);
          if (m && $('dirmapProgressBar')) {
            const pct = Math.max(10, Math.min(98, Math.round((parseInt(m[1], 10) / parseInt(m[2], 10)) * 100)));
            $('dirmapProgressBar').style.width = `${pct}%`;
            if ($('dirmapProgressText')) $('dirmapProgressText').textContent = `${m[1]} / ${m[2]} paths probed (${pct}%)`;
          }
        } else if (data.type === 'result') {
          if (data.kind === 'domain_info') {
            renderDomainInfoCard(data.data || {});
          } else if (data.kind === 'subdomains') {
            setStepState('step-subdomain', 'done');
            renderSubdomains((data.data && data.data.subdomains) || []);
          } else if (data.kind === 'scan') {
            onTaskFinished(data.slot);
            renderDiscoveredServices(data.data.targets || [], data.data.is_cdn || false);
          } else if (data.kind === 'dir_hit') {
            appendSingleDirMapHit(data.data);
          } else if (data.kind === 'dir_map') {
            onTaskFinished(data.slot);
            renderDirMapHits(data.data.hits || []);
          } else if (data.kind === 'origin') {
            onTaskFinished(data.slot);
            renderOriginCandidates(data.data.candidates || [], data.data.edge_ip || '');
          }
        } else if (data.type === 'end') {
          onTaskFinished(data.slot);
          appendTerminalLine('[✓] Worker task completed.', 'success', slot);
        }
      } catch (e) {
        if (event.data && typeof event.data === 'string') appendTerminalLine(event.data, 'info', 0);
      }
    };

    source.onerror = () => { setTimeout(connectEventStream, 3000); };
  }

  /* ========================================================================
     Artifacts Explorer & File Intel
     ======================================================================== */
  async function initDownloadsExplorer() {
    const btnRefresh = $('btnRefreshDownloads');
    const btnCopyFile = $('btnCopyFileContent');
    const btnDlRaw = $('btnDownloadRawFile');
    const fileSearch = $('dlFileSearchInput');
    const hostSelect = $('dlHostSelect');

    if (btnRefresh) btnRefresh.onclick = loadDownloadsList;
    if (hostSelect) hostSelect.onchange = () => { state.currentDownloadHost = hostSelect.value; state.currentDownloadSubdir = 'all'; renderDownloadSubtabs(); renderDownloadsFiles(); };
    if (fileSearch) fileSearch.addEventListener('input', renderDownloadsFiles);
    if (btnCopyFile) btnCopyFile.onclick = () => { const text = $('fileViewerCode')?.textContent || ''; navigator.clipboard.writeText(text).then(() => showToast('Copied file contents', 'success')); };
    if (btnDlRaw) btnDlRaw.onclick = () => { const activePath = btnDlRaw.getAttribute('data-path'); if (activePath) window.open(`/api/download_raw?path=${encodeURIComponent(activePath)}`, '_blank', 'noopener'); };
    await loadDownloadsList();
  }

  async function loadDownloadsList() {
    try {
      const res = await fetch('/api/downloads');
      const data = await res.json();
      state.downloads = data.downloads || {};
      const hostSelect = $('dlHostSelect');
      if (!hostSelect) return;
      hostSelect.innerHTML = '';
      const hosts = Object.keys(state.downloads);
      if (!hosts.length) { hostSelect.innerHTML = '<option value="">No captured targets yet</option>'; if ($('dlFilesList')) $('dlFilesList').innerHTML = '<p class="sub-hint" style="padding:16px;">No downloaded artifacts found yet.</p>'; return; }
      hosts.forEach((h) => { const opt = document.createElement('option'); opt.value = h; opt.textContent = `${h} (${state.downloads[h].length})`; hostSelect.appendChild(opt); });
      hostSelect.value = hosts.includes(state.target.host) ? state.target.host : hosts[0];
      state.currentDownloadHost = hostSelect.value;
      renderDownloadSubtabs();
      renderDownloadsFiles();
    } catch (err) {}
  }

  function renderDownloadSubtabs() {
    const container = $('dlSubtabs');
    if (!container) return;
    const files = state.downloads[state.currentDownloadHost] || [];
    const subdirs = new Set(['all']);
    files.forEach((f) => subdirs.add((f.subdir || 'root').split('/')[0] || 'root'));
    container.innerHTML = '';
    subdirs.forEach((sub) => {
      const btn = document.createElement('button');
      btn.className = `dl-subtab${state.currentDownloadSubdir === sub ? ' active' : ''}`;
      btn.textContent = sub.toUpperCase();
      btn.onclick = () => { state.currentDownloadSubdir = sub; renderDownloadSubtabs(); renderDownloadsFiles(); };
      container.appendChild(btn);
    });
  }

  function renderDownloadsFiles() {
    const container = $('dlFilesList');
    if (!container) return;
    container.innerHTML = '';
    const files = state.downloads[state.currentDownloadHost] || [];
    const q = ($('dlFileSearchInput')?.value || '').toLowerCase().trim();
    const filtered = files.filter((f) => {
      const topSub = (f.subdir || 'root').split('/')[0] || 'root';
      if (state.currentDownloadSubdir !== 'all' && topSub !== state.currentDownloadSubdir) return false;
      if (q && !f.name.toLowerCase().includes(q) && !f.path.toLowerCase().includes(q)) return false;
      return true;
    });
    if (!filtered.length) { container.innerHTML = '<p class="sub-hint" style="text-align:center; padding:20px;">No files match this filter.</p>'; return; }
    filtered.forEach((file) => {
      const item = document.createElement('div');
      item.className = 'dl-file-item';
      const kb = (file.size / 1024).toFixed(1);
      item.innerHTML = `<div class="dl-file-meta"><svg class="dl-file-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg><div><div class="dl-file-name" title="${escapeHtml(file.name)}">${escapeHtml(file.name)}</div><div class="dl-file-sub">${escapeHtml(file.subdir || 'root')} · ${kb} KB</div></div></div>`;
      item.onclick = () => { document.querySelectorAll('.dl-file-item').forEach((el) => el.classList.remove('active')); item.classList.add('active'); viewDownloadFile(file); };
      container.appendChild(item);
    });
    if (filtered.length > 0) container.firstElementChild.click();
  }

  async function viewDownloadFile(file) {
    if ($('activeFileName')) $('activeFileName').textContent = file.name;
    if ($('activeFilePath')) $('activeFilePath').textContent = `downloads/${file.path}`;
    if ($('activeFileSize')) $('activeFileSize').textContent = `${(file.size / 1024).toFixed(1)} KB`;
    if ($('btnDownloadRawFile')) $('btnDownloadRawFile').setAttribute('data-path', file.path);
    if ($('btnAnalyzeFileRefs')) $('btnAnalyzeFileRefs').setAttribute('data-relpath', file.path);
    if ($('fileViewerCode')) $('fileViewerCode').textContent = 'Loading...';
    try {
      const res = await fetch(`/api/file_content?path=${encodeURIComponent(file.path)}`);
      const data = await res.json();
      if (data.error) { if ($('fileViewerCode')) $('fileViewerCode').textContent = `[Error: ${data.error}]`; return; }
      let text = data.content || '';
      if (file.name.endsWith('.json')) { try { text = JSON.stringify(JSON.parse(text), null, 2); } catch (e) {} }
      if ($('fileViewerCode')) $('fileViewerCode').textContent = text;
    } catch (err) { if ($('fileViewerCode')) $('fileViewerCode').textContent = `[Network error: ${err.message}]`; }
  }

  function runFileIntel() {
    const btn = $('btnAnalyzeFileRefs');
    const relPath = (btn && btn.getAttribute('data-relpath')) || '';
    const displayedPath = ($('activeFilePath')?.textContent || '').trim();
    const filePath = relPath || displayedPath;
    if (!filePath) { showToast('Select a file from Artifacts first.', 'warn'); return; }
    const host = state.currentDownloadHost || (state.target.host !== 'localhost' ? state.target.host : '') || 'localhost';
    const port = state.target.port && state.target.service !== 'mysql' ? state.target.port : 80;
    const service = state.target.service === 'https' ? 'https' : 'http';
    navigateToPage('terminal');
    setBusy(true, 'FILE INTEL');
    appendTerminalLine(`\n[>] SOURCE FILE INTEL → ${filePath} (target=${host})`, 'system', 0);
    showToast(`Analyzing references in ${filePath.split('/').pop()}`, 'info');
    fetch('/api/file_intel', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ file_path: filePath, host, port, service }) })
      .then((r) => r.json()).then((d) => { if (d.error) { appendTerminalLine(`[file_intel] Error: ${d.error}`, 'error', 0); showToast(d.error, 'error'); onTaskFinished(0); } })
      .catch((e) => { appendTerminalLine(`[file_intel] Error: ${e.message}`, 'error', 0); onTaskFinished(0); });
  }

  /* ========================================================================
     Post-Access Control Panel
     ======================================================================== */
  function _paContext() {
    const host = ($('paHost')?.value || '').trim() || state.target.host || 'localhost';
    const port = parseInt($('paPort')?.value || '80', 10);
    const shellPath = ($('paShellPath')?.value || '').trim() || '/shell.php';
    const ev = state.activeAccessPoint?.evidence || {};
    const token = ev.token || '';
    return { host, port, shellPath, token, tls: port === 443 || port === 8443 };
  }

  async function paLoadPoints() {
    const host = ($('paHost')?.value || '').trim() || state.target.host;
    if (!host) return;
    if ($('paHost') && !$('paHost').value) $('paHost').value = host;
    const listEl = $('paPointsList');
    if (listEl) listEl.innerHTML = '<span class="sub-hint">Loading saved access points...</span>';
    try {
      const res = await fetch(`/api/access_points?host=${encodeURIComponent(host)}`);
      const data = await res.json();
      state.accessPointsCache = data.access_points || [];
      if (!state.accessPointsCache.length) { if (listEl) listEl.innerHTML = `<span style="color:var(--amber);">No saved access points for ${escapeHtml(host)}.</span>`; return; }
      listEl.innerHTML = state.accessPointsCache.map((ap, i) => `<div style="display:flex; justify-content:space-between; align-items:center; padding:8px 12px; margin-bottom:6px; border:1px solid var(--border-subtle); background:var(--bg-elevated); border-radius:var(--radius-sm);"><span><strong style="color:var(--emerald);">#${i + 1} [${escapeHtml(ap.method || '?')}]</strong> · ${escapeHtml((ap.timestamp || '').slice(0, 19))} (port ${ap.port || 80})</span><button class="btn btn-mini btn-cyan" onclick="window.paSelectPoint(${i})">Select</button></div>`).join('');
      paSelectPoint(state.accessPointsCache.length - 1);
    } catch (err) { if (listEl) listEl.innerHTML = `<span style="color:var(--crimson);">Error: ${escapeHtml(err.message)}</span>`; }
  }

  function paSelectPoint(idx) {
    const ap = state.accessPointsCache[idx];
    if (!ap) return;
    state.activeAccessPoint = ap;
    if ($('paPort') && ap.port) $('paPort').value = String(ap.port);
    const ev = ap.evidence || {};
    if ($('paShellPath') && ev.shell_path) $('paShellPath').value = ev.shell_path;
    if ($('paActiveCard')) $('paActiveCard').style.display = 'block';
    if ($('paActiveInfo')) $('paActiveInfo').textContent = `Method: ${ap.method} | Target: ${ap.host}:${ap.port} | Evidence: ${JSON.stringify(ev)}`;
  }

  async function paHarvest() {
    const ctx = _paContext();
    if ($('paHarvestStatus')) $('paHarvestStatus').textContent = 'Starting automated attack chain & harvest...';
    try {
      const res = await fetch('/api/post_access', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ host: ctx.host, port: ctx.port, service: ctx.tls ? 'https' : 'http', access_method: state.activeAccessPoint || {} }) });
      const data = await res.json();
      if ($('paHarvestStatus')) $('paHarvestStatus').textContent = `Harvest job ${data.status || 'started'} — watch 3-Pane Console or Artifacts.`;
      showToast('Automated harvest started', 'info');
    } catch (err) { if ($('paHarvestStatus')) $('paHarvestStatus').textContent = `Error: ${err.message}`; }
  }

  function _paHideSubCards() { ['paTerminalCard', 'paBrowseCard', 'paDownloadCard', 'paModifyCard'].forEach((id) => { if ($(id)) $(id).style.display = 'none'; }); }
  function paBrowse() { _paHideSubCards(); if ($('paBrowseCard')) $('paBrowseCard').style.display = 'block'; paRunBrowse(); }
  async function paRunBrowse() {
    const ctx = _paContext();
    const dirPath = ($('paBrowsePath')?.value || '').trim() || '/';
    if ($('paBrowseOutput')) $('paBrowseOutput').textContent = `Checking ${dirPath}...`;
    try {
      const res = await fetch('/api/browse_dir', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...ctx, shell_path: ctx.shellPath, path: dirPath }) });
      const data = await res.json();
      if ($('paBrowseOutput')) $('paBrowseOutput').textContent = data.output || data.error || '(empty)';
    } catch (err) { if ($('paBrowseOutput')) $('paBrowseOutput').textContent = `Error: ${err.message}`; }
  }
  function paShowTerminal() { _paHideSubCards(); if ($('paTerminalCard')) $('paTerminalCard').style.display = 'block'; if ($('paTermCmd')) $('paTermCmd').focus(); }
  async function paRunCmd() {
    const ctx = _paContext();
    const cmd = ($('paTermCmd')?.value || '').trim();
    if (!cmd) return;
    const out = $('paTermOutput');
    if (out) out.textContent += `\n$ ${cmd}\n`;
    if ($('paTermCmd')) $('paTermCmd').value = '';
    try {
      const res = await fetch('/api/web_terminal', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...ctx, shell_path: ctx.shellPath, cmd }) });
      const data = await res.json();
      if (out) { out.textContent += `${data.output || data.error || '(no output)'}\n`; out.scrollTop = out.scrollHeight; }
    } catch (err) { if (out) out.textContent += `Error: ${err.message}\n`; }
  }
  function paDownloadFile() { _paHideSubCards(); if ($('paDownloadCard')) $('paDownloadCard').style.display = 'block'; }
  async function paRunDownload() {
    const ctx = _paContext();
    const filePath = ($('paDownloadPath')?.value || '').trim();
    if (!filePath) return;
    if ($('paDownloadStatus')) $('paDownloadStatus').textContent = `Downloading ${filePath}...`;
    try {
      const res = await fetch('/api/download_remote_file', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...ctx, shell_path: ctx.shellPath, path: filePath }) });
      const data = await res.json();
      if ($('paDownloadStatus')) $('paDownloadStatus').textContent = data.saved ? `Saved to ${data.saved} (${data.bytes} bytes)` : `Error: ${data.error || 'Download failed'}`;
    } catch (err) { if ($('paDownloadStatus')) $('paDownloadStatus').textContent = `Error: ${err.message}`; }
  }
  function paShowModify() { _paHideSubCards(); if ($('paModifyCard')) $('paModifyCard').style.display = 'block'; }
  async function paRunModify() {
    const ctx = _paContext();
    const filePath = ($('paModifyPath')?.value || '').trim();
    const content = $('paModifyContent')?.value || '';
    if (!filePath) return;
    if ($('paModifyStatus')) $('paModifyStatus').textContent = `Writing ${filePath}...`;
    try {
      const res = await fetch('/api/modify_file', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...ctx, shell_path: ctx.shellPath, path: filePath, content }) });
      const data = await res.json();
      if ($('paModifyStatus')) $('paModifyStatus').textContent = data.error ? `Error: ${data.error}` : `Done: ${data.output || 'File written'}`;
    } catch (err) { if ($('paModifyStatus')) $('paModifyStatus').textContent = `Error: ${err.message}`; }
  }

  /* ========================================================================
     Command Palette & Global Shortcuts
     ======================================================================== */
  function openCommandPalette() {
    const modal = $('commandPaletteModal');
    const input = $('paletteSearchInput');
    if (!modal || !input) return;
    modal.classList.remove('hidden');
    input.value = '';
    renderPaletteResults('');
    setTimeout(() => input.focus(), 10);
  }

  function closeCommandPalette() { if ($('commandPaletteModal')) $('commandPaletteModal').classList.add('hidden'); }

  function renderPaletteResults(query) {
    const list = $('paletteResults');
    if (!list) return;
    const q = query.toLowerCase().trim();
    const actions = [];
    Object.entries(PAGE_TITLES).forEach(([id, label]) => { actions.push({ label: `Go to ${label}`, tag: 'PAGE', run: () => navigateToPage(id) }); });
    actions.push({ label: `Auto-Recon ${state.target.host}`, tag: 'ACTION', run: () => { navigateToPage('recon'); triggerAutoRecon(state.target.host); } });
    actions.push({ label: `Full Auto Audit on ${state.target.host}`, tag: 'ACTION', run: openFullAutoConfirm });
    Object.keys(state.allAttacks).forEach((catKey) => {
      const items = state.allAttacks[catKey].items || state.allAttacks[catKey].attacks || [];
      items.forEach((atk) => { actions.push({ label: atk.name || atk.label, tag: atk.severity || 'EXPLOIT', run: () => openAttackModal(atk.id || atk.value, atk.name || atk.label) }); });
    });
    const matches = actions.filter((a) => !q || a.label.toLowerCase().includes(q) || a.tag.toLowerCase().includes(q)).slice(0, 14);
    list.innerHTML = '';
    matches.forEach((item) => {
      const btn = document.createElement('button');
      btn.className = 'palette-item';
      btn.innerHTML = `<span>${escapeHtml(item.label)}</span><span class="kbd-hint">${escapeHtml(item.tag)}</span>`;
      btn.onclick = () => { closeCommandPalette(); item.run(); };
      list.appendChild(btn);
    });
  }

  function initGlobalShortcuts() {
    const palInput = $('paletteSearchInput');
    if (palInput) palInput.addEventListener('input', (e) => renderPaletteResults(e.target.value));

    [$('attackModal'), $('commandPaletteModal'), $('fullAutoModal')].forEach((overlay) => {
      if (!overlay) return;
      overlay.addEventListener('click', (e) => { if (e.target === overlay) overlay.classList.add('hidden'); });
    });

    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openCommandPalette(); }
      else if (e.key === 'Escape') { closeAttackModal(); closeCommandPalette(); closeFullAutoConfirm(); closeSidebar(); }
    });

    const bdSearch = $('backdoorSearchInput');
    if (bdSearch) bdSearch.addEventListener('input', () => renderBackdoors(state.backdoorsCache));

    const hSearch = $('historySearchInput');
    if (hSearch) hSearch.addEventListener('input', () => renderHistory(state.historyCache));
  }

  /* ========================================================================
     System Info & Initial Memory Counts
     ======================================================================== */
  async function initSystemInfo() {
    try {
      const res = await fetch('/api/system_info');
      const data = await res.json();
      const count = data.module_count || data.loaded_modules || 64;
      if ($('sysInfoLoadedModules')) $('sysInfoLoadedModules').textContent = `${count} Attack Modules Loaded`;
      if ($('sysInfoVersion')) $('sysInfoVersion').textContent = `WEB-XPLOIT v${data.version || '3.1.0'}`;
      if ($('sidebarVersionTag')) $('sidebarVersionTag').textContent = `v${data.version || '3.1.0'} RED TEAM`;
      if ($('statAttacksVal')) $('statAttacksVal').textContent = `${count} READY`;
      if ($('navAttackCountBadge')) $('navAttackCountBadge').textContent = count;
    } catch (e) {}
  }

  function bootApp() {
    initWiredIntro();
    initNavigation();
    initTargetManagement();
    initScanner();
    initAttacksSuite();
    initDirMapper();
    initOriginResolver();
    initTerminal();
    initDownloadsExplorer();
    initGlobalShortcuts();
    initSystemInfo();
    loadHistory();
    loadBackdoors();
    connectEventStream();
    updateTelemetry();
    appendTerminalLine('[system] Web-Xploit Red Team Workstation v3.1.0 ready.', 'system', 0);
    appendTerminalLine('[system] Worker 2 awaiting parallel tasks or subdomain enum...', 'info', 1);
    appendTerminalLine('[system] Worker 3 awaiting parallel tasks or port scan...', 'info', 2);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bootApp);
  else bootApp();

  /* ========================================================================
     Global window API
     ======================================================================== */
  window.openSidebar = openSidebar;
  window.closeSidebar = closeSidebar;
  window.openCommandPalette = openCommandPalette;
  window.closeCommandPalette = closeCommandPalette;
  window.navigateToPage = navigateToPage;
  window.setTargetHost = setTargetHost;
  window.setHostPreset = setHostPreset;
  window.triggerAutoRecon = triggerAutoRecon;
  window.triggerFullAutoShortcut = triggerFullAutoShortcut;
  window.openFullAutoConfirm = openFullAutoConfirm;
  window.closeFullAutoConfirm = closeFullAutoConfirm;
  window.onFullAutoModeChange = onFullAutoModeChange;
  window.copyFullAutoCliCmd = copyFullAutoCliCmd;
  window.confirmFullAuto = confirmFullAuto;
  window.quickAttackService = quickAttackService;
  window.quickDirMapService = quickDirMapService;
  window.selectCategoryTab = selectCategoryTab;
  window.openAttackModal = openAttackModal;
  window.closeAttackModal = closeAttackModal;
  window.executeModalAttack = executeModalAttack;
  window.setOriginAsTarget = setOriginAsTarget;
  window.loadDownloadsList = loadDownloadsList;
  window.viewDownloadFile = viewDownloadFile;
  window.runFileIntel = runFileIntel;
  window.toggleExpandPane = toggleExpandPane;
  window.clearPaneOutput = clearPaneOutput;
  window.clearConsoleOutput = clearConsoleOutput;
  window.exportConsoleLogs = exportConsoleLogs;
  window.executeTerminalCommand = executeTerminalCommand;
  window.paLoadPoints = paLoadPoints;
  window.paSelectPoint = paSelectPoint;
  window.paHarvest = paHarvest;
  window.paBrowse = paBrowse;
  window.paRunBrowse = paRunBrowse;
  window.paShowTerminal = paShowTerminal;
  window.paRunCmd = paRunCmd;
  window.paDownloadFile = paDownloadFile;
  window.paRunDownload = paRunDownload;
  window.paShowModify = paShowModify;
  window.paRunModify = paRunModify;
  window.loadHistory = loadHistory;
  window.restoreHistoryHost = restoreHistoryHost;
  window.loadBackdoors = loadBackdoors;
  window.activateBackdoorIndex = activateBackdoorIndex;
  window.syncParallelTarget = syncParallelTarget;
  window.fireSlot = fireSlot;
  window.fireAllSelectedSlots = fireAllSelectedSlots;
  window.clearSlot = clearSlot;
  window.clearAllSlots = clearAllSlots;
})();
