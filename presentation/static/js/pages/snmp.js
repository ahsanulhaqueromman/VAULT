/* VAULT - pages/snmp.js
   SNMPv2c Credential Profiles (System Settings), Device Detail PSU / CPU / Ports Up-Down Health Panel,
   and per-device SNMP settings dialog.
   Loaded by presentation/templates/base.html on every screen; shares the global helper scope. */

(() => {
  /* ---------- 1. SNMPv2c Profiles (System Settings) ---------- */
  let snmpProfiles = [];
  let editProfileId = null;

  const profList = $("#snmpProfList");
  const profDlg = $("#snmpProfDlg");
  const profFrm = $("#snmpProfFrm");

  function renderSnmpProfiles() {
    if (!profList) return;
    if (!snmpProfiles.length) {
      profList.innerHTML = '<div class="snmp-empty-box"><b>No SNMPv2c profiles yet</b><span>Add a read-only community profile (e.g. <code>BdREN-RO</code>) and mark it Default to start polling devices automatically.</span></div>';
      return;
    }
    profList.innerHTML = `<div class="tbl stack snmp-prof-tbl"><table>
      <thead><tr><th>Profile</th><th>Port</th><th>Timeout / Retries</th><th class="ctr">Devices</th><th>Notes</th><th class="ac">Action</th></tr></thead>
      <tbody>${snmpProfiles.map(p => `<tr>
        <td><b>${esc(p.name)}</b>${p.is_default ? ' <span class="tag">Default</span>' : ""}</td>
        <td class="m">${p.port}</td>
        <td class="m">${p.timeout_s}s &middot; ${p.retries} retr${p.retries === 1 ? "y" : "ies"}</td>
        <td class="ctr m">${fmtNum(p.device_count || 0)}</td>
        <td>${esc(p.notes || "-")}</td>
        <td class="acts"><button type="button" class="link adm" data-snmp-prof-edit="${p.id}">Edit</button><button type="button" class="link d adm" data-snmp-prof-del="${p.id}">Delete</button></td>
      </tr>`).join("")}</tbody></table></div>`;
  }

  async function loadSnmpProfiles() {
    if (!profList) return;
    try {
      snmpProfiles = await api("/api/snmp/profiles");
      renderSnmpProfiles();
    } catch (err) {
      profList.innerHTML = errorState("Could not load SNMPv2c profiles", err);
    }
  }
  window.loadSnmpProfiles = loadSnmpProfiles;

  function openProfileModal(p = null) {
    if (!profDlg || !profFrm) return;
    editProfileId = p ? p.id : null;
    $("#snmpProfTitle").textContent = p ? `Edit ${p.name}` : "Add SNMPv2c profile";
    profFrm.reset();
    const e = profFrm.elements;
    e.name.value = p ? p.name : "";
    e.community.value = "";
    e.community.required = !p;
    e.community.placeholder = p ? "Saved (hidden). Leave empty to keep current" : "Read-only community string";
    e.port.value = p ? p.port : 161;
    e.timeout_s.value = p ? p.timeout_s : 3;
    e.retries.value = p ? p.retries : 1;
    e.is_default.checked = p ? !!p.is_default : snmpProfiles.length === 0;
    e.notes.value = p ? (p.notes || "") : "";
    profDlg.showModal();
    e.name.focus();
  }

  const addProfBtn = $("#snmpProfAddBtn");
  if (addProfBtn) addProfBtn.addEventListener("click", () => openProfileModal(null));

  if (profList) {
    profList.addEventListener("click", async e => {
      const editBtn = e.target.closest("[data-snmp-prof-edit]");
      if (editBtn) {
        const p = snmpProfiles.find(x => x.id === Number(editBtn.dataset.snmpProfEdit));
        if (p) openProfileModal(p);
        return;
      }
      const delBtn = e.target.closest("[data-snmp-prof-del]");
      if (delBtn) {
        const p = snmpProfiles.find(x => x.id === Number(delBtn.dataset.snmpProfDel));
        if (!p) return;
        const ok = await confirmAction({
          title: `Delete SNMP profile ${p.name}?`,
          message: "Devices assigned to this profile will fall back to the default profile (if any) or per-device override.",
          confirm: "Delete profile",
          run: () => api(`/api/snmp/profiles/${p.id}`, { method: "DELETE" }),
        });
        if (ok) {
          toast("SNMPv2c profile deleted.", { title: "Deleted" });
          sfx.play("del");
          loadSnmpProfiles();
        }
      }
    });
  }

  if (profFrm) {
    profFrm.addEventListener("submit", async e => {
      e.preventDefault();
      const raw = Object.fromEntries(new FormData(profFrm));
      raw.is_default = profFrm.elements.is_default.checked;
      if (editProfileId && !raw.community) delete raw.community;
      try {
        if (editProfileId) {
          await api(`/api/snmp/profiles/${editProfileId}`, J("PUT", raw));
          toast("SNMPv2c profile updated.", { title: "Profile saved" });
        } else {
          await api("/api/snmp/profiles", J("POST", raw));
          toast("SNMPv2c profile added.", { title: "Profile added" });
        }
        profDlg.close();
        sfx.play("ok");
        loadSnmpProfiles();
      } catch (err) {
        formError(profFrm, err);
      }
    });
  }

  /* ---------- 2. Device Detail SNMP Health & Ports (/devices/<id>) ---------- */
  let curDeviceId = null;
  let curSnmp = null;
  let curTab = "overview";     // "overview" | "ports"
  let liveState = null;        // {interfaces, polled_at, cached, port_count, ports_up}
  let liveLoading = false;
  let liveError = "";
  let ifFilter = "all";        // "all" | "up" | "down"
  let ifQuery = "";

  const snmpBox = $("#dpSnmp");
  const devDlg = $("#snmpDevDlg");
  const devFrm = $("#snmpDevFrm");

  const isOp = () => !document.body.classList.contains("r-viewer");

  const IC = {
    pulse: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>',
    bolt: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>',
    cpu: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></svg>',
    ports: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 12h.01M10 12h.01M14 12h.01M18 12h.01"/></svg>',
    alert: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4M12 17h.01"/></svg>',
    sliders: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>',
    refresh: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>',
    search: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  };

  function tightPill(cls, text) {
    return `<span class="snmp-pill ${cls}"><i></i>${esc(text)}</span>`;
  }

  function statusPill(st) {
    if (st === "OK") return tightPill("ok", "SNMP OK");
    if (st === "FAILED") return tightPill("bad", "Poll Failed");
    return tightPill("idle", "Not polled");
  }

  function fmtSpeed(mbps) {
    if (!mbps) return "-";
    if (mbps >= 1000) {
      const g = mbps / 1000;
      return (Number.isInteger(g) ? g : g.toFixed(1)) + " Gbps";
    }
    return mbps + " Mbps";
  }

  function parsePsuItems(detail) {
    if (!detail) return [];
    return String(detail)
      .split(",")
      .map(s => s.trim())
      .filter(Boolean)
      .map(entry => {
        const m = entry.match(/^(.*?):\s*(ON|DOWN|FAULT|OK)$/i);
        if (!m) return { label: entry, on: !/down|fault/i.test(entry) };
        const st = m[2].toUpperCase();
        return { label: m[1].trim(), on: st === "ON" || st === "OK" };
      });
  }

  function healthCardsHTML(s) {
    // 1. Power Supplies (PSU)
    const psuTotal = Number(s.psu_total || 0);
    const psuOn = Number(s.psu_on || 0);
    const psuDown = Number(s.psu_down || 0);
    const psuTone = psuTotal === 0 ? "idle" : (psuDown > 0 ? "bad" : "ok");
    const psuBadge = psuTotal === 0
      ? tightPill("idle", "No PSU MIB")
      : (psuDown > 0 ? tightPill("bad", `${fmtNum(psuDown)} PSU Down`) : tightPill("ok", "All ON"));
    const psuItems = parsePsuItems(s.psu_detail);
    const psuListHTML = psuItems.length
      ? `<ul class="snmp-psu-list">${psuItems.map(p =>
          `<li><span class="snmp-psu-name" title="${esc(p.label)}">${esc(p.label)}</span>${tightPill(p.on ? "ok" : "bad", p.on ? "ON" : "DOWN")}</li>`
        ).join("")}</ul>`
      : `<div class="snmp-ht-foot">${esc(psuTotal > 0 ? `${fmtNum(psuTotal)} power supplies detected` : "Poll SNMP to read power supply sensors")}</div>`;

    const psuMain = psuTotal > 0
      ? `<div class="snmp-metric"><b>${fmtNum(psuOn)}</b><span>/ ${fmtNum(psuTotal)} ON</span></div>`
      : `<div class="snmp-metric muted"><b>—</b><span>Not reported</span></div>`;

    // 2. CPU Health
    const cpu = s.cpu_percent;
    const thresh = Number(s.cpu_threshold || 80);
    const cpuWarn = cpu != null && !s.cpu_alert_open && cpu >= Math.max(50, thresh - 10);
    const cpuTone = cpu == null ? "idle" : (s.cpu_alert_open ? "bad" : (cpuWarn ? "warn" : "ok"));
    const cpuBadge = cpu == null
      ? tightPill("idle", "No CPU data")
      : (s.cpu_alert_open
        ? tightPill("bad", `High CPU (≥${thresh}%)`)
        : (cpuWarn ? tightPill("warn", "Elevated") : tightPill("ok", "Normal")));
    const cpuMain = cpu != null
      ? `<div class="snmp-metric"><b>${cpu}%</b><span>load</span></div>`
      : `<div class="snmp-metric muted"><b>—</b><span>Not reported</span></div>`;
    const cpuPct = cpu != null ? Math.max(0, Math.min(100, Number(cpu))) : 0;
    const cpuGaugeHTML = `<div class="snmp-meter-wrap">
        <div class="snmp-meter" role="progressbar" aria-valuenow="${cpuPct}" aria-valuemin="0" aria-valuemax="100">
          <i class="fill-${cpuTone}" style="width:${cpu != null ? Math.max(3, cpuPct) : 0}%"></i>
          <b class="snmp-thresh" style="left:${Math.min(98, Math.max(2, thresh))}%" title="Alert threshold: ${thresh}%"></b>
        </div>
        <div class="snmp-ht-foot"><span>${cpu != null ? "Utilization gauge" : "Cisco / Huawei / Juniper / MikroTik / Host"}</span><span>Threshold ${thresh}%</span></div>
      </div>`;

    // 3. Ports (Up / Down)
    const portTotal = Number(s.port_count || 0);
    const portsUp = Number(s.ports_up || 0);
    const portsDown = Number(s.ports_down != null ? s.ports_down : Math.max(0, portTotal - portsUp));
    const portTone = portTotal === 0 ? "idle" : (portsUp > 0 ? "ok" : "warn");
    const portBadge = portTotal > 0 ? tightPill("info", `${fmtNum(portTotal)} Total`) : tightPill("idle", "Not polled");
    const portMain = portTotal > 0
      ? `<div class="snmp-metric snmp-metric-ports"><b class="is-up">${fmtNum(portsUp)}</b><span>Up</span><em class="sep">·</em><b class="is-down">${fmtNum(portsDown)}</b><span>Down</span></div>`
      : `<div class="snmp-metric muted"><b>—</b><span>Not polled</span></div>`;
    const upPct = portTotal > 0 ? Math.round((portsUp / portTotal) * 100) : 0;
    const portBarHTML = `<div class="snmp-meter-wrap">
        <div class="snmp-meter" aria-hidden="true"><i class="fill-ok" style="width:${upPct}%"></i></div>
        <div class="snmp-ht-foot">
          <span>${portTotal > 0 ? `${upPct}% active physical links` : "Click Poll SNMP or Ports tab"}</span>
          <button type="button" class="link snmp-ports-jump" data-snmp-tab="ports">View ports &rarr;</button>
        </div>
      </div>`;

    return `<div class="snmp-health-grid">
      <article class="snmp-health-tile tone-${psuTone}">
        <div class="snmp-ht-head"><span class="snmp-ht-lbl">${IC.bolt}<span>Power Supplies</span></span>${psuBadge}</div>
        ${psuMain}
        ${psuListHTML}
      </article>
      <article class="snmp-health-tile tone-${cpuTone}">
        <div class="snmp-ht-head"><span class="snmp-ht-lbl">${IC.cpu}<span>CPU Utilization</span></span>${cpuBadge}</div>
        ${cpuMain}
        ${cpuGaugeHTML}
      </article>
      <article class="snmp-health-tile tone-${portTone}">
        <div class="snmp-ht-head"><span class="snmp-ht-lbl">${IC.ports}<span>Physical Ports</span></span>${portBadge}</div>
        ${portMain}
        ${portBarHTML}
      </article>
    </div>`;
  }

  function snmpOverviewHTML(s) {
    const cfgLabel = s.profile_name
      ? s.profile_name
      : (s.default_profile ? `${s.default_profile.name} (Default)` : "None configured");
    const overrideText = s.has_override ? " · Custom override" : "";
    const hostModel = [s.sys_name, s.model_name].filter(Boolean).join(" · ") || "-";

    const alertBar = (s.psu_alert_open || s.cpu_alert_open)
      ? `<div class="snmp-alert-bar sev-bad" role="alert">
          <span class="snmp-ab-ic">${IC.alert}</span>
          <div class="snmp-ab-tx"><b>Active Hardware Problem</b><span>${esc([
            s.psu_alert_open ? `Power supply down (${s.psu_on}/${s.psu_total} ON)` : "",
            s.cpu_alert_open && s.cpu_percent != null ? `High CPU (${s.cpu_percent}% ≥ ${s.cpu_threshold || 80}%)` : "",
          ].filter(Boolean).join(" · "))}</span></div>
        </div>`
      : "";

    const errorBar = s.last_status === "FAILED" && s.last_error
      ? `<div class="snmp-alert-bar sev-bad" role="alert">
          <span class="snmp-ab-ic">${IC.alert}</span>
          <div class="snmp-ab-tx"><b>Last Poll Failed</b><span>${esc(s.last_error)}</span></div>
        </div>`
      : "";

    const unconfigured = !s.last_status && !s.effective_profile_name && !s.has_override
      ? `<div class="snmp-hint-bar"><span>No SNMPv2c profile or device community is assigned yet.</span>${isOp() ? '<button type="button" class="link" data-snmp-cfg>Configure SNMPv2c</button>' : ""}</div>`
      : "";

    return `${alertBar}${errorBar}${unconfigured}${healthCardsHTML(s)}
      <div class="snmp-meta-strip">
        <div class="snmp-ms-item"><small>SNMP Profile</small><b title="${esc(cfgLabel + overrideText)}">${esc(cfgLabel)}${s.has_override ? ' <span class="tag">Override</span>' : ""}${!s.enabled ? ' <span class="tag">Disabled</span>' : ""}</b></div>
        <div class="snmp-ms-item"><small>Hostname / Model</small><b title="${esc(hostModel)}">${esc(hostModel)}</b></div>
        <div class="snmp-ms-item"><small>Uptime</small><b class="m">${esc(s.uptime_text || "-")}</b></div>
        <div class="snmp-ms-item"><small>Last Polled</small><b>${s.last_poll_at ? esc(fmtBdDateTime(s.last_poll_at)) : "Never"}</b></div>
      </div>`;
  }

  function filteredInterfaces() {
    if (!liveState || !liveState.interfaces) return [];
    const q = ifQuery.trim().toLowerCase();
    return liveState.interfaces.filter(r => {
      if (ifFilter === "up" && r.oper_status !== "up") return false;
      if (ifFilter === "down" && r.oper_status === "up") return false;
      if (!q) return true;
      return [r.name, r.descr, r.alias, r.mac].some(v => String(v || "").toLowerCase().includes(q));
    });
  }

  function snmpPortsHTML() {
    if (liveLoading) return '<div class="loading-block" role="status"><span class="spin"></span>Reading port status (IF-MIB) from device…</div>';
    if (liveError) return `<div class="snmp-alert-bar sev-bad" role="alert"><span class="snmp-ab-ic">${IC.alert}</span><div class="snmp-ab-tx"><b>Could not read ports</b><span>${esc(liveError)}</span></div></div>`;
    if (!liveState) return '<div class="snmp-empty-box"><b>Live port status not loaded</b><span>Click Refresh live to read Up / Down ports from this device.</span></div>';

    const all = liveState.interfaces || [];
    const phys = all.filter(r => r.is_physical);
    const upCnt = all.filter(r => r.oper_status === "up").length;
    const downCnt = all.length - upCnt;
    const physUp = phys.filter(r => r.oper_status === "up").length;
    const physDown = phys.length - physUp;
    const rows = filteredInterfaces();

    const chips = [
      ["all", `All (${all.length})`],
      ["up", `Up (${upCnt})`],
      ["down", `Down (${downCnt})`],
    ].map(([k, lbl]) => `<button type="button" class="chip${ifFilter === k ? " on" : ""}" data-if-flt="${k}">${lbl}</button>`).join("");

    return `<div class="snmp-live-bar">
        <div class="chips" role="group" aria-label="Filter ports">${chips}</div>
        <div class="search snmp-if-q">${IC.search}<input id="snmpIfQ" type="search" value="${esc(ifQuery)}" placeholder="Filter port or description…" aria-label="Filter ports"></div>
        <span class="sp"></span>
        <span class="snmp-live-ts">Physical: <b>${fmtNum(physUp)} Up</b> / <b>${fmtNum(physDown)} Down</b>${liveState.polled_at ? ` · ${esc(fmtBdDateTime(liveState.polled_at))}` : ""}</span>
        ${isOp() ? `<button type="button" class="b snmp-btn-ic" data-snmp-live-fresh>${IC.refresh}<span>Refresh live</span></button>` : ""}
      </div>
      ${rows.length ? `<div class="tbl stack snmp-tbl"><table>
        <thead><tr><th>Port</th><th>Description</th><th class="ctr">Admin</th><th class="ctr">Oper</th><th>Speed</th><th class="ctr">Err / Disc</th></tr></thead>
        <tbody>${rows.map(r => {
          const errs = r.in_errors + r.out_errors;
          const discs = r.in_discards + r.out_discards;
          return `<tr>
            <td class="m"><b>${esc(r.name)}</b>${r.is_physical ? "" : ' <span class="tag">virt</span>'}</td>
            <td>${esc(r.alias || (r.descr !== r.name ? r.descr : "") || "-")}</td>
            <td class="ctr">${tightPill(r.admin_status === "up" ? "ok" : "idle", r.admin_status)}</td>
            <td class="ctr">${tightPill(r.oper_status === "up" ? "ok" : "bad", r.oper_status)}</td>
            <td class="m">${esc(fmtSpeed(r.speed_mbps))}</td>
            <td class="ctr m${errs > 0 ? " snmp-err-num" : ""}">${errs} / ${discs}</td>
          </tr>`;
        }).join("")}</tbody></table></div>` : '<div class="snmp-empty-box"><b>No ports match this filter</b></div>'}`;
  }

  function renderDeviceSnmp() {
    if (!snmpBox || !curSnmp) return;
    const s = curSnmp;
    const rebootBanner = s.reboot_open
      ? `<div class="snmp-alert-bar sev-warn" role="alert">
          <span class="snmp-ab-ic">${IC.alert}</span>
          <div class="snmp-ab-tx"><b>Unexpected reboot detected</b><span>${s.reboot_detected_at ? esc(fmtBdDateTime(s.reboot_detected_at)) : ""}${s.reboot_prev_uptime_text ? ` · Previous uptime: ${esc(s.reboot_prev_uptime_text)}` : ""}</span></div>
          ${isOp() ? '<button type="button" class="b" data-snmp-ack>Acknowledge</button>' : ""}
        </div>`
      : "";

    const body = curTab === "overview" ? snmpOverviewHTML(s) : snmpPortsHTML();
    const portBadge = s.port_count > 0
      ? `<small>${fmtNum(s.ports_up)}/${fmtNum(s.port_count)}</small>`
      : (liveState ? `<small>${liveState.interfaces.length}</small>` : "");

    snmpBox.innerHTML = `<div class="card snmp-card-panel">
      <div class="snmp-head">
        <div class="snmp-head-left">
          <div class="snmp-title">
            <span class="snmp-head-ic">${IC.pulse}</span>
            <h3>SNMPv2c Health &amp; Ports</h3>
            ${statusPill(s.last_status)}
          </div>
          <div class="snmp-seg" role="tablist" aria-label="SNMP views">
            <button type="button" role="tab" aria-selected="${curTab === "overview"}" class="${curTab === "overview" ? "on" : ""}" data-snmp-tab="overview">Health Summary</button>
            <button type="button" role="tab" aria-selected="${curTab === "ports"}" class="${curTab === "ports" ? "on" : ""}" data-snmp-tab="ports">Ports (Up / Down) ${portBadge}</button>
          </div>
        </div>
        ${isOp() ? `<div class="snmp-acts">
          <button type="button" class="b snmp-btn-ic" data-snmp-cfg>${IC.sliders}<span>Configure</span></button>
          <button type="button" class="b" data-snmp-sync title="Copy SNMP model, serial and port count to mounted Rack Diagram items">Sync &rarr; Rack</button>
          <button type="button" class="b p snmp-btn-ic" data-snmp-poll>${IC.refresh}<span>Poll SNMP</span></button>
        </div>` : ""}
      </div>
      ${rebootBanner}
      <div class="snmp-body">${body}</div>
    </div>`;
  }

  async function fetchLive(fresh = false) {
    if (!curDeviceId || liveLoading) return;
    liveLoading = true;
    liveError = "";
    renderDeviceSnmp();
    try {
      liveState = await api(`/api/snmp/devices/${curDeviceId}/live${fresh ? "?fresh=1" : ""}`);
      if (curSnmp && liveState.port_count > 0) {
        curSnmp.port_count = liveState.port_count;
        curSnmp.ports_up = liveState.ports_up;
        curSnmp.ports_down = Math.max(0, liveState.port_count - liveState.ports_up);
      }
    } catch (err) {
      liveError = err.message || "Could not read SNMP port status";
    } finally {
      liveLoading = false;
      renderDeviceSnmp();
    }
  }

  async function openDeviceSnmpModal() {
    if (!devDlg || !devFrm || !curSnmp) return;
    let profiles = [];
    try { profiles = await api("/api/snmp/profiles"); } catch (e) {}
    const sel = devFrm.elements.profile_id;
    const defLabel = curSnmp.default_profile ? `Use default (${curSnmp.default_profile.name})` : "Use default SNMP profile (none set)";
    sel.innerHTML = `<option value="">${esc(defLabel)}</option>` +
      profiles.map(p => `<option value="${p.id}">${esc(p.name)} (UDP ${p.port})</option>`).join("");
    devFrm.reset();
    devFrm.elements.enabled.checked = curSnmp.enabled !== false;
    sel.value = curSnmp.profile_id ? String(curSnmp.profile_id) : "";
    devFrm.elements.community_override.value = "";
    devFrm.elements.community_override.placeholder = curSnmp.has_community_override
      ? "Saved override (hidden). Leave empty to keep"
      : "Optional device-specific community";
    devFrm.elements.port_override.value = curSnmp.port_override != null ? String(curSnmp.port_override) : "";
    devFrm.elements.clear_override.checked = false;
    devDlg.showModal();
  }

  async function loadDeviceSnmp(deviceId) {
    if (!snmpBox) return;
    curDeviceId = deviceId;
    curSnmp = null;
    curTab = "overview";
    liveState = null;
    liveError = "";
    ifFilter = "all";
    ifQuery = "";
    snmpBox.innerHTML = '<div class="card snmp-card-panel"><div class="loading-block" role="status"><span class="spin"></span>Loading SNMPv2c health…</div></div>';
    try {
      curSnmp = await api(`/api/snmp/devices/${deviceId}`);
      if (curDeviceId !== deviceId) return;
      renderDeviceSnmp();
    } catch (err) {
      if (curDeviceId !== deviceId) return;
      snmpBox.innerHTML = "";
    }
  }
  window.loadDeviceSnmp = loadDeviceSnmp;

  if (snmpBox) {
    snmpBox.addEventListener("click", async e => {
      const tab = e.target.closest("[data-snmp-tab]");
      if (tab) {
        curTab = tab.dataset.snmpTab;
        renderDeviceSnmp();
        if (curTab === "ports" && !liveState && !liveLoading) {
          fetchLive(false);
        }
        return;
      }
      const flt = e.target.closest("[data-if-flt]");
      if (flt) {
        ifFilter = flt.dataset.ifFlt;
        renderDeviceSnmp();
        return;
      }
      if (e.target.closest("[data-snmp-live-fresh]")) {
        fetchLive(true);
        return;
      }
      if (e.target.closest("[data-snmp-cfg]")) {
        openDeviceSnmpModal();
        return;
      }
      const pollBtn = e.target.closest("[data-snmp-poll]");
      if (pollBtn && curDeviceId) {
        setBusy(pollBtn, true);
        try {
          const res = await api(`/api/snmp/devices/${curDeviceId}/poll`, J("POST", {}));
          curSnmp = res.snmp;
          liveState = null;
          renderDeviceSnmp();
          if (res.ok) toast("SNMPv2c PSU, CPU & ports updated.", { title: "SNMP polled" });
          else toast(res.error || "SNMP poll failed.", { type: "warning", title: "SNMP poll failed" });
          if (typeof loadNotifications === "function") loadNotifications(true);
        } catch (err) {
          toast(err.message, { type: "error" });
        } finally {
          setBusy(pollBtn, false);
        }
        return;
      }
      const syncBtn = e.target.closest("[data-snmp-sync]");
      if (syncBtn && curDeviceId) {
        setBusy(syncBtn, true);
        try {
          const res = await api(`/api/snmp/devices/${curDeviceId}/sync-rack`, J("POST", {}));
          if (res.updated > 0) toast(`Synced model, serial & ports to ${res.updated} rack mount${res.updated === 1 ? "" : "s"}.`, { title: "Rack synced" });
          else toast("SNMP facts ready, but this device is not mounted in Rack Diagram yet.", { type: "info", title: "Not mounted" });
          loadDeviceSnmp(curDeviceId);
        } catch (err) {
          toast(err.message, { type: "error" });
        } finally {
          setBusy(syncBtn, false);
        }
        return;
      }
      const ackBtn = e.target.closest("[data-snmp-ack]");
      if (ackBtn && curDeviceId) {
        try {
          await api(`/api/snmp/reboots/${curDeviceId}/acknowledge`, J("POST", {}));
          toast("Unexpected reboot alert acknowledged.", { title: "Acknowledged" });
          loadDeviceSnmp(curDeviceId);
          if (typeof loadNotifications === "function") loadNotifications(true);
        } catch (err) {
          toast(err.message, { type: "error" });
        }
      }
    });

    snmpBox.addEventListener("input", e => {
      if (e.target.id === "snmpIfQ") {
        ifQuery = e.target.value;
        const pos = e.target.selectionStart;
        renderDeviceSnmp();
        const next = $("#snmpIfQ");
        if (next) {
          next.focus();
          try { next.setSelectionRange(pos, pos); } catch (_) {}
        }
      }
    });
  }

  if (devFrm) {
    devFrm.addEventListener("submit", async e => {
      e.preventDefault();
      if (!curDeviceId) return;
      const f = devFrm.elements;
      const body = {
        enabled: f.enabled.checked,
        profile_id: f.profile_id.value || null,
        community_override: f.community_override.value || "",
        port_override: f.port_override.value || null,
        clear_override: f.clear_override.checked,
      };
      try {
        const res = await api(`/api/snmp/devices/${curDeviceId}`, J("PUT", body));
        curSnmp = res.snmp;
        devDlg.close();
        sfx.play("ok");
        toast("Device SNMPv2c configuration saved.", { title: "SNMP saved" });
        renderDeviceSnmp();
      } catch (err) {
        formError(devFrm, err);
      }
    });
  }
})();
