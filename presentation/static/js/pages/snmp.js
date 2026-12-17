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

  function statusPill(st) {
    if (st === "OK") return '<span class="pill UP">OK</span>';
    if (st === "FAILED") return '<span class="pill FAILED">Failed</span>';
    return '<span class="pill chk">Not polled</span>';
  }

  function fmtSpeed(mbps) {
    if (!mbps) return "-";
    if (mbps >= 1000) {
      const g = mbps / 1000;
      return (Number.isInteger(g) ? g : g.toFixed(1)) + " Gbps";
    }
    return mbps + " Mbps";
  }

  function healthCardsHTML(s) {
    const psuTotal = Number(s.psu_total || 0);
    const psuOn = Number(s.psu_on || 0);
    const psuDown = Number(s.psu_down || 0);
    const psuTone = psuTotal === 0 ? "idle" : (psuDown > 0 ? "bad" : "ok");
    const psuMain = psuTotal > 0 ? `${fmtNum(psuOn)} / ${fmtNum(psuTotal)} ON` : "Not reported";
    const psuBadge = psuTotal === 0
      ? '<span class="pill chk">No PSU MIB</span>'
      : (psuDown > 0 ? `<span class="pill FAILED">${fmtNum(psuDown)} PSU Down</span>` : '<span class="pill UP">All ON</span>');
    const psuSub = s.psu_detail || (psuTotal > 0 ? `${fmtNum(psuTotal)} power supplies detected` : "Poll SNMP to read power supply sensors");

    const cpu = s.cpu_percent;
    const thresh = Number(s.cpu_threshold || 80);
    const cpuTone = cpu == null ? "idle" : (s.cpu_alert_open ? "bad" : "ok");
    const cpuMain = cpu != null ? `${cpu}%` : "Not reported";
    const cpuBadge = cpu == null
      ? '<span class="pill chk">No CPU data</span>'
      : (s.cpu_alert_open ? `<span class="pill FAILED">High CPU (&ge;${thresh}%)</span>` : '<span class="pill UP">Normal</span>');
    const cpuSub = cpu != null ? `Alert threshold: ${thresh}%` : "Reads Cisco / Huawei / Juniper / MikroTik / Host CPU";

    const portTotal = Number(s.port_count || 0);
    const portsUp = Number(s.ports_up || 0);
    const portsDown = Number(s.ports_down != null ? s.ports_down : Math.max(0, portTotal - portsUp));
    const portTone = portTotal === 0 ? "idle" : (portsUp > 0 ? "ok" : "warn");
    const portMain = portTotal > 0 ? `${fmtNum(portsUp)} Up · ${fmtNum(portsDown)} Down` : "Not polled";
    const portBadge = portTotal > 0 ? `<span class="pill UP">${fmtNum(portTotal)} Total</span>` : '<span class="pill chk">No port count</span>';
    const portSub = portTotal > 0 ? "Physical interfaces (IF-MIB)" : "Click Poll SNMP or open Ports tab";

    return `<div class="snmp-health-grid">
      <div class="snmp-health-tile tone-${psuTone}">
        <div class="snmp-ht-top"><small>Power Supplies (PSU)</small>${psuBadge}</div>
        <strong>${esc(psuMain)}</strong>
        <span class="snmp-ht-sub" title="${esc(psuSub)}">${esc(psuSub)}</span>
      </div>
      <div class="snmp-health-tile tone-${cpuTone}">
        <div class="snmp-ht-top"><small>CPU Health</small>${cpuBadge}</div>
        <strong>${esc(cpuMain)}</strong>
        <span class="snmp-ht-sub">${esc(cpuSub)}</span>
      </div>
      <div class="snmp-health-tile tone-${portTone}">
        <div class="snmp-ht-top"><small>Ports (Up / Down)</small>${portBadge}</div>
        <strong>${esc(portMain)}</strong>
        <span class="snmp-ht-sub">${esc(portSub)}</span>
      </div>
    </div>`;
  }

  function snmpOverviewHTML(s) {
    const cfgLabel = s.profile_name
      ? s.profile_name
      : (s.default_profile ? `${s.default_profile.name} (Default)` : "None configured");
    const overrideLabel = s.has_override
      ? ` · Override (${s.has_community_override ? "community" : ""}${s.has_community_override && s.port_override ? ", " : ""}${s.port_override ? "port " + s.port_override : ""})`
      : "";

    const alertBar = (s.psu_alert_open || s.cpu_alert_open)
      ? `<div class="snmp-err-bar" role="alert"><b>Active Hardware Problem:</b> ${
          [
            s.psu_alert_open ? `Power supply down (${s.psu_on}/${s.psu_total} ON)` : "",
            s.cpu_alert_open && s.cpu_percent != null ? `High CPU (${s.cpu_percent}% ≥ ${s.cpu_threshold || 80}%)` : "",
          ].filter(Boolean).join(" · ")
        }</div>`
      : "";

    const errorBar = s.last_status === "FAILED" && s.last_error
      ? `<div class="snmp-err-bar" role="alert"><b>Last poll error:</b> ${esc(s.last_error)}</div>`
      : "";

    const unconfigured = !s.last_status && !s.effective_profile_name && !s.has_override
      ? `<div class="snmp-hint-bar"><span>No SNMPv2c profile or device community is assigned yet.</span>${isOp() ? '<button type="button" class="link" data-snmp-cfg>Configure SNMPv2c</button>' : ""}</div>`
      : "";

    return `${alertBar}${errorBar}${unconfigured}${healthCardsHTML(s)}
      <div class="snmp-kv-grid snmp-kv-compact">
        <div class="snmp-kv"><small>SNMP Profile</small><b>${esc(cfgLabel)}${esc(overrideLabel)}${!s.enabled ? ' <span class="tag">Disabled</span>' : ""}</b></div>
        <div class="snmp-kv"><small>Hostname / Model</small><b>${esc([s.sys_name, s.model_name].filter(Boolean).join(" · ") || "-")}</b></div>
        <div class="snmp-kv"><small>Uptime</small><b class="m">${esc(s.uptime_text || "-")}</b></div>
        <div class="snmp-kv"><small>Last Polled</small><b>${s.last_poll_at ? esc(fmtBdDateTime(s.last_poll_at)) : "Never"}</b></div>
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
    if (liveError) return `<div class="snmp-err-bar" role="alert">${esc(liveError)}</div>`;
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
        <div class="search snmp-if-q"><input id="snmpIfQ" type="search" value="${esc(ifQuery)}" placeholder="Filter port or description…" aria-label="Filter ports"></div>
        <span class="sp"></span>
        <span class="snmp-live-ts">Physical: <b>${fmtNum(physUp)} Up</b> / <b>${fmtNum(physDown)} Down</b>${liveState.polled_at ? ` · ${esc(fmtBdDateTime(liveState.polled_at))}` : ""}</span>
        ${isOp() ? '<button type="button" class="b" data-snmp-live-fresh>Refresh live</button>' : ""}
      </div>
      ${rows.length ? `<div class="tbl stack snmp-tbl"><table>
        <thead><tr><th>Port</th><th>Description</th><th class="ctr">Admin</th><th class="ctr">Oper</th><th>Speed</th><th class="ctr">Err / Disc</th></tr></thead>
        <tbody>${rows.map(r => {
          const errs = r.in_errors + r.out_errors;
          const discs = r.in_discards + r.out_discards;
          return `<tr>
            <td class="m"><b>${esc(r.name)}</b>${r.is_physical ? "" : ' <span class="tag">virt</span>'}</td>
            <td>${esc(r.alias || (r.descr !== r.name ? r.descr : "") || "-")}</td>
            <td class="ctr"><span class="pill ${r.admin_status === "up" ? "UP" : "chk"}">${esc(r.admin_status)}</span></td>
            <td class="ctr"><span class="pill ${r.oper_status === "up" ? "UP" : "DOWN"}">${esc(r.oper_status)}</span></td>
            <td class="m">${esc(fmtSpeed(r.speed_mbps))}</td>
            <td class="ctr m${errs > 0 ? " snmp-err-num" : ""}">${errs} / ${discs}</td>
          </tr>`;
        }).join("")}</tbody></table></div>` : '<div class="snmp-empty-box"><b>No ports match this filter</b></div>'}`;
  }

  function renderDeviceSnmp() {
    if (!snmpBox || !curSnmp) return;
    const s = curSnmp;
    const rebootBanner = s.reboot_open
      ? `<div class="snmp-reboot-banner" role="alert">
          <div><b>Unexpected reboot detected</b><span>${s.reboot_detected_at ? esc(fmtBdDateTime(s.reboot_detected_at)) : ""}${s.reboot_prev_uptime_text ? ` · Previous uptime: ${esc(s.reboot_prev_uptime_text)}` : ""}</span></div>
          ${isOp() ? '<button type="button" class="b" data-snmp-ack>Acknowledge</button>' : ""}
        </div>`
      : "";

    const body = curTab === "overview" ? snmpOverviewHTML(s) : snmpPortsHTML();
    const portTabLabel = s.port_count > 0
      ? `Ports (${fmtNum(s.ports_up)} Up / ${fmtNum(s.ports_down != null ? s.ports_down : Math.max(0, s.port_count - s.ports_up))} Down)`
      : (liveState ? `Ports (${liveState.interfaces.length})` : "Ports (Up / Down)");

    snmpBox.innerHTML = `<div class="card snmp-card-panel">
      <div class="snmp-head">
        <div class="snmp-title">
          <h3>SNMPv2c Health &amp; Ports</h3>
          <div class="snmp-badges">${statusPill(s.last_status)}${s.uptime_text ? `<span class="tag">Uptime ${esc(s.uptime_text)}</span>` : ""}</div>
        </div>
        ${isOp() ? `<div class="snmp-acts">
          <button type="button" class="b" data-snmp-cfg>Configure</button>
          <button type="button" class="b" data-snmp-sync title="Copy SNMP model, serial and port count to mounted Rack Diagram items">Sync &rarr; Rack</button>
          <button type="button" class="b p" data-snmp-poll>Poll SNMP</button>
        </div>` : ""}
      </div>
      ${rebootBanner}
      <div class="snmp-tabs" role="tablist" aria-label="SNMP views">
        <button type="button" role="tab" aria-selected="${curTab === "overview"}" class="chip${curTab === "overview" ? " on" : ""}" data-snmp-tab="overview">Health Summary</button>
        <button type="button" role="tab" aria-selected="${curTab === "ports"}" class="chip${curTab === "ports" ? " on" : ""}" data-snmp-tab="ports">${esc(portTabLabel)}</button>
      </div>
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
