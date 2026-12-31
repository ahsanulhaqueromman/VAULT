/* VAULT - pages/snmp.js
   SNMPv2c Credential Profiles (System Settings), Device Detail top-level tabs, Glance Strip,
   Hardware Health (PSU / CPU / Ports Up-Down) & Live Port Status cards, and per-device SNMP dialog.
   Loaded by presentation/templates/base.html on every screen; shares the global helper scope. */

(() => {
  /* ---------- 1. SNMPv2c & SNMPv3 Profiles (System Settings) ---------- */
  let snmpProfiles = [];
  let editProfileId = null;
  let editProfileObj = null;

  const profList = $("#snmpProfList");
  const profDlg = $("#snmpProfDlg");
  const profFrm = $("#snmpProfFrm");

  function fmtPrivProto(proto) {
    const p = String(proto || "AES").toUpperCase();
    return p === "AES" ? "AES-128" : p;
  }

  function profileProtoHTML(p) {
    if (p.version === "v3") {
      const sec = p.sec_level || "authPriv";
      const alg = sec === "authPriv"
        ? ` · ${p.auth_protocol || "SHA-256"}/${fmtPrivProto(p.priv_protocol)}`
        : (sec === "authNoPriv" ? ` · ${p.auth_protocol || "SHA-256"}` : "");
      const usr = p.username ? ` · ${p.username}` : "";
      return `<span class="tag">SNMPv3</span> <span class="m">${esc(sec + alg + usr)}</span>`;
    }
    return '<span class="tag">SNMPv2c</span> <span class="d">Community</span>';
  }

  function renderSnmpProfiles() {
    if (!profList) return;
    if (!snmpProfiles.length) {
      profList.innerHTML = '<div class="snmp-empty-box"><b>No SNMP profiles yet</b><span>Add an SNMPv2c community or SNMPv3 USM profile (e.g. <code>BdREN-RO</code>) and mark it Default to start polling devices automatically.</span></div>';
      return;
    }
    profList.innerHTML = `<div class="tbl stack snmp-prof-tbl"><table>
      <thead><tr><th>Profile</th><th>Protocol / Security</th><th>Port</th><th>Timeout / Retries</th><th class="ctr">Devices</th><th>Notes</th><th class="ac">Action</th></tr></thead>
      <tbody>${snmpProfiles.map(p => `<tr>
        <td><b>${esc(p.name)}</b>${p.is_default ? ' <span class="tag">Default</span>' : ""}</td>
        <td>${profileProtoHTML(p)}</td>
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
      profList.innerHTML = errorState("Could not load SNMP profiles", err);
    }
  }
  window.loadSnmpProfiles = loadSnmpProfiles;

  function syncProfileFields() {
    if (!profFrm) return;
    const e = profFrm.elements;
    const isV3 = e.version.value === "v3";
    const sec = e.sec_level ? e.sec_level.value : "authPriv";
    const needAuth = isV3 && (sec === "authNoPriv" || sec === "authPriv");
    const needPriv = isV3 && sec === "authPriv";
    const p = editProfileObj;

    profFrm.querySelectorAll("[data-snmp-v2c]").forEach(el => { el.hidden = isV3; });
    profFrm.querySelectorAll("[data-snmp-v3]").forEach(el => { el.hidden = !isV3; });
    profFrm.querySelectorAll("[data-snmp-v3-auth]").forEach(el => { el.hidden = !needAuth; });
    profFrm.querySelectorAll("[data-snmp-v3-priv]").forEach(el => { el.hidden = !needPriv; });

    e.community.required = !isV3 && !(p && p.has_community);
    e.community.placeholder = (p && p.has_community)
      ? "Saved (hidden). Leave empty to keep current"
      : "Read-only community string";
    if (e.username) e.username.required = isV3;
    if (e.auth_password) {
      e.auth_password.required = needAuth && !(p && p.has_auth_password);
      e.auth_password.placeholder = (p && p.has_auth_password)
        ? "Saved (hidden). Leave empty to keep current"
        : "Minimum 8 characters";
    }
    if (e.priv_password) {
      e.priv_password.required = needPriv && !(p && p.has_priv_password);
      e.priv_password.placeholder = (p && p.has_priv_password)
        ? "Saved (hidden). Leave empty to keep current"
        : "Minimum 8 characters";
    }
    if (typeof clearFormErrors === "function") clearFormErrors(profFrm);
  }

  function openProfileModal(p = null) {
    if (!profDlg || !profFrm) return;
    editProfileId = p ? p.id : null;
    editProfileObj = p;
    $("#snmpProfTitle").textContent = p ? `Edit ${p.name}` : "Add SNMP profile";
    profFrm.reset();
    const e = profFrm.elements;
    e.name.value = p ? p.name : "";
    e.version.value = (p && p.version === "v3") ? "v3" : "v2c";
    e.community.value = "";
    if (e.sec_level) e.sec_level.value = (p && p.sec_level) ? p.sec_level : "authPriv";
    if (e.username) e.username.value = p ? (p.username || "") : "";
    if (e.auth_protocol) e.auth_protocol.value = (p && p.auth_protocol) ? p.auth_protocol : "SHA-256";
    if (e.auth_password) e.auth_password.value = "";
    if (e.priv_protocol) e.priv_protocol.value = (p && p.priv_protocol) ? p.priv_protocol : "AES";
    if (e.priv_password) e.priv_password.value = "";
    if (e.context_name) e.context_name.value = p ? (p.context_name || "") : "";
    e.port.value = p ? p.port : 161;
    e.timeout_s.value = p ? p.timeout_s : 3;
    e.retries.value = p ? p.retries : 1;
    e.is_default.checked = p ? !!p.is_default : snmpProfiles.length === 0;
    e.notes.value = p ? (p.notes || "") : "";
    syncProfileFields();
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
          toast("SNMP profile deleted.", { title: "Deleted" });
          sfx.play("del");
          loadSnmpProfiles();
        }
      }
    });
  }

  if (profFrm) {
    profFrm.elements.version?.addEventListener("change", syncProfileFields);
    profFrm.elements.sec_level?.addEventListener("change", syncProfileFields);
    profFrm.addEventListener("submit", async e => {
      e.preventDefault();
      const raw = Object.fromEntries(new FormData(profFrm));
      raw.is_default = profFrm.elements.is_default.checked;
      if (!raw.community) delete raw.community;
      if (!raw.auth_password) delete raw.auth_password;
      if (!raw.priv_password) delete raw.priv_password;
      try {
        if (editProfileId) {
          await api(`/api/snmp/profiles/${editProfileId}`, J("PUT", raw));
          toast("SNMP profile updated.", { title: "Profile saved" });
        } else {
          await api("/api/snmp/profiles", J("POST", raw));
          toast("SNMP profile added.", { title: "Profile added" });
        }
        profDlg.close();
        sfx.play("ok");
        loadSnmpProfiles();
      } catch (err) {
        formError(profFrm, err);
      }
    });
  }

  /* ---------- 2. Device Detail Top-Level Tabs & SNMP Workspace (/devices/<id>) ---------- */
  let curDeviceId = null;
  let curSnmp = null;
  let activeDpTab = "backups"; // "backups" | "snmp"
  let liveState = null;        // {interfaces, polled_at, cached, port_count, ports_up}
  let liveLoading = false;
  let liveError = "";
  let liveSeq = 0;
  let livePageSeq = 0;
  let liveSearchTimer = null;
  let ifFilter = "all";
  let ifQuery = "";
  let ifSort = {k: "", dir: 1};
  let jumpToPort = new URLSearchParams(location.search).get("port")?.slice(0,160)||"";

  const snmpBox = $("#dpSnmp");
  const snmpStrip = $("#dpSnmpStrip");
  const devDlg = $("#snmpDevDlg");
  const devFrm = $("#snmpDevFrm");
  const devPageEl = $("#devpage");

  const isOp = () => !document.body.classList.contains("r-viewer");

  const IC = {
    pulse: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>',
    bolt: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>',
    cpu: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></svg>',
    temp: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 4v10.54a4 4 0 1 1-4 0V4a2 2 0 0 1 4 0Z"/><path d="M12 15V9"/></svg>',
    slots: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M11 7h.01M7 17h.01M11 17h.01"/></svg>',
    ports: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 12h.01M10 12h.01M14 12h.01M18 12h.01"/></svg>',
    alert: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4M12 17h.01"/></svg>',
    sliders: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>',
    refresh: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>',
    search: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  };

  function tightPill(cls, text) {
    return `<span class="snmp-pill ${cls}"><i></i>${esc(text)}</span>`;
  }

  function statusPill(st) {
    if (st === "OK") return tightPill("ok", "OK");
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

  function fmtDbm(val) {
    if (val === null || val === undefined || val === "") return "";
    const n = Number(val);
    if (!Number.isFinite(n)) return "";
    return `${n > 0 ? "+" : ""}${n.toFixed(2)} dBm`;
  }

  function optTone(val, dir) {
    if (val === null || val === undefined || val === "") return "muted";
    const n = Number(val);
    if (!Number.isFinite(n)) return "muted";
    if (dir === "rx") {
      if (n <= -30 || n >= 3) return "bad";
      if (n <= -20 || n >= 0) return "warn";
      return "ok";
    }
    if (n <= -20 || n >= 8) return "bad";
    if (n <= -10 || n >= 5) return "warn";
    return "ok";
  }

  function opticalCellHTML(r) {
    const txTxt = fmtDbm(r.tx_power_dbm);
    const rxTxt = fmtDbm(r.rx_power_dbm);
    if (!txTxt && !rxTxt) return '<span class="snmp-if-empty">—</span>';
    const txTone = optTone(r.tx_power_dbm, "tx");
    const rxTone = optTone(r.rx_power_dbm, "rx");
    const tip = [txTxt ? `TX ${txTxt}` : "", rxTxt ? `RX ${rxTxt}` : ""].filter(Boolean).join(" · ");
    return `<div class="snmp-opt-pair" title="${esc(tip)}">` +
      `<span class="snmp-opt-row"><small>TX</small><b class="opt-${txTone}">${esc(txTxt || "—")}</b></span>` +
      `<span class="snmp-opt-row"><small>RX</small><b class="opt-${rxTone}">${esc(rxTxt || "—")}</b></span>` +
      `</div>`;
  }

  function parsePsuItems(detail) {
    if (!detail) return [];
    const s = String(detail).trim();
    if (!s) return [];
    const re = /:\s*(ON|DOWN|FAULT|OK|PRESENT|UNKNOWN|READY|RESET|BOOT|TESTING|DORMANT|POWERED UP|CYCLING|POWER WARNING|POWER CRITICAL|DIAG WARNING|AUTH WARNING|SYNCING|UPGRADING|SLEEP)(?=\s*,|\s*$)/gi;
    const items = [];
    let lastIdx = 0;
    let m;
    while ((m = re.exec(s)) !== null) {
      const label = s.slice(lastIdx, m.index).replace(/^,\s*/, "").trim();
      const st = m[1].toUpperCase();
      const on = ["ON", "OK"].includes(st) ? true : ["DOWN", "FAULT"].includes(st) ? false : null;
      if (label) items.push({ label, on, state: st });
      lastIdx = re.lastIndex;
    }
    if (items.length) return items;
    return s
      .split(",")
      .map(x => x.trim())
      .filter(Boolean)
      .map(entry => ({ label: entry, on: null, state: "UNKNOWN" }));
  }


  function classifySlotKind(slot, model) {
    const txt = `${slot} ${model}`;
    if (/(?:^|\/)(?:RSP|RP|PRP)\d*(?:\/|$)|^R[01]$/i.test(slot) || /\b(?:RSP|Route\s*(?:Switch\s*)?Processor|Supervisor|Sup\d*|MPU|SRU|Routing\s*Engine)\b/i.test(txt)) {
      return "rp";
    }
    if (/(?:^|\/)(?:FC|SC|ESP)\d*(?:\/|$)|^F[01]$/i.test(slot) || /\b(?:Fabric|SFU|SCB|Control\s*Board|ESP)\b/i.test(txt)) {
      return "fabric";
    }
    return "lc";
  }

  function parseSlotItems(detail) {
    if (!detail) return [];
    const items = parsePsuItems(detail);
    return items.map(it => {
      const idx = it.label.indexOf(" · ");
      let slot = idx > 0 ? it.label.slice(0, idx).trim() : it.label;
      const model = idx > 0 ? it.label.slice(idx + 3).trim() : "";
      let role = "";
      const mRole = /\((Active|Standby)\)\s*$/i.exec(slot);
      if (mRole) {
        role = mRole[1][0].toUpperCase() + mRole[1].slice(1).toLowerCase();
        slot = slot.slice(0, mRole.index).trim();
      }
      const kind = classifySlotKind(slot, model);
      return { raw: it.label, slot, model, role, kind, ok: it.on, state: it.state };
    });
  }

  // Backend totals count only confirmed binary readings. Unknown or
  // transitional states must never be presented as healthy or down.
  function unverifiedText(items, healthyKey) {
    const count = items.filter(it => it[healthyKey] === null).length;
    return count ? `${fmtNum(count)} unverified` : "";
  }

  function slotsSummaryText(items) {
    if (!items.length) return "";
    const rps = items.filter(x => x.kind === "rp");
    const fab = items.filter(x => x.kind === "fabric");
    const lcs = items.filter(x => x.kind === "lc");
    if (!rps.length && !fab.length) return "";
    const parts = [];
    if (rps.length) {
      const act = rps.filter(x => x.role === "Active").length;
      const stby = rps.filter(x => x.role === "Standby").length;
      const rpLbl = /RSP/i.test(rps[0].slot + " " + rps[0].model) ? "RSP"
        : (/MPU|SRU/i.test(rps[0].slot + " " + rps[0].model) ? "MPU"
        : (/Routing\s*Engine/i.test(rps[0].slot) ? "RE" : (/Sup/i.test(rps[0].slot + " " + rps[0].model) ? "SUP" : "RP")));
      const roleNote = (act || stby) ? ` (${[act ? `${act} Active` : "", stby ? `${stby} Standby` : ""].filter(Boolean).join(", ")})` : "";
      parts.push(`${rps.length} ${rpLbl}${roleNote}`);
    }
    if (fab.length) parts.push(`${fab.length} Fabric`);
    if (lcs.length) parts.push(`${lcs.length} Line Card${lcs.length === 1 ? "" : "s"}`);
    return parts.join(" · ");
  }

  function stackPanelHTML(s) {
    const members = Array.isArray(s.stack_members) ? s.stack_members : [];
    const unavailable = s.stack_status === "UNAVAILABLE" || s.last_status === "FAILED";
    const visibility = s.stack_source === "css-presence";
    const present = members.filter(it => !it.missing).length;
    const missing = members.length - present;
    const goodLabel = visibility ? "PRESENT" : "UP";
    const badLabel = visibility ? "MISSING" : "DOWN";
    const badge = unavailable ? tightPill("warn", "Stack data unavailable")
      : missing ? tightPill(visibility ? "warn" : "bad", `${fmtNum(missing)} Member ${visibility ? "Missing" : "Down"}`)
        : tightPill(visibility ? "info" : "ok", visibility ? "All reported" : "All UP");
    const count = members.length
      ? `<strong class="snmp-slots-count">${unavailable ? "Last known: " : ""}${fmtNum(present)}<span>/ ${fmtNum(members.length)} ${goodLabel}</span></strong>`
      : `<span class="snmp-slots-sub">Stack membership not reported</span>`;
    const cards = members.length ? `<div class="snmp-slots-grid">${members.map(it => {
      const roleTone = it.role === "Master" ? "active" : it.role === "Standby" ? "standby" : "muted";
      const state = `${unavailable ? "Last known " : ""}${it.missing ? badLabel : goodLabel}`;
      return `<div class="snmp-slot-card${it.missing && !visibility ? " is-down" : ""}">
        <div class="snmp-slot-meta"><div class="snmp-slot-top">
          <b${visibility ? ' title="Stack member; role and physical health not reported"' : ""}>${visibility ? "Member" : "Stack member"} ${esc(String(it.id))}</b>
          ${visibility ? "" : `<span class="snmp-if-tag tone-${roleTone}">${esc(it.role)}</span>`}
        </div></div>${tightPill(it.missing ? (visibility ? "warn" : "bad") : unavailable ? "warn" : visibility ? "info" : "ok", state)}
      </div>`;
    }).join("")}</div>` : "";
    return `<section class="snmp-slots-panel${missing && !visibility ? " tone-bad" : ""}" aria-label="Chassis slots and stack members">
      <div class="snmp-slots-head"><div class="snmp-slots-title">
        <span class="snmp-ht-lbl"><span class="snmp-ht-ic">${IC.slots}</span><span>Chassis Slots &amp; Modules</span></span>
        ${count}<span class="snmp-slots-sub">${visibility ? "Stack Members · visibility only; physical health not reported" : "Stack Members"}</span></div>${badge}</div>${cards}
    </section>`;
  }

  function slotsPanelHTML(s) {
    const slotTotal = Number(s.slot_total || 0);
    if ((s.stack_members || []).length || (s.stack_status === "UNAVAILABLE" && !slotTotal)) return stackPanelHTML(s);
    if (slotTotal <= 0 && !s.slot_detail) return "";
    const slotOn = Number(s.slot_on || 0);
    const slotDown = Number(s.slot_down != null ? s.slot_down : Math.max(0, slotTotal - slotOn));
    const items = parseSlotItems(s.slot_detail);
    const summary = slotsSummaryText(items);
    const hasRpOrFab = items.some(x => x.kind === "rp" || x.kind === "fabric");
    const unverified = unverifiedText(items, "ok");
    const critical = items.some(it => it.state === "POWER CRITICAL");
    const isBad = slotDown > 0 || !!s.slot_alert_open || critical;
    const badge = critical ? tightPill("bad", "Power critical")
      : slotDown > 0 ? tightPill("bad", `${fmtNum(slotDown)} Slot Down`)
      : s.slot_alert_open ? tightPill("bad", "Slot fault unresolved")
      : unverified ? tightPill("warn", "Partial status")
      : slotTotal > 0 ? tightPill("ok", "All OK") : tightPill("idle", "Status unavailable");
    const cardsHTML = items.length
      ? `<div class="snmp-slots-grid">${items.map(it => {
          const tagText = it.role || (it.kind === "lc" && hasRpOrFab ? "Line Card" : (it.kind === "fabric" ? "Fabric" : ""));
          const tagTone = it.role === "Active" ? "active" : (it.role === "Standby" ? "standby" : (it.kind === "fabric" ? "info" : "muted"));
          const roleCls = it.role ? ` role-${it.role.toLowerCase()}` : "";
          return `
          <div class="snmp-slot-card kind-${it.kind}${roleCls}${it.ok === false ? " is-down" : ""}" title="${esc(it.raw)}">
            <div class="snmp-slot-meta">
              <div class="snmp-slot-top">
                <b>${esc(it.slot)}</b>
                ${tagText ? `<span class="snmp-if-tag tone-${tagTone}">${esc(tagText)}</span>` : ""}
              </div>
              ${it.model ? `<small>${esc(it.model)}</small>` : ""}
            </div>
            ${tightPill(it.state === "POWER CRITICAL" ? "bad" : it.ok === null ? "warn" : it.ok ? "ok" : "bad", it.state)}
          </div>`;
        }).join("")}</div>`
      : "";
    return `<section class="snmp-slots-panel${isBad ? " tone-bad" : ""}" aria-label="Chassis slots and modules">
      <div class="snmp-slots-head">
        <div class="snmp-slots-title">
          <span class="snmp-ht-lbl"><span class="snmp-ht-ic">${IC.slots}</span><span>Chassis Slots &amp; Modules</span></span>
          ${slotTotal || unverified ? `<strong class="snmp-slots-count" title="Only confirmed binary readings contribute to the verified count">${fmtNum(slotOn)}<span> OK / ${fmtNum(slotTotal)} verified</span></strong>` : ""}
          ${unverified ? `<span class="snmp-slots-sub snmp-unverified" title="Reported modules without a confirmed OK or Down reading">${unverified}</span>` : ""}
          ${summary ? `<span class="snmp-slots-sub">${esc(summary)}</span>` : ""}
        </div>
        ${badge}
      </div>
      ${cardsHTML}
    </section>`;
  }

  function parseTempItems(detail) {
    if (!detail) return [];
    const s = String(detail).trim();
    if (!s) return [];
    const re = /:\s*(-?\d+)\s*°?C(?=\s*,|\s*$)/gi;
    const items = [];
    let lastIdx = 0;
    let m;
    while ((m = re.exec(s)) !== null) {
      let label = s.slice(lastIdx, m.index).replace(/^,\s*/, "").trim();
      label = label.replace(/^(?:temp|temperature)\s*[:\-]\s*/i, "").trim();
      items.push({ label: label || "Sensor", temp: Number(m[1]) });
      lastIdx = re.lastIndex;
      if (items.length >= 4) break;
    }
    return items;
  }

  function setDeviceTab(tab, updateHash = true) {
    const next = tab === "snmp" ? "snmp" : "backups";
    activeDpTab = next;
    const btnBk = $("#dpTabBtnBackups");
    const btnSn = $("#dpTabBtnSnmp");
    const panBk = $("#dpTabBackups");
    const panSn = $("#dpTabSnmp");
    const delAll = $("#dpDelAll");
    if (btnBk) {
      btnBk.classList.toggle("on", next === "backups");
      btnBk.setAttribute("aria-selected", String(next === "backups"));
    }
    if (btnSn) {
      btnSn.classList.toggle("on", next === "snmp");
      btnSn.setAttribute("aria-selected", String(next === "snmp"));
    }
    if (panBk) panBk.hidden = next !== "backups";
    if (panSn) panSn.hidden = next !== "snmp";
    if (delAll) delAll.hidden = next !== "backups" || !window._dpHasBackups;

    if (updateHash && typeof history?.replaceState === "function") {
      const wantHash = next === "snmp" ? "#snmp" : "";
      if (location.hash !== wantHash) {
        history.replaceState(null, "", location.pathname + location.search + wantHash);
      }
    }
    if (next === "snmp" && curSnmp && curSnmp.enabled !== false && (curSnmp.effective_profile_name || curSnmp.has_override) && !liveState && !liveLoading) {
      fetchLive(false);
    }
  }

  function initDeviceTabs() {
    setDeviceTab(location.hash === "#snmp" ? "snmp" : "backups", false);
  }
  window.initDeviceTabs = initDeviceTabs;

  function hardwareStatus(s) {
    if (s.last_status === "OK") {
      if (s.stack_status === "UNAVAILABLE") return tightPill("warn", "Stack unavailable");
      if (s.stack_source === "css-presence") return tightPill("info", "Stack reported");
      const slots = (s.stack_members || []).length ? [] : parseSlotItems(s.slot_detail);
      if (slots.some(it => it.state === "POWER CRITICAL") || parsePsuItems(s.psu_detail).some(it => it.state === "POWER CRITICAL")) return tightPill("bad", "Power critical");
      if (slots.some(it => it.ok === null) || parsePsuItems(s.psu_detail).some(it => it.on === null)) {
        return tightPill("warn", "Partial status");
      }
      if (s.psu_alert_open || s.slot_alert_open || s.temp_alert_open || s.cpu_alert_open) {
        return tightPill("info", "Poll OK");
      }
    }
    return statusPill(s.last_status);
  }

  function renderTabBadgeAndGlance(s) {
    const tabBadge = $("#dpTabSnmpBadge");
    if (tabBadge) {
      if (!s) {
        tabBadge.innerHTML = "";
      } else if (s.psu_alert_open) {
        tabBadge.innerHTML = tightPill("bad", `${s.psu_down} PSU Down`);
      } else if (s.slot_alert_open && s.stack_source !== "css-presence") {
        tabBadge.innerHTML = tightPill("bad", `${s.slot_down} Slot Down`);
      } else if (s.cpu_alert_open) {
        tabBadge.innerHTML = tightPill("bad", s.cpu_percent == null ? "CPU alert" : `CPU ${s.cpu_percent}%`);
      } else if (s.temp_alert_open) {
        tabBadge.innerHTML = tightPill("bad", s.temperature_c == null ? "Temp alert" : `Temp ${s.temperature_c}°C`);
      } else if (s.slot_alert_open && s.stack_source === "css-presence") {
        tabBadge.innerHTML = tightPill("warn", `${s.slot_down} Member Missing`);
      } else if (s.reboot_open) {
        tabBadge.innerHTML = tightPill("warn", "Rebooted");
      } else if (s.last_status === "OK") {
        tabBadge.innerHTML = hardwareStatus(s);
      } else if (s.last_status === "FAILED") {
        tabBadge.innerHTML = tightPill("bad", "Failed");
      } else {
        tabBadge.innerHTML = "";
      }
    }

    if (!snmpStrip) return;
    if (!s || (!s.last_status && !s.psu_alert_open && !s.slot_alert_open && !s.cpu_alert_open && !s.temp_alert_open && !s.reboot_open)) {
      snmpStrip.innerHTML = "";
      return;
    }
    const visibilityWarning = s.slot_alert_open && s.stack_source === "css-presence";
    const isAlert = !!(s.psu_alert_open || (s.slot_alert_open && !visibilityWarning) || s.cpu_alert_open || s.temp_alert_open || s.last_status === "FAILED");
    const isWarn = !isAlert && (!!s.reboot_open || visibilityWarning || s.stack_status === "UNAVAILABLE");
    const pill = s.psu_alert_open
      ? tightPill("bad", "PSU Down")
      : s.slot_alert_open && !visibilityWarning
        ? tightPill("bad", "Slot Down")
        : s.cpu_alert_open
        ? tightPill("bad", "High CPU")
        : s.temp_alert_open
          ? tightPill("bad", "High Temp")
          : visibilityWarning
            ? tightPill("warn", "Member Missing")
            : s.reboot_open
              ? tightPill("warn", "Rebooted")
              : hardwareStatus(s);

    const chips = [];
    const psuUnverified = unverifiedText(parsePsuItems(s.psu_detail), "on");
    const slotUnverified = unverifiedText(parseSlotItems(s.slot_detail), "ok");
    if (s.psu_total > 0 || psuUnverified) {
      chips.push(`<span><b>PSU:</b> <em class="${s.psu_alert_open ? "is-bad" : ""}">${fmtNum(s.psu_on)}/${fmtNum(s.psu_total)} verified ON</em>${psuUnverified ? " · " + psuUnverified : ""}</span>`);
    }
    if ((s.stack_members || []).length) {
      chips.push(`<span><b>Stack:</b> <em class="${s.slot_alert_open && !visibilityWarning ? "is-bad" : ""}">${s.stack_status === "UNAVAILABLE" ? "Last known: " : ""}${fmtNum(s.slot_on)}/${fmtNum(s.slot_total)} ${s.stack_source === "css-presence" ? "PRESENT" : "UP"}</em></span>`);
    } else if (s.slot_total > 0 || slotUnverified) {
      chips.push(`<span><b>Slots:</b> <em class="${s.slot_alert_open ? "is-bad" : ""}">${fmtNum(s.slot_on)}/${fmtNum(s.slot_total)} verified OK</em>${slotUnverified ? " · " + slotUnverified : ""}</span>`);
    }
    if (s.cpu_percent != null) {
      chips.push(`<span><b>CPU:</b> <em class="${s.cpu_alert_open ? "is-bad" : ""}">${s.cpu_percent}%</em></span>`);
    }
    if (s.temperature_c != null) {
      chips.push(`<span><b>Temp:</b> <em class="${s.temp_alert_open ? "is-bad" : ""}">${s.temperature_c}&deg;C</em></span>`);
    }
    if (s.port_count > 0) {
      const pDown = s.ports_down != null ? s.ports_down : Math.max(0, s.port_count - s.ports_up - Number(s.ports_other || 0));
      chips.push(`<span><b>Ports:</b> <em>${fmtNum(s.ports_up)} Up</em> &middot; ${fmtNum(pDown)} Down${s.ports_other ? " · " + fmtNum(s.ports_other) + " Other" : ""}</span>`);
    }
    if (s.uptime_text) {
      chips.push(`<span><b>Uptime:</b> <em class="m">${esc(s.uptime_text)}</em></span>`);
    }
    if (!chips.length && s.last_status === "FAILED" && s.last_error) {
      chips.push(`<span class="is-bad">${esc(displayError(s.last_error,"The device did not return a valid response."))}</span>`);
    }

    snmpStrip.innerHTML = `<div class="snmp-glance${isAlert ? " is-alert" : (isWarn ? " is-warn" : "")}">
      ${pill}
      <div class="snmp-glance-items">${chips.join('<i class="snmp-g-sep" aria-hidden="true"></i>')}</div>
      <span class="sp"></span>
      <button type="button" class="link snmp-glance-go" data-dp-tab="snmp">Hardware &amp; Ports &rarr;</button>
    </div>`;
  }

  function healthCardsHTML(s) {
    const psuTotal = Number(s.psu_total || 0);
    const psuOn = Number(s.psu_on || 0);
    const psuDown = Number(s.psu_down || 0);
    const psuItems = parsePsuItems(s.psu_detail);
    const inventoryOnly = !psuTotal && psuItems.length > 0 && psuItems.every(p => p.state === "PRESENT");
    const partial = psuItems.some(p => p.on === null);
    const psuUnverified = inventoryOnly ? "" : unverifiedText(psuItems, "on");
    const powerCritical = psuItems.some(p => p.state === "POWER CRITICAL");
    const summary = inventoryOnly && /^(\d+) power supplies: PRESENT$/.exec(s.psu_detail);
    const detected = summary ? Number(summary[1]) : psuItems.length;
    const isXR = /IOS[ -]?XR/i.test(s.sys_descr || "") || /^(?:ASR-?9\d{3}|NCS-?5\d{2,3}|NC55)/i.test(s.model_name || "");
    const xrAccess = (s.has_credential_override || s.has_community_override) ? "device override" : "SNMP profile";
    const xrHintTitle = "IOS XR restricts admin-plane PSU & thermal MIBs unless the router SNMP credential has SystemOwner (e.g. snmp-server community <name> RO SystemOwner) and the mgbl package is active.";
    const missingPSU = isXR && s.last_status === "OK"
      ? `No PSU readings. Check IOS XR SystemOwner access for the ${xrAccess}.`
      : "SNMP has not identified any power supplies.";
    const psuTone = powerCritical || psuDown > 0 || s.psu_alert_open ? "bad" : inventoryOnly || !psuTotal && !partial ? "idle" : partial ? "warn" : "ok";
    const psuBadge = powerCritical ? tightPill("bad", "Power critical")
      : psuDown > 0 ? tightPill("bad", `${fmtNum(psuDown)} PSU Down`)
      : s.psu_alert_open ? tightPill("bad", "PSU fault unresolved")
      : psuTotal === 0 ? tightPill(inventoryOnly || !partial ? "idle" : "warn", inventoryOnly ? "Inventory only" : partial ? "Status unavailable" : "No PSU data")
      : partial ? tightPill("warn", "Partial status") : tightPill("ok", "All ON");
    const psuListHTML = summary ? '<div class="snmp-ht-foot">Power state unavailable.</div>' : psuItems.length
      ? `<ul class="snmp-psu-list">${psuItems.map(p =>
          `<li><span class="snmp-psu-name" title="${esc(p.label)}">${esc(p.label)}</span>${p.on === null ? tightPill(p.state === "POWER CRITICAL" ? "bad" : p.state === "PRESENT" ? "idle" : "warn", p.state === "PRESENT" ? "Present" : p.state) : tightPill(p.on ? "ok" : "bad", p.on ? "ON" : "DOWN")}</li>`
        ).join("")}</ul>${inventoryOnly ? '<div class="snmp-ht-foot">Power state unavailable.</div>' : ""}`
      : `<div class="snmp-ht-foot"${isXR && s.last_status === "OK" && psuTotal === 0 ? ` title="${esc(xrHintTitle)}"` : ""}>${esc(psuTotal > 0 ? `${fmtNum(psuTotal)} power supplies detected` : missingPSU)}</div>`;

    const psuMain = psuTotal > 0
      ? `<div class="snmp-metric"><b>${fmtNum(psuOn)}</b><span>/ ${fmtNum(psuTotal)} verified ON</span></div>`
      : inventoryOnly ? `<div class="snmp-metric"><b>${fmtNum(detected)}</b><span>Detected</span></div>`
      : `<div class="snmp-metric muted"><b>—</b><span>Not reported</span></div>`;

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
          <i class="fill-${cpuTone === "ok" ? "brand" : cpuTone}" style="width:${cpu != null ? Math.max(3, cpuPct) : 0}%"></i>
          <b class="snmp-thresh" style="left:${Math.min(98, Math.max(2, thresh))}%" title="Alert threshold: ${thresh}%"></b>
        </div>
        <div class="snmp-ht-foot"><span>${cpu != null ? "Utilization gauge" : "SNMP CPU utilization MIB"}</span><span>Threshold ${thresh}%</span></div>
      </div>`;

    const temp = s.temperature_c;
    const tempThresh = Number(s.temp_threshold || 70);
    const tempWarm = temp != null && !s.temp_alert_open && temp >= 55;
    const tempTone = temp == null ? "idle" : (s.temp_alert_open ? "bad" : (tempWarm ? "warn" : "ok"));
    const tempBadge = temp == null
      ? tightPill("idle", "No sensor")
      : (s.temp_alert_open
        ? tightPill("bad", temp >= tempThresh ? `High (≥${tempThresh}°C)` : "Threshold alert")
        : (tempWarm ? tightPill("warn", "Warm") : tightPill("ok", "Normal")));
    const tempMain = temp != null
      ? `<div class="snmp-metric"><b>${temp}&deg;C</b><span>peak</span></div>`
      : `<div class="snmp-metric muted"><b>—</b><span>Not reported</span></div>`;
    const tempItems = parseTempItems(s.temperature_detail);
    const tempChipsHTML = tempItems.length
      ? `<div class="snmp-temp-chips">${tempItems.map(item => {
          const cCls = s.temp_alert_open && (item.temp >= tempThresh || item.temp === temp)
            ? " is-bad"
            : (item.temp >= 55 ? " is-warn" : "");
          return `<span class="snmp-temp-chip${cCls}" title="${esc(item.label)}: ${item.temp}°C"><span>${esc(item.label)}</span><b>${item.temp}&deg;C</b></span>`;
        }).join("")}</div>`
      : "";
    const tempPct = temp != null ? Math.max(0, Math.min(100, Math.round((temp / 85) * 100))) : 0;
    const tempTick = Math.min(98, Math.max(5, Math.round((tempThresh / 85) * 100)));
    const missingTempText = isXR && s.last_status === "OK"
      ? "Needs IOS XR SystemOwner"
      : "ENVMON / ENTITY-SENSOR MIB";
    const tempGaugeHTML = `<div class="snmp-meter-wrap">
        <div class="snmp-meter" role="progressbar" aria-valuenow="${temp != null ? temp : 0}" aria-valuemin="0" aria-valuemax="85">
          <i class="fill-${tempTone === "ok" ? "brand" : tempTone}" style="width:${temp != null ? Math.max(4, tempPct) : 0}%"></i>
          <b class="snmp-thresh" style="left:${tempTick}%" title="High temp alert: ${tempThresh}°C"></b>
        </div>
        <div class="snmp-ht-foot"><span${temp == null && isXR && s.last_status === "OK" ? ` title="${esc(xrHintTitle)}"` : ""}>${temp != null ? "Thermal gauge" : missingTempText}</span><span>Threshold ${tempThresh}&deg;C</span></div>
      </div>`;

    const portTotal = Number(s.port_count || 0);
    const portsUp = Number(s.ports_up || 0);
    const portsOther = Math.max(0, Number(s.ports_other || 0));
    const portsDown = Number(s.ports_down != null ? s.ports_down : Math.max(0, portTotal - portsUp - portsOther));
    const portTone = portTotal === 0 ? "idle" : (portsUp > 0 ? "ok" : "warn");
    const portBadge = portTotal > 0 ? tightPill("info", `${fmtNum(portTotal)} Total`) : tightPill("idle", "Not polled");
    const portMain = portTotal > 0
      ? `<div class="snmp-metric snmp-metric-ports"><b class="is-up">${fmtNum(portsUp)}</b><span>Up</span><em class="sep">·</em><b class="is-down">${fmtNum(portsDown)}</b><span>Down</span></div>`
      : `<div class="snmp-metric muted"><b>—</b><span>Not polled</span></div>`;
    const upPct = portTotal > 0 ? Math.round((portsUp / portTotal) * 100) : 0;
    const portBarHTML = `<div class="snmp-meter-wrap">
        <div class="snmp-meter" aria-hidden="true"><i class="fill-brand" style="width:${upPct}%"></i></div>
        <div class="snmp-ht-foot"><span>${portTotal > 0 ? `${upPct}% active physical links${portsOther ? " · " + fmtNum(portsOther) + " Other (incl. admin down)" : ""}` : "Click Poll SNMP to count ports"}</span></div>
      </div>`;

    return `<div class="snmp-health-grid">
      <article class="snmp-health-tile is-psu tone-${psuTone}">
        <div class="snmp-ht-head"><span class="snmp-ht-lbl"><span class="snmp-ht-ic">${IC.bolt}</span><span>Power Supplies</span></span>${psuBadge}</div>
        ${psuMain}
        ${psuUnverified ? `<div class="snmp-ht-foot snmp-unverified" title="Reported power supplies without a confirmed ON or DOWN reading">${psuUnverified}</div>` : ""}
        ${psuListHTML}
      </article>
      <article class="snmp-health-tile is-cpu tone-${cpuTone}">
        <div class="snmp-ht-head"><span class="snmp-ht-lbl"><span class="snmp-ht-ic">${IC.cpu}</span><span>CPU Utilization</span></span>${cpuBadge}</div>
        ${cpuMain}
        ${cpuGaugeHTML}
      </article>
      <article class="snmp-health-tile is-temp tone-${tempTone}">
        <div class="snmp-ht-head"><span class="snmp-ht-lbl"><span class="snmp-ht-ic">${IC.temp}</span><span>Temperature</span></span>${tempBadge}</div>
        ${tempMain}
        ${tempChipsHTML}
        ${tempGaugeHTML}
      </article>
      <article class="snmp-health-tile is-ports tone-${portTone}">
        <div class="snmp-ht-head"><span class="snmp-ht-lbl"><span class="snmp-ht-ic">${IC.ports}</span><span>Physical Ports</span></span>${portBadge}</div>
        ${portMain}
        ${portBarHTML}
      </article>
    </div>`;
  }

  function formatInterface(r) {
    const name = String(r.name || "").trim();
    const descr = String(r.descr || "").trim();
    const alias = String(r.alias || "").trim();
    const title = [r.name_source ? r.name_source + ": " + name : name,
      descr && descr !== name ? "IF-MIB ifDescr: " + descr : "",
      alias ? "IF-MIB ifAlias: " + alias : ""].filter(Boolean).join("; ");
    const label = name || ("ifIndex " + r.index);
    let tag = "";
    let tone = "";

    if (!r.is_physical) {
      const siMatch = /\.si\.(\d+)$/i.exec(name) || /\.serviceinstance\.(\d+)$/i.exec(descr);
      if (siMatch) {
        tag = "Service Inst";
        tone = "info";
      } else if (/^bdi\d+/i.test(name) || /^bdi\d+/i.test(descr)) {
        tag = "BDI";
        tone = "info";
      } else if (/^(?:bd|bridge-domain)\s*\d+/i.test(name) || /^(?:bd|bridge-domain)\s*\d+/i.test(descr)) {
        tag = "Bridge-Domain";
        tone = "info";
      } else if (/^(?:lo|loopback)\d*/i.test(name) || /^loopback/i.test(descr)) {
        tag = "Loopback";
        tone = "neutral";
      } else if (/^(?:nu|null)\d*/i.test(name) || /^null/i.test(descr)) {
        tag = "Null";
        tone = "muted";
      } else if (r.parent_relation === "subinterface" || /\.\d+$/.test(name)) {
        tag = "Sub-IF";
        tone = "info";
      } else if (/^(?:po\d|port-channel|eth-trunk|ae\d|bundle-ether|lag)/i.test(name) || /^(?:port-channel|eth-trunk|bundle-ether|ae\d)/i.test(descr)) {
        tag = "LAG";
        tone = "info";
      } else if (/^(?:vl\d|vlan|vlanif|irb|svi)/i.test(name) || /^(?:vlan|vlanif|irb)/i.test(descr)) {
        tag = "VLAN / SVI";
        tone = "info";
      } else if (/^(?:tu\d|tun|tunnel|gre|vti)/i.test(name) || /^(?:tunnel|gre|vti)/i.test(descr)) {
        tag = "Tunnel";
        tone = "neutral";
      } else if (name.includes(".") || descr.includes(".")) {
        tag = "Sub-IF";
        tone = "info";
      } else if (/^(?:vi\d|virtual)/i.test(name) || /^virtual/i.test(descr)) {
        tag = "Virtual";
        tone = "muted";
      } else {
        tag = "Logical";
        tone = "muted";
      }
    }

    return { label, tag, tone, title, desc: alias };
  }

  // Status uses the reported admin shutdown, independent PHY, or IF-MIB
  // operational state. Raw protocol evidence remains available to the API,
  // but the compact table does not show a separate protocol column.
  const knownPortStates = new Set(["up", "down", "testing", "unknown", "dormant", "notPresent", "lowerLayerDown"]);
  const rawState = value => knownPortStates.has(value) ? value : "unknown";
  const displayState = value => rawState(value) === "lowerLayerDown" ? "down" : rawState(value);
  const sourceKey = source => typeof source === "string" ? source.toLowerCase().replace(/\s/g,"") : "";
  const independentState = (value, source) => {
    const key=sourceKey(source);
    return !!key && knownPortStates.has(value) && !["if-mib","ifoperstatus","ifadminstatus"].some(token=>key.includes(token));
  };
  function portStatus(r) {
    const state = displayState(independentState(r.link_status, r.link_status_source) ? r.link_status : r.oper_status);
    // Report administrative shutdown regardless of separately observed link state.
    return r.admin_status === "down" ? "*down" : state;
  }

  function portStatusTitle(r) {
    const raw = rawState(r.oper_status), admin = rawState(r.admin_status);
    const evidence = independentState(r.link_status, r.link_status_source)
      ? r.link_status_source + ": " + r.link_status : "IF-MIB ifOperStatus: " + raw;
    return (portStatus(r) === "*down" ? "Reported administrative shutdown; " : "") +
      evidence + (independentState(r.link_status,r.link_status_source) ? "; IF-MIB ifOperStatus: " + raw : "") +
      "; IF-MIB ifAdminStatus: " + admin;
  }

  function portStateHeading(key, label, hint) {
    const direction=sortDirection(ifSort,key);
    return `<th scope="col" class="sortable ctr" data-sort="${key}" aria-sort="${direction}">
      <button type="button" class="th-sort" title="${esc(hint)}; sort ${direction === "ascending" ? "descending" : "ascending"}">${label}</button></th>`;
  }

  const portStateLabel = state => ({"*down":"Admin Down",up:"Up",down:"Down",testing:"Testing",
    unknown:"Unknown",dormant:"Dormant",notPresent:"Not Present"})[state] || "Unknown";
  function portTone(state) {
    return state === "up" ? "ok" : state === "down" ? "bad" : "idle";
  }

  const stateFilters = {up: "Up", down: "Down", other: "Other"};

  function livePortURL(devId, snapshot, fresh=false, preferCached=false) {
    const query = new URLSearchParams({paged:"1", page:String(snapshot ? PAGES.snmpPorts : 1),
      size:String(SIZES.snmpPorts || 10), filter:ifFilter, q:ifQuery.slice(0,160), sort:ifSort.k,
      dir:ifSort.dir === -1 ? "desc" : "asc"});
    if (snapshot) {
      query.set("snapshot", snapshot);
    }
    else if (fresh) query.set("fresh","1");
    else if (preferCached) query.set("prefer_cached","1");
    return `/api/snmp/devices/${devId}/live?${query}`;
  }

  function powerHeading() {
    const active = ifSort.k === "tx" || ifSort.k === "rx";
    const button = (key, label) => {
      const direction = sortDirection(ifSort, key);
      const name = key.toUpperCase() + " power";
      return `<button type="button" class="th-sort" data-sort="${key}" data-direction="${direction}"
        aria-label="${name}${direction === "none" ? "" : ", sorted " + direction}"
        title="Sort by ${name}, ${direction === "ascending" ? "descending" : "ascending"}">${label}</button>`;
    };
    return `<th scope="col" class="snmp-power-sort" aria-sort="${active ? sortDirection(ifSort, ifSort.k) : "none"}">
      ${button("tx", "TX")} / ${button("rx", "RX<span> Power</span>")}</th>`;
  }

  function portsTableHTML(state) {
    const allRows = state.interfaces || [];
    if (!allRows.length) {
      return ifQuery && state.filter !== "all"
        ? `<div class="snmp-empty-box"><b>No interfaces match this filter</b><span>No interfaces match in this view — try switching to <b>All (${state.counts.all})</b>.</span></div>`
        : '<div class="snmp-empty-box"><b>No interfaces match this filter</b></div>';
    }
    // Server sends only the requested page plus ancestor context, never the
    // entire live snapshot during paging. No local sort/filter/paginate scan.
    const byIndex = new Map(allRows.map(r => [r.index,r]));
    const bar = pagerBar("snmpPorts",{page:state.page,pages:state.pages,size:state.size,total:state.total});
    return `<div class="tbl stack snmp-tbl"><table>
      <thead><tr>
        ${sortHeading(ifSort, "interface", "Interface")}${sortHeading(ifSort, "description", "Description")}
        ${portStateHeading("status","Status","Device-reported interface status; Admin Down = reported administrative shutdown")}
        ${sortHeading(ifSort, "speed", "Link Speed")}${powerHeading()}
      </tr></thead>
      <tbody>${allRows.map(r => {
        const fmt=formatInterface(r), status=portStatus(r);
        const depth=Number.isSafeInteger(r.depth) && r.depth >= 0 ? r.depth : 0;
        const parent=byIndex.get(r.parent_index), context=r.context === true;
        const parentTip = parent ? "; " + r.parent_relation + " of " + formatInterface(parent).label + " (" + r.parent_source + ")" : "";
        return `<tr data-depth="${depth}"${context ? ' data-context="true"' : ""}>
          <td class="m snmp-if-cell" title="${esc(fmt.title + parentTip + (context ? "; parent context, not counted" : ""))}"><span class="snmp-tree-name" style="--snmp-indent:${Math.min(depth,3)}"><b>${esc(fmt.label)}</b>${fmt.tag && !depth ? ` <span class="snmp-if-tag tone-${fmt.tone}">${esc(fmt.tag)}</span>` : ""}</span></td>
          <td class="snmp-description${fmt.desc ? "" : " no-description"}">${fmt.desc ? esc(fmt.desc) : '<span class="snmp-if-empty">—</span>'}</td>
          <td class="ctr"><span title="${esc(portStatusTitle(r))}">${tightPill(portTone(status), portStateLabel(status))}</span></td>
          <td class="m" title="${r.speed_mbps ? "IF-MIB reported bandwidth; not inferred from port name" : "IF-MIB bandwidth unavailable"}">${esc(fmtSpeed(r.speed_mbps))}</td>
          <td class="m snmp-opt-cell${r.tx_power_dbm == null && r.rx_power_dbm == null ? " no-optics" : ""}">${opticalCellHTML(r)}</td>
        </tr>`;
      }).join("")}</tbody></table></div>${bar}`;
  }

  function acceptLivePage(next) {
    if (!next || !next.snapshot || !next.counts || !Array.isArray(next.interfaces)) throw new Error("Live snapshot unavailable; click Refresh live");
    liveState = next;
    PAGES.snmpPorts = next.page;
    ifFilter = next.filter;
  }

  async function updatePortsTable() {
    const wrap = $("#snmpIfTableWrap"), msg = $("#snmpPageMsg");
    if (!wrap || !liveState?.snapshot || liveLoading) return;
    clearTimeout(liveSearchTimer);
    const seq=++livePageSeq, inventorySeq=liveSeq, devId=curDeviceId, snapshot=liveState.snapshot;
    wrap.setAttribute("aria-busy","true");
    if (msg) { msg.hidden=false; msg.textContent="Loading cached snapshot page…"; }
    try {
      const next = await api(livePortURL(devId, snapshot, false, false));
      if (seq !== livePageSeq || inventorySeq !== liveSeq || devId !== curDeviceId || liveState?.snapshot !== snapshot) return;
      if (next.snapshot !== snapshot) throw new Error("Live snapshot changed; click Refresh live");
      acceptLivePage(next);
      const chipsBox = $("#snmpLiveChips");
      if (chipsBox) chipsBox.querySelectorAll("[data-if-flt]").forEach(btn => {
        btn.classList.toggle("on",btn.dataset.ifFlt === ifFilter);
        btn.setAttribute("aria-pressed",String(btn.dataset.ifFlt === ifFilter));
      });
      wrap.innerHTML = portsTableHTML(liveState);
      if (msg) { msg.hidden=true; msg.textContent=""; }
    } catch(err) {
      if (seq !== livePageSeq || inventorySeq !== liveSeq || devId !== curDeviceId) return;
      // Snapshot expiry is NOT a reason to poll a real device silently.
      PAGES.snmpPorts = liveState.page;
      if (msg) { msg.hidden=false; msg.textContent=err.message || "Snapshot unavailable; click Refresh live."; }
    } finally {
      if (seq === livePageSeq && inventorySeq === liveSeq) wrap.removeAttribute("aria-busy");
    }
  }
  window.updateSnmpPortsTable = updatePortsTable;

  function portsCardHTML(s) {
    let inner = "";
    let rightMeta = "";
    if (!s.enabled && s.enabled === false) {
      inner = '<div class="snmp-empty-box"><b>SNMP polling is disabled on this device</b><span>Enable SNMP in Configure to read live port status.</span></div>';
    } else if (!s.effective_profile_name && !s.has_override) {
      inner = `<div class="snmp-empty-box"><b>No SNMP profile configured</b><span>Assign a Default profile in System Settings or click Configure on this device.</span></div>`;
    } else if (liveLoading && !liveState) {
      inner = '<div class="loading-block" role="status"><span class="spin"></span>Reading live port status &amp; optical TX/RX power from device…</div>';
    } else if (liveError && !liveState) {
      inner = `<div class="snmp-alert-bar sev-bad" role="alert"><span class="snmp-ab-ic">${IC.alert}</span><div class="snmp-ab-tx"><b>Could not read live ports</b><span>${esc(liveError)}</span></div></div>`;
    } else if (!liveState) {
      inner = `<div class="snmp-empty-box"><b>Live port status not loaded yet</b><span>Click Refresh live to read every interface directly from this device.</span></div>`;
    } else {
      const counts = liveState.counts;
      const effFilter = liveState.filter;
      const groups = Object.keys(stateFilters).filter(k => k === "up" || k === "down" || counts[k] || k === effFilter);
      const summary = groups.map(k => `${fmtNum(counts[k])} ${stateFilters[k]}`).join(" / ");
      rightMeta = tightPill("info", `${counts.physical ? "Physical" : "All"}: ${summary}`);

      const chipList = [["all", `All (${counts.all})`], ["physical", `Physical (${counts.physical})`],
        ...groups.map(k => [k, `${stateFilters[k]} (${counts[k]})`])];
      if (counts.optical > 0) chipList.push(["optical", `Optical (${counts.optical})`]);
      chipList.push(["logical", `Logical (${counts.logical})`]);
      const chips = chipList
        .map(([k, lbl]) => `<button type="button" class="chip${effFilter === k ? " on" : ""}" data-if-flt="${k}" aria-pressed="${effFilter === k}">${lbl}</button>`)
        .join("");

      const notice = liveLoading ? "Refreshing from device… Showing previous snapshot." : liveError ? "Refresh failed: "+liveError+". Showing previous snapshot." : "";
      inner = `<div class="snmp-live-bar"${liveLoading?" inert":""}>
          <div class="chips" id="snmpLiveChips" role="group" aria-label="Filter ports">${chips}</div>
          <div class="search snmp-if-q">${IC.search}<input id="snmpIfQ" type="search" maxlength="160" value="${esc(ifQuery)}" placeholder="Filter port or description…" aria-label="Filter ports"></div>
          <span class="sp"></span>
          <span class="snmp-live-ts">${liveState.polled_at ? `Polled ${esc(fmtBdDateTime(liveState.polled_at))}${liveState.cached ? " (cached)" : ""}` : ""}</span>
        </div>
        <p id="snmpPageMsg" class="snmp-state-source" role="status"${notice?"":" hidden"}>${esc(notice)}</p>
        <div id="snmpIfTableWrap"${liveLoading?' aria-busy="true" inert':""}>${portsTableHTML(liveState)}</div>`;
    }

    return `<div class="card snmp-ports-card" tabindex="-1">
      <div class="snmp-head">
        <div class="snmp-title">
          <span class="snmp-head-ic">${IC.ports}</span>
          <h3>Live Port Status (IF-MIB)</h3>
          ${rightMeta}
        </div>
        <div class="snmp-acts"><button type="button" class="b snmp-btn-ic" data-snmp-live-fresh${liveLoading?" disabled":""}>${IC.refresh}<span>Refresh live</span></button></div>
      </div>
      ${inner}
    </div>`;
  }

  function downtime(seconds, totalHours = false) {
    if (!Number.isFinite(seconds) || seconds < 0) return "";
    const minutes = Math.floor(seconds / 60);
    if (minutes < 1) return "Under 1 min";
    if (totalHours) {
      const hours = Math.floor(minutes / 60);
      return (hours ? hours + (hours === 1 ? " hour " : " hours ") : "") + minutes % 60 + " min";
    }
    const days = Math.floor(minutes / 1440);
    const hours = Math.floor(minutes / 60) % 24;
    return [days ? days + (days === 1 ? " day" : " days") : "",
            hours || days ? hours + "h" : "", minutes % 60 + "m"].filter(Boolean).join(" ");
  }

  function outageNotice(s) {
    const incident = s.outage;
    const down = incident?.source === "ping";
    const failed = s.enabled !== false && s.last_status === "FAILED";
    if (!down && !failed) return {banner:"", item:""};
    const since = incident?.since ? fmtBdDateTime(incident.since) + " BDT" : "";
    const elapsed = since && downtime(incident.seconds);
    const label = down ? "Device down" : "SNMP poll failed";
    const reason = failed ? displayError(s.last_error, "SNMP did not return a valid response.") : "";
    const message = [down ? "No ping response" : "", reason, failed && s.uptime_text ? "Showing last-known readings" : ""].filter(Boolean).join(" · ");
    const banner = `<div class="snmp-alert-bar sev-bad snmp-outage" role="status" aria-atomic="true">
      <span class="snmp-ab-ic" aria-hidden="true">${IC.alert}</span>
      <div class="snmp-ab-tx"><b>${label}</b><span>${esc(message)}</span></div>
      ${elapsed ? `<b class="snmp-elapsed">${down ? "Down for" : "Failing for"} ${elapsed}</b>` : ""}
    </div>`;
    const item = `<div class="snmp-ms-item snmp-since"><small>${down ? "Down since" : "SNMP failing since"}</small>
      <b>${esc(since || "Start time unknown")}</b>
      ${elapsed ? `<span class="snmp-total-hours">${down ? "Down for" : "Failing for"} ${downtime(incident.seconds, true)}</span>` : ""}
    </div>`;
    return {banner, item};
  }

  function renderDeviceSnmp(healthOnly = false) {
    if (!curSnmp) return;
    const s = curSnmp;
    renderTabBadgeAndGlance(s);
    if (!snmpBox) return;

    const cfgLabel = s.profile_name
      ? s.profile_name
      : (s.default_profile ? `${s.default_profile.name} (Default)` : "None configured");
    const overrideText = s.has_override ? " · Custom override" : "";
    const modelLabel = s.model_name || "-";

    const rebootBanner = s.reboot_open
      ? `<div class="snmp-alert-bar sev-warn" role="alert">
          <span class="snmp-ab-ic">${IC.alert}</span>
          <div class="snmp-ab-tx"><b>Unexpected reboot detected</b><span>${s.reboot_detected_at ? esc(fmtBdDateTime(s.reboot_detected_at)) : ""}${s.reboot_prev_uptime_text ? ` · Previous uptime: ${esc(s.reboot_prev_uptime_text)}` : ""}</span></div>
          ${isOp() ? '<button type="button" class="b" data-snmp-ack>Acknowledge</button>' : ""}
        </div>`
      : "";

    const visibilityWarning = s.slot_alert_open && s.stack_source === "css-presence";
    const visibilityOnly = visibilityWarning && !(s.psu_alert_open || s.cpu_alert_open || s.temp_alert_open);
    const alertBar = (s.psu_alert_open || s.slot_alert_open || s.cpu_alert_open || s.temp_alert_open)
      ? `<div class="snmp-alert-bar ${visibilityOnly ? "sev-warn" : "sev-bad"}" role="alert">
          <span class="snmp-ab-ic">${IC.alert}</span>
          <div class="snmp-ab-tx"><b>${visibilityOnly ? "Stack Membership Warning" : "Active Hardware Problem"}</b><span>${esc([
            s.psu_alert_open ? `Power supply down (${s.psu_on}/${s.psu_total} ON)` : "",
            s.slot_alert_open ? ((s.stack_members || []).length
              ? `${visibilityWarning ? "Member missing from reported CSS inventory" : "Stack member missing"} (${s.slot_on}/${s.slot_total} ${visibilityWarning ? "PRESENT" : "UP"}): ${s.stack_members.filter(it => it.missing).map(it => it.id).join(", ")}${visibilityWarning ? " · physical health not reported" : ""}${s.stack_status === "UNAVAILABLE" ? " · last-known state" : ""}`
              : `Chassis slot/module fault (${s.slot_on}/${s.slot_total} OK)`) : "",
            s.cpu_alert_open && s.cpu_percent == null ? "CPU alert remains open (reading unavailable)" : "",
            s.temp_alert_open && s.temperature_c == null ? "Temperature alert remains open (reading unavailable)" : "",
            s.cpu_alert_open && s.cpu_percent != null ? `High CPU (${s.cpu_percent}% ≥ ${s.cpu_threshold || 80}%)` : "",
            s.temp_alert_open && s.temperature_c != null
              ? (s.temperature_c >= (s.temp_threshold || 70)
                ? `High temperature (${s.temperature_c}°C ≥ ${s.temp_threshold || 70}°C)`
                : `High temperature (${s.temperature_c}°C · device threshold exceeded)`)
              : "",
          ].filter(Boolean).join(" · "))}</span></div>
        </div>`
      : "";

    const outage = outageNotice(s);

    const unconfigured = !s.last_status && !s.effective_profile_name && !s.has_override
      ? `<div class="snmp-hint-bar"><span>No SNMP profile or device credential override is assigned yet.</span>${isOp() ? '<button type="button" class="link" data-snmp-cfg>Configure SNMP</button>' : ""}</div>`
      : "";

    const health = `<div class="card snmp-card-panel">
        <div class="snmp-head">
          <div class="snmp-title">
            <span class="snmp-head-ic">${IC.pulse}</span>
            <h3>Hardware Health</h3>
            ${hardwareStatus(s)}
            <button type="button" class="link" data-snmp-jump>Live ports &darr;</button>
          </div>
          ${isOp() ? `<div class="snmp-acts">
            <button type="button" class="b snmp-btn-ic" data-snmp-cfg>${IC.sliders}<span>Configure</span></button>
            <button type="button" class="b" data-snmp-sync title="Copy SNMP model, serial and port count to mounted Rack Diagram items">Sync &rarr; Rack</button>
            <button type="button" class="b p snmp-btn-ic" data-snmp-poll>${IC.refresh}<span>Poll SNMP</span></button>
          </div>` : ""}
        </div>
        ${rebootBanner}${alertBar}${outage.banner}${unconfigured}
        ${healthCardsHTML(s)}
        ${slotsPanelHTML(s)}
        <div class="snmp-meta-strip">
          <div class="snmp-ms-item"><small>SNMP Profile</small><b title="${esc(cfgLabel + overrideText)}">${esc(cfgLabel)}${s.effective_version ? ` <span class="tag">${s.effective_version === "v3" ? "v3" : "v2c"}</span>` : ""}${s.has_override ? ' <span class="tag">Override</span>' : ""}${!s.enabled ? ' <span class="tag">Disabled</span>' : ""}</b></div>
          <div class="snmp-ms-item"><small>Model</small><b title="${esc(modelLabel)}">${esc(modelLabel)}</b></div>
          <div class="snmp-ms-item"><small>${outage.item ? "Last known uptime" : "Uptime"}</small><b class="m">${esc(s.uptime_text || "-")}</b></div>
          ${outage.item}
          <div class="snmp-ms-item"><small>Last Polled</small><b>${s.last_poll_at ? esc(fmtBdDateTime(s.last_poll_at)) : "Never"}</b></div>
        </div>
      </div>`;
    const previous = snmpBox.querySelector(".snmp-card-panel");
    if (healthOnly && previous) {
      const focused = previous.contains(document.activeElement)
        ? document.activeElement.getAttributeNames().find(name => name.startsWith("data-snmp-"))
        : null;
      previous.outerHTML = health;
      if (focused) snmpBox.querySelector(`[${focused}]`)?.focus({preventScroll:true});
    } else snmpBox.innerHTML = health + portsCardHTML(s);
  }

  // This endpoint only reads the latest stored observations. Leave the live
  // interfaces, their keyboard focus and the user's current page untouched.
  let checkingHealth = false;
  async function refreshHealth() {
    if (checkingHealth || document.hidden || activeDpTab !== "snmp" || !curSnmp) return;
    const before = curSnmp;
    const panel = snmpBox.querySelector(".snmp-card-panel");
    if (!panel || panel.querySelector("[aria-busy=true]")) return;
    checkingHealth = true;
    try {
      const data = await api(`/api/snmp/devices/${curDeviceId}`);
      if (before !== curSnmp || activeDpTab !== "snmp" || !panel.isConnected || panel.querySelector("[aria-busy=true]")) return;
      if (JSON.stringify(before) === JSON.stringify(data) && !panel.dataset.refreshFailed) return;
      curSnmp = data;
      renderDeviceSnmp(true);
    } catch {
      panel.dataset.refreshFailed = "true";
      panel.querySelectorAll(".snmp-elapsed,.snmp-total-hours").forEach(el => {
        el.textContent = "Refresh unavailable";
      });
    } finally {
      checkingHealth = false;
    }
  }

  async function fetchLive(fresh = false, preferCached = !fresh) {
    if (!curDeviceId || liveLoading) return;
    const seq = ++liveSeq;
    livePageSeq++; clearTimeout(liveSearchTimer);
    PAGES.snmpPorts=1;
    const devId = curDeviceId;
    liveLoading = true;
    liveError = "";
    renderDeviceSnmp();
    try {
      const next = await api(livePortURL(devId,null,fresh,preferCached));
      if (seq !== liveSeq || devId !== curDeviceId) return;
      acceptLivePage(next);
      if (curSnmp && liveState.port_count > 0) {
        curSnmp.port_count = liveState.port_count;
        curSnmp.ports_up = liveState.counts.up;
        curSnmp.ports_down = liveState.counts.down;
        curSnmp.ports_other = liveState.counts.other;
      }
    } catch (err) {
      if (seq !== liveSeq || devId !== curDeviceId) return;
      liveError = err.message || "Could not read SNMP port status";
      if([400,403,404,409].includes(err.status)) liveState=null;
      if(liveState) PAGES.snmpPorts=liveState.page;
    } finally {
      if (seq === liveSeq && devId === curDeviceId) {
        liveLoading = false;
        renderDeviceSnmp();
        if (jumpToPort) {
          jumpToPort = "";
          snmpBox.querySelector(".snmp-ports-card")?.scrollIntoView({block:"start"});
        }
      }
    }
  }

  function syncDeviceOverrideFields() {
    if (!devFrm || !curSnmp) return;
    const f = devFrm.elements;
    const clearing = !!f.clear_override?.checked;
    const mode = clearing ? "inherit" : (f.version_override?.value || "inherit");
    const isV2 = mode === "v2c";
    const isV3 = mode === "v3";
    const sec = f.sec_level_override ? f.sec_level_override.value : "authPriv";
    const needAuth = isV3 && (sec === "authNoPriv" || sec === "authPriv");
    const needPriv = isV3 && sec === "authPriv";

    if (f.version_override) f.version_override.disabled = clearing;
    if (f.port_override) f.port_override.disabled = clearing;

    devFrm.querySelectorAll("[data-dev-v2c]").forEach(el => { el.hidden = !isV2; });
    devFrm.querySelectorAll("[data-dev-v3]").forEach(el => { el.hidden = !isV3; });
    devFrm.querySelectorAll("[data-dev-v3-auth]").forEach(el => { el.hidden = !needAuth; });
    devFrm.querySelectorAll("[data-dev-v3-priv]").forEach(el => { el.hidden = !needPriv; });

    if (f.community_override) {
      f.community_override.required = isV2 && !curSnmp.has_community_override;
      f.community_override.placeholder = curSnmp.has_community_override
        ? "Saved override (hidden). Leave empty to keep"
        : "Read-only community string";
    }
    if (f.username_override) f.username_override.required = isV3;
    if (f.auth_password_override) {
      f.auth_password_override.required = needAuth && !curSnmp.has_auth_password_override;
      f.auth_password_override.placeholder = curSnmp.has_auth_password_override
        ? "Saved override (hidden). Leave empty to keep"
        : "Minimum 8 characters";
    }
    if (f.priv_password_override) {
      f.priv_password_override.required = needPriv && !curSnmp.has_priv_password_override;
      f.priv_password_override.placeholder = curSnmp.has_priv_password_override
        ? "Saved override (hidden). Leave empty to keep"
        : "Minimum 8 characters";
    }
    if (typeof clearFormErrors === "function") clearFormErrors(devFrm);
  }

  async function openDeviceSnmpModal() {
    if (!devDlg || !devFrm || !curSnmp) return;
    let profiles = [];
    try { profiles = await api("/api/snmp/profiles"); } catch (e) {}
    const sel = devFrm.elements.profile_id;
    const pVer = p => (p && p.version === "v3") ? "SNMPv3" : "SNMPv2c";
    const defLabel = curSnmp.default_profile
      ? `Use default (${curSnmp.default_profile.name} · ${pVer(curSnmp.default_profile)})`
      : "Use default SNMP profile (none set)";
    sel.innerHTML = `<option value="">${esc(defLabel)}</option>` +
      profiles.map(p => `<option value="${p.id}">${esc(p.name)} (${pVer(p)} · UDP ${p.port})</option>`).join("");
    devFrm.reset();
    const f = devFrm.elements;
    f.enabled.checked = curSnmp.enabled !== false;
    sel.value = curSnmp.profile_id ? String(curSnmp.profile_id) : "";
    const initMode = curSnmp.version_override === "v3"
      ? "v3"
      : ((curSnmp.version_override === "v2c" || curSnmp.has_community_override) ? "v2c" : "inherit");
    if (f.version_override) f.version_override.value = initMode;
    f.community_override.value = "";
    if (f.sec_level_override) f.sec_level_override.value = curSnmp.sec_level_override || "authPriv";
    if (f.username_override) f.username_override.value = curSnmp.username_override || "";
    if (f.auth_protocol_override) f.auth_protocol_override.value = curSnmp.auth_protocol_override || "SHA-256";
    if (f.auth_password_override) f.auth_password_override.value = "";
    if (f.priv_protocol_override) f.priv_protocol_override.value = curSnmp.priv_protocol_override || "AES";
    if (f.priv_password_override) f.priv_password_override.value = "";
    if (f.context_override) f.context_override.value = curSnmp.context_override || "";
    f.port_override.value = curSnmp.port_override != null ? String(curSnmp.port_override) : "";
    f.clear_override.checked = false;
    syncDeviceOverrideFields();
    devDlg.showModal();
  }

  async function loadDeviceSnmp(deviceId) {
    if (!snmpBox) return;
    curDeviceId = deviceId;
    curSnmp = null;
    liveSeq++; livePageSeq++; clearTimeout(liveSearchTimer);
    liveLoading = false;
    liveState = null;
    liveError = "";
    ifFilter = "all";
    ifQuery = jumpToPort;
    ifSort = {k: "", dir: 1};
    if (typeof PAGES !== "undefined") PAGES.snmpPorts = 1;
    if (snmpStrip) snmpStrip.innerHTML = "";
    snmpBox.innerHTML = '<div class="card snmp-card-panel"><div class="loading-block" role="status"><span class="spin"></span>Loading SNMP health…</div></div>';
    try {
      const data = await api(`/api/snmp/devices/${deviceId}`);
      if (curDeviceId !== deviceId) return;
      curSnmp = data;
      renderDeviceSnmp();
      if (activeDpTab === "snmp" && curSnmp.enabled !== false && (curSnmp.effective_profile_name || curSnmp.has_override) && !liveState && !liveLoading) {
        fetchLive(false);
      }
    } catch (err) {
      if (curDeviceId !== deviceId) return;
      snmpBox.innerHTML = `<div class="card snmp-card-panel">${errorState("Could not load SNMP health", err)}</div>`;
    }
  }
  window.loadDeviceSnmp = loadDeviceSnmp;

  if (devPageEl) {
    devPageEl.addEventListener("click", e => {
      const tabBtn = e.target.closest("[data-dp-tab]");
      if (tabBtn) {
        setDeviceTab(tabBtn.dataset.dpTab, true);
      }
    });
  }

  if (snmpBox) {
    setInterval(refreshHealth, 60000);
    document.addEventListener("visibilitychange", refreshHealth);
    snmpBox.addEventListener("click", async e => {
      if (e.target.closest("[data-snmp-jump]")) {
        const ports = snmpBox.querySelector(".snmp-ports-card");
        ports?.focus({preventScroll:true});
        ports?.scrollIntoView({block:"start"});
        return;
      }

      const heading = e.target.closest("#snmpIfTableWrap [data-sort]");
      if (heading) {
        ifSort = nextSort(ifSort, heading.dataset.sort);
        PAGES.snmpPorts = 1;
        await updatePortsTable();
        const target = snmpBox.querySelector(`[data-sort="${ifSort.k}"]`);
        (target?.querySelector("button") || target)?.focus({preventScroll: true});
        return;
      }
      const flt = e.target.closest("[data-if-flt]");
      if (flt) {
        ifFilter = flt.dataset.ifFlt;
        if (typeof PAGES !== "undefined") PAGES.snmpPorts = 1;
        updatePortsTable();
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
          if (res.ok) toast("SNMP hardware health & ports updated.", { title: "SNMP polled" });
          else toast(res.error || "SNMP poll failed.", { type: "warning", title: "SNMP poll failed" });
          if (typeof loadNotifications === "function") loadNotifications(true);
          if (res.ok && activeDpTab === "snmp") fetchLive(false,false);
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
          if (res.updated > 0 && res.port_count > res.rack_port_limit) {
            toast(`SNMP detected ${res.port_count} ports. Rack Diagram saved its maximum of ${res.rack_port_limit} ports per mount.`, { type: "warning", title: "Rack port limit reached" });
          } else if (res.updated > 0) toast(`Synced model, serial & ports to ${res.updated} rack mount${res.updated === 1 ? "" : "s"}.`, { title: "Rack synced" });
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
        PAGES.snmpPorts = 1;
        livePageSeq++; clearTimeout(liveSearchTimer);
        liveSearchTimer = setTimeout(() => updatePortsTable(),180);
      }
    });
  }

  if (devFrm) {
    devFrm.elements.version_override?.addEventListener("change", syncDeviceOverrideFields);
    devFrm.elements.sec_level_override?.addEventListener("change", syncDeviceOverrideFields);
    devFrm.elements.clear_override?.addEventListener("change", syncDeviceOverrideFields);
    devFrm.addEventListener("submit", async e => {
      e.preventDefault();
      if (!curDeviceId) return;
      const f = devFrm.elements;
      const mode = f.version_override ? f.version_override.value : "inherit";
      const body = {
        enabled: f.enabled.checked,
        profile_id: f.profile_id.value || null,
        version_override: mode,
        community_override: mode === "v2c" ? (f.community_override.value || "") : "",
        sec_level_override: mode === "v3" ? (f.sec_level_override?.value || "authPriv") : "",
        username_override: mode === "v3" ? (f.username_override?.value || "") : "",
        auth_protocol_override: mode === "v3" ? (f.auth_protocol_override?.value || "SHA-256") : "",
        auth_password_override: mode === "v3" ? (f.auth_password_override?.value || "") : "",
        priv_protocol_override: mode === "v3" ? (f.priv_protocol_override?.value || "AES") : "",
        priv_password_override: mode === "v3" ? (f.priv_password_override?.value || "") : "",
        context_override: mode === "v3" ? (f.context_override?.value || "") : "",
        port_override: f.port_override.value || null,
        clear_override: f.clear_override.checked,
      };
      try {
        const res = await api(`/api/snmp/devices/${curDeviceId}`, J("PUT", body));
        curSnmp = res.snmp;
        devDlg.close();
        sfx.play("ok");
        toast("Device SNMP configuration saved.", { title: "SNMP saved" });
        renderDeviceSnmp();
      } catch (err) {
        formError(devFrm, err);
      }
    });
  }
})();
