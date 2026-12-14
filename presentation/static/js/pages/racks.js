/* VAULT - pages/racks.js
   Data Center Racks (/racks): Enterprise 100+ site DCIM directory, 2D elevation (Front / Rear / Front + Rear),
   per-U precision mounting, layer isolation, site context bar, clipboard export, and U capacity / power meters.
   Loaded by presentation/templates/base.html on every screen; shares helpers.js + devices.js global scope. */

(() => {
  const CAT_COLOR = {
    network: "#3b82f6",
    security: "#f59e0b",
    compute: "#8b5cf6",
    passive: "#06b6d4",
    power: "#10b981",
  };
  const CAT_SHORT = {
    switch: "SW",
    router: "RTR",
    firewall: "FW",
    olt: "OLT",
    server: "SRV",
    odf: "ODF",
    patch: "CAT",
    cable: "MGR",
    pdu: "PDU",
    ups: "UPS",
    other: "EQP",
  };

  let rkState = null;
  let rkSite = "all";          // "all" | exact site name (jump filter)
  let rkId = null;             // selected rack id
  let rkFace = "front";        // "front" | "rear" | "both"
  let rkTopDown = true;        // true: U42 -> U1; false: U1 -> U42
  let rkSelItemId = null;
  let rkSearch = "";           // global search (#rkQ)
  let rkDirSearch = "";        // left directory filter (#rkDirQ)
  let rkDirFilter = "all";     // "all" | "used" | "high"
  let rkDirSort = "alpha";     // "alpha" | "util"
  let rkDirCollapsed = false;  // collapsible left site directory
  let rkLayer = "all";         // "all" | group key
  let rkExpandedSites = new Set();
  let rkAllExpanded = false;
  let rkEditRackId = null;
  let rkEditItemId = null;
  let rkLinkPendingItemId = null;
  let rkDrag = null;
  let rkMoving = false;

  const canWrite = () => document.body.classList.contains("r-admin") || document.body.classList.contains("r-operator");
  const isAdmin = () => document.body.classList.contains("r-admin");
  const rackDlg = $("#rackDlg");
  const rackFrm = $("#rackFrm");
  const itemDlg = $("#rackItemDlg");
  const itemFrm = $("#rkItemFrm");

  function copyTextToClipboard(text, message = "Copied to clipboard") {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => toast(message)).catch(() => fallbackCopy(text, message));
    } else {
      fallbackCopy(text, message);
    }
  }

  function fallbackCopy(text, message) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      toast(message);
    } catch (_) {
      toast("Clipboard copy unavailable", { type: "warning" });
    } finally {
      ta.remove();
    }
  }

  function itemMatches(it, q) {
    if (!q) return false;
    const uText = it.u_size > 1 ? `u${it.start_u} u${it.end_u} u${it.start_u}-${it.end_u}` : `u${it.start_u}`;
    const hay = [
      it.label, it.model_name, it.serial_number, it.category_label, it.notes, uText,
      it.device?.name, it.device?.ip, it.device?.device_type,
    ].map(x => String(x || "").toLowerCase());
    return hay.some(h => h.includes(q));
  }

  function rackMatchesGlobal(r, q) {
    if (!q) return true;
    if (
      r.name.toLowerCase().includes(q) ||
      r.site.toLowerCase().includes(q) ||
      (r.room || "").toLowerCase().includes(q)
    ) return true;
    return r.items.some(it => itemMatches(it, q));
  }

  function filteredRacks({ includeSiteFilter = true } = {}) {
    if (!rkState) return [];
    let list = rkState.racks;
    if (includeSiteFilter && rkSite !== "all") list = list.filter(r => r.site === rkSite);
    const q = rkSearch.trim().toLowerCase();
    if (q) list = list.filter(r => rackMatchesGlobal(r, q));
    return list;
  }

  function activeRack() {
    if (!rkState || !rkState.racks.length) return null;
    const pool = filteredRacks();
    if (!pool.length) return null;
    return pool.find(r => r.id === rkId) || pool[0];
  }

  function allItems() {
    return rkState ? rkState.racks.flatMap(r => r.items) : [];
  }

  function findItem(id) {
    return allItems().find(i => i.id === id) || null;
  }

  function portStripHTML(it) {
    const n = Number(it.port_count || 0);
    if (it.category === "cable") return '<span class="rk-cbl-comb" aria-hidden="true"></span>';
    if (it.category === "ups" || it.category === "pdu") {
      const txt = it.power_w ? `${fmtNum(it.power_w)} W` : (it.category === "ups" ? "BATTERY" : "AC FEED");
      return `<span class="rk-ups-lcd" aria-hidden="true">${esc(txt)}</span>`;
    }
    if (it.category === "server") {
      const bays = Math.min(8, Math.max(4, it.u_size * 4));
      return `<span class="rk-bays" aria-hidden="true">${"<i></i>".repeat(bays)}</span>`;
    }
    if (it.category === "odf") {
      const couplers = Math.min(12, Math.max(6, Math.round((n || 24) / 4)));
      return `<span class="rk-odf-strip" aria-hidden="true">${"<i></i>".repeat(couplers)}</span>`;
    }
    if (!n) return "";
    // Compact 16-LED max switch matrix so 1U hostnames stay wide and legible
    const showPorts = Math.min(16, Math.max(6, n));
    const linked = Boolean(it.device);
    let dots = "";
    for (let i = 0; i < showPorts; i++) {
      let cls = "";
      if (linked && i < Math.ceil(showPorts * 0.65)) cls = "p-link";
      else if (!linked && i < Math.ceil(showPorts * 0.45)) cls = "p-std";
      dots += `<i class="${cls}"></i>`;
    }
    const cols = showPorts <= 8 ? showPorts : Math.ceil(showPorts / 2);
    return `<span class="rk-ports" aria-hidden="true"><span class="rk-pgrp" style="grid-template-columns:repeat(${cols},4px)">${dots}</span></span>`;
  }

  function faceplateMetaHTML(it) {
    const dev = it.device;
    const dot = dev ? '<span class="rk-link-dot" title="Linked to VAULT Device Inventory"></span>' : "";
    let val = "";
    if (it.power_w > 0) val = `${fmtNum(it.power_w)} W`;
    else if (it.port_count > 0) val = `${fmtNum(it.port_count)}p`;
    else val = it.face === "both" ? "Full" : it.face === "rear" ? "Rear" : "Front";
    return `<span class="rk-meta">${dot}<span>${esc(val)}</span></span>`;
  }

  function vendorBadgeHTML(it) {
    if (it.device) {
      const grp = vInfo(it.device.device_type).group || it.device.device_type;
      const sl = slug(grp);
      return `<span class="rk-v v-${esc(sl)}">${esc(CAT_SHORT[it.category] || grp.slice(0, 4))}</span>`;
    }
    return `<span class="rk-v cat-${esc(it.group)}">${esc(CAT_SHORT[it.category] || "EQP")}</span>`;
  }

  function rowSpanFor(startU, uSize, rackHeight) {
    if (rkTopDown) {
      const topU = startU + uSize - 1;
      const rowStart = rackHeight - topU + 1;
      return `${rowStart} / span ${uSize}`;
    }
    return `${startU} / span ${uSize}`;
  }

  function buildElevationHTML(rack, side) {
    const q = rkSearch.trim().toLowerCase();
    const usedU = new Set();
    const visibleItems = [];
    for (const it of rack.items) {
      const showsOnSide = it.face === side || it.face === "both";
      if (!showsOnSide) continue;
      visibleItems.push(it);
      for (let u = it.start_u; u <= Math.min(rack.u_height, it.start_u + it.u_size - 1); u++) usedU.add(u);
    }

    const railOrder = [];
    if (rkTopDown) for (let u = rack.u_height; u >= 1; u--) railOrder.push(u);
    else for (let u = 1; u <= rack.u_height; u++) railOrder.push(u);

    const railHTML = railOrder
      .map(u => `<div class="rk-u-lbl${usedU.has(u) ? " used" : ""}">${String(u).padStart(2, "0")}</div>`)
      .join("");

    // Per-1U precision clickable empty slots (NetBox-style single-U target mounting)
    const emptySlots = [];
    for (let u = 1; u <= rack.u_height; u++) {
      if (usedU.has(u)) continue;
      const gridRow = rowSpanFor(u, 1, rack.u_height);
      const uLabel = `U${String(u).padStart(2, "0")}`;
      if (canWrite()) {
        emptySlots.push(
          `<button type="button" class="rk-empty-u" style="grid-row:${gridRow}" data-mount-u="${u}" data-mount-face="${side}" aria-label="Mount hardware at U${u} (${side})">` +
          `<span class="rk-empty-u-num">${uLabel}</span><span class="rk-empty-act">+ Mount at U${u}</span></button>`
        );
      } else {
        emptySlots.push(
          `<div class="rk-empty-u readonly" style="grid-row:${gridRow}"><span class="rk-empty-u-num">${uLabel}</span></div>`
        );
      }
    }

    const unitsHTML = visibleItems.map(it => {
      const isGhost = side === "rear" && it.face === "both";
      const isSelected = it.id === rkSelItemId;
      const isHit = q && itemMatches(it, q);
      const isDim = rkLayer !== "all" && it.group !== rkLayer;
      const uSpan = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}–${it.end_u}`;
      const subParts = it.u_size >= 2
        ? [it.device ? it.device.ip : "", it.model_name || it.category_label, uSpan, isGhost ? "Full depth" : ""].filter(Boolean)
        : [it.device ? it.device.ip : (it.model_name || it.category_label), isGhost ? "Full depth" : ""].filter(Boolean);
      const cls = [
        "rk-unit",
        `cat-${it.group}`,
        it.u_size >= 2 ? "u2" : "",
        isSelected ? "selected" : "",
        isHit ? "hit" : "",
        isGhost ? "rear-depth" : "",
        isDim ? "dim" : "",
      ].filter(Boolean).join(" ");
      const dragAttr = canWrite() ? ' draggable="true"' : "";
      const gripHTML = canWrite() ? '<span class="rk-grip" aria-hidden="true"></span>' : "";
      const aria = `${it.label}, ${uSpan} (${it.u_size}U ${it.face})`;
      return `<button type="button" class="${cls}" style="grid-row:${rowSpanFor(it.start_u, it.u_size, rack.u_height)}" data-item="${it.id}"${dragAttr} aria-pressed="${isSelected}" aria-label="${esc(aria)}">
        ${gripHTML}
        ${vendorBadgeHTML(it)}
        <span class="rk-id"><b>${esc(it.label)}</b><span>${esc(subParts.join(" · "))}</span></span>
        ${isGhost ? '<span class="rk-rear-tag">Full depth</span>' : portStripHTML(it)}
        ${faceplateMetaHTML(it)}
      </button>`;
    }).join("");

    const dirLabel = rkTopDown ? `U${rack.u_height} → U01` : `U01 → U${rack.u_height}`;
    const sideTitle = side === "rear" ? "Rear Elevation" : "Front Elevation";
    return `<div class="rk-frame">
      <div class="rk-frame-top">
        <span>${esc(rack.name.toUpperCase())} &middot; ${rack.u_height}U &middot; ${esc(sideTitle.toUpperCase())}</span>
        <span>${dirLabel}</span>
      </div>
      <div class="rk-grid">
        <div class="rk-rail" aria-hidden="true">${railHTML}</div>
        <div class="rk-bay" data-bay-rack="${rack.id}" data-bay-side="${side}" style="grid-template-rows:repeat(${rack.u_height},28px)">${emptySlots.join("")}${unitsHTML}</div>
        <div class="rk-rail r" aria-hidden="true">${railHTML}</div>
      </div>
      <div class="rk-frame-foot">
        <span>${canWrite() ? "Drag hardware up/down to move &middot; Click to inspect &middot; Click empty U to mount" : "Click hardware to inspect specs"}</span>
        <span>19" EIA-310 &middot; ${rack.depth_mm} mm</span>
      </div>
    </div>`;
  }

  function freeRangeCheck(rack, item, newStart, face = item.face) {
    if (newStart < 1 || newStart + item.u_size - 1 > rack.u_height) return false;
    const endU = newStart + item.u_size - 1;
    for (const o of rack.items) {
      if (o.id === item.id) continue;
      const conflictFace = face === "both" || o.face === "both" || face === o.face;
      if (conflictFace && !(endU < o.start_u || newStart > o.end_u)) return false;
    }
    return true;
  }

  async function moveItemToSlot(item, newStartU, newFace = item.face) {
    if (rkMoving) return;
    rkMoving = true;
    try {
      await api(`/api/racks/items/${item.id}`, J("PUT", {
        rack_id: item.rack_id,
        device_id: item.device_id,
        label: item.label,
        category: item.category,
        model_name: item.model_name,
        serial_number: item.serial_number,
        start_u: newStartU,
        u_size: item.u_size,
        face: newFace,
        power_w: item.power_w,
        port_count: item.port_count,
        notes: item.notes,
      }));
      rkSelItemId = item.id;
      const endU = newStartU + item.u_size - 1;
      const span = item.u_size === 1 ? `U${newStartU}` : `U${newStartU}–U${endU}`;
      toast(`Moved ${item.label} to ${span}`);
      sfx.play("ok");
      await loadRacks();
    } catch (err) {
      toast(err.message, { type: "error" });
    } finally {
      rkMoving = false;
    }
  }

  function inspectorHTML(rack, item) {
    if (!item) {
      return `<div class="card rk-insp-empty">
        <h3>Equipment Inspector</h3>
        <p class="d">Select any switch, router, server, ODF, or power unit on the rack diagram to inspect chassis specs, asset tags, notes, and U positioning.</p>
        ${canWrite() ? `<button type="button" class="b p" data-mount-open>+ Mount equipment in ${esc(rack.name)}</button>` : ""}
      </div>`;
    }
    const dev = item.device;
    const uSpan = item.u_size === 1 ? `U${item.start_u}` : `U${item.start_u}–U${item.end_u}`;
    const canUp = canWrite() && freeRangeCheck(rack, item, item.start_u + 1);
    const canDown = canWrite() && freeRangeCheck(rack, item, item.start_u - 1);
    const vgrp = dev ? (vInfo(dev.device_type).group || dev.device_type) : "";
    const logo = dev
      ? `<span class="brand-logo v-${esc(slug(vgrp))}">${brandMark(dev.device_type)}</span>`
      : `<span class="brand-logo rk-cat-logo cat-${esc(item.group)}">${esc(CAT_SHORT[item.category] || "EQ")}</span>`;

    return `<div class="card rk-insp" style="--insp-accent:${CAT_COLOR[item.group] || "#2563eb"}">
      <div class="rk-insp-head">
        ${logo}
        <div class="rk-insp-title">
          <h3>${esc(item.label)}</h3>
          <small>${esc(rack.name)} &middot; ${uSpan} (${item.u_size}U &middot; ${esc(rkState.faces[item.face] || item.face)})</small>
        </div>
        <div class="rk-insp-badges">
          ${dev ? '<span class="pill rk-linked-pill">Linked</span>' : ""}
          <span class="pill">${esc(item.category_label)}</span>
        </div>
      </div>
      <div class="rk-insp-grid">
        ${dev ? `<div class="rk-insp-kv"><div class="rk-kv-top"><small>Host / IP</small><button type="button" class="link rk-copy-ip" data-copy-text="${esc(dev.ip)}" title="Copy IP address">Copy</button></div><b class="m rk-ip-val" title="${esc(dev.ip)}:${dev.port}">${esc(dev.ip)}<span class="port">:${dev.port}</span></b></div>
                 <div class="rk-insp-kv"><small>Platform &amp; Backups</small><b>${esc(vInfo(dev.device_type).label)}</b>${pill(dev.last_status)}</div>`
              : `<div class="rk-insp-kv"><small>Hardware Type</small><b>${esc(item.category_label)}</b></div>
                 <div class="rk-insp-kv"><small>Ports (Front)</small><b>${item.port_count ? fmtNum(item.port_count) + " ports" : "Passive / None"}</b></div>`}
        <div class="rk-insp-kv"><small>Model / Chassis</small><b>${esc(item.model_name || "Not set")}</b></div>
        <div class="rk-insp-kv"><small>Power &amp; Serial</small><b>${item.power_w ? fmtNum(item.power_w) + " W" : "0 W"}</b>${item.serial_number ? `<span class="rk-sn" title="${esc(item.serial_number)}">${esc(item.serial_number)}</span>` : ""}</div>
      </div>
      ${item.notes ? `<div class="rk-insp-note"><b>Rack Notes:</b> ${esc(item.notes)}</div>` : ""}
      ${!dev && canWrite() ? `<div class="rk-inv-cta"><span>Not linked to Device Inventory</span><button type="button" class="b p rk-inv-add-btn" data-add-inv-item="${item.id}">+ Add to Inventory</button></div>` : ""}
      <div class="rk-insp-acts">
        ${dev ? `<a class="b p rk-insp-primary" href="/devices/${Number(dev.id)}">Open Device &amp; Backups</a>` : ""}
        ${canWrite() ? `<div class="rk-act-grp" role="group" aria-label="Unit actions">
          <button type="button" class="b" data-nudge="${item.id}" data-du="1"${canUp ? "" : " disabled"} title="Move up 1U (Alt+Up)"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m18 15-6-6-6 6"/></svg><span>U+1</span></button>
          <button type="button" class="b" data-nudge="${item.id}" data-du="-1"${canDown ? "" : " disabled"} title="Move down 1U (Alt+Down)"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg><span>U-1</span></button>
          <button type="button" class="b" data-edit-item="${item.id}" title="Edit rack item details"><span>Edit</span></button>
          <button type="button" class="b d" data-unmount="${item.id}" title="Unmount from rack"><span>Unmount</span></button>
        </div>` : ""}
      </div>
    </div>`;
  }

  function capacityCardHTML(rack) {
    const st = rack.stats;
    const capSegs = Object.keys(rkState.groups).map(g => {
      const u = st.groups_u[g] || 0;
      if (!u || !rack.u_height) return "";
      const w = (u / rack.u_height) * 100;
      return `<i style="width:${w.toFixed(2)}%;background:${CAT_COLOR[g]}" title="${esc(rkState.groups[g])}: ${u}U"></i>`;
    }).join("");
    const legend = Object.keys(rkState.groups).map(g =>
      `<li><button type="button" class="rk-cap-row${rkLayer === g ? " on" : ""}" data-layer="${g}" title="Highlight ${esc(rkState.groups[g])}"><i style="background:${CAT_COLOR[g]}"></i><span>${esc(rkState.groups[g])}</span><b>${st.groups_u[g] || 0} U</b></button></li>`
    ).join("") + `<li class="rk-cap-free"><i style="background:var(--line-2)"></i><span>Available empty slots</span><b>${st.free_u} U</b></li>`;

    const pwrRow = rack.power_budget_w
      ? `<div class="rk-pwr-box">
          <div class="rk-pwr-head"><span>Estimated power draw</span><b>${fmtNum(st.power_w)} / ${fmtNum(rack.power_budget_w)} W (${st.power_pct}%)</b></div>
          <div class="rk-pwr-bar"><i class="${st.power_pct >= 85 ? "bad" : st.power_pct >= 70 ? "warn" : ""}" style="width:${Math.min(100, st.power_pct)}%"></i></div>
        </div>`
      : (st.power_w ? `<div class="rk-pwr-head"><span>Estimated power draw</span><b>${fmtNum(st.power_w)} W</b></div>` : "");

    return `<div class="card">
      <div class="title">
        <div><h3>${esc(rack.name)} Capacity</h3><p class="d">${st.occupied_u}U used &middot; ${st.free_u}U free of ${rack.u_height}U (${st.utilization_pct}%)</p></div>
        ${canWrite() ? `<div class="tacts"><button type="button" class="link" data-edit-rack="${rack.id}">Edit rack</button>${isAdmin() ? `<button type="button" class="link d" data-del-rack="${rack.id}">Delete</button>` : ""}</div>` : ""}
      </div>
      <div class="rk-cap-bar" role="img" aria-label="Rack capacity breakdown">${capSegs}</div>
      <ul class="rk-cap-list">${legend}</ul>
      ${pwrRow}
      ${rack.notes ? `<div class="rk-insp-note rk-rack-note"><b>Cabinet Notes:</b> ${esc(rack.notes)}</div>` : ""}
    </div>`;
  }

  function siteContextHTML(rack) {
    const siteInfo = (rkState.sites || []).find(s => s.site === rack.site);
    const siteRacks = rkState.racks.filter(r => r.site === rack.site);
    const tot = siteInfo ? siteInfo.total_u : siteRacks.reduce((a, r) => a + r.u_height, 0);
    const occ = siteInfo ? siteInfo.occupied_u : siteRacks.reduce((a, r) => a + r.stats.occupied_u, 0);
    const pct = siteInfo ? siteInfo.utilization_pct : (tot ? Math.round((occ / tot) * 100) : 0);
    const pwr = siteInfo ? siteInfo.power_w : siteRacks.reduce((a, r) => a + r.stats.power_w, 0);

    const sibTabs = siteRacks.map(r => {
      const on = r.id === rack.id;
      const rPct = r.stats.utilization_pct;
      const lvl = rPct >= 90 ? " bad" : rPct >= 75 ? " warn" : "";
      return `<button type="button" class="rk-sib-btn${on ? " on" : ""}" data-rack="${r.id}" aria-pressed="${on}">
        <span class="rk-sib-top"><span>${esc(r.name)}</span><small>${r.stats.occupied_u}/${r.u_height}U</small></span>
        <span class="rk-sib-bar" aria-hidden="true"><i class="${lvl.trim()}" style="width:${rPct}%"></i></span>
      </button>`;
    }).join("");

    return `<div class="card rk-site-ctx">
      <div class="rk-site-ctx-lead">
        <span class="rk-site-ico" aria-hidden="true"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="2" width="16" height="20" rx="2"/><path d="M8 6h8M8 10h8M8 14h8M9 18h6"/></svg></span>
        <div class="rk-site-ctx-info">
          <h3>${esc(rack.site)}</h3>
          <p>${fmtNum(siteRacks.length)} rack${siteRacks.length === 1 ? "" : "s"} &middot; ${fmtNum(occ)}/${fmtNum(tot)}U (${pct}%) &middot; ${fmtNum(pwr)} W</p>
        </div>
      </div>
      <div class="rk-sib-wrap">
        <div class="rk-sib-tabs" role="group" aria-label="Racks in ${esc(rack.site)}">${sibTabs}</div>
        ${canWrite() ? `<button type="button" class="b rk-add-in-site" data-add-site-rack="${esc(rack.site)}" title="Add another rack to ${esc(rack.site)}">+ Rack</button>` : ""}
      </div>
    </div>`;
  }

  function layerBarHTML(rack) {
    const shortGrp = {
      network: "Network",
      security: "Security",
      compute: "Servers",
      passive: "Fiber",
      power: "Power",
    };
    const allOn = rkLayer === "all";
    const pills = [
      `<button type="button" class="rk-layer-btn${allOn ? " on" : ""}" data-layer="all" aria-pressed="${allOn}" title="Show all hardware layers">All <b>${fmtNum(rack.stats.occupied_u)}U</b></button>`,
    ].concat(Object.keys(rkState.groups).map(g => {
      const u = rack.stats.groups_u[g] || 0;
      const on = rkLayer === g;
      return `<button type="button" class="rk-layer-btn${on ? " on" : ""}${u === 0 ? " zero" : ""}" data-layer="${g}" aria-pressed="${on}" title="${esc(rkState.groups[g])}">
        <i style="background:${CAT_COLOR[g]}"></i><span>${esc(shortGrp[g] || rkState.groups[g])}</span><b>${u}U</b>
      </button>`;
    }));
    return `<div class="rk-layer-bar" role="group" aria-label="Highlight equipment layer">${pills.join("")}</div>`;
  }

  function scheduleTableHTML(rack) {
    if (!rack.items.length) {
      return `<div class="card rk-sched"><div class="empty"><b>No equipment mounted in ${esc(rack.name)}</b>Click any empty U slot on the rack diagram above or click Mount equipment to place switches, routers, ODFs, servers, or power units.</div></div>`;
    }
    const q = rkSearch.trim().toLowerCase();
    const rows = rack.items.map(it => {
      const dev = it.device;
      const uSpan = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}–U${it.end_u}`;
      return `<tr class="${it.id === rkSelItemId ? "on" : ""}${q && itemMatches(it, q) ? " hit" : ""}" data-row-item="${it.id}">
        <td class="m"><b>${uSpan}</b> <small class="port">(${it.u_size}U)</small></td>
        <td class="ctr"><span class="tag">${esc(it.face)}</span></td>
        <td><b class="dn">${dev ? `<a class="dv-a" href="/devices/${Number(dev.id)}">${esc(it.label)}</a>` : esc(it.label)}</b>
          ${it.model_name ? `<span class="sub">${esc(it.model_name)}</span>` : ""}</td>
        <td><span class="rk-type-cell"><i class="rk-type-dot" style="background:${CAT_COLOR[it.group] || "#64748b"}"></i>${esc(it.category_label)}</span></td>
        <td class="m">${dev ? `${esc(dev.ip)}<span class="port">:${dev.port}</span>` : `<span class="none">Standalone</span>${canWrite() ? ` <button type="button" class="link rk-tbl-add-inv" data-add-inv-item="${it.id}">+ Add</button>` : ""}`}</td>
        <td class="m">${esc(it.serial_number || "-")}</td>
        <td class="ctr m">${it.power_w ? fmtNum(it.power_w) + " W" : "-"}</td>
        <td class="acts">${canWrite() ? `<button type="button" class="link" data-edit-item="${it.id}">Edit</button><button type="button" class="link d" data-unmount="${it.id}">Unmount</button>` : `<button type="button" class="link" data-item="${it.id}">Inspect</button>`}</td>
      </tr>`;
    }).join("");
    return `<div class="card rk-sched">
      <div class="title"><div><h3>${esc(rack.name)} Equipment Schedule</h3><p class="d">${fmtNum(rack.items.length)} mounted unit${rack.items.length === 1 ? "" : "s"} &middot; ${esc(rack.site)}${rack.room ? " · " + esc(rack.room) : ""}</p></div></div>
      <div class="tbl stack"><table><thead><tr><th>U Slot</th><th class="ctr">Side</th><th>Equipment</th><th>Type</th><th>Linked IP</th><th>Serial / Asset</th><th class="ctr">Power</th><th class="ac">Action</th></tr></thead><tbody>${rows}</tbody></table></div>
    </div>`;
  }

  function renderDirectory(active) {
    if (!rkState || !rkState.racks.length) return;
    const dq = rkDirSearch.trim().toLowerCase();
    const gq = rkSearch.trim().toLowerCase();
    const searching = Boolean(dq || gq);

    const grouped = new Map();
    for (const r of rkState.racks) {
      if (gq && !rackMatchesGlobal(r, gq)) continue;
      if (dq && !(
        r.site.toLowerCase().includes(dq) ||
        r.name.toLowerCase().includes(dq) ||
        (r.room || "").toLowerCase().includes(dq)
      )) continue;
      if (!grouped.has(r.site)) grouped.set(r.site, []);
      grouped.get(r.site).push(r);
    }

    const siteInfoByName = new Map((rkState.sites || []).map(s => [s.site, s]));
    let siteNames = [...grouped.keys()];
    if (rkDirFilter !== "all") {
      siteNames = siteNames.filter(site => {
        const racks = grouped.get(site);
        const info = siteInfoByName.get(site);
        if (rkDirFilter === "used") return (info ? info.items : racks.reduce((a, r) => a + r.stats.item_count, 0)) > 0;
        const util = info ? info.utilization_pct : 0;
        const pwrPct = info && info.power_pct != null ? info.power_pct : 0;
        return util >= 75 || pwrPct >= 75 || racks.some(r => r.stats.utilization_pct >= 75 || (r.stats.power_pct || 0) >= 75);
      });
    }

    if (rkDirSort === "util") {
      siteNames.sort((a, b) => {
        const ia = siteInfoByName.get(a), ib = siteInfoByName.get(b);
        const ua = ia ? ia.utilization_pct : 0, ub = ib ? ib.utilization_pct : 0;
        if (ub !== ua) return ub - ua;
        const oa = ia ? ia.occupied_u : 0, ob = ib ? ib.occupied_u : 0;
        if (ob !== oa) return ob - oa;
        return a.localeCompare(b, undefined, { sensitivity: "base" });
      });
    } else {
      siteNames.sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
    }

    const visibleRacks = siteNames.reduce((sum, s) => sum + grouped.get(s).length, 0);
    $("#rkDirStats").textContent = `${fmtNum(siteNames.length)} site${siteNames.length === 1 ? "" : "s"} · ${fmtNum(visibleRacks)} rack${visibleRacks === 1 ? "" : "s"}`;
    const toggleBtn = $("#rkDirToggleAll");
    if (toggleBtn) toggleBtn.textContent = rkAllExpanded ? "Collapse all" : "Expand all";
    const sortBtn = $("#rkDirSort");
    if (sortBtn) sortBtn.textContent = rkDirSort === "util" ? "Load %" : "A–Z";

    if (!siteNames.length) {
      morph($("#rkDirList"), '<div class="rk-dir-empty">No matching sites or racks</div>');
      return;
    }

    const html = siteNames.map(site => {
      const racks = grouped.get(site);
      const info = siteInfoByName.get(site);
      const totalU = info ? info.total_u : racks.reduce((a, r) => a + r.u_height, 0);
      const occU = info ? info.occupied_u : racks.reduce((a, r) => a + r.stats.occupied_u, 0);
      const pct = totalU ? Math.round((occU / totalU) * 100) : 0;
      const hasActive = Boolean(active && active.site === site);
      const expanded = searching || rkAllExpanded || hasActive || rkExpandedSites.has(site);

      const rackButtons = expanded
        ? `<div class="rk-site-racks" role="group">${racks.map(r => {
            const on = Boolean(active && r.id === active.id);
            const rPct = r.stats.utilization_pct;
            const rLvl = rPct >= 90 ? "bad" : rPct >= 75 ? "warn" : "";
            return `<button type="button" class="rk-dir-rack${on ? " on" : ""}" role="treeitem" aria-selected="${on}" data-rack="${r.id}">
              <span class="rk-dir-rtop"><b>${esc(r.name)}</b><small>${r.stats.occupied_u}/${r.u_height}U</small></span>
              <span class="rk-dir-rsub"><span>${esc(r.room || `${r.stats.item_count} unit${r.stats.item_count === 1 ? "" : "s"}`)}</span><span class="rk-mini" aria-hidden="true"><i class="${rLvl}" style="width:${rPct}%"></i></span></span>
            </button>`;
          }).join("")}</div>`
        : "";

      const siteLvl = pct >= 90 ? " bad" : pct >= 75 ? " warn" : "";
      return `<div class="rk-site-grp${hasActive ? " has-active" : ""}${rkSite === site ? " filtered" : ""}">
        <button type="button" class="rk-site-btn" data-toggle-site="${esc(site)}" aria-expanded="${expanded}">
          <svg class="rk-chev" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>
          <span class="rk-site-name" title="${esc(site)}">${esc(site)}</span>
          <span class="rk-site-meta${siteLvl}">${racks.length}R &middot; ${pct}%</span>
        </button>
        ${rackButtons}
      </div>`;
    }).join("");

    morph($("#rkDirList"), html);
  }

  function renderJumpSelects(pool, active) {
    const sitePick = $("#rkSitePick");
    const rackPick = $("#rkRackPick");
    if (!sitePick || !rackPick || !rkState) return;

    const sites = rkState.sites || [];
    const siteOpts = [`<option value="all">All sites (${fmtNum(sites.length)})</option>`].concat(
      sites.map(s => `<option value="${esc(s.site)}">${esc(s.site)} (${s.racks}R · ${s.utilization_pct}%)</option>`)
    );
    sitePick.innerHTML = siteOpts.join("");
    sitePick.value = sites.some(s => s.site === rkSite) ? rkSite : "all";

    const rackOpts = pool.length
      ? pool.map(r => `<option value="${r.id}">${esc(r.site)} — ${esc(r.name)} (${r.stats.occupied_u}/${r.u_height}U)</option>`).join("")
      : '<option value="">No matching racks</option>';
    rackPick.innerHTML = rackOpts;
    if (active) rackPick.value = String(active.id);
  }

  function renderRacks() {
    if (!rkState) return;
    const s = rkState.summary;
    const pct = s.utilization_pct;
    morph($("#rkKpis"), `
      <div class="kpi"><small>Total racks</small><strong>${fmtNum(s.racks)}</strong><span class="d">${s.sites ? `Across ${fmtNum(s.sites)} site${s.sites === 1 ? "" : "s"}` : "No sites configured yet"}</span></div>
      <div class="kpi"><small>U capacity used</small><strong>${s.total_u ? pct + "%" : "-"}</strong><span class="d">${fmtNum(s.occupied_u)} U used &middot; ${fmtNum(s.free_u)} U free (of ${fmtNum(s.total_u)} U)</span></div>
      <div class="kpi"><small>Mounted units</small><strong>${fmtNum(s.items)}</strong><span class="d">${s.racks ? `Avg ${(s.items / s.racks).toFixed(1)} units / rack` : "Switches, routers, servers & ODF"}</span></div>
      <div class="kpi"><small>Power &amp; VAULT links</small><strong>${s.power_w ? fmtNum(s.power_w) + " W" : fmtNum(s.linked_devices) + " linked"}</strong><span class="d">${s.power_budget_w ? `${s.power_pct ?? 0}% of ${fmtNum(s.power_budget_w)} W budget · ` : ""}${fmtNum(s.linked_devices)} linked to Inventory</span></div>
    `);

    const hasRacks = rkState.racks.length > 0;
    $("#rkBar").hidden = !hasRacks;
    $("#rkMountBtn").disabled = !hasRacks;
    $("#rkPrint").disabled = !hasRacks;
    $("#rkCsv").disabled = !hasRacks;
    $("#rkCsvAll").disabled = !hasRacks;

    const dcim = $("#rkDcim"), bar = $("#rkBar"), dirBtn = $("#rkDirBtn");
    dcim.classList.toggle("dir-collapsed", rkDirCollapsed);
    bar.classList.toggle("show-jumps", rkDirCollapsed);
    if (dirBtn) dirBtn.setAttribute("aria-pressed", String(!rkDirCollapsed));

    if (!hasRacks) {
      dcim.hidden = true;
      $("#rkState").hidden = false;
      morph($("#rkState"), `<div class="empty"><b>No Data Center racks configured yet</b>Create your first 42U / 24U cabinet across your sites to visualize switches, routers, ODFs, servers, and UPS hardware per U slot.${canWrite() ? emptyAct("Add first rack", "#rkAddBtn") : ""}</div>`);
      return;
    }

    const pool = filteredRacks();
    const rack = activeRack();
    if (rack) {
      rkId = rack.id;
      rkExpandedSites.add(rack.site);
      try {
        const targetHash = `#rack=${rack.id}`;
        if (location.hash !== targetHash) history.replaceState(null, "", targetHash);
      } catch (_) {}
    }

    renderJumpSelects(pool, rack);
    renderDirectory(rack);

    if (!pool.length || !rack) {
      dcim.hidden = false;
      $("#rkState").hidden = true;
      morph($("#rkMain"), '<div class="card"><div class="empty"><b>No matching racks or equipment</b>Try clearing the search box or switching the site selector to All sites.</div></div>');
      return;
    }

    $("#rkState").hidden = true;
    dcim.hidden = false;
    if (rkSelItemId && !rack.items.some(i => i.id === rkSelItemId)) rkSelItemId = null;

    const topBtn = $("#rkOrderBtn");
    if (topBtn) topBtn.textContent = rkTopDown ? `U${rack.u_height} → U1` : `U1 → U${rack.u_height}`;

    const selItem = rkSelItemId ? rack.items.find(i => i.id === rkSelItemId) : null;
    const pwrBadge = rack.power_budget_w
      ? `<span class="rk-cab-badge">${fmtNum(rack.stats.power_w)} / ${fmtNum(rack.power_budget_w)} W</span>`
      : (rack.stats.power_w ? `<span class="rk-cab-badge">${fmtNum(rack.stats.power_w)} W</span>` : "");
    const linkBadge = rack.stats.linked_devices
      ? `<span class="rk-cab-badge link">${fmtNum(rack.stats.linked_devices)} Linked</span>`
      : "";

    const rackHeader = `<div class="card rk-cabinet-card">
      <div class="rk-cab-head">
        <div>
          <h3>${esc(rack.name)} &mdash; 2D Elevation</h3>
          <p class="d">${esc(rack.site)}${rack.room ? " &middot; " + esc(rack.room) : ""} &middot; ${rack.u_height}U &middot; ${rack.depth_mm} mm</p>
        </div>
        <div class="rk-cab-meta">
          <span class="rk-cab-badge">${rack.stats.occupied_u}/${rack.u_height}U</span>
          ${pwrBadge}
          ${linkBadge}
          <button type="button" class="b rk-copy-btn" data-copy-rack="${rack.id}" title="Copy formatted elevation table for NOC tickets or documentation"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><span>Copy Map</span></button>
        </div>
      </div>
      ${layerBarHTML(rack)}
      <div class="rk-cabinets${rkFace === "both" ? " split" : ""}">
        ${rkFace === "front" ? buildElevationHTML(rack, "front")
          : rkFace === "rear" ? buildElevationHTML(rack, "rear")
          : buildElevationHTML(rack, "front") + buildElevationHTML(rack, "rear")}
      </div>
    </div>`;

    const sideCol = `<div class="rk-side-col">${inspectorHTML(rack, selItem)}${capacityCardHTML(rack)}</div>`;
    morph($("#rkMain"), `${siteContextHTML(rack)}<div class="rk-layout">${rackHeader}${sideCol}</div>${scheduleTableHTML(rack)}`);
  }

  async function loadRacks() {
    if (PAGE !== "racks") return;
    try {
      rkState = await api("/api/racks");
      if (rkState.racks.length && rkId == null) {
        const m = /^#rack=(\d+)$/.exec(location.hash || "");
        const hashId = m ? Number(m[1]) : null;
        if (hashId && rkState.racks.some(r => r.id === hashId)) rkId = hashId;
        else rkId = rkState.racks[0].id;
      }
      renderRacks();
    } catch (e) {
      if (!rkState) {
        $("#rkDcim").hidden = true;
        $("#rkState").hidden = false;
        $("#rkState").innerHTML = errorState("Could not load Data Center Racks", e);
      } else toast(e.message, { type: "error" });
    }
  }

  function populateSiteHints() {
    const dl = $("#rkSiteHints");
    if (!dl || !rkState) return;
    dl.innerHTML = (rkState.summary.site_names || []).map(s => `<option value="${esc(s)}">`).join("");
  }

  function openRackModal(rack = null, defaultSite = null) {
    rkEditRackId = rack ? rack.id : null;
    $("#rackDlgTitle").textContent = rack ? `Edit rack: ${rack.name}` : "Add Data Center rack";
    populateSiteHints();
    const f = rackFrm.elements;
    const cur = activeRack();
    f.site.value = rack ? rack.site : (defaultSite || (rkSite !== "all" ? rkSite : (cur ? cur.site : "Main Data Center")));
    f.name.value = rack ? rack.name : "";
    f.room.value = rack ? rack.room : "";
    f.u_height.value = rack ? rack.u_height : 42;
    f.depth_mm.value = rack ? rack.depth_mm : 1000;
    f.power_budget_w.value = rack ? rack.power_budget_w : 3000;
    f.notes.value = rack ? rack.notes : "";
    rackDlg.showModal();
    f.name.focus();
  }

  function nextFreeForForm(rack, uSize, face, excludeId = null) {
    const blocked = new Set();
    for (const it of rack.items) {
      if (excludeId != null && it.id === excludeId) continue;
      if (face === "both" || it.face === "both" || face === it.face) {
        for (let u = it.start_u; u <= Math.min(rack.u_height, it.start_u + it.u_size - 1); u++) blocked.add(u);
      }
    }
    for (let u = rack.u_height - uSize + 1; u >= 1; u--) {
      let ok = true;
      for (let k = u; k < u + uSize; k++) if (blocked.has(k)) { ok = false; break; }
      if (ok) return u;
    }
    return 1;
  }

  function populateItemDeviceSelect(linkedId = null) {
    const sel = $("#rkItemDev");
    if (!sel || !rkState) return;
    sel.innerHTML = '<option value="">Standalone hardware (not in Device Inventory)</option>' +
      rkState.devices.map(d => {
        const tag = d.mounted && d.id !== linkedId ? " (already mounted)" : "";
        return `<option value="${d.id}">${esc(d.name || d.ip)} &middot; ${esc(d.ip)}${tag}</option>`;
      }).join("");
  }

  function openItemModal({ item = null, startU = null, face = null } = {}) {
    const rack = activeRack();
    if (!rack) return toast("Add a rack first before mounting equipment.", { type: "warning" });
    rkEditItemId = item ? item.id : null;
    $("#rkItemDlgTitle").textContent = item ? `Edit ${item.label}` : `Mount equipment in ${rack.name}`;

    $("#rkItemRack").innerHTML = rkState.racks.map(r =>
      `<option value="${r.id}">${esc(r.site)} &middot; ${esc(r.name)} (${r.u_height}U)</option>`).join("");
    $("#rkItemCat").innerHTML = Object.entries(rkState.categories).map(([k, v]) =>
      `<option value="${k}">${esc(v.label)} (${v.default_u}U default)</option>`).join("");
    const linkedId = item ? item.device_id : null;
    populateItemDeviceSelect(linkedId);

    const f = itemFrm.elements;
    const cat = item ? item.category : "switch";
    const meta = rkState.categories[cat] || rkState.categories.switch;
    const useFace = item ? item.face : (face || (rkFace === "rear" ? "rear" : "front"));
    f.rack_id.value = String(item ? item.rack_id : rack.id);
    f.category.value = cat;
    f.device_id.value = linkedId ? String(linkedId) : "";
    f.label.value = item ? item.label : "";
    f.model_name.value = item ? item.model_name : "";
    f.u_size.value = item ? item.u_size : meta.default_u;
    f.face.value = useFace;
    f.start_u.value = item ? item.start_u : (startU || nextFreeForForm(rack, meta.default_u, useFace));
    f.port_count.value = item ? item.port_count : meta.default_ports;
    f.power_w.value = item ? item.power_w : 0;
    f.serial_number.value = item ? item.serial_number : "";
    f.notes.value = item ? item.notes : "";
    itemDlg.showModal();
    f.label.focus();
  }

  function exportCsvForRacks(racks, filename) {
    const hdr = ["Site", "Room", "Rack", "Height_U", "Slot", "Unit_U", "Side", "Label", "Category", "Model", "Serial", "Device_IP", "Power_W", "Notes"];
    const lines = [hdr.map(csvCell).join(",")];
    racks.forEach(rack => {
      if (!rack.items.length) {
        lines.push([rack.site, rack.room, rack.name, rack.u_height, "", "", "", "(empty rack)", "", "", "", "", 0, rack.notes].map(csvCell).join(","));
        return;
      }
      rack.items.forEach(it => {
        const slot = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}-U${it.end_u}`;
        lines.push([
          rack.site, rack.room, rack.name, rack.u_height, slot, it.u_size, it.face, it.label,
          it.category_label, it.model_name, it.serial_number, it.device ? it.device.ip : "", it.power_w, it.notes,
        ].map(csvCell).join(","));
      });
    });
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }

  function buildRackMapText(rack) {
    const header = `${rack.site} / ${rack.name} (${rack.u_height}U · ${rack.stats.occupied_u}U used · ${rack.stats.power_w}W)`;
    const cols = ["Slot", "Side", "Equipment", "Type", "IP", "Model", "Serial", "Power"];
    const rows = rack.items.map(it => {
      const slot = it.u_size === 1 ? `U${String(it.start_u).padStart(2, "0")}` : `U${String(it.start_u).padStart(2, "0")}-U${String(it.end_u).padStart(2, "0")}`;
      return [
        slot,
        it.face,
        it.label,
        it.category_label,
        it.device ? it.device.ip : "-",
        it.model_name || "-",
        it.serial_number || "-",
        it.power_w ? `${it.power_w}W` : "-",
      ];
    });
    if (!rows.length) return `${header}\n(Empty rack — 0 mounted units)`;
    const lines = [
      header,
      "| " + cols.join(" | ") + " |",
      "| " + cols.map(() => "---").join(" | ") + " |",
      ...rows.map(r => "| " + r.join(" | ") + " |"),
    ];
    return lines.join("\n");
  }

  $o("#rkAddBtn").onclick = () => openRackModal(null);
  $o("#rkMountBtn").onclick = () => openItemModal();
  $o("#rkPrint").onclick = async () => {
    const rack = activeRack();
    if (!rack) return;
    const btn = $("#rkPrint");
    setBusy(btn, true);
    try {
      const order = rkTopDown ? "down" : "up";
      const res = await fetch(`/api/racks/${rack.id}/elevation.pdf?face=${encodeURIComponent(rkFace)}&order=${order}`, {
        credentials: "same-origin",
        headers: { "X-Requested-With": "XMLHttpRequest" },
      });
      if (!res.ok) {
        let msg = `Could not generate PDF (${res.status})`;
        try {
          const err = await res.json();
          if (err && (err.error || err.detail)) msg = err.error || err.detail;
        } catch (_) {}
        toast(msg, { type: "error" });
        return;
      }
      const blob = await res.blob();
      const disp = res.headers.get("Content-Disposition") || "";
      const match = /filename="([^"]+)"/i.exec(disp);
      const filename = match ? match[1] : `${rack.site}_${rack.name}_elevation.pdf`.replace(/[^a-z0-9_.-]+/gi, "_");
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 2500);
      toast(`Downloaded ${filename}`);
      sfx.play("ok");
    } catch (err) {
      toast(err.message || "Could not download rack PDF", { type: "error" });
    } finally {
      setBusy(btn, false);
    }
  };
  $o("#rkCsv").onclick = () => {
    const rack = activeRack();
    if (!rack) return;
    exportCsvForRacks([rack], `${rack.site}_${rack.name}_elevation.csv`.replace(/[^a-z0-9_.-]+/gi, "_"));
  };
  $o("#rkCsvAll").onclick = () => {
    if (!rkState || !rkState.racks.length) return;
    const pool = rkSite === "all" ? rkState.racks : rkState.racks.filter(r => r.site === rkSite);
    exportCsvForRacks(pool, rkSite === "all" ? "vault_all_sites_racks.csv" : `${rkSite}_racks.csv`.replace(/[^a-z0-9_.-]+/gi, "_"));
  };

  $o("#rkDirBtn").onclick = () => {
    rkDirCollapsed = !rkDirCollapsed;
    renderRacks();
  };
  $o("#rkQ").oninput = e => { rkSearch = e.target.value; renderRacks(); };
  $o("#rkDirQ").oninput = e => { rkDirSearch = e.target.value; renderDirectory(activeRack()); };
  $o("#rkDirToggleAll").onclick = () => {
    rkAllExpanded = !rkAllExpanded;
    if (!rkAllExpanded) {
      rkExpandedSites.clear();
      const cur = activeRack();
      if (cur) rkExpandedSites.add(cur.site);
    }
    renderDirectory(activeRack());
  };
  $o("#rkDirFilter").addEventListener("click", e => {
    const b = e.target.closest("[data-dir-flt]");
    if (!b) return;
    rkDirFilter = b.dataset.dirFlt;
    $("#rkDirFilter").querySelectorAll("button").forEach(x => {
      const on = x.dataset.dirFlt === rkDirFilter;
      x.classList.toggle("on", on);
      x.setAttribute("aria-pressed", String(on));
    });
    renderDirectory(activeRack());
  });
  $o("#rkDirSort").onclick = () => {
    rkDirSort = rkDirSort === "alpha" ? "util" : "alpha";
    renderDirectory(activeRack());
  };

  $o("#rkSitePick").onchange = e => {
    rkSite = e.target.value;
    rkSelItemId = null;
    if (rkSite !== "all") rkExpandedSites.add(rkSite);
    renderRacks();
  };
  $o("#rkRackPick").onchange = e => {
    const id = Number(e.target.value);
    if (!id) return;
    rkId = id;
    rkSelItemId = null;
    renderRacks();
  };

  $o("#rkFaceSeg").addEventListener("click", e => {
    const b = e.target.closest("[data-face]");
    if (!b) return;
    rkFace = b.dataset.face;
    $("#rkFaceSeg").querySelectorAll("button").forEach(x => {
      const on = x.dataset.face === rkFace;
      x.classList.toggle("on", on);
      x.setAttribute("aria-pressed", String(on));
    });
    renderRacks();
  });
  $o("#rkOrderBtn").onclick = () => {
    rkTopDown = !rkTopDown;
    const r = activeRack();
    const top = r ? r.u_height : 42;
    $("#rkOrderBtn").textContent = rkTopDown ? `U${top} → U1` : `U1 → U${top}`;
    renderRacks();
  };

  $o("#rkDirList").addEventListener("click", e => {
    const rackBtn = e.target.closest("[data-rack]");
    if (rackBtn) {
      const target = rkState?.racks?.find(r => r.id === Number(rackBtn.dataset.rack));
      if (!target) return;
      rkId = target.id;
      rkSelItemId = null;
      if (rkSite !== "all" && rkSite !== target.site) rkSite = target.site;
      rkExpandedSites.add(target.site);
      renderRacks();
      return;
    }
    const siteBtn = e.target.closest("[data-toggle-site]");
    if (siteBtn) {
      const site = siteBtn.dataset.toggleSite;
      if (rkExpandedSites.has(site)) rkExpandedSites.delete(site);
      else rkExpandedSites.add(site);
      rkAllExpanded = false;
      renderDirectory(activeRack());
    }
  });

  $o("#rkMain").addEventListener("click", async e => {
    if (e.target.closest("a")) return;
    const sibRack = e.target.closest("[data-rack]");
    if (sibRack) {
      rkId = Number(sibRack.dataset.rack);
      rkSelItemId = null;
      renderRacks();
      return;
    }
    const addInSite = e.target.closest("[data-add-site-rack]");
    if (addInSite) {
      openRackModal(null, addInSite.dataset.addSiteRack);
      return;
    }
    const layerBtn = e.target.closest("[data-layer]");
    if (layerBtn) {
      const next = layerBtn.dataset.layer;
      rkLayer = rkLayer === next && next !== "all" ? "all" : next;
      renderRacks();
      return;
    }
    const copyRackBtn = e.target.closest("[data-copy-rack]");
    if (copyRackBtn) {
      const r = rkState?.racks?.find(x => x.id === Number(copyRackBtn.dataset.copyRack));
      if (r) copyTextToClipboard(buildRackMapText(r), `Copied ${r.name} elevation map`);
      return;
    }
    const copyIpBtn = e.target.closest("[data-copy-text]");
    if (copyIpBtn) {
      const txt = copyIpBtn.dataset.copyText;
      if (txt) copyTextToClipboard(txt, `Copied ${txt}`);
      return;
    }
    const addInvBtn = e.target.closest("[data-add-inv-item]");
    if (addInvBtn) {
      const it = findItem(Number(addInvBtn.dataset.addInvItem));
      if (it && typeof window.openDeviceForm === "function") {
        rkLinkPendingItemId = it.id;
        window.openDeviceForm("add", null, { name: it.label, vendorHint: it.category });
      }
      return;
    }
    const mountSlot = e.target.closest("[data-mount-u]");
    if (mountSlot) {
      openItemModal({ startU: Number(mountSlot.dataset.mountU), face: mountSlot.dataset.mountFace });
      return;
    }
    if (e.target.closest("[data-mount-open]")) { openItemModal(); return; }
    const editRackBtn = e.target.closest("[data-edit-rack]");
    if (editRackBtn) {
      const r = rkState.racks.find(x => x.id === Number(editRackBtn.dataset.editRack));
      if (r) openRackModal(r);
      return;
    }
    const delRackBtn = e.target.closest("[data-del-rack]");
    if (delRackBtn) {
      const r = rkState.racks.find(x => x.id === Number(delRackBtn.dataset.delRack));
      if (!r) return;
      if (await confirmAction({
        title: `Delete rack ${r.name}?`,
        message: "Mounted slot records in this rack will be removed. Devices in Device Inventory stay untouched.",
        detail: `${r.site} · ${r.name} (${r.u_height}U)`,
        confirm: "Delete rack",
        run: () => api(`/api/racks/${r.id}`, { method: "DELETE" }),
      })) {
        toast(`Rack ${r.name} deleted`);
        sfx.play("del");
        rkSelItemId = null;
        if (rkId === r.id) rkId = null;
        loadRacks();
      }
      return;
    }
    const editItemBtn = e.target.closest("[data-edit-item]");
    if (editItemBtn) {
      const it = findItem(Number(editItemBtn.dataset.editItem));
      if (it) openItemModal({ item: it });
      return;
    }
    const unmountBtn = e.target.closest("[data-unmount]");
    if (unmountBtn) {
      const it = findItem(Number(unmountBtn.dataset.unmount));
      if (!it) return;
      if (await confirmAction({
        title: `Unmount ${it.label}?`,
        message: "Removes this unit from the rack slot. Any linked VAULT device remains in Device Inventory.",
        detail: `U${it.start_u}${it.u_size > 1 ? "-U" + it.end_u : ""} (${it.face})`,
        confirm: "Unmount",
        danger: false,
        warn: true,
        run: () => api(`/api/racks/items/${it.id}`, { method: "DELETE" }),
      })) {
        toast(`${it.label} unmounted`);
        if (rkSelItemId === it.id) rkSelItemId = null;
        loadRacks();
      }
      return;
    }
    const nudgeBtn = e.target.closest("[data-nudge]");
    if (nudgeBtn) {
      const it = findItem(Number(nudgeBtn.dataset.nudge));
      const du = Number(nudgeBtn.dataset.du);
      if (!it || !du) return;
      await moveItemToSlot(it, it.start_u + du, it.face);
      return;
    }
    const unit = e.target.closest("[data-item]");
    if (unit) {
      rkSelItemId = Number(unit.dataset.item);
      renderRacks();
      return;
    }
    const row = e.target.closest("[data-row-item]");
    if (row) {
      rkSelItemId = Number(row.dataset.rowItem);
      renderRacks();
    }
  });

  function clearDragGhost(scope = $("#rkMain")) {
    scope?.querySelectorAll(".rk-drop-ghost").forEach(el => el.remove());
  }

  function computeDropTarget(bay, clientY, rack, drag) {
    const rect = bay.getBoundingClientRect();
    const usableH = Math.max(1, rect.height - 4);
    const rawIdx = Math.floor(((clientY - rect.top - 2) / usableH) * rack.u_height);
    const rowIdx = Math.max(0, Math.min(rack.u_height - 1, rawIdx));
    const cursorU = rkTopDown ? (rack.u_height - rowIdx) : (rowIdx + 1);
    const targetStartU = Math.max(1, Math.min(rack.u_height - drag.uSize + 1, cursorU - drag.grabOffset));
    const baySide = bay.dataset.baySide || drag.origFace;
    const nextFace = drag.origFace === "both" ? "both" : baySide;
    return { targetStartU, nextFace };
  }

  $o("#rkMain").addEventListener("dragstart", e => {
    if (!canWrite() || rkMoving) { e.preventDefault(); return; }
    const btn = e.target.closest(".rk-unit[draggable='true']");
    if (!btn) return;
    const item = findItem(Number(btn.dataset.item));
    if (!item) { e.preventDefault(); return; }
    const br = btn.getBoundingClientRect();
    const unitPx = Math.max(1, br.height / item.u_size);
    const rawOff = rkTopDown ? Math.floor((br.bottom - e.clientY) / unitPx) : Math.floor((e.clientY - br.top) / unitPx);
    const grabOffset = Math.max(0, Math.min(item.u_size - 1, rawOff));
    rkDrag = {
      itemId: item.id,
      rackId: item.rack_id,
      uSize: item.u_size,
      origStartU: item.start_u,
      origFace: item.face,
      label: item.label,
      grabOffset,
      targetU: item.start_u,
      targetFace: item.face,
      valid: true,
    };
    if (e.dataTransfer) {
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", String(item.id));
    }
    requestAnimationFrame(() => btn.classList.add("dragging"));
  });

  $o("#rkMain").addEventListener("dragover", e => {
    if (!rkDrag) return;
    const bay = e.target.closest(".rk-bay");
    if (!bay || Number(bay.dataset.bayRack) !== rkDrag.rackId) return;
    const rack = rkState?.racks?.find(r => r.id === rkDrag.rackId);
    const item = findItem(rkDrag.itemId);
    if (!rack || !item) return;

    const { targetStartU, nextFace } = computeDropTarget(bay, e.clientY, rack, rkDrag);
    const unchanged = targetStartU === rkDrag.origStartU && nextFace === rkDrag.origFace;
    const valid = unchanged || freeRangeCheck(rack, item, targetStartU, nextFace);
    rkDrag.targetU = targetStartU;
    rkDrag.targetFace = nextFace;
    rkDrag.valid = valid;

    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = valid ? "move" : "none";

    // Remove ghost from other bay if crossing between Front and Rear
    $("#rkMain").querySelectorAll(".rk-drop-ghost").forEach(el => {
      if (el.parentElement !== bay) el.remove();
    });
    let ghost = bay.querySelector(".rk-drop-ghost");
    if (!ghost) {
      ghost = document.createElement("div");
      ghost.setAttribute("aria-hidden", "true");
      bay.appendChild(ghost);
    }
    const endU = targetStartU + rkDrag.uSize - 1;
    const span = rkDrag.uSize === 1 ? `U${targetStartU}` : `U${targetStartU}–U${endU}`;
    ghost.className = `rk-drop-ghost ${unchanged ? "same" : valid ? "ok" : "bad"}`;
    ghost.style.gridRow = rowSpanFor(targetStartU, rkDrag.uSize, rack.u_height);
    ghost.textContent = unchanged
      ? `Current · ${span}`
      : valid
        ? `Drop ${rkDrag.label} → ${span}`
        : `Blocked · ${span} occupied`;
  });

  $o("#rkMain").addEventListener("dragleave", e => {
    if (!rkDrag) return;
    const bay = e.target.closest(".rk-bay");
    if (bay && !bay.contains(e.relatedTarget)) clearDragGhost(bay);
  });

  $o("#rkMain").addEventListener("drop", async e => {
    if (!rkDrag) return;
    const bay = e.target.closest(".rk-bay");
    e.preventDefault();
    const drag = rkDrag;
    rkDrag = null;
    clearDragGhost();
    document.querySelectorAll(".rk-unit.dragging").forEach(el => el.classList.remove("dragging"));
    if (!bay || Number(bay.dataset.bayRack) !== drag.rackId) return;
    const rack = rkState?.racks?.find(r => r.id === drag.rackId);
    const item = findItem(drag.itemId);
    if (!rack || !item) return;

    const { targetStartU, nextFace } = computeDropTarget(bay, e.clientY, rack, drag);
    if (targetStartU === drag.origStartU && nextFace === drag.origFace) return;
    if (!freeRangeCheck(rack, item, targetStartU, nextFace)) {
      toast("Cannot drop here — U slot overlaps existing hardware", { type: "warning" });
      return;
    }
    await moveItemToSlot(item, targetStartU, nextFace);
  });

  $o("#rkMain").addEventListener("dragend", () => {
    rkDrag = null;
    clearDragGhost();
    document.querySelectorAll(".rk-unit.dragging").forEach(el => el.classList.remove("dragging"));
  });

  document.addEventListener("keydown", e => {
    if (PAGE !== "racks") return;
    if (document.querySelector("dialog[open]")) return;
    const tag = document.activeElement?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    if (e.key === "Escape" && rkSelItemId !== null) {
      rkSelItemId = null;
      renderRacks();
      return;
    }
    if (e.altKey && (e.key === "ArrowUp" || e.key === "ArrowDown") && canWrite() && rkSelItemId !== null) {
      const rack = activeRack();
      const it = rack && findItem(rkSelItemId);
      if (!rack || !it) return;
      e.preventDefault();
      const du = (e.key === "ArrowUp" ? 1 : -1) * (rkTopDown ? 1 : -1);
      if (freeRangeCheck(rack, it, it.start_u + du, it.face)) {
        moveItemToSlot(it, it.start_u + du, it.face);
      } else {
        toast("Adjacent U slot is occupied or at rack boundary", { type: "warning" });
      }
    }
  });

  itemFrm?.elements.category.addEventListener("change", e => {
    if (rkEditItemId != null) return;
    const meta = rkState?.categories?.[e.target.value];
    if (!meta) return;
    itemFrm.elements.u_size.value = meta.default_u;
    itemFrm.elements.port_count.value = meta.default_ports;
  });
  itemFrm?.elements.device_id.addEventListener("change", e => {
    const id = Number(e.target.value);
    if (!id || !rkState) return;
    const d = rkState.devices.find(x => x.id === id);
    if (!d) return;
    if (!itemFrm.elements.label.value.trim()) itemFrm.elements.label.value = d.name || d.ip;
    if (!itemFrm.elements.model_name.value.trim()) itemFrm.elements.model_name.value = vInfo(d.device_type).label || "";
    const low = String(d.device_type || "").toLowerCase();
    if (rkEditItemId == null) {
      if (low.includes("forti")) itemFrm.elements.category.value = "firewall";
      else if (low.includes("olt") || low.includes("vsol")) itemFrm.elements.category.value = "olt";
      else if (low.includes("mikrotik") || low.includes("juniper")) itemFrm.elements.category.value = "router";
      else itemFrm.elements.category.value = "switch";
    }
  });

  rackFrm?.addEventListener("submit", async e => {
    e.preventDefault();
    const f = rackFrm.elements, btn = rackFrm.querySelector("[type=submit]");
    const body = {
      site: f.site.value.trim(),
      name: f.name.value.trim(),
      room: f.room.value.trim(),
      u_height: Number(f.u_height.value),
      depth_mm: Number(f.depth_mm.value),
      power_budget_w: Number(f.power_budget_w.value || 0),
      notes: f.notes.value.trim(),
    };
    setBusy(btn, true);
    try {
      const res = rkEditRackId
        ? await api(`/api/racks/${rkEditRackId}`, J("PUT", body))
        : await api("/api/racks", J("POST", body));
      rackDlg.close();
      rkId = res.id;
      rkSite = "all";
      rkExpandedSites.add(body.site);
      toast(rkEditRackId ? `Rack ${body.name} updated` : `Rack ${body.name} added`);
      sfx.play("ok");
      await loadRacks();
    } catch (err) { formError(rackFrm, err); }
    finally { setBusy(btn, false); }
  });

  itemFrm?.addEventListener("submit", async e => {
    e.preventDefault();
    const f = itemFrm.elements, btn = itemFrm.querySelector("[type=submit]");
    const rackId = Number(f.rack_id.value);
    const body = {
      rack_id: rackId,
      device_id: f.device_id.value ? Number(f.device_id.value) : null,
      label: f.label.value.trim(),
      category: f.category.value,
      model_name: f.model_name.value.trim(),
      serial_number: f.serial_number.value.trim(),
      start_u: Number(f.start_u.value),
      u_size: Number(f.u_size.value),
      face: f.face.value,
      power_w: Number(f.power_w.value || 0),
      port_count: Number(f.port_count.value || 0),
      notes: f.notes.value.trim(),
    };
    setBusy(btn, true);
    try {
      const res = rkEditItemId
        ? await api(`/api/racks/items/${rkEditItemId}`, J("PUT", body))
        : await api(`/api/racks/${rackId}/items`, J("POST", body));
      itemDlg.close();
      rkId = rackId;
      rkSelItemId = res.id;
      toast(rkEditItemId ? `${body.label} updated` : `${body.label} mounted at U${body.start_u}`);
      sfx.play("ok");
      await loadRacks();
    } catch (err) { formError(itemFrm, err); }
    finally { setBusy(btn, false); }
  });

  [rackDlg, itemDlg].forEach(dlg => {
    dlg?.addEventListener("click", e => { if (e.target === dlg) dlg.close(); });
  });

  $o("#rkQuickAddDev").onclick = () => {
    if (typeof window.openDeviceForm !== "function") return;
    rkLinkPendingItemId = null;
    window.openDeviceForm("add", null, {
      name: itemFrm?.elements.label?.value.trim() || "",
      vendorHint: itemFrm?.elements.category?.value || "",
    });
  };

  $("#addDlg")?.addEventListener("close", () => {
    setTimeout(() => { rkLinkPendingItemId = null; }, 50);
  });

  document.addEventListener("vault:device-added", async e => {
    if (PAGE !== "racks") return;
    const detail = e.detail || {};
    const newId = detail.id ? Number(detail.id) : null;
    if (rkLinkPendingItemId != null && newId) {
      const targetId = rkLinkPendingItemId;
      rkLinkPendingItemId = null;
      const it = findItem(targetId);
      if (it) {
        try {
          await api(`/api/racks/items/${it.id}`, J("PUT", {
            rack_id: it.rack_id,
            device_id: newId,
            label: it.label,
            category: it.category,
            model_name: it.model_name,
            serial_number: it.serial_number,
            start_u: it.start_u,
            u_size: it.u_size,
            face: it.face,
            power_w: it.power_w,
            port_count: it.port_count,
            notes: it.notes,
          }));
          rkSelItemId = it.id;
          toast(`${it.label} linked to Device Inventory`);
          await loadRacks();
          return;
        } catch (err) {
          toast(err.message, { type: "error" });
        }
      }
    }
    try {
      rkState = await api("/api/racks");
      if (itemDlg?.open && itemFrm) {
        const linkedId = rkEditItemId ? findItem(rkEditItemId)?.device_id : null;
        populateItemDeviceSelect(linkedId || newId);
        if (newId) {
          itemFrm.elements.device_id.value = String(newId);
          itemFrm.elements.device_id.dispatchEvent(new Event("change"));
        }
      }
      renderRacks();
    } catch (_) {}
  });

  window.loadRacks = loadRacks;
})();
