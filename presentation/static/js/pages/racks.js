/* VAULT - pages/racks.js
   Data Center Racks (/racks): 2D interactive rack elevation (Front / Rear / Front + Rear), U capacity & power
   meters, device mount/edit/move/unmount dialogs, equipment schedule table, CSV/Print export, live ping sync.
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
  let rkSite = "all";
  let rkId = null;
  let rkFace = "front";        // "front" | "rear" | "both"
  let rkTopDown = true;        // true: U42 at top -> U1 at bottom; false: U1 top -> U42 bottom
  let rkSelItemId = null;
  let rkSearch = "";
  let rkEditRackId = null;
  let rkEditItemId = null;
  let rkTimer = 0;

  const canWrite = () => document.body.classList.contains("r-admin") || document.body.classList.contains("r-operator");
  const isAdmin = () => document.body.classList.contains("r-admin");
  const rackDlg = $("#rackDlg");
  const rackFrm = $("#rackFrm");
  const itemDlg = $("#rackItemDlg");
  const itemFrm = $("#rkItemFrm");

  function activeRack() {
    if (!rkState || !rkState.racks.length) return null;
    const pool = filteredRacks();
    if (!pool.length) return null;
    return pool.find(r => r.id === rkId) || pool[0];
  }

  function filteredRacks() {
    if (!rkState) return [];
    let list = rkState.racks;
    if (rkSite !== "all") list = list.filter(r => r.site === rkSite);
    const q = rkSearch.trim().toLowerCase();
    if (!q) return list;
    const rackMatches = r =>
      r.name.toLowerCase().includes(q) ||
      r.site.toLowerCase().includes(q) ||
      (r.room || "").toLowerCase().includes(q) ||
      r.items.some(it => itemMatches(it, q));
    return list.filter(rackMatches);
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
    if (!n) return "";
    const showPorts = Math.min(24, Math.max(6, n));
    const down = !!(it.device && it.device.ping && !it.device.ping.up);
    const up = !!(it.device && it.device.ping && it.device.ping.up);
    let dots = "";
    for (let i = 0; i < showPorts; i++) {
      let cls = "";
      if (down) cls = i < 2 ? "d" : "";
      else if (up) cls = i < Math.ceil(showPorts * 0.7) ? "a" : "";
      else if (i < Math.ceil(showPorts * 0.5)) cls = "b";
      dots += `<i class="${cls}"></i>`;
    }
    const cols = showPorts <= 12 ? showPorts : Math.ceil(showPorts / 2);
    return `<span class="rk-ports" aria-hidden="true"><span class="rk-pgrp" style="grid-template-columns:repeat(${cols},4px)">${dots}</span></span>`;
  }

  function ledHTML(it) {
    const dev = it.device;
    if (dev) {
      if (!dev.ping) return '<span class="rk-led pass">Pending</span>';
      if (dev.ping.up) return `<span class="rk-led up">${dev.ping.ms != null ? Math.round(dev.ping.ms * 10) / 10 + " ms" : "Online"}</span>`;
      return '<span class="rk-led down">Offline</span>';
    }
    if (it.power_w > 0) return `<span class="rk-led pass">${fmtNum(it.power_w)} W</span>`;
    return `<span class="rk-led pass">${esc(it.face === "both" ? "Full" : it.face === "rear" ? "Rear" : "Front")}</span>`;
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

    // Group contiguous empty U ranges into crisp slots while keeping click-to-mount per U possible
    const emptyBlocks = [];
    let runStart = null;
    for (let u = 1; u <= rack.u_height + 1; u++) {
      const isFree = u <= rack.u_height && !usedU.has(u);
      if (isFree && runStart === null) runStart = u;
      else if (!isFree && runStart !== null) {
        emptyBlocks.push({ start: runStart, size: u - runStart });
        runStart = null;
      }
    }

    const emptyHTML = emptyBlocks.map(b => {
      const endU = b.start + b.size - 1;
      const lbl = b.size === 1 ? `Empty U${b.start}` : `Empty U${b.start}–U${endU}`;
      const freeInfo = b.size === 1 ? "1U free" : `${b.size}U contiguous`;
      const actionTag = canWrite() ? "Click to mount" : "Available";
      const gridRow = rowSpanFor(b.start, b.size, rack.u_height);
      if (canWrite()) {
        return `<button type="button" class="rk-empty${b.size >= 3 ? " tall" : ""}" style="grid-row:${gridRow}" data-mount-u="${b.start}" data-mount-face="${side}" aria-label="Mount hardware at ${lbl} (${side})">
          <span>+ <b>${lbl}</b> &middot; ${freeInfo}</span><span>${actionTag}</span></button>`;
      }
      return `<div class="rk-empty readonly" style="grid-row:${gridRow}"><span><b>${lbl}</b> &middot; ${freeInfo}</span><span>${side}</span></div>`;
    }).join("");

    const unitsHTML = visibleItems.map(it => {
      const isGhost = side === "rear" && it.face === "both";
      const isSelected = it.id === rkSelItemId;
      const isDown = !!(it.device && it.device.ping && !it.device.ping.up);
      const isHit = q && itemMatches(it, q);
      const uSpan = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}–${it.end_u}`;
      const subText = it.device ? it.device.ip : (it.model_name || it.category_label);
      const cls = [
        "rk-unit",
        `cat-${it.group}`,
        it.u_size >= 2 ? "u2" : "",
        isSelected ? "selected" : "",
        isDown ? "down" : "",
        isHit ? "hit" : "",
        isGhost ? "rear-depth" : "",
      ].filter(Boolean).join(" ");
      const aria = `${it.label}, ${uSpan} (${it.u_size}U ${it.face})${isDown ? ", Offline" : ""}`;
      return `<button type="button" class="${cls}" style="grid-row:${rowSpanFor(it.start_u, it.u_size, rack.u_height)}" data-item="${it.id}" aria-pressed="${isSelected}" aria-label="${esc(aria)}">
        ${vendorBadgeHTML(it)}
        <span class="rk-id"><b>${esc(it.label)}</b><span>${esc(subText)} &middot; ${uSpan}${isGhost ? " &middot; Full depth" : ""}</span></span>
        ${isGhost ? '<span class="rk-rear-tag">Depth from Front</span>' : portStripHTML(it)}
        ${ledHTML(it)}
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
        <div class="rk-bay" style="grid-template-rows:repeat(${rack.u_height},26px)">${emptyHTML}${unitsHTML}</div>
        <div class="rk-rail r" aria-hidden="true">${railHTML}</div>
      </div>
      <div class="rk-frame-foot">
        <span>${canWrite() ? "Click hardware to inspect &middot; Click empty U to mount" : "Click hardware to inspect details"}</span>
        <span>19" EIA-310 &middot; ${rack.depth_mm} mm</span>
      </div>
    </div>`;
  }

  function freeRangeCheck(rack, item, newStart) {
    if (newStart < 1 || newStart + item.u_size - 1 > rack.u_height) return false;
    const endU = newStart + item.u_size - 1;
    for (const o of rack.items) {
      if (o.id === item.id) continue;
      const conflictFace = item.face === "both" || o.face === "both" || item.face === o.face;
      if (conflictFace && !(endU < o.start_u || newStart > o.end_u)) return false;
    }
    return true;
  }

  function inspectorHTML(rack, item) {
    if (!item) {
      return `<div class="card rk-insp-empty">
        <h3>Equipment Inspector</h3>
        <p class="d">Select any switch, router, server, or panel on the rack diagram to view live status, specs, notes, and quick U actions.</p>
        ${canWrite() ? `<button type="button" class="b p" data-mount-open>+ Mount equipment in ${esc(rack.name)}</button>` : ""}
      </div>`;
    }
    const dev = item.device;
    const uSpan = item.u_size === 1 ? `U${item.start_u}` : `U${item.start_u}–U${item.end_u}`;
    let statusBadge = `<span class="pill">${esc(item.category_label)}</span>`;
    if (dev) {
      if (!dev.ping) statusBadge = '<span class="pill chk">Ping pending</span>';
      else if (dev.ping.up) statusBadge = `<span class="pill UP">${dev.ping.ms != null ? Math.round(dev.ping.ms * 10) / 10 + " ms" : "Online"}</span>`;
      else statusBadge = '<span class="pill DOWN">Offline</span>';
    }
    const canUp = canWrite() && freeRangeCheck(rack, item, item.start_u + 1);
    const canDown = canWrite() && freeRangeCheck(rack, item, item.start_u - 1);
    const vgrp = dev ? (vInfo(dev.device_type).group || dev.device_type) : "";
    const logo = dev
      ? `<span class="brand-logo v-${esc(slug(vgrp))}">${brandMark(dev.device_type)}</span>`
      : `<span class="brand-logo rk-cat-logo cat-${esc(item.group)}">${esc(CAT_SHORT[item.category] || "EQ")}</span>`;

    return `<div class="card rk-insp">
      <div class="rk-insp-head">
        ${logo}
        <div class="rk-insp-title">
          <h3>${esc(item.label)}</h3>
          <small>${esc(rack.name)} &middot; ${uSpan} (${item.u_size}U) &middot; ${esc(rkState.faces[item.face] || item.face)}</small>
        </div>
        ${statusBadge}
      </div>
      <div class="rk-insp-grid">
        ${dev ? `<div class="rk-insp-kv"><small>Management IP</small><b class="m">${esc(dev.ip)}:${dev.port}</b></div>
                 <div class="rk-insp-kv"><small>Platform &amp; Backup</small><b>${esc(vInfo(dev.device_type).label)}</b>${pill(dev.last_status)}</div>`
              : `<div class="rk-insp-kv"><small>Hardware Type</small><b>${esc(item.category_label)}</b></div>
                 <div class="rk-insp-kv"><small>Ports (Front)</small><b>${item.port_count ? fmtNum(item.port_count) + " ports" : "Passive / None"}</b></div>`}
        <div class="rk-insp-kv"><small>Model / Chassis</small><b>${esc(item.model_name || "Not set")}</b></div>
        <div class="rk-insp-kv"><small>Power / Asset S/N</small><b>${item.power_w ? fmtNum(item.power_w) + " W" : "0 W"}${item.serial_number ? " · " + esc(item.serial_number) : ""}</b></div>
      </div>
      ${item.notes ? `<div class="rk-insp-note"><b>Rack Notes:</b> ${esc(item.notes)}</div>` : ""}
      <div class="rk-insp-acts">
        ${dev ? `<a class="b p" href="/devices/${Number(dev.id)}">Open Device &amp; Backups</a>` : ""}
        ${canWrite() ? `<button type="button" class="b" data-nudge="${item.id}" data-du="1"${canUp ? "" : " disabled"} title="Move up 1U">Move U+1</button>
          <button type="button" class="b" data-nudge="${item.id}" data-du="-1"${canDown ? "" : " disabled"} title="Move down 1U">Move U-1</button>
          <button type="button" class="b" data-edit-item="${item.id}">Edit</button>
          <button type="button" class="b d" data-unmount="${item.id}">Unmount</button>` : ""}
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
      `<li><i style="background:${CAT_COLOR[g]}"></i><span>${esc(rkState.groups[g])}</span><b>${st.groups_u[g] || 0} U</b></li>`
    ).join("") + `<li><i style="background:var(--line-2)"></i><span>Available empty slots</span><b>${st.free_u} U</b></li>`;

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

  function scheduleTableHTML(rack) {
    if (!rack.items.length) {
      return `<div class="card"><div class="empty"><b>No equipment mounted in ${esc(rack.name)}</b>Click any empty U slot on the rack diagram above or click Mount equipment to place switches, routers, ODFs, servers, or power units.</div></div>`;
    }
    const q = rkSearch.trim().toLowerCase();
    const rows = rack.items.map(it => {
      const dev = it.device;
      const uSpan = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}–U${it.end_u}`;
      const pingCell = !dev ? '<span class="none">Standalone</span>'
        : !dev.ping ? '<span class="pill chk">Pending</span>'
        : dev.ping.up ? `<span class="pill UP">${dev.ping.ms != null ? Math.round(dev.ping.ms * 10) / 10 + " ms" : "Online"}</span>`
        : '<span class="pill DOWN">Offline</span>';
      return `<tr class="${it.id === rkSelItemId ? "on" : ""}${q && itemMatches(it, q) ? " hit" : ""}" data-row-item="${it.id}">
        <td class="m"><b>${uSpan}</b> <small class="port">(${it.u_size}U)</small></td>
        <td class="ctr"><span class="tag">${esc(it.face)}</span></td>
        <td><b class="dn">${dev ? `<a class="dv-a" href="/devices/${Number(dev.id)}">${esc(it.label)}</a>` : esc(it.label)}</b>
          ${it.model_name ? `<span class="sub">${esc(it.model_name)}</span>` : ""}</td>
        <td>${esc(it.category_label)}</td>
        <td class="m">${dev ? `${esc(dev.ip)}<span class="port">:${dev.port}</span>` : esc(it.serial_number || "-")}</td>
        <td class="ctr">${pingCell}</td>
        <td class="ctr m">${it.power_w ? fmtNum(it.power_w) + " W" : "-"}</td>
        <td class="acts">${canWrite() ? `<button type="button" class="link" data-edit-item="${it.id}">Edit</button><button type="button" class="link d" data-unmount="${it.id}">Unmount</button>` : `<button type="button" class="link" data-item="${it.id}">Inspect</button>`}</td>
      </tr>`;
    }).join("");
    return `<div class="card rk-sched">
      <div class="title"><div><h3>${esc(rack.name)} Equipment Schedule</h3><p class="d">${fmtNum(rack.items.length)} mounted unit${rack.items.length === 1 ? "" : "s"} &middot; ${esc(rack.site)}${rack.room ? " · " + esc(rack.room) : ""}</p></div></div>
      <div class="tbl stack"><table><thead><tr><th>U Slot</th><th class="ctr">Side</th><th>Equipment</th><th>Type</th><th>IP / Serial</th><th class="ctr">Ping</th><th class="ctr">Power</th><th class="ac">Action</th></tr></thead><tbody>${rows}</tbody></table></div>
    </div>`;
  }

  function renderRacks() {
    if (!rkState) return;
    const s = rkState.summary;
    const pct = s.utilization_pct;
    morph($("#rkKpis"), `
      <div class="kpi"><small>Total racks</small><strong>${fmtNum(s.racks)}</strong><span class="d">${s.sites ? `Across ${fmtNum(s.sites)} site${s.sites === 1 ? "" : "s"}` : "No sites configured yet"}</span></div>
      <div class="kpi"><small>U capacity used</small><strong>${s.total_u ? pct + "%" : "-"}</strong><span class="d">${fmtNum(s.occupied_u)} U used &middot; ${fmtNum(s.free_u)} U free (of ${fmtNum(s.total_u)} U)</span></div>
      <div class="kpi"><small>Mounted units</small><strong>${fmtNum(s.items)}</strong><span class="d">${s.power_w ? fmtNum(s.power_w) + " W total draw" : `${fmtNum(s.linked_devices)} linked to VAULT devices`}</span></div>
      <div class="kpi${s.offline ? " k-bad" : ""}"><small>Linked switches online</small><strong class="${s.offline ? "w" : "g"}">${s.linked_devices ? ofTotal(s.online, s.linked_devices) : "-"}</strong><span class="d">${s.offline ? `${fmtNum(s.offline)} offline right now` : "Synced from live ping monitor"}</span></div>
    `);

    const hasRacks = rkState.racks.length > 0;
    $("#rkBar").hidden = !hasRacks;
    $("#rkTabs").hidden = !hasRacks;
    $("#rkMountBtn").disabled = !hasRacks;
    $("#rkPrint").disabled = !hasRacks;
    $("#rkCsv").disabled = !hasRacks;

    if (!hasRacks) {
      morph($("#rkRoot"), `<div class="empty"><b>No Data Center racks configured yet</b>Create your first 42U / 24U cabinet to visualize which switches, routers, ODFs, servers, and UPS units occupy each U slot.${canWrite() ? emptyAct("Add first rack", "#rkAddBtn") : ""}</div>`);
      return;
    }

    // Site chips
    const siteCounts = new Map();
    rkState.racks.forEach(r => siteCounts.set(r.site, (siteCounts.get(r.site) || 0) + 1));
    const chipsHTML = [`<button type="button" class="chip${rkSite === "all" ? " on" : ""}" data-site="all">All Sites <small>${fmtNum(rkState.racks.length)}</small></button>`]
      .concat([...siteCounts.entries()].map(([site, cnt]) =>
        `<button type="button" class="chip${rkSite === site ? " on" : ""}" data-site="${esc(site)}">${esc(site)} <small>${fmtNum(cnt)}</small></button>`));
    morph($("#rkSites"), chipsHTML.join(""));

    const pool = filteredRacks();
    if (!pool.length) {
      morph($("#rkTabs"), "");
      morph($("#rkRoot"), '<div class="empty"><b>No matching racks or equipment</b>Try clearing the search box or choosing another site filter.</div>');
      return;
    }
    const rack = activeRack();
    rkId = rack.id;
    if (rkSelItemId && !rack.items.some(i => i.id === rkSelItemId)) rkSelItemId = null;

    morph($("#rkTabs"), pool.map(r => {
      const on = r.id === rack.id;
      return `<button type="button" class="rk-tab${on ? " on" : ""}" role="tab" aria-selected="${on}" data-rack="${r.id}">
        <span><b>${esc(r.name)}</b><small>${r.u_height}U &middot; ${r.stats.occupied_u}/${r.u_height} used</small></span>
        <span class="rk-mini" aria-hidden="true"><i style="width:${r.stats.utilization_pct}%"></i></span>
      </button>`;
    }).join(""));

    const selItem = rkSelItemId ? rack.items.find(i => i.id === rkSelItemId) : null;
    const rackHeader = `<div class="card rk-cabinet-card">
      <div class="rk-cab-head">
        <div>
          <h3>${esc(rack.name)} &mdash; 2D Elevation</h3>
          <p class="d">${esc(rack.site)}${rack.room ? " &middot; " + esc(rack.room) : ""} &middot; ${rack.u_height}U &middot; ${rack.depth_mm} mm</p>
        </div>
        <div class="rk-cab-meta">
          <span class="rk-cab-badge">${rack.stats.occupied_u}U Used / ${rack.stats.free_u}U Free</span>
          ${rack.stats.linked_devices ? `<span class="rk-cab-badge ${rack.stats.offline ? "bad" : "ok"}">${rack.stats.online}/${rack.stats.linked_devices} Switches Online</span>` : ""}
        </div>
      </div>
      <div class="rk-cabinets${rkFace === "both" ? " split" : ""}">
        ${rkFace === "front" ? buildElevationHTML(rack, "front")
          : rkFace === "rear" ? buildElevationHTML(rack, "rear")
          : buildElevationHTML(rack, "front") + buildElevationHTML(rack, "rear")}
      </div>
    </div>`;

    const sideCol = `<div class="rk-side-col">${inspectorHTML(rack, selItem)}${capacityCardHTML(rack)}</div>`;
    morph($("#rkRoot"), `<div class="rk-layout">${rackHeader}${sideCol}</div>${scheduleTableHTML(rack)}`);
  }

  async function loadRacks() {
    if (PAGE !== "racks") return;
    try {
      rkState = await api("/api/racks");
      if (rkState.racks.length && rkId == null) rkId = rkState.racks[0].id;
      renderRacks();
    } catch (e) {
      if (!rkState) $("#rkRoot").innerHTML = errorState("Could not load Data Center Racks", e);
      else toast(e.message, { type: "error" });
    }
  }

  function populateSiteHints() {
    const dl = $("#rkSiteHints");
    if (!dl || !rkState) return;
    dl.innerHTML = (rkState.summary.site_names || []).map(s => `<option value="${esc(s)}">`).join("");
  }

  function openRackModal(rack = null) {
    rkEditRackId = rack ? rack.id : null;
    $("#rackDlgTitle").textContent = rack ? `Edit rack: ${rack.name}` : "Add Data Center rack";
    populateSiteHints();
    const f = rackFrm.elements;
    f.site.value = rack ? rack.site : (rkSite !== "all" ? rkSite : "Main Data Center");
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
    $("#rkItemDev").innerHTML = '<option value="">Standalone hardware (not in Device Inventory)</option>' +
      rkState.devices.map(d => {
        const tag = d.mounted && d.id !== linkedId ? " (already mounted)" : "";
        return `<option value="${d.id}">${esc(d.name || d.ip)} &middot; ${esc(d.ip)}${tag}</option>`;
      }).join("");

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

  $o("#rkAddBtn").onclick = () => openRackModal(null);
  $o("#rkMountBtn").onclick = () => openItemModal();
  $o("#rkPrint").onclick = () => window.print();
  $o("#rkCsv").onclick = () => {
    const rack = activeRack();
    if (!rack) return;
    const hdr = ["Site", "Rack", "Slot", "Height_U", "Side", "Label", "Category", "Model", "Serial", "Device_IP", "Power_W", "Notes"];
    const lines = [hdr.map(csvCell).join(",")];
    rack.items.forEach(it => {
      const slot = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}-U${it.end_u}`;
      lines.push([
        rack.site, rack.name, slot, it.u_size, it.face, it.label, it.category_label,
        it.model_name, it.serial_number, it.device ? it.device.ip : "", it.power_w, it.notes,
      ].map(csvCell).join(","));
    });
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${rack.name.replace(/[^a-z0-9_-]+/gi, "_")}_elevation.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  };

  $o("#rkQ").oninput = e => { rkSearch = e.target.value; renderRacks(); };
  $o("#rkSites").addEventListener("click", e => {
    const b = e.target.closest("[data-site]");
    if (!b) return;
    rkSite = b.dataset.site;
    renderRacks();
  });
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
  $o("#rkTabs").addEventListener("click", e => {
    const b = e.target.closest("[data-rack]");
    if (!b) return;
    rkId = Number(b.dataset.rack);
    rkSelItemId = null;
    renderRacks();
  });

  $o("#rkRoot").addEventListener("click", async e => {
    if (e.target.closest("a")) return;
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
      try {
        await api(`/api/racks/items/${it.id}`, J("PUT", {
          rack_id: it.rack_id, device_id: it.device_id, label: it.label, category: it.category,
          model_name: it.model_name, serial_number: it.serial_number,
          start_u: it.start_u + du, u_size: it.u_size, face: it.face,
          power_w: it.power_w, port_count: it.port_count, notes: it.notes,
        }));
        sfx.play("ok");
        await loadRacks();
      } catch (err) { toast(err.message, { type: "error" }); }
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

  // Auto-fill defaults when selecting a VAULT device or changing category during new mount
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

  // Sync live ping status gently every 15 s (reads monitor cache only; zero extra ICMP to switches)
  if (PAGE === "racks") {
    rkTimer = setInterval(() => {
      if (!document.hidden && !rackDlg?.open && !itemDlg?.open) loadRacks();
    }, 15000);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) loadRacks(); });
  }

  window.loadRacks = loadRacks;
})();
