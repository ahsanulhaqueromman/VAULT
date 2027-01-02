/* VAULT - pages/racks.js
   Rack Diagram (/racks, /racks/sites, /racks/equipment, /racks/capacity):
   Enterprise 100+ site DCIM suite with 2D front/rear cabinet elevation, drag-and-drop U positioning,
   multi-site directory, global hardware register & unracked inventory sync, capacity/power analytics, and A4 PDF blueprints.
   Loaded by presentation/templates/base.html on every screen; shares helpers.js + devices.js global scope. */

(() => {
  const RACK_PAGES = new Set(["racks", "racks-sites", "racks-equipment", "racks-capacity"]);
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
  const LAYER_SHORT = {
    network: "Network",
    security: "Security",
    compute: "Servers",
    passive: "Fiber",
    power: "Power",
  };

  let rkState = null, rackRequest = 0, rackTimer;
  function rackParams() {
    if (PAGE === "racks-sites") return pageParams("rackSites", {
      view:sitesView === "cards" ? "sites" : "racks", q:sitesQ, filter:sitesFlt, sort:sitesSort
    });
    if (PAGE === "racks-equipment") return pageParams("rackEquip", {
      view:eqTab, q:eqQ, site:eqSite, rack:eqRack, layer:eqLayer, link:eqLink, face:eqFace
    });
    return pageParams("rackCap", {view:"capacity", q:capQ, site:capSite, tier:capTier});
  }
  function searchRacks(){
    rackRequest++;
    clearTimeout(rackTimer);
    rackTimer=setTimeout(loadRacks,250);
  }
  let rkInitDone = false;

  // /racks (2D Elevation) state
  let rkSite = "all";
  let rkId = null;
  let rkFace = "front";
  let rkTopDown = true;
  let rkSelItemId = null;
  let rkSearch = "";
  let rkDirSearch = "";
  let rkDirFilter = "all";
  let rkDirSort = "alpha";
  const compactRack = matchMedia("(max-width: 1024px)");
  let rkDirCollapsed = compactRack.matches;
  let rkLayer = "all";
  let rkExpandedSites = new Set();
  let rkAllExpanded = false;
  let rkVizMode = "hardware"; // "hardware" | "thermal"
  let rkDensity = "std";      // "std" | "zoom"

  // /racks/sites state
  let sitesQ = "";
  let sitesFlt = "all";
  let sitesSort = "alpha";
  let sitesView = "cards";

  // /racks/equipment state
  let eqTab = "mounted";
  let eqQ = "";
  let eqSite = "all";
  let eqRack = "all";
  let eqLayer = "all";
  let eqLink = "all";
  let eqFace = "all";

  // /racks/capacity state
  let capQ = "";
  let capSite = "all";
  let capTier = "all";

  // Modal & Drag state
  let rkEditRackId = null;
  let rkEditItemId = null, editorState = null, editorRequest = 0;
  let rkDrag = null;
  let rkMoving = false;

  const canWrite = () => document.body.classList.contains("r-admin") || document.body.classList.contains("r-operator");
  const isAdmin = () => document.body.classList.contains("r-admin");
  const rkMorph = (el, html) => { if (el) morph(el, html, true); };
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

  function levelClass(pct) {
    if (pct == null) return "";
    return pct >= 90 ? "bad" : pct >= 75 ? "warn" : "";
  }

  function watchLevelClass(pct) {
    if (pct == null) return "";
    return pct >= 85 ? "bad" : pct >= 70 ? "warn" : "";
  }

  function maxRackLoad(rack) {
    const uPct = rack.stats.utilization_pct || 0;
    const pPct = rack.stats.power_pct != null ? rack.stats.power_pct : 0;
    return Math.max(uPct, pPct);
  }

  function syncSegActive(selector, attr, val) {
    const wrap = $(selector);
    if (!wrap) return;
    wrap.querySelectorAll("button").forEach(b => {
      const on = b.dataset[attr] === val;
      b.classList.toggle("on", on);
      b.setAttribute("aria-pressed", String(on));
    });
  }

  function itemDisplayIp(it) {
    return it?.display_ip || it?.mgmt_ip || (it?.device ? it.device.ip : "");
  }

  function itemVendorName(it) {
    if (it?.vendor) return it.vendor;
    if (it?.device) return vInfo(it.device.device_type).group || it.device.device_type || "";
    return "";
  }

  function itemModelText(it) {
    const v = String(it?.vendor || "").trim();
    const m = String(it?.model_name || "").trim();
    if (v && m && !m.toLowerCase().startsWith(v.toLowerCase())) return `${v} ${m}`;
    return m || v || "";
  }

  function itemMatches(it, q) {
    if (!q) return false;
    const uText = it.u_size > 1 ? `u${it.start_u} u${it.end_u} u${it.start_u}-${it.end_u}` : `u${it.start_u}`;
    const hay = [
      it.label, it.vendor, it.model_name, it.mgmt_ip, it.serial_number, it.category_label, it.notes, uText,
      it.device?.name, it.device?.ip, it.device?.device_type,
    ].map(x => String(x || "").toLowerCase());
    return hay.some(h => h.includes(q));
  }

  function rackMatchesMeta(r, q) {
    if (!q) return true;
    return (
      r.name.toLowerCase().includes(q) ||
      r.site.toLowerCase().includes(q) ||
      (r.room || "").toLowerCase().includes(q) ||
      (r.notes || "").toLowerCase().includes(q)
    );
  }

  function rackMatchesGlobal(r, q) {
    if (!q) return true;
    if (typeof r.matches === "boolean") return r.matches;
    if (rackMatchesMeta(r, q)) return true;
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
    if (PAGE === "racks") return rkState.racks.find(r => r.id === rkState.selected) || null;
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

  function heatTier(powerW) {
    const w = Number(powerW || 0);
    if (w <= 0) return "idle";
    if (w < 200) return "cool";
    if (w < 500) return "warm";
    return "hot";
  }

  function chassisLedsHTML(it) {
    const linked = Boolean(it.device);
    const activePwr = Number(it.power_w || 0) > 0 || it.group === "power";
    const sysCls = linked || activePwr ? "on" : "dim";
    const pwrCls = activePwr ? "pwr" : "dim";
    const actCls = linked && (it.group === "network" || it.group === "security")
      ? "act"
      : Number(it.power_w || 0) >= 500
        ? "warm"
        : "dim";
    return `<span class="rk-leds" aria-hidden="true"><i class="rk-led ${sysCls}"></i><i class="rk-led ${pwrCls}"></i><i class="rk-led ${actCls}"></i></span>`;
  }

  function portStripHTML(it, maxPowerW = 0, budgetW = 0) {
    if (rkVizMode === "thermal") {
      const w = Number(it.power_w || 0);
      const ref = budgetW > 0 ? budgetW : Math.max(maxPowerW, 600);
      const pct = w > 0 ? Math.min(100, Math.max(8, Math.round((w / ref) * 100))) : 0;
      const pctLabel = budgetW > 0 && w > 0 ? `${Math.round((w / budgetW) * 100)}%` : heatTier(w).toUpperCase();
      return `<span class="rk-heat-meter" aria-hidden="true"><span class="rk-heat-track"><i style="width:${pct}%"></i></span><b>${esc(pctLabel)}</b></span>`;
    }
    const n = Number(it.port_count || 0);
    if (it.category === "cable") return '<span class="rk-cbl-comb" aria-hidden="true"></span>';
    if (it.category === "ups") {
      const txt = it.power_w ? `${fmtNum(it.power_w)} W` : "ONLINE";
      const loadW = budgetW > 0 && it.power_w ? Math.min(100, Math.max(14, Math.round((it.power_w / budgetW) * 100))) : 42;
      return `<span class="rk-ups-lcd" aria-hidden="true"><span>${esc(txt)}</span><i class="rk-lcd-bar"><b style="width:${loadW}%"></b></i></span>`;
    }
    if (it.category === "pdu") {
      return `<span class="rk-outlets" aria-hidden="true">${"<i></i>".repeat(8)}</span>`;
    }
    if (it.category === "server") {
      const bays = Math.min(8, Math.max(4, it.u_size * 4));
      return `<span class="rk-pwr-ring" aria-hidden="true"></span><span class="rk-bays" aria-hidden="true">${"<i></i>".repeat(bays)}</span>`;
    }
    if (it.category === "odf") {
      const couplers = Math.min(12, Math.max(6, Math.round((n || 24) / 4)));
      return `<span class="rk-odf-strip" aria-hidden="true">${"<i></i>".repeat(couplers)}</span>`;
    }
    if (it.category === "patch") {
      return `<span class="rk-patch-ports" aria-hidden="true">${"<i></i>".repeat(12)}</span>`;
    }
    if (!n) return it.u_size >= 2 ? '<span class="rk-vents" aria-hidden="true"></span>' : "";
    const showPorts = Math.min(16, Math.max(6, n));
    const linked = Boolean(it.device);
    const snmp = it.device?.snmp;
    const upRatio = snmp && snmp.port_count > 0 ? Math.min(1, Math.max(0, (snmp.ports_up || 0) / snmp.port_count)) : null;
    const activeDots = upRatio != null ? Math.round(showPorts * upRatio) : (linked ? Math.ceil(showPorts * 0.65) : Math.ceil(showPorts * 0.45));
    let dots = "";
    for (let i = 0; i < showPorts; i++) {
      let cls = "";
      if (linked && i < activeDots) cls = "p-link";
      else if (!linked && i < activeDots) cls = "p-std";
      dots += `<i class="${cls}"></i>`;
    }
    const cols = showPorts <= 8 ? showPorts : Math.ceil(showPorts / 2);
    const sfpCnt = it.category === "switch" || it.category === "router" || it.category === "olt" ? (n >= 24 ? 4 : 2) : 0;
    let sfpDots = "";
    for (let s = 0; s < sfpCnt; s++) sfpDots += `<i class="${linked && (upRatio == null ? s < 2 : (snmp.ports_up || 0) > 0 && s < 2) ? "sfp-on" : ""}"></i>`;
    const sfpHTML = sfpCnt ? `<span class="rk-sfp" aria-hidden="true">${sfpDots}</span>` : "";
    const ventHTML = it.u_size >= 2 && (it.category === "router" || it.category === "firewall") ? '<span class="rk-vents" aria-hidden="true"></span>' : "";
    return `${ventHTML}<span class="rk-ports" aria-hidden="true"><span class="rk-pgrp" style="grid-template-columns:repeat(${cols},4px)">${dots}</span></span>${sfpHTML}`;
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
    const vName = itemVendorName(it);
    if (vName) {
      const sl = slug(vName);
      return `<span class="rk-v v-${esc(sl)}">${esc(CAT_SHORT[it.category] || vName.slice(0, 4))}</span>`;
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

  function thermalLegendHTML() {
    return `<div class="rk-thermal-legend" role="note" aria-label="Power heatmap tiers">
      <span class="rk-th-title">Thermal Draw:</span>
      <span><i class="t-idle"></i>0W Idle</span>
      <span><i class="t-cool"></i>&lt;200W Cool</span>
      <span><i class="t-warm"></i>200&ndash;499W Warm</span>
      <span><i class="t-hot"></i>500W+ Hot</span>
    </div>`;
  }

  function buildMinimapHTML(rack) {
    if (!rack || !rack.u_height) return "";
    const HEAT_COL = { idle: "#475569", cool: "#0ea5e9", warm: "#f59e0b", hot: "#f43f5e" };
    const slotItem = new Map();
    const sorted = [...rack.items].sort((a, b) => {
      const rank = it => (it.face === "front" || it.face === "both" ? 0 : 1);
      return rank(a) - rank(b);
    });
    for (const it of sorted) {
      for (let u = it.start_u; u <= Math.min(rack.u_height, it.end_u); u++) {
        if (!slotItem.has(u)) slotItem.set(u, it);
      }
    }
    const order = [];
    if (rkTopDown) for (let u = rack.u_height; u >= 1; u--) order.push(u);
    else for (let u = 1; u <= rack.u_height; u++) order.push(u);

    const blocks = [];
    let i = 0;
    while (i < order.length) {
      const u = order[i];
      const it = slotItem.get(u);
      if (!it) {
        blocks.push(`<i class="rk-mm-empty" style="flex:1" title="U${u} free"></i>`);
        i++;
        continue;
      }
      let span = 1;
      while (i + span < order.length && slotItem.get(order[i + span]) === it) span++;
      const col = rkVizMode === "thermal" ? HEAT_COL[heatTier(it.power_w)] : (CAT_COLOR[it.group] || "#3b82f6");
      const on = it.id === rkSelItemId;
      const uSpan = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}–U${it.end_u}`;
      blocks.push(
        `<button type="button" class="rk-mm-seg${on ? " on" : ""}" style="flex:${span};background:${col}" data-mm-item="${it.id}" aria-label="${esc(`${it.label}, ${uSpan}`)}" aria-pressed="${on}" title="${esc(`${it.label} · ${uSpan} (${it.power_w ? fmtNum(it.power_w) + "W" : "0W"})`)}"></button>`
      );
      i += span;
    }

    return `<div class="rk-mm-wrap">
      <div class="rk-mm-head">
        <span>${rkTopDown ? `U${rack.u_height}` : "U01"} &larr; Quick U Map &rarr; ${rkTopDown ? "U01" : `U${rack.u_height}`}</span>
        <span>${rack.stats.occupied_u}/${rack.u_height}U occupied &middot; Click block to jump</span>
      </div>
      <div class="rk-minimap" role="group" aria-label="Interactive rack U overview">${blocks.join("")}</div>
    </div>`;
  }

  function buildElevationHTML(rack, side) {
    const q = rkSearch.trim().toLowerCase();
    const usedU = new Set();
    const selU = new Set();
    const visibleItems = [];
    let maxPwr = 0;
    for (const it of rack.items) {
      if (it.power_w > maxPwr) maxPwr = it.power_w;
      const showsOnSide = it.face === side || it.face === "both";
      if (!showsOnSide) continue;
      visibleItems.push(it);
      for (let u = it.start_u; u <= Math.min(rack.u_height, it.start_u + it.u_size - 1); u++) {
        usedU.add(u);
        if (it.id === rkSelItemId) selU.add(u);
      }
    }

    const railOrder = [];
    if (rkTopDown) for (let u = rack.u_height; u >= 1; u--) railOrder.push(u);
    else for (let u = 1; u <= rack.u_height; u++) railOrder.push(u);

    const railHTML = railOrder
      .map(u => `<div class="rk-u-lbl${usedU.has(u) ? " used" : ""}${selU.has(u) ? " sel-u" : ""}" data-u="${u}">${String(u).padStart(2, "0")}</div>`)
      .join("");

    const emptySlots = [];
    for (let u = 1; u <= rack.u_height; u++) {
      if (usedU.has(u)) continue;
      const gridRow = rowSpanFor(u, 1, rack.u_height);
      const uLabel = `U${String(u).padStart(2, "0")}`;
      if (canWrite()) {
        emptySlots.push(
          `<button type="button" class="rk-empty-u" style="grid-row:${gridRow}" data-mount-u="${u}" data-mount-face="${side}" data-start-u="${u}" data-end-u="${u}" aria-label="Mount hardware at U${u} (${side})">` +
          `<span class="rk-empty-u-num">${uLabel}</span><span class="rk-empty-act">+ Mount at U${u}</span></button>`
        );
      } else {
        emptySlots.push(
          `<div class="rk-empty-u readonly" style="grid-row:${gridRow}" data-start-u="${u}" data-end-u="${u}"><span class="rk-empty-u-num">${uLabel}</span></div>`
        );
      }
    }

    const unitsHTML = visibleItems.map(it => {
      const isGhost = side === "rear" && it.face === "both";
      const isSelected = it.id === rkSelItemId;
      const isHit = q && itemMatches(it, q);
      const isDim = rkLayer !== "all" && it.group !== rkLayer;
      const uSpan = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}–${it.end_u}`;
      const ipStr = itemDisplayIp(it);
      const modelTxt = itemModelText(it);
      const subParts = it.u_size >= 2
        ? [ipStr, modelTxt || it.category_label, uSpan, isGhost ? "Full depth" : ""].filter(Boolean)
        : [ipStr || modelTxt || it.category_label, isGhost ? "Full depth" : ""].filter(Boolean);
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
      return `<button type="button" class="${cls}" style="grid-row:${rowSpanFor(it.start_u, it.u_size, rack.u_height)}" data-item="${it.id}" data-start-u="${it.start_u}" data-end-u="${it.end_u}" data-heat="${heatTier(it.power_w)}"${dragAttr} aria-pressed="${isSelected}" aria-label="${esc(aria)}">
        ${gripHTML}
        ${chassisLedsHTML(it)}
        ${vendorBadgeHTML(it)}
        <span class="rk-id"><b>${esc(it.label)}</b><span>${esc(subParts.join(" · "))}</span></span>
        ${isGhost ? '<span class="rk-rear-tag">Full depth</span>' : portStripHTML(it, maxPwr, rack.power_budget_w)}
        ${faceplateMetaHTML(it)}
      </button>`;
    }).join("");

    const rowH = rkDensity === "zoom" ? 38 : 30;
    const dirLabel = rkTopDown ? `U${rack.u_height} → U01` : `U01 → U${rack.u_height}`;
    const sideTitle = side === "rear" ? "Rear Elevation" : "Front Elevation";
    const loadPct = maxRackLoad(rack);
    const loadCls = loadPct >= 90 ? "bad" : loadPct >= 75 ? "warn" : "ok";
    const frameCls = `rk-frame${rkVizMode === "thermal" ? " thermal" : ""}${rkDensity === "zoom" ? " zoom" : ""}`;
    return `<div class="${frameCls}">
      <div class="rk-frame-top">
        <span class="rk-frame-id"><span class="rk-bezel-leds" aria-hidden="true"><i class="ok"></i><i class="cool"></i><i class="${loadCls}"></i></span>${esc(rack.name.toUpperCase())} &middot; ${rack.u_height}U &middot; ${esc(sideTitle.toUpperCase())}</span>
        <span>${dirLabel}</span>
      </div>
      <div class="rk-grid">
        <div class="rk-rail" aria-hidden="true">${railHTML}</div>
        <div class="rk-bay" data-bay-rack="${rack.id}" data-bay-side="${side}" style="grid-template-rows:repeat(${rack.u_height},${rowH}px)">${emptySlots.join("")}${unitsHTML}</div>
        <div class="rk-rail r" aria-hidden="true">${railHTML}</div>
      </div>
      <div class="rk-frame-foot">
        <span>${canWrite() ? "Drag hardware to move &middot; Click inspect &middot; Double-click edit" : "Click hardware to inspect specs"}</span>
        <span>19" EIA-310 &middot; ${rack.depth_mm} mm</span>
      </div>
      <div class="rk-frame-feet" aria-hidden="true"><span></span><span></span></div>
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
        vendor: item.vendor || "",
        model_name: item.model_name,
        mgmt_ip: item.mgmt_ip || "",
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
      return `<div class="card rk-insp-empty" data-key="insp-empty-${rack.id}">
        <h3>Equipment Inspector</h3>
        <p class="d">Select any switch, router, server, ODF, or power unit on the rack diagram to inspect chassis specs, asset tags, notes, and U positioning.</p>
        ${canWrite() ? `<button type="button" class="b p" data-mount-open>+ Mount equipment in ${esc(rack.name)}</button>` : ""}
      </div>`;
    }
    const dev = item.device;
    const ipStr = itemDisplayIp(item);
    const vName = itemVendorName(item);
    const uSpan = item.u_size === 1 ? `U${item.start_u}` : `U${item.start_u}–U${item.end_u}`;
    const canUp = canWrite() && freeRangeCheck(rack, item, item.start_u + 1);
    const canDown = canWrite() && freeRangeCheck(rack, item, item.start_u - 1);
    const logo = dev
      ? `<span class="brand-logo v-${esc(slug(vName))}">${brandMark(dev.device_type)}</span>`
      : `<span class="brand-logo rk-cat-logo cat-${esc(item.group)}">${esc(CAT_SHORT[item.category] || "EQ")}</span>`;

    const snmp = dev?.snmp;
    const snmpModel = snmp?.model_name || "";
    const snmpPorts = snmp && snmp.port_count > 0
      ? `${fmtNum(snmp.ports_up || 0)} Up / ${fmtNum(snmp.ports_down != null ? snmp.ports_down : Math.max(0, snmp.port_count - (snmp.ports_up || 0)))} Down`
      : "";
    const snmpPsu = snmp && snmp.psu_total > 0 ? `${fmtNum(snmp.psu_on || 0)}/${fmtNum(snmp.psu_total)} ON` : "Not reported";
    const snmpCpu = snmp && snmp.cpu_percent != null ? `${snmp.cpu_percent}%` : "-";
    const snmpSlots = snmp && snmp.slot_total > 0
      ? ((snmp.stack_members || []).length
        ? `Stack ${snmp.stack_status === "UNAVAILABLE" ? "last known " : ""}${fmtNum(snmp.slot_on || 0)}/${fmtNum(snmp.slot_total)} ${snmp.stack_source === "css-presence" ? "PRESENT" : "UP"}`
        : `Slots ${fmtNum(snmp.slot_on || 0)}/${fmtNum(snmp.slot_total)} OK`) : "";
    const snmpTemp = snmp && snmp.temperature_c != null ? `${snmp.temperature_c}°C` : "";
    const snmpHealthVal = `${snmpPsu}${snmpSlots ? ` · ${snmpSlots}` : ""} · CPU ${snmpCpu}${snmpTemp ? ` · ${snmpTemp}` : ""}`;
    const snmpTiles = snmp && snmp.last_status === "OK"
      ? `<div class="rk-insp-kv"><small>PSU, CPU &amp; Temp (SNMP)</small><b class="m">${esc(snmpHealthVal)}</b>${snmp.psu_alert_open ? '<span class="pill FAILED">PSU Down</span>' : (snmp.slot_alert_open && snmp.stack_source !== "css-presence" ? '<span class="pill FAILED">Slot Down</span>' : (snmp.temp_alert_open ? '<span class="pill FAILED">High Temp</span>' : (snmp.cpu_alert_open ? '<span class="pill FAILED">High CPU</span>' : (snmp.slot_alert_open ? '<span class="pill warn">Member Missing</span>' : (snmp.psu_detail ? `<span class="rk-sn" title="${esc(snmp.psu_detail)}">${esc(snmp.psu_detail)}</span>` : "")))))}</div>
         <div class="rk-insp-kv"><small>Ports (Up / Down)</small><b class="m">${esc(snmpPorts || "-")}</b>${snmp.reboot_open ? '<span class="pill warn">Reboot detected</span>' : (snmp.uptime_text ? `<span class="rk-sn">Uptime ${esc(snmp.uptime_text)}</span>` : "")}</div>`
      : "";

    return `<div class="card rk-insp" data-key="insp-item-${item.id}" style="--insp-accent:${CAT_COLOR[item.group] || "#2563eb"}">
      <div class="rk-insp-head">
        ${logo}
        <div class="rk-insp-title">
          <h3>${esc(item.label)}</h3>
          <small>${esc(rack.name)} &middot; ${uSpan} (${item.u_size}U &middot; ${esc(rkState.faces[item.face] || item.face)})</small>
        </div>
        <div class="rk-insp-badges">
          ${dev ? '<span class="pill rk-linked-pill">Backup Linked</span>' : '<span class="pill">Rack-Only</span>'}
          ${snmp?.psu_alert_open ? '<span class="pill FAILED">PSU Down</span>' : ""}
          ${snmp?.cpu_alert_open ? '<span class="pill FAILED">High CPU</span>' : ""}
          ${snmp?.temp_alert_open ? '<span class="pill FAILED">High Temp</span>' : ""}
          ${snmp?.reboot_open ? '<span class="pill warn">Rebooted</span>' : ""}
          <span class="pill">${esc(item.category_label)}</span>
        </div>
      </div>
      <div class="rk-insp-grid">
        <div class="rk-insp-kv">
          <div class="rk-kv-top"><small>Mgmt IP</small>${ipStr ? `<button type="button" class="link rk-copy-ip" data-copy-text="${esc(ipStr)}" title="Copy IP address">Copy</button>` : ""}</div>
          ${ipStr ? `<b class="m rk-ip-val" title="${esc(ipStr)}">${esc(ipStr)}${dev ? `<span class="port">:${dev.port}</span>` : ""}</b>` : '<b>Not set</b>'}
        </div>
        ${dev ? `<div class="rk-insp-kv"><small>Platform &amp; Backups</small><b>${esc(vInfo(dev.device_type).label)}</b>${pill(dev.last_status)}</div>`
              : `<div class="rk-insp-kv"><small>Vendor &amp; Ports</small><b>${esc(vName || item.category_label)}</b>${item.port_count ? `<span class="rk-sn">${fmtNum(item.port_count)} ports</span>` : ""}</div>`}
        <div class="rk-insp-kv"><small>Model / Chassis</small><b>${esc(item.model_name || snmpModel || "Not set")}</b></div>
        <div class="rk-insp-kv"><small>Power &amp; Serial</small><b>${item.power_w ? fmtNum(item.power_w) + " W" : "0 W"}</b>${item.serial_number || snmp?.serial_number ? `<span class="rk-sn" title="${esc(item.serial_number || snmp.serial_number)}">${esc(item.serial_number || snmp.serial_number)}</span>` : ""}</div>
        ${snmpTiles}
      </div>
      ${item.notes ? `<div class="rk-insp-note"><b>Rack Notes:</b> ${esc(item.notes)}</div>` : ""}
      <div class="rk-insp-acts">
        ${dev ? `<a class="b p rk-insp-primary" href="/devices/${Number(dev.id)}">Open in Backup Inventory</a>` : ""}
        ${dev && canWrite() ? `<div class="rk-insp-snmp-acts"><button type="button" class="b" data-snmp-poll="${Number(dev.id)}" title="Poll SNMPv2c inventory & uptime">Poll SNMP</button><button type="button" class="b" data-snmp-sync="${Number(dev.id)}" title="Copy SNMP model, serial and port count onto this rack item">Sync SNMP</button></div>` : ""}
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
          <div class="rk-pwr-bar"><i class="${watchLevelClass(st.power_pct)}" style="width:${Math.min(100, st.power_pct)}%"></i></div>
        </div>`
      : (st.power_w ? `<div class="rk-pwr-head"><span>Estimated power draw</span><b>${fmtNum(st.power_w)} W</b></div>` : "");

    const eqHref = `${PAGE_URL["racks-equipment"] || "/racks/equipment"}?rack=${rack.id}`;
    const capHref = `${PAGE_URL["racks-capacity"] || "/racks/capacity"}?site=${encodeURIComponent(rack.site)}`;

    return `<div class="card" data-key="cap-${rack.id}">
      <div class="rk-cap-head">
        <div class="rk-cap-title">
          <h3>${esc(rack.name)} Capacity</h3>
          <p class="d">${st.occupied_u}U used &middot; ${st.free_u}U free of ${rack.u_height}U (${st.utilization_pct}%)</p>
        </div>
        ${canWrite() ? `<div class="rk-cap-head-acts"><button type="button" class="link" data-edit-rack="${rack.id}" title="Edit rack">Edit</button>${isAdmin() ? `<button type="button" class="link d" data-del-rack="${rack.id}" title="Delete rack">Delete</button>` : ""}</div>` : ""}
      </div>
      <div class="rk-cap-bar" role="img" aria-label="Rack capacity breakdown">${capSegs}</div>
      <ul class="rk-cap-list">${legend}</ul>
      ${pwrRow}
      ${rack.notes ? `<div class="rk-insp-note rk-rack-note"><b>Cabinet Notes:</b> ${esc(rack.notes)}</div>` : ""}
      <div class="rk-cross-links">
        <a class="link" href="${esc(eqHref)}">Mounted Assets (${fmtNum(st.item_count)}) &rarr;</a>
        <a class="link" href="${esc(capHref)}">Space &amp; Power &rarr;</a>
      </div>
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
      const lvl = levelClass(rPct);
      return `<button type="button" class="rk-sib-btn${on ? " on" : ""}" data-rack="${r.id}" aria-pressed="${on}">
        <span class="rk-sib-top"><span>${esc(r.name)}</span><small>${r.stats.occupied_u}/${r.u_height}U</small></span>
        <span class="rk-sib-bar" aria-hidden="true"><i class="${lvl}" style="width:${rPct}%"></i></span>
      </button>`;
    }).join("");

    return `<div class="card rk-site-ctx" data-key="site-ctx">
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
    const allOn = rkLayer === "all";
    const pills = [
      `<button type="button" class="rk-layer-btn${allOn ? " on" : ""}" data-layer="all" aria-pressed="${allOn}" title="Show all hardware layers">All <b>${fmtNum(rack.stats.occupied_u)}U</b></button>`,
    ].concat(Object.keys(rkState.groups).map(g => {
      const u = rack.stats.groups_u[g] || 0;
      const on = rkLayer === g;
      return `<button type="button" class="rk-layer-btn${on ? " on" : ""}${u === 0 ? " zero" : ""}" data-layer="${g}" aria-pressed="${on}" title="${esc(rkState.groups[g])}">
        <i style="background:${CAT_COLOR[g]}"></i><span>${esc(LAYER_SHORT[g] || rkState.groups[g])}</span><b>${u}U</b>
      </button>`;
    }));
    return `<div class="rk-layer-bar" role="group" aria-label="Highlight equipment layer">${pills.join("")}</div>`;
  }

  function renderDirectory(active) {
    if (!rkState || !rkState.racks.length) return;
    const dq = rkDirSearch.trim().toLowerCase();
    const gq = rkSearch.trim().toLowerCase();
    const searching = Boolean(dq || gq);

    const grouped = new Map();
    for (const r of rkState.racks) {
      if (gq && !rackMatchesGlobal(r, gq)) continue;
      if (dq && !rackMatchesMeta(r, dq)) continue;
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
      rkMorph($("#rkDirList"), '<div class="rk-dir-empty">No matching sites or racks</div>');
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
            const rLvl = levelClass(rPct);
            return `<button type="button" class="rk-dir-rack${on ? " on" : ""}" role="treeitem" aria-selected="${on}" data-rack="${r.id}">
              <span class="rk-dir-rtop"><b>${esc(r.name)}</b><small>${r.stats.occupied_u}/${r.u_height}U</small></span>
              <span class="rk-dir-rsub"><span>${esc(r.room || `${r.stats.item_count} unit${r.stats.item_count === 1 ? "" : "s"}`)}</span><span class="rk-mini" aria-hidden="true"><i class="${rLvl}" style="width:${rPct}%"></i></span></span>
            </button>`;
          }).join("")}</div>`
        : "";

      const siteLvl = levelClass(pct);
      return `<div class="rk-site-grp${hasActive ? " has-active" : ""}${rkSite === site ? " filtered" : ""}">
        <button type="button" class="rk-site-btn" data-toggle-site="${esc(site)}" aria-expanded="${expanded}">
          <svg class="rk-chev" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>
          <span class="rk-site-name" title="${esc(site)}">${esc(site)}</span>
          <span class="rk-site-meta${siteLvl ? " " + siteLvl : ""}">${racks.length}R &middot; ${pct}%</span>
        </button>
        ${rackButtons}
      </div>`;
    }).join("");

    rkMorph($("#rkDirList"), html);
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

  /* ---- Interactive Hover Telemetry HUD & Rail Highlighting ---- */
  function ensureHoverHud() {
    let el = document.getElementById("rkHoverTip");
    if (!el) {
      el = document.createElement("div");
      el.id = "rkHoverTip";
      el.className = "rk-hud";
      el.hidden = true;
      el.setAttribute("aria-hidden", "true");
      document.body.appendChild(el);
    }
    return el;
  }

  function hideHoverHud() {
    const el = document.getElementById("rkHoverTip");
    if (el) el.hidden = true;
  }

  function showHoverHud(unitEl) {
    if (!unitEl || rkDrag || document.querySelector("dialog[open]")) return;
    if (window.matchMedia && window.matchMedia("(pointer: coarse)").matches) return;
    const it = findItem(Number(unitEl.dataset.item));
    const rack = it ? rkState?.racks?.find(r => r.id === it.rack_id) : activeRack();
    if (!it || !rack) return;
    const hud = ensureHoverHud();
    const uSpan = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}–U${it.end_u}`;
    const vName = itemVendorName(it) || it.category_label;
    const snmp = it.device?.snmp;
    const modelTxt = itemModelText(it) || snmp?.model_name || "-";
    const ipStr = itemDisplayIp(it) || "Not set";
    const pwrShare = rack.power_budget_w > 0 && it.power_w ? ` (${Math.round((it.power_w / rack.power_budget_w) * 100)}%)` : "";
    const pwrTxt = it.power_w ? `${fmtNum(it.power_w)} W${pwrShare}` : "0 W";
    const portsTxt = snmp && snmp.port_count > 0
      ? `${fmtNum(snmp.ports_up || 0)} Up / ${fmtNum(snmp.ports_down != null ? snmp.ports_down : Math.max(0, snmp.port_count - (snmp.ports_up || 0)))} Down`
      : (it.port_count ? fmtNum(it.port_count) + "p" : "-");
    const statusParts = [];
    if (snmp && snmp.last_status === "OK") {
      if (snmp.psu_total > 0) statusParts.push(`PSU ${snmp.psu_on}/${snmp.psu_total} ON`);
      if (snmp.slot_total > 0) statusParts.push((snmp.stack_members || []).length
        ? `Stack ${snmp.stack_status === "UNAVAILABLE" ? "last known " : ""}${snmp.slot_on}/${snmp.slot_total} ${snmp.stack_source === "css-presence" ? "PRESENT" : "UP"}`
        : `Slots ${snmp.slot_on}/${snmp.slot_total} OK`);
      if (snmp.cpu_percent != null) statusParts.push(`CPU ${snmp.cpu_percent}%`);
      if (snmp.temperature_c != null) statusParts.push(`${snmp.temperature_c}°C`);
      if (snmp.psu_alert_open || snmp.slot_alert_open || snmp.cpu_alert_open || snmp.temp_alert_open) statusParts.push("ALERT");
      else if (snmp.reboot_open) statusParts.push("Rebooted");
      else if (!statusParts.length) statusParts.push(`Uptime ${snmp.uptime_text || "-"}`);
    }
    const statusTxt = statusParts.length
      ? statusParts.join(" · ")
      : (it.device ? `Backup Linked · ${it.device.last_status || "Saved"}` : "Rack-Only Asset");

    hud.style.setProperty("--hud-accent", CAT_COLOR[it.group] || "#3b82f6");
    hud.innerHTML = `
      <div class="rk-hud-head">
        <b>${esc(it.label)}</b>
        <span class="rk-hud-slot">${uSpan} &middot; ${it.u_size}U</span>
      </div>
      <div class="rk-hud-sub">${esc(vName)} &middot; ${esc(it.category_label)} &middot; ${esc(rkState.faces[it.face] || it.face)}</div>
      <div class="rk-hud-grid">
        <div><small>Model</small><b>${esc(modelTxt)}</b></div>
        <div><small>Mgmt IP</small><b class="m">${esc(ipStr)}</b></div>
        <div><small>Ports</small><b class="m">${esc(portsTxt)}</b></div>
        <div><small>Power</small><b class="m">${esc(pwrTxt)}</b></div>
      </div>
      <div class="rk-hud-foot">
        <span class="rk-hud-badge${it.device ? " link" : ""}">${esc(statusTxt)}</span>
        <span class="rk-hud-hint">${canWrite() ? "Click inspect · Dbl-click edit" : "Click inspect"}</span>
      </div>`;
    hud.hidden = false;

    const br = unitEl.getBoundingClientRect();
    const hr = hud.getBoundingClientRect();
    const pad = 12;
    let left = br.right + pad;
    if (left + hr.width > window.innerWidth - 10) left = br.left - hr.width - pad;
    if (left < 10) left = Math.max(10, Math.min(window.innerWidth - hr.width - 10, br.left + 20));
    let top = br.top + (br.height / 2) - (hr.height / 2);
    top = Math.max(10, Math.min(window.innerHeight - hr.height - 10, top));
    hud.style.left = `${Math.round(left)}px`;
    hud.style.top = `${Math.round(top)}px`;
  }

  function setRailHighlight(gridEl, startU, endU) {
    if (!gridEl) return;
    gridEl.querySelectorAll(".rk-u-lbl.hi").forEach(el => el.classList.remove("hi"));
    if (!startU || !endU) return;
    for (let u = startU; u <= endU; u++) {
      gridEl.querySelectorAll(`.rk-u-lbl[data-u="${u}"]`).forEach(el => el.classList.add("hi"));
    }
  }

  /* ---- Submenu 1: 2D Elevation (/racks) ---- */
  function renderElevationPage() {
    hideHoverHud();
    if (!rkState) return;
    const hasRacks = rkState.racks.length > 0;
    $("#rkBar").hidden = !hasRacks;
    $("#rkMountBtn").disabled = !hasRacks;
    $("#rkPrint").disabled = !hasRacks;
    $("#rkCsv").disabled = !hasRacks;

    const dcim = $("#rkDcim"), bar = $("#rkBar"), dirBtn = $("#rkDirBtn");
    dcim.classList.toggle("dir-collapsed", rkDirCollapsed);
    bar.classList.toggle("show-jumps", rkDirCollapsed);
    if (dirBtn) {
      dirBtn.hidden = !hasRacks;
      dirBtn.setAttribute("aria-expanded", String(!rkDirCollapsed));
      dirBtn.querySelector("span").textContent = rkDirCollapsed ? "Show sites" : "Hide sites";
    }

    if (!hasRacks) {
      dcim.hidden = true;
      $("#rkState").hidden = false;
      rkMorph($("#rkState"), `<div class="empty"><b>No Data Center racks configured yet</b>Create your first 42U / 24U cabinet across your sites to visualize switches, routers, ODFs, servers, and UPS hardware per U slot.${canWrite() ? emptyAct("Add first rack", "#rkAddBtn") : ""}</div>`);
      return;
    }

    const pool = filteredRacks();
    const rack = activeRack();
    if (rack) {
      rkId = rack.id;
      rkExpandedSites.add(rack.site);
      if (rkSelItemId && !rack.items.some(i => i.id === rkSelItemId)) rkSelItemId = null;
      try {
        const targetHash = rkSelItemId ? `#rack=${rack.id}&item=${rkSelItemId}` : `#rack=${rack.id}`;
        if (location.hash !== targetHash) history.replaceState(null, "", targetHash);
      } catch (_) {}
    }

    renderJumpSelects(pool, rack);
    renderDirectory(rack);

    if (!pool.length || !rack) {
      dcim.hidden = false;
      $("#rkState").hidden = true;
      rkMorph($("#rkMain"), '<div class="card"><div class="empty"><b>No matching racks or equipment</b>Try clearing the search box or switching the site selector to All sites.</div></div>');
      return;
    }

    $("#rkState").hidden = true;
    dcim.hidden = false;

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
          <h3>${esc(rack.name)} &mdash; Rack Elevation</h3>
          <p class="d">${esc(rack.site)}${rack.room ? " &middot; " + esc(rack.room) : ""} &middot; ${rack.u_height}U &middot; ${rack.depth_mm} mm</p>
        </div>
        <div class="rk-cab-meta">
          <span class="rk-cab-badge">${rack.stats.occupied_u}/${rack.u_height}U</span>
          ${pwrBadge}
          ${linkBadge}
          <button type="button" class="b rk-copy-btn" data-copy-rack="${rack.id}" title="Copy formatted elevation table for NOC tickets or documentation"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><span>Copy Map</span></button>
        </div>
      </div>
      <div class="rk-viz-row">
        ${layerBarHTML(rack)}
        <div class="rk-viz-tools">
          <div class="rk-mini-seg" role="group" aria-label="Diagram visualization mode">
            <button type="button" class="${rkVizMode === "hardware" ? "on" : ""}" data-viz="hardware" aria-pressed="${rkVizMode === "hardware"}">Hardware</button>
            <button type="button" class="${rkVizMode === "thermal" ? "on" : ""}" data-viz="thermal" aria-pressed="${rkVizMode === "thermal"}">Thermal</button>
          </div>
          <div class="rk-mini-seg" role="group" aria-label="Diagram zoom density">
            <button type="button" class="${rkDensity === "std" ? "on" : ""}" data-zoom="std" aria-pressed="${rkDensity === "std"}">1&times;</button>
            <button type="button" class="${rkDensity === "zoom" ? "on" : ""}" data-zoom="zoom" aria-pressed="${rkDensity === "zoom"}">Detail</button>
          </div>
        </div>
      </div>
      ${rkVizMode === "thermal" ? thermalLegendHTML() : ""}
      ${buildMinimapHTML(rack)}
      <div class="rk-cabinets${rkFace === "both" ? " split" : ""}">
        ${rkFace === "front" ? buildElevationHTML(rack, "front")
          : rkFace === "rear" ? buildElevationHTML(rack, "rear")
          : buildElevationHTML(rack, "front") + buildElevationHTML(rack, "rear")}
      </div>
    </div>`;

    const sideCol = `<div class="rk-side-col">${inspectorHTML(rack, selItem)}${capacityCardHTML(rack)}</div>`;
    rkMorph($("#rkMain"), `${siteContextHTML(rack)}<div class="rk-layout" data-key="rack-${rack.id}">${rackHeader}${sideCol}</div>`);
  }

  /* ---- Submenu 2: Sites & Racks (/racks/sites) ---- */
  function buildSiteEntries(state) {
    const racksBySite = new Map();
    for (const r of state.racks) {
      if (!racksBySite.has(r.site)) racksBySite.set(r.site, []);
      racksBySite.get(r.site).push(r);
    }
    return state.sites.map(s => ({...s, rackList:racksBySite.get(s.site) || []}));
  }

  function filterSitesAndRacks(state) {
    const q = sitesQ.trim().toLowerCase();
    const entries = buildSiteEntries(state);
    const matchedSites = entries.filter(s => {
      if (q) {
        const hit = s.site.toLowerCase().includes(q) || s.rackList.some(r => rackMatchesMeta(r, q));
        if (!hit) return false;
      }
      if (sitesFlt === "used") return s.items > 0;
      if (sitesFlt === "empty") return s.items === 0;
      if (sitesFlt === "high") {
        return s.utilization_pct >= 75 || (s.power_pct != null && s.power_pct >= 75) ||
          s.rackList.some(r => maxRackLoad(r) >= 75);
      }
      return true;
    });

    matchedSites.sort((a, b) => {
      if (sitesSort === "util") return (b.utilization_pct - a.utilization_pct) || (b.occupied_u - a.occupied_u) || a.site.localeCompare(b.site, undefined, { sensitivity: "base" });
      if (sitesSort === "power") return (b.power_w - a.power_w) || a.site.localeCompare(b.site, undefined, { sensitivity: "base" });
      if (sitesSort === "racks") return (b.racks - a.racks) || (b.occupied_u - a.occupied_u) || a.site.localeCompare(b.site, undefined, { sensitivity: "base" });
      return a.site.localeCompare(b.site, undefined, { sensitivity: "base" });
    });

    const matchedRacks = matchedSites.flatMap(s => s.rackList.filter(r => !q || s.site.toLowerCase().includes(q) || rackMatchesMeta(r, q)));
    matchedRacks.sort((a, b) => {
      if (sitesSort === "util") return (b.stats.utilization_pct - a.stats.utilization_pct) || a.site.localeCompare(b.site, undefined, { sensitivity: "base" });
      if (sitesSort === "power") return (b.stats.power_w - a.stats.power_w) || a.site.localeCompare(b.site, undefined, { sensitivity: "base" });
      return a.site.localeCompare(b.site, undefined, { sensitivity: "base" }) || a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
    });

    return { matchedSites, matchedRacks };
  }

  function renderSitesPage() {
    if (!rkState) return;
    const s = rkState.summary;
    const hotspotSites = s.hotspots;

    rkMorph($("#rkSitesKpis"), `
      <div class="kpi"><small>Total Sites / PoPs</small><strong>${fmtNum(s.sites)}</strong><span class="d">${s.sites ? "Active data centers & PoPs" : "No sites added yet"}</span></div>
      <div class="kpi"><small>Total Cabinets</small><strong>${fmtNum(s.racks)}</strong><span class="d">${fmtNum(s.total_u)} total rack U capacity</span></div>
      <div class="kpi"><small>Occupied Space</small><strong>${s.total_u ? s.utilization_pct + "%" : "-"}</strong><span class="d">${fmtNum(s.occupied_u)} U used &middot; ${fmtNum(s.free_u)} U free</span></div>
      <div class="kpi"><small>High-Density Alert</small><strong class="${hotspotSites ? "warn" : "g"}">${fmtNum(hotspotSites)}</strong><span class="d">${hotspotSites ? "Sites &ge;75% U or power load" : "All sites within safe threshold"}</span></div>
    `);

    const hasRacks = s.racks > 0;
    $("#rkSitesBar").hidden = !hasRacks;
    $("#rkSitesCsv").disabled = !hasRacks;

    if (!hasRacks) {
      $("#rkSitesBody").hidden = true;
      $("#rkSitesState").hidden = false;
      rkMorph($("#rkSitesState"), `<div class="empty"><b>No Data Center sites or racks yet</b>Create your first cabinet to build out your multi-site DCIM directory and 2D elevations.${canWrite() ? emptyAct("Add first rack", "#rkAddBtn") : ""}</div>`);
      return;
    }

    $("#rkSitesState").hidden = true;
    $("#rkSitesBody").hidden = false;

    if (!rkState.pagination.total) {
      rkMorph($("#rkSitesBody"), '<div class="card"><div class="empty"><b>No matching sites or cabinets</b>Try clearing the search query or switching the occupancy filter back to All.</div></div>');
      return;
    }

    const elevationUrl = PAGE_URL.racks || "/racks";
    if (sitesView === "cards") {
      const rows = buildSiteEntries(rkState), bar = serverBar("rackSites", rkState.pagination);
      const cardsHTML = rows.map(site => {
        const uLvl = levelClass(site.utilization_pct);
        const hasBudget = site.power_budget_w > 0;
        const pPct = site.power_pct != null ? site.power_pct : 0;
        const pLvl = watchLevelClass(site.power_pct);
        const firstId = site.rackList[0]?.id || 0;
        const chips = site.rackList.map(r => {
          const rLvl = levelClass(r.stats.utilization_pct);
          return `<a class="rk-cab-chip" href="${esc(elevationUrl)}#rack=${r.id}" title="Open ${esc(r.name)} Rack Elevation (${r.stats.occupied_u}/${r.u_height}U)">
            <span>${esc(r.name)}</span>
            <small>${r.stats.occupied_u}/${r.u_height}U</small>
            <i class="rk-mini" aria-hidden="true"><b class="${rLvl}" style="width:${r.stats.utilization_pct}%"></b></i>
          </a>`;
        }).join("");

        return `<article class="card rk-site-card">
          <div class="rk-site-card-head">
            <div class="rk-site-card-title">
              <h3 title="${esc(site.site)}">${esc(site.site)}</h3>
              <small>${fmtNum(site.racks)} rack${site.racks === 1 ? "" : "s"} &middot; ${fmtNum(site.items)} unit${site.items === 1 ? "" : "s"} &middot; ${fmtNum(site.linked_devices)} linked</small>
            </div>
            ${firstId ? `<a class="link" href="${esc(elevationUrl)}#rack=${firstId}">Elevation &rarr;</a>` : ""}
          </div>
          <div class="rk-meters">
            <div class="rk-meter-row">
              <div class="rk-meter-lbl"><span>U Capacity</span><b>${fmtNum(site.occupied_u)} / ${fmtNum(site.total_u)} U (${site.utilization_pct}%)</b></div>
              <div class="rk-meter-bar"><i class="${uLvl}" style="width:${site.utilization_pct}%"></i></div>
            </div>
            <div class="rk-meter-row">
              <div class="rk-meter-lbl"><span>Power Draw</span><b>${hasBudget ? `${fmtNum(site.power_w)} / ${fmtNum(site.power_budget_w)} W (${pPct}%)` : `${fmtNum(site.power_w)} W (No budget)`}</b></div>
              <div class="rk-meter-bar"><i class="${hasBudget ? pLvl : "muted"}" style="width:${hasBudget ? Math.min(100, pPct) : (site.power_w ? 18 : 0)}%"></i></div>
            </div>
          </div>
          <div class="rk-cab-chips">${chips}</div>
          ${canWrite() ? `<div class="rk-site-card-foot">
            <button type="button" class="b rk-add-in-site" data-add-site-rack="${esc(site.site)}">+ Add rack to site</button>
          </div>` : ""}
        </article>`;
      }).join("");
      rkMorph($("#rkSitesBody"), `<div class="rk-site-grid">${cardsHTML}</div>${bar}`);
      return;
    }

    const rows = rkState.racks, bar = serverBar("rackSites", rkState.pagination);
    const tblRows = rows.map(r => {
      const st = r.stats;
      const uLvl = levelClass(st.utilization_pct);
      const pwrText = r.power_budget_w
        ? `${fmtNum(st.power_w)} / ${fmtNum(r.power_budget_w)} W (${st.power_pct}%)`
        : (st.power_w ? `${fmtNum(st.power_w)} W` : "-");
      return `<tr>
        <td><b>${esc(r.site)}</b></td>
        <td><a class="dv-a" href="${esc(elevationUrl)}#rack=${r.id}">${esc(r.name)}</a></td>
        <td>${esc(r.room || "-")}</td>
        <td class="m">${r.u_height}U &middot; ${r.depth_mm}mm</td>
        <td>
          <div class="rk-tbl-occ">
            <span class="m">${st.occupied_u}/${r.u_height}U (${st.utilization_pct}%)</span>
            <span class="rk-meter-bar"><i class="${uLvl}" style="width:${st.utilization_pct}%"></i></span>
          </div>
        </td>
        <td class="ctr m">${fmtNum(st.item_count)}</td>
        <td class="m">${pwrText}</td>
        <td class="acts">
          <a class="link" href="${esc(elevationUrl)}#rack=${r.id}" title="Open Rack Elevation">Elevation</a>
          <button type="button" class="link" data-pdf-rack="${r.id}">PDF</button>
          ${canWrite() ? `<button type="button" class="link" data-edit-rack="${r.id}">Edit</button>` : ""}
          ${isAdmin() ? `<button type="button" class="link d" data-del-rack="${r.id}">Delete</button>` : ""}
        </td>
      </tr>`;
    }).join("");
    rkMorph($("#rkSitesBody"), `<div class="card"><div class="tbl stack rk-tbl-compact"><table>
      <thead><tr><th>Site / Data Center</th><th>Cabinet</th><th>Room / Row</th><th>Dimensions</th><th>U Occupancy</th><th class="ctr">Units</th><th>Power</th><th class="ac">Action</th></tr></thead>
      <tbody>${tblRows}</tbody>
    </table></div>${bar}</div>`);
  }

  /* ---- Submenu 3: Mounted Equipment (/racks/equipment) ---- */
  function populateEquipmentSelects() {
    const siteSel = $("#rkEqSite"), rackSel = $("#rkEqRack"), layerSel = $("#rkEqLayer");
    if (!siteSel || !rackSel || !layerSel || !rkState) return;
    const sites = rkState.sites || [];
    siteSel.innerHTML = `<option value="all">All sites (${fmtNum(sites.length)})</option>` +
      sites.map(s => `<option value="${esc(s.site)}">${esc(s.site)} (${s.items})</option>`).join("");
    siteSel.value = sites.some(s => s.site === eqSite) ? eqSite : "all";
    eqSite = siteSel.value;

    const rackPool = eqSite === "all" ? rkState.racks : rkState.racks.filter(r => r.site === eqSite);
    rackSel.innerHTML = `<option value="all">All racks (${fmtNum(rackPool.length)})</option>` +
      rackPool.map(r => `<option value="${r.id}">${esc(r.site)} — ${esc(r.name)} (${r.stats.item_count})</option>`).join("");
    rackSel.value = rackPool.some(r => String(r.id) === String(eqRack)) ? String(eqRack) : "all";
    eqRack = rackSel.value;

    layerSel.innerHTML = '<option value="all">All hardware layers</option>' +
      Object.entries(rkState.groups).map(([k, lbl]) => `<option value="${esc(k)}">${esc(lbl)}</option>`).join("");
    layerSel.value = rkState.groups[eqLayer] ? eqLayer : "all";
    eqLayer = layerSel.value;
  }

  function filteredEquipmentRows(racks) {
    const q = eqQ.trim().toLowerCase();
    const out = [];
    for (const r of racks) {
      if (eqSite !== "all" && r.site !== eqSite) continue;
      if (eqRack !== "all" && String(r.id) !== String(eqRack)) continue;
      for (const it of r.items) {
        if (eqLayer !== "all" && it.group !== eqLayer) continue;
        if (eqLink === "linked" && !it.device) continue;
        if (eqLink === "standalone" && it.device) continue;
        if (eqFace !== "all" && it.face !== eqFace) continue;
        if (q && !(itemMatches(it, q) || rackMatchesMeta(r, q))) continue;
        out.push({ rack: r, item: it });
      }
    }
    return out;
  }

  function renderEquipmentPage() {
    if (!rkState) return;
    const {items:unitCount, linked_units:linkedCnt, network_compute:netCompCnt, importable} = rkState.summary;
    const passPwrCnt = unitCount - netCompCnt;

    rkMorph($("#rkEqKpis"), `
      <div class="kpi"><small>Mounted Units</small><strong>${fmtNum(unitCount)}</strong><span class="d">Across ${fmtNum(rkState.summary.racks)} rack${rkState.summary.racks === 1 ? "" : "s"}</span></div>
      <div class="kpi"><small>Network &amp; Compute</small><strong>${fmtNum(netCompCnt)}</strong><span class="d">Switches, routers, firewalls, servers</span></div>
      <div class="kpi"><small>Passive &amp; Power</small><strong>${fmtNum(passPwrCnt)}</strong><span class="d">ODF, patch panels, PDU &amp; UPS</span></div>
      <div class="kpi"><small>Backup-Linked</small><strong class="g">${fmtNum(linkedCnt)}</strong><span class="d">${fmtNum(unitCount - linkedCnt)} rack-only &middot; ${fmtNum(importable)} importable</span></div>
    `);

    const hasAnyContent = rkState.racks.length > 0 || importable > 0;
    const hasRacks = rkState.racks.length > 0;
    $("#rkMountBtn").disabled = !hasRacks;
    $("#rkEqBar").hidden = !hasAnyContent;
    $("#rkEqCsv").disabled = !unitCount;

    if (!hasAnyContent) {
      $("#rkEqBody").hidden = true;
      $("#rkEqState").hidden = false;
      rkMorph($("#rkEqState"), `<div class="empty"><b>No hardware or racks configured yet</b>Add a rack under Sites &amp; Cabinets first, then mount switches, routers, servers, ODFs, or PDUs here.</div>`);
      return;
    }

    $("#rkEqState").hidden = true;
    $("#rkEqBody").hidden = false;

    populateEquipmentSelects();
    const mountedRows = rkState.racks.flatMap(rack => rack.items.map(item=>({rack,item})));
    const unrackedRows = rkState.devices;

    $("#rkEqMountedCnt").textContent = fmtNum(unitCount);
    $("#rkEqUnrackedCnt").textContent = fmtNum(importable);
    const isUnracked = eqTab === "unracked";
    ["#rkEqSite", "#rkEqRack", "#rkEqLayer", "#rkEqLink", "#rkEqFace"].forEach(sel => {
      const el = $(sel);
      if (el) el.hidden = isUnracked;
    });
    $("#rkEqCsv").disabled = isUnracked || !mountedRows.length;

    const elevationUrl = PAGE_URL.racks || "/racks";
    if (!isUnracked) {
      if (!mountedRows.length) {
        rkMorph($("#rkEqBody"), `<div class="card"><div class="empty"><b>No mounted equipment matches your filters</b>${hasRacks ? "Adjust the filters above or mount new hardware into a cabinet." : "Add a rack first to mount equipment."}</div></div>`);
        return;
      }
      const rows = mountedRows, bar = serverBar("rackEquip",rkState.pagination);
      const trs = rows.map(({ rack, item: it }) => {
        const dev = it.device;
        const ipStr = itemDisplayIp(it);
        const modelTxt = itemModelText(it);
        const uSpan = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}–U${it.end_u}`;
        const vgrp = itemVendorName(it);
        const ipCell = ipStr
          ? `<div class="rk-dev-cell">${dev ? `<a class="dv-a" href="/devices/${Number(dev.id)}">${esc(ipStr)}<span class="port">:${dev.port}</span></a>` : `<span class="m">${esc(ipStr)}</span>`}<button type="button" class="link rk-copy-ip" data-copy-text="${esc(ipStr)}" title="Copy IP">Copy</button>${dev ? '<span class="tag">Backup</span>' : '<span class="tag">Rack-Only</span>'}</div>`
          : `<span class="tag">${dev ? "Backup" : "Rack-Only"}</span>`;
        return `<tr>
          <td><a class="rk-rack-link" href="${esc(elevationUrl)}#rack=${rack.id}&amp;item=${it.id}" title="${esc(rack.site)} · ${esc(rack.name)}"><b>${esc(rack.site)}</b><span>${esc(rack.name)}</span></a></td>
          <td class="m"><b>${uSpan}</b><span class="sub">${it.u_size}U &middot; ${esc(it.face)}</span></td>
          <td><div class="rk-eq-unit">${dev ? `<span class="brand-logo v-${esc(slug(vgrp))}">${brandMark(dev.device_type)}</span>` : ""}<div><b class="dn">${dev ? `<a class="dv-a" href="/devices/${Number(dev.id)}">${esc(it.label)}</a>` : esc(it.label)}</b>${modelTxt ? `<span class="sub">${esc(modelTxt)}</span>` : ""}</div></div></td>
          <td><span class="rk-type-cell"><i class="rk-type-dot" style="background:${CAT_COLOR[it.group] || "#64748b"}"></i>${esc(it.category_label)}</span></td>
          <td>${ipCell}</td>
          <td class="m rk-col-serial">${esc(it.serial_number || "-")}</td>
          <td class="ctr m">${it.power_w ? fmtNum(it.power_w) + " W" : "-"}</td>
          <td class="acts"><a class="link" href="${esc(elevationUrl)}#rack=${rack.id}&amp;item=${it.id}">Locate</a>${canWrite() ? `<button type="button" class="link" data-edit-item="${it.id}">Edit</button><button type="button" class="link d" data-unmount="${it.id}">Unmount</button>` : ""}</td>
        </tr>`;
      }).join("");
      rkMorph($("#rkEqBody"), `<div class="card"><div class="tbl stack rk-tbl-compact rk-eq-tbl"><table>
        <thead><tr><th>Site &amp; Rack</th><th>U Slot</th><th>Equipment</th><th>Category</th><th>Mgmt IP / Source</th><th class="rk-col-serial">Serial / Asset</th><th class="ctr">Power</th><th class="ac">Action</th></tr></thead>
        <tbody>${trs}</tbody>
      </table></div>${bar}</div>`);
      return;
    }

    if (!unrackedRows.length) {
      rkMorph($("#rkEqBody"), '<div class="card"><div class="empty"><b>No unracked VAULT devices found</b>All matching devices in Device Inventory are already assigned to physical rack slots.</div></div>');
      return;
    }
    const rows = unrackedRows, bar = serverBar("rackEquip",rkState.pagination);
    const devRows = rows.map(d => {
      const v = vInfo(d.device_type);
      const grp = v.group || d.device_type;
      return `<tr>
        <td><div class="rk-eq-unit"><span class="brand-logo v-${esc(slug(grp))}">${brandMark(d.device_type)}</span><div><b class="dn"><a class="dv-a" href="/devices/${Number(d.id)}">${esc(d.name || d.ip)}</a></b><span class="sub">${esc(v.group || "")}</span></div></div></td>
        <td class="m">${esc(d.ip)}<span class="port">:${d.port}</span> <button type="button" class="link rk-copy-ip" data-copy-text="${esc(d.ip)}" title="Copy IP">Copy</button></td>
        <td>${esc(v.label)}</td>
        <td>${pill(d.last_status)}</td>
        <td class="acts">${canWrite() && hasRacks ? `<button type="button" class="b p rk-inv-add-btn" data-mount-dev="${d.id}">+ Mount in Rack</button>` : `<a class="link" href="/devices/${Number(d.id)}">Open Device</a>`}</td>
      </tr>`;
    }).join("");
    rkMorph($("#rkEqBody"), `<div class="card"><div class="tbl stack"><table>
      <thead><tr><th>Device</th><th>Host / IP</th><th>Platform</th><th>Backup Status</th><th class="ac">Action</th></tr></thead>
      <tbody>${devRows}</tbody>
    </table></div>${bar}</div>`);
  }

  /* ---- Submenu 4: Capacity & Power (/racks/capacity) ---- */
  function filteredCapacityRacks(racks) {
    const q = capQ.trim().toLowerCase();
    return racks.filter(r => {
      if (capSite !== "all" && r.site !== capSite) return false;
      if (q && !rackMatchesMeta(r, q)) return false;
      const load = maxRackLoad(r);
      if (capTier === "ok" && load >= 75) return false;
      if (capTier === "warn" && (load < 75 || load >= 90)) return false;
      if (capTier === "crit" && load < 90) return false;
      if (capTier === "nobudget" && r.power_budget_w > 0) return false;
      return true;
    });
  }

  function renderCapacityPage() {
    if (!rkState) return;
    const s = rkState.summary;
    const hotspots = s.hotspots;

    rkMorph($("#rkCapKpis"), `
      <div class="kpi"><small>Fleet U Utilization</small><strong>${s.total_u ? s.utilization_pct + "%" : "-"}</strong><span class="d">${fmtNum(s.occupied_u)} of ${fmtNum(s.total_u)} U occupied</span></div>
      <div class="kpi"><small>Available Rack Space</small><strong class="g">${fmtNum(s.free_u)} U</strong><span class="d">Across ${fmtNum(s.racks)} rack${s.racks === 1 ? "" : "s"} &middot; ${fmtNum(s.sites)} site${s.sites === 1 ? "" : "s"}</span></div>
      <div class="kpi"><small>Total Power Load</small><strong>${fmtNum(s.power_w)} W</strong><span class="d">${s.power_budget_w ? `${s.power_pct ?? 0}% of ${fmtNum(s.power_budget_w)} W total budget` : "Set cabinet budgets to track %"}</span></div>
      <div class="kpi"><small>Capacity Hotspots</small><strong class="${hotspots ? "warn" : "g"}">${fmtNum(hotspots)}</strong><span class="d">${hotspots ? "Cabinets &ge;75% U or power load" : "All cabinets under 75% load"}</span></div>
    `);

    const hasRacks = s.racks > 0;
    $("#rkCapBar").hidden = !hasRacks;
    $("#rkCapCsv").disabled = !hasRacks;

    if (!hasRacks) {
      $("#rkCapCharts").hidden = true;
      $("#rkCapTable").hidden = true;
      $("#rkCapState").hidden = false;
      rkMorph($("#rkCapState"), `<div class="empty"><b>No Data Center racks to analyze yet</b>Add cabinets across your sites to track U headroom, hardware footprint, electrical load, and export A4 PDF elevation reports.${canWrite() ? emptyAct("Add first rack", "#rkAddBtn") : ""}</div>`);
      return;
    }

    $("#rkCapState").hidden = true;
    const siteSel = $("#rkCapSite");
    if (siteSel) {
      const sites = rkState.sites || [];
      siteSel.innerHTML = `<option value="all">All sites (${fmtNum(sites.length)})</option>` +
        sites.map(st => `<option value="${esc(st.site)}">${esc(st.site)} (${st.utilization_pct}%)</option>`).join("");
      siteSel.value = sites.some(st => st.site === capSite) ? capSite : "all";
      capSite = siteSel.value;
    }

    const count = rkState.pagination.total;
    $("#rkCapCsv").disabled = !count;
    if (!count) {
      $("#rkCapCharts").hidden = true;
      $("#rkCapTable").hidden = false;
      rkMorph($("#rkCapTable"), '<div class="card"><div class="empty"><b>No racks match the selected capacity threshold</b>Switch back to All Racks or clear your site/search filters.</div></div>');
      return;
    }

    $("#rkCapCharts").hidden = false;
    $("#rkCapTable").hidden = false;

    const elevationUrl = PAGE_URL.racks || "/racks";
    const {total_u:totalU, occupied_u:occU, groups:grpTotals, watchlist} = s.chart;
    const freeU = totalU - occU;

    const segHTML = Object.keys(rkState.groups).map(g => {
      const u = grpTotals[g].u;
      if (!u || !totalU) return "";
      return `<i style="width:${((u / totalU) * 100).toFixed(2)}%;background:${CAT_COLOR[g]}" title="${esc(rkState.groups[g])}: ${u}U"></i>`;
    }).join("");

    const layerRows = Object.keys(rkState.groups).map(g => {
      const d = grpTotals[g];
      const share = totalU ? Math.round((d.u / totalU) * 100) : 0;
      return `<tr>
        <td><span class="rk-type-cell"><i class="rk-type-dot" style="background:${CAT_COLOR[g]}"></i>${esc(rkState.groups[g])}</span></td>
        <td class="ctr m"><b>${fmtNum(d.u)} U</b></td>
        <td class="ctr m">${share}%</td>
        <td class="ctr m">${fmtNum(d.items)}</td>
        <td class="ctr m">${d.power ? fmtNum(d.power) + " W" : "-"}</td>
      </tr>`;
    }).join("") + `<tr class="rk-layer-free">
      <td><span class="rk-type-cell"><i class="rk-type-dot" style="background:var(--line-2)"></i>Available Free Space</span></td>
      <td class="ctr m"><b>${fmtNum(freeU)} U</b></td>
      <td class="ctr m">${totalU ? Math.round((freeU / totalU) * 100) : 0}%</td>
      <td class="ctr m">-</td>
      <td class="ctr m">-</td>
    </tr>`;

    const footprintCard = `<div class="card">
      <div class="title"><div><h3>Hardware Layer Footprint</h3><p class="d">${fmtNum(occU)}U occupied &middot; ${fmtNum(freeU)}U free across ${fmtNum(count)} cabinet${count === 1 ? "" : "s"}</p></div></div>
      <div class="rk-cap-bar" role="img" aria-label="Fleet layer distribution">${segHTML}</div>
      <div class="tbl"><table class="rk-layer-tbl">
        <thead><tr><th>Hardware Layer</th><th class="ctr">Space</th><th class="ctr">Share</th><th class="ctr">Units</th><th class="ctr">Power</th></tr></thead>
        <tbody>${layerRows}</tbody>
      </table></div>
    </div>`;

    const watchHTML = watchlist.map(r => {
      const st = r.stats;
      const uLvl = watchLevelClass(st.utilization_pct);
      const hasBudget = r.power_budget_w > 0;
      const pPct = st.power_pct ?? 0;
      const pLvl = watchLevelClass(st.power_pct);
      return `<div class="rk-watch-item">
        <div class="rk-watch-head">
          <div><b>${esc(r.name)}</b><span>${esc(r.site)}${r.room ? " · " + esc(r.room) : ""}</span></div>
          <a class="link" href="${esc(elevationUrl)}#rack=${r.id}">Elevation &rarr;</a>
        </div>
        <div class="rk-watch-bars">
          <div class="rk-watch-meter"><small>U: ${st.occupied_u}/${r.u_height}U (${st.utilization_pct}%)</small><div class="rk-meter-bar"><i class="${uLvl}" style="width:${st.utilization_pct}%"></i></div></div>
          <div class="rk-watch-meter">${hasBudget ? `<small>Pwr: ${fmtNum(st.power_w)}/${fmtNum(r.power_budget_w)}W (${pPct}%)</small><div class="rk-meter-bar"><i class="${pLvl}" style="width:${Math.min(100, pPct)}%"></i></div>` : `<small>Pwr: ${fmtNum(st.power_w)} W <span class="tag">Budget unset</span></small>`}</div>
        </div>
      </div>`;
    }).join("");

    const watchCard = `<div class="card">
      <div class="title"><div><h3>Power &amp; Space Watchlist</h3><p class="d">Top ${fmtNum(watchlist.length)} highest-load cabinets ranked by U &amp; power utilization</p></div></div>
      <div class="rk-watch-list">${watchHTML}</div>
    </div>`;

    rkMorph($("#rkCapCharts"), `${footprintCard}${watchCard}`);

    const rows = rkState.racks, bar = serverBar("rackCap", rkState.pagination);
    const trs = rows.map(r => {
      const st = r.stats;
      const segs = Object.keys(rkState.groups).map(g => {
        const u = st.groups_u[g] || 0;
        if (!u || !r.u_height) return "";
        return `<i style="width:${((u / r.u_height) * 100).toFixed(2)}%;background:${CAT_COLOR[g]}"></i>`;
      }).join("");
      const hasBudget = r.power_budget_w > 0;
      const pLvl = watchLevelClass(st.power_pct);
      const pwrCell = hasBudget
        ? `<div class="rk-tbl-occ"><span class="m">${fmtNum(st.power_w)} / ${fmtNum(r.power_budget_w)} W (${st.power_pct}%)</span><span class="rk-meter-bar"><i class="${pLvl}" style="width:${Math.min(100, st.power_pct)}%"></i></span></div>`
        : (st.power_w ? `<span class="m">${fmtNum(st.power_w)} W</span> <span class="tag">Budget unset</span>` : '<span class="none">No draw / unset</span>');
      return `<tr>
        <td><b>${esc(r.site)}</b><span class="sub">${esc(r.name)}${r.room ? " · " + esc(r.room) : ""}</span></td>
        <td class="m">${r.u_height}U &middot; ${fmtNum(st.item_count)} unit${st.item_count === 1 ? "" : "s"} &middot; ${fmtNum(st.linked_devices)} linked</td>
        <td><div class="rk-tbl-occ"><span class="m">${st.occupied_u}/${r.u_height}U (${st.utilization_pct}%)</span><div class="rk-mini-cap">${segs}</div></div></td>
        <td>${pwrCell}</td>
        <td class="acts">
          <div class="rk-cap-acts">
            <button type="button" class="b" data-pdf-rack="${r.id}" title="Download vector A4 Rack Elevation PDF">PDF</button>
            <button type="button" class="b" data-csv-rack="${r.id}" title="Export rack CSV">CSV</button>
            <a class="link" href="${esc(elevationUrl)}#rack=${r.id}">Elevation</a>
            ${canWrite() ? `<button type="button" class="link" data-edit-rack="${r.id}">Edit</button>` : ""}
          </div>
        </td>
      </tr>`;
    }).join("");

    rkMorph($("#rkCapTable"), `<div class="card">
      <div class="title"><div><h3>Cabinet Capacity &amp; Engineering Reports</h3><p class="d">Per-rack U space breakdown, power headroom, and vector A4 PDF blueprints</p></div></div>
      <div class="tbl stack rk-tbl-compact"><table>
        <thead><tr><th>Site &amp; Cabinet</th><th>Specs &amp; Inventory</th><th>U Utilization</th><th>Power Budget</th><th class="ac">Reports &amp; Actions</th></tr></thead>
        <tbody>${trs}</tbody>
      </table></div>${bar}
    </div>`);
  }

  function renderActiveView() {
    if (!rkState) return;
    if (PAGE === "racks") renderElevationPage();
    else if (PAGE === "racks-sites") renderSitesPage();
    else if (PAGE === "racks-equipment") renderEquipmentPage();
    else if (PAGE === "racks-capacity") renderCapacityPage();
  }

  function initParamsForPage() {
    if (rkInitDone || !rkState) return;
    rkInitDone = true;
    const qp = new URLSearchParams(location.search);
    const hp = new URLSearchParams((location.hash || "").replace(/^#/, ""));

    if (PAGE === "racks") {
      const rackVal = Number(hp.get("rack") || qp.get("rack") || 0);
      const itemVal = Number(hp.get("item") || qp.get("item") || 0);
      if (rackVal && rkState.racks.some(r => r.id === rackVal)) rkId = rackVal;
      else if (rkState.racks.length && rkId == null) rkId = rkState.racks[0].id;
      if (itemVal && rkId != null) {
        const targetRack = rkState.racks.find(r => r.id === rkId);
        if (targetRack && targetRack.items.some(i => i.id === itemVal)) rkSelItemId = itemVal;
      }
      return;
    }
    if (PAGE === "racks-sites") {
      const s = qp.get("site");
      const flt = qp.get("filter");
      if (s) {
        sitesQ = s;
        const inp = $("#rkSitesQ");
        if (inp) inp.value = s;
      }
      if (flt && ["all", "used", "empty", "high"].includes(flt)) {
        sitesFlt = flt;
        syncSegActive("#rkSitesFlt", "flt", flt);
      }
      return;
    }
    if (PAGE === "racks-equipment") {
      const tab = qp.get("tab");
      const s = qp.get("site");
      const rId = qp.get("rack");
      const lnk = qp.get("link");
      if (tab && ["mounted", "unracked"].includes(tab)) {
        eqTab = tab;
        syncSegActive("#rkEqTab", "tab", tab);
      }
      if (s && rkState.sites.some(x => x.site === s)) eqSite = s;
      if (rId && rkState.racks.some(x => String(x.id) === String(rId))) {
        const rr = rkState.racks.find(x => String(x.id) === String(rId));
        eqRack = String(rr.id);
        if (!s) eqSite = rr.site;
      }
      if (lnk && ["all", "linked", "standalone"].includes(lnk)) {
        eqLink = lnk;
        const sel = $("#rkEqLink");
        if (sel) sel.value = lnk;
      }
      return;
    }
    if (PAGE === "racks-capacity") {
      const s = qp.get("site");
      const tier = qp.get("tier");
      if (s && rkState.sites.some(x => x.site === s)) capSite = s;
      if (tier && ["all", "ok", "warn", "crit", "nobudget"].includes(tier)) {
        capTier = tier;
        syncSegActive("#rkCapTier", "tier", tier);
      }
    }
  }

  async function loadRacks() {
    if (!RACK_PAGES.has(PAGE)) return;
    clearTimeout(rackTimer);
    const seq=++rackRequest;
    try {
      const url=()=>{
        if(PAGE!=="racks")return "/api/racks?"+rackParams();
        const initial=new URLSearchParams(location.hash.slice(1)).get("rack") ||
                      new URLSearchParams(location.search).get("rack");
        const rack=rkInitDone ? rkId : Number(initial);
        return "/api/racks?"+new URLSearchParams({view:"elevation",page:1,size:10,
          rack:Number.isSafeInteger(rack)&&rack>0?rack:"",site:rkSite,q:rkSearch});
      };
      const requested=url();
      const data=await api(requested);
      if(seq!==rackRequest)return;
      rkState=data;
      initParamsForPage();
      // Normalize against the new inventory before accepting a filtered page.
      if(PAGE==="racks-capacity" && !data.sites.some(s=>s.site===capSite))capSite="all";
      if(PAGE==="racks-equipment"){
        if(!data.sites.some(s=>s.site===eqSite))eqSite="all";
        if(!data.racks.some(r=>String(r.id)===eqRack && (eqSite==="all"||r.site===eqSite)))eqRack="all";
        if(!data.groups[eqLayer])eqLayer="all";
      }
      if(PAGE==="racks"){
        if(rkSite!=="all" && !data.sites.some(s=>s.site===rkSite)){
          rkSite="all";
          return loadRacks();
        }
        rkId=data.selected;
      }else if(requested!==url())return loadRacks();
      renderActiveView();
    } catch (e) {
      if(seq!==rackRequest)return;
      const stateSel = PAGE === "racks" ? "#rkState"
        : PAGE === "racks-sites" ? "#rkSitesState"
        : PAGE === "racks-equipment" ? "#rkEqState"
        : "#rkCapState";
      const hideSels = PAGE === "racks" ? ["#rkDcim"]
        : PAGE === "racks-sites" ? ["#rkSitesBody"]
        : PAGE === "racks-equipment" ? ["#rkEqBody"]
        : ["#rkCapCharts", "#rkCapTable"];
      if (!rkState) {
        hideSels.forEach(s => { const el = $(s); if (el) el.hidden = true; });
        const stEl = $(stateSel);
        if (stEl) {
          stEl.hidden = false;
          stEl.innerHTML = errorState("Could not load Rack Diagram", e);
        }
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

  let directoryRequest=0, directoryTimer, slotRequest=0;
  function directoryUrl(page, pin, q=""){
    return "/api/racks?"+new URLSearchParams({view:"directory",page,size:50,q,pin:pin||""});
  }
  async function loadDirectory(page){
    const state=editorState;
    if(!state)return;
    const seq=++directoryRequest, sel=$("#rkItemDev"), pin=Number(sel.value);
    try{
      const data=await api(directoryUrl(page,pin,$("#rkDeviceQ").value));
      if(state!==editorState || seq!==directoryRequest)return;
      // Keep a choice made while the page was in flight.
      const current=Number(sel.value), keep=state.devices.find(d=>d.id===current);
      if(keep&&!data.devices.some(d=>d.id===current))data.devices.push(keep);
      state.devices=data.devices;
      state.pagination=data.pagination;
      populateItemDeviceSelect(state.linked);
      sel.value=current?String(current):"";
    }catch(e){if(state===editorState && seq===directoryRequest)toast(e.message,{type:"error"})}
  }
  $o("#rkDeviceQ").oninput=()=>{
    directoryRequest++;
    clearTimeout(directoryTimer);
    directoryTimer=setTimeout(()=>loadDirectory(1),250);
  };
  $o("#rkDevicePrev").onclick=()=>loadDirectory(editorState.pagination.page-1);
  $o("#rkDeviceNext").onclick=()=>loadDirectory(editorState.pagination.page+1);

  function populateItemDeviceSelect(linkedId = null) {
    const sel = $("#rkItemDev");
    if (!sel || !editorState) return;
    const {page,pages,total}=editorState.pagination;
    $("#rkDevicePage").textContent=total?page+" / "+pages:"No results";
    $("#rkDevicePrev").disabled=page<=1;
    $("#rkDeviceNext").disabled=page>=pages;
    sel.innerHTML = '<option value="">Manual / Rack-Only (enter details below &mdash; not added to Backup Inventory)</option>' +
      editorState.devices.map(d => {
        const tag = d.mounted && d.id !== linkedId ? " (already mounted)" : "";
        return `<option value="${d.id}">${esc(d.name || d.ip)} &middot; ${esc(d.ip)}${tag}</option>`;
      }).join("");
  }

  function applyDeviceDefaultsToItemForm(devId, f, { overwrite = false } = {}) {
    if (!devId || !editorState) return;
    const d = editorState.devices.find(x => x.id === devId);
    if (!d) return;
    const info = vInfo(d.device_type);
    if (overwrite || !f.label.value.trim()) f.label.value = d.name || d.ip;
    if (f.vendor && (overwrite || !f.vendor.value.trim())) f.vendor.value = info.group !== "Other" ? info.group : "";
    if (overwrite || !f.model_name.value.trim()) f.model_name.value = (d.snmp && d.snmp.model_name) || info.label || "";
    if (f.serial_number && (overwrite || !f.serial_number.value.trim()) && d.snmp?.serial_number) {
      f.serial_number.value = d.snmp.serial_number;
    }
    if (f.mgmt_ip && (overwrite || !f.mgmt_ip.value.trim())) f.mgmt_ip.value = d.ip || "";
    const low = String(d.device_type || "").toLowerCase();
    if (rkEditItemId == null) {
      if (low.includes("forti")) f.category.value = "firewall";
      else if (low.includes("olt") || low.includes("vsol")) f.category.value = "olt";
      else if (low.includes("mikrotik") || low.includes("juniper")) f.category.value = "router";
      else f.category.value = "switch";
      const meta = editorState.categories[f.category.value];
      if (meta) {
        f.u_size.value = meta.default_u;
        f.port_count.value = (d.snmp && d.snmp.port_count > 0) ? Math.min(128, d.snmp.port_count) : meta.default_ports;
      }
    }
  }

  async function openItemModal({ item = null, startU = null, face = null, rackId = null, deviceId = null } = {}) {
    // Capture the picker independently of later equipment filter responses.
    const seq=++editorRequest;
    const state=rkState;
    const target=Number(rackId||item?.rack_id||(eqRack!=="all" ? eqRack : null)||
                        (PAGE==="racks" ? activeRack()?.id : null)||rkState?.racks[0]?.id);
    if(!target)return toast("Add a rack first before mounting equipment.",{type:"warning"});
    let rack;
    try{
      rack=await api("/api/racks/"+target);
      if(seq!==editorRequest)return;
      if(item){
        item=rack.items.find(i=>i.id===item.id);
        if(!item)return loadRacks();
      }
      const linked=item?item.device_id:Number(deviceId);
      const directory=await api(directoryUrl(1,linked));
      if(seq!==editorRequest)return;
      if(linked&&!directory.devices.some(d=>d.id===linked))return loadRacks();
      editorState={...state,...directory,linked,racks:state.racks.map(r=>r.id===target?rack:r)};
      $("#rkDeviceQ").value="";
    }catch(e){toast(e.message,{type:"error"});return}
    rkEditItemId = item ? item.id : null;
    $("#rkItemDlgTitle").textContent = item ? `Edit ${item.label}` : `Mount equipment in ${rack.name}`;

    $("#rkItemRack").innerHTML = editorState.racks.map(r =>
      `<option value="${r.id}">${esc(r.site)} &middot; ${esc(r.name)} (${r.u_height}U)</option>`).join("");
    $("#rkItemCat").innerHTML = Object.entries(editorState.categories).map(([k, v]) =>
      `<option value="${k}">${esc(v.label)} (${v.default_u}U default)</option>`).join("");
    const linkedId = item ? item.device_id : (deviceId ? Number(deviceId) : null);
    populateItemDeviceSelect(linkedId);

    const f = itemFrm.elements;
    const cat = item ? item.category : "switch";
    const meta = editorState.categories[cat] || editorState.categories.switch;
    const useFace = item ? item.face : (face || (rkFace === "rear" ? "rear" : "front"));
    f.rack_id.value = String(rack.id);
    f.category.value = cat;
    f.device_id.value = linkedId ? String(linkedId) : "";
    f.label.value = item ? item.label : "";
    if (f.vendor) f.vendor.value = item ? (item.vendor || "") : "";
    f.model_name.value = item ? item.model_name : "";
    if (f.mgmt_ip) {
      f.mgmt_ip.value = item ? (item.mgmt_ip || "") : "";
      f.mgmt_ip.placeholder = "e.g. 10.252.0.55 (rack-only record)";
    }
    f.u_size.value = item ? item.u_size : meta.default_u;
    f.face.value = useFace;
    f.port_count.value = item ? item.port_count : meta.default_ports;
    f.power_w.value = item ? item.power_w : 0;
    f.serial_number.value = item ? item.serial_number : "";
    f.notes.value = item ? item.notes : "";

    if (!item && linkedId) applyDeviceDefaultsToItemForm(linkedId, f, { overwrite: true });
    f.start_u.value = item ? item.start_u : (startU || nextFreeForForm(rack, Number(f.u_size.value || meta.default_u), useFace));
    itemFrm.querySelector("[type=submit]").disabled=false;
    itemDlg.showModal();
    if (!item && linkedId) f.rack_id.focus();
    else f.label.focus();
  }

  const CSV_ITEM_HDR = ["Site", "Room", "Rack", "Height_U", "Slot", "Unit_U", "Side", "Label", "Category", "Vendor", "Model", "Serial", "Management_IP", "Source", "Power_W", "Notes"];

  function itemCsvRow(rack, it) {
    const slot = it.u_size === 1 ? `U${it.start_u}` : `U${it.start_u}-U${it.end_u}`;
    return [
      rack.site, rack.room, rack.name, rack.u_height, slot, it.u_size, it.face, it.label,
      it.category_label, it.vendor || "", it.model_name, it.serial_number, itemDisplayIp(it),
      it.device ? "Backup Inventory" : "Rack-Only", it.power_w, it.notes,
    ].map(csvCell).join(",");
  }

  function exportCsvForRacks(racks, filename) {
    const lines = [CSV_ITEM_HDR.map(csvCell).join(",")];
    racks.forEach(rack => {
      if (!rack.items.length) {
        lines.push([rack.site, rack.room, rack.name, rack.u_height, "", "", "", "(empty rack)", "", "", "", "", "", "", 0, rack.notes].map(csvCell).join(","));
        return;
      }
      rack.items.forEach(it => lines.push(itemCsvRow(rack, it)));
    });
    triggerCsvDownload(lines, filename);
  }

  function triggerCsvDownload(lines, filename) {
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
        itemDisplayIp(it) || "-",
        itemModelText(it) || "-",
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

  async function downloadRackPdf(rack, btn, face = "auto", order = "down") {
    if (!rack) return;
    setBusy(btn, true);
    try {
      const res = await fetch(`/api/racks/${rack.id}/elevation.pdf?face=${encodeURIComponent(face)}&order=${order}`, {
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
  }

  /* ---- Shared delegated action handler across all 4 Rack Diagram submenus ---- */
  async function handleRackActions(e) {
    if (e.target.closest("a")) return;

    const sibRack = e.target.closest("[data-rack]");
    if (sibRack && PAGE === "racks") {
      rkId = Number(sibRack.dataset.rack);
      rkSelItemId = null;
      loadRacks();
      return;
    }
    const addInSite = e.target.closest("[data-add-site-rack]");
    if (addInSite) {
      openRackModal(null, addInSite.dataset.addSiteRack);
      return;
    }
    const vizBtn = e.target.closest("[data-viz]");
    if (vizBtn && PAGE === "racks") {
      rkVizMode = vizBtn.dataset.viz === "thermal" ? "thermal" : "hardware";
      renderActiveView();
      return;
    }
    const zoomBtn = e.target.closest("[data-zoom]");
    if (zoomBtn && PAGE === "racks") {
      rkDensity = zoomBtn.dataset.zoom === "zoom" ? "zoom" : "std";
      renderActiveView();
      return;
    }
    const mmBtn = e.target.closest("[data-mm-item]");
    if (mmBtn && PAGE === "racks") {
      const targetId = Number(mmBtn.dataset.mmItem);
      rkSelItemId = targetId;
      renderActiveView();
      requestAnimationFrame(() => {
        const el = document.querySelector(`#rkMain .rk-unit[data-item="${targetId}"]`);
        el?.scrollIntoView({ behavior: "smooth", block: "center" });
      });
      return;
    }
    const layerBtn = e.target.closest("[data-layer]");
    if (layerBtn && PAGE === "racks") {
      const next = layerBtn.dataset.layer;
      rkLayer = rkLayer === next && next !== "all" ? "all" : next;
      renderActiveView();
      return;
    }
    const copyRackBtn = e.target.closest("[data-copy-rack]");
    if (copyRackBtn) {
      const r = rkState?.racks?.find(x => x.id === Number(copyRackBtn.dataset.copyRack));
      if (r) copyTextToClipboard(buildRackMapText(r), `Copied ${r.name} elevation map`);
      return;
    }
    const pdfBtn = e.target.closest("[data-pdf-rack]");
    if (pdfBtn) {
      const r = rkState?.racks?.find(x => x.id === Number(pdfBtn.dataset.pdfRack));
      if (r) await downloadRackPdf(r, pdfBtn, "auto", "down");
      return;
    }
    const csvBtn = e.target.closest("[data-csv-rack]");
    if (csvBtn) {
      let r;
      try { r = await api("/api/racks/"+Number(csvBtn.dataset.csvRack)); }
      catch (error) { toast(error.message, {type:"error"}); return; }
      if (r) exportCsvForRacks([r], `${r.site}_${r.name}_elevation.csv`.replace(/[^a-z0-9_.-]+/gi, "_"));
      return;
    }
    const copyIpBtn = e.target.closest("[data-copy-text]");
    if (copyIpBtn) {
      const txt = copyIpBtn.dataset.copyText;
      if (txt) copyTextToClipboard(txt, `Copied ${txt}`);
      return;
    }
    const mountDevBtn = e.target.closest("[data-mount-dev]");
    if (mountDevBtn) {
      openItemModal({ deviceId: Number(mountDevBtn.dataset.mountDev) });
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
    const snmpPollBtn = e.target.closest("[data-snmp-poll]");
    if (snmpPollBtn) {
      const devId = Number(snmpPollBtn.dataset.snmpPoll);
      setBusy(snmpPollBtn, true);
      try {
        const res = await api(`/api/snmp/devices/${devId}/poll`, J("POST", {}));
        if (res.ok) toast("SNMPv2c inventory & port status updated.", { title: "SNMP polled" });
        else toast(res.error || "SNMP poll failed.", { type: "warning", title: "SNMP poll failed" });
        await loadRacks();
      } catch (err) {
        toast(err.message, { type: "error" });
      } finally {
        setBusy(snmpPollBtn, false);
      }
      return;
    }
    const snmpSyncBtn = e.target.closest("[data-snmp-sync]");
    if (snmpSyncBtn) {
      const devId = Number(snmpSyncBtn.dataset.snmpSync);
      setBusy(snmpSyncBtn, true);
      try {
        const res = await api(`/api/snmp/devices/${devId}/sync-rack`, J("POST", {}));
        toast(res.updated ? `Synced model, serial & ports from SNMP.` : "No SNMP hardware facts available yet.", { title: "Rack synced" });
        await loadRacks();
      } catch (err) {
        toast(err.message, { type: "error" });
      } finally {
        setBusy(snmpSyncBtn, false);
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
    if (unit && PAGE === "racks") {
      hideHoverHud();
      rkSelItemId = Number(unit.dataset.item);
      renderActiveView();
    }
  }

  /* ---- Interactive Elevation Hover, Rail Highlight, Double-Click ---- */
  const rkMainEl = $("#rkMain");
  if (rkMainEl) {
    rkMainEl.addEventListener("pointerover", e => {
      if (PAGE !== "racks" || rkDrag) return;
      const slot = e.target.closest(".rk-unit, .rk-empty-u");
      if (!slot) return;
      const grid = slot.closest(".rk-grid");
      setRailHighlight(grid, Number(slot.dataset.startU), Number(slot.dataset.endU));
      if (slot.classList.contains("rk-unit")) showHoverHud(slot);
      else hideHoverHud();
    });
    rkMainEl.addEventListener("pointerout", e => {
      const prev = e.target.closest(".rk-unit, .rk-empty-u");
      if (!prev) return;
      const next = e.relatedTarget?.closest?.(".rk-unit, .rk-empty-u");
      if (next === prev) return;
      if (!next) {
        setRailHighlight(prev.closest(".rk-grid"), 0, 0);
        hideHoverHud();
      }
    });
    rkMainEl.addEventListener("pointerleave", () => {
      rkMainEl.querySelectorAll(".rk-u-lbl.hi").forEach(el => el.classList.remove("hi"));
      hideHoverHud();
    });
    rkMainEl.addEventListener("focusin", e => {
      if (PAGE !== "racks") return;
      const slot = e.target.closest(".rk-unit, .rk-empty-u");
      if (slot) setRailHighlight(slot.closest(".rk-grid"), Number(slot.dataset.startU), Number(slot.dataset.endU));
    });
    rkMainEl.addEventListener("focusout", e => {
      const slot = e.target.closest(".rk-unit, .rk-empty-u");
      if (slot) setRailHighlight(slot.closest(".rk-grid"), 0, 0);
    });
    rkMainEl.addEventListener("dblclick", e => {
      if (PAGE !== "racks" || !canWrite()) return;
      const unit = e.target.closest(".rk-unit[data-item]");
      if (!unit) return;
      hideHoverHud();
      const it = findItem(Number(unit.dataset.item));
      if (it) openItemModal({ item: it });
    });
    window.addEventListener("scroll", () => { if (PAGE === "racks") hideHoverHud(); }, true);
  }

  /* ---- Top-level toolbar & header controls ---- */
  $o("#rkAddBtn").onclick = () => openRackModal(null);
  $o("#rkMountBtn").onclick = () => openItemModal();
  $o("#rkPrint").onclick = () => downloadRackPdf(activeRack(), $("#rkPrint"), rkFace, rkTopDown ? "down" : "up");
  $o("#rkCsv").onclick = () => {
    const rack = activeRack();
    if (rack) exportCsvForRacks([rack], `${rack.site}_${rack.name}_elevation.csv`.replace(/[^a-z0-9_.-]+/gi, "_"));
  };

  // Submenu 1 controls
  compactRack.addEventListener("change", event => {
    rkDirCollapsed = event.matches;
    if ($("#rkDirBtn")) renderActiveView();
  });
  $o("#rkDirBtn").onclick = () => { rkDirCollapsed = !rkDirCollapsed; renderActiveView(); };
  $o("#rkQ").oninput = e => { rkSearch = e.target.value; searchRacks(); };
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
    syncSegActive("#rkDirFilter", "dirFlt", rkDirFilter);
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
    loadRacks();
  };
  $o("#rkRackPick").onchange = e => {
    const id = Number(e.target.value);
    if (!id) return;
    rkId = id;
    rkSelItemId = null;
    loadRacks();
  };
  $o("#rkFaceSeg").addEventListener("click", e => {
    const b = e.target.closest("[data-face]");
    if (!b) return;
    rkFace = b.dataset.face;
    syncSegActive("#rkFaceSeg", "face", rkFace);
    renderActiveView();
  });
  $o("#rkOrderBtn").onclick = () => {
    rkTopDown = !rkTopDown;
    renderActiveView();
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
      loadRacks();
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

  // Submenu 2 controls (Sites & Racks)
  $o("#rkSitesQ").oninput = e => { sitesQ = e.target.value; PAGES.rackSites = 1; searchRacks(); };
  $o("#rkSitesFlt").addEventListener("click", e => {
    const b = e.target.closest("[data-flt]");
    if (!b) return;
    sitesFlt = b.dataset.flt;
    PAGES.rackSites = 1;
    syncSegActive("#rkSitesFlt", "flt", sitesFlt);
    loadRacks();
  });
  $o("#rkSitesSort").onchange = e => { sitesSort = e.target.value; PAGES.rackSites = 1; loadRacks(); };
  $o("#rkSitesView").addEventListener("click", e => {
    const b = e.target.closest("[data-view]");
    if (!b) return;
    sitesView = b.dataset.view;
    PAGES.rackSites = 1;
    syncSegActive("#rkSitesView", "view", sitesView);
    loadRacks();
  });
  $o("#rkSitesCsv").onclick = async () => {
    if (!rkState || !rkState.racks.length) return;
    try {
      const {matchedRacks} = filterSitesAndRacks(await api("/api/racks?view=export"));
      exportCsvForRacks(matchedRacks, "vault_sites_racks.csv");
    }catch(e){toast(e.message,{type:"error"})}
  };

  // Submenu 3 controls (Mounted Equipment)
  $o("#rkEqTab").addEventListener("click", e => {
    const b = e.target.closest("[data-tab]");
    if (!b) return;
    eqTab = b.dataset.tab;
    PAGES.rackEquip = 1;
    syncSegActive("#rkEqTab", "tab", eqTab);
    loadRacks();
  });
  $o("#rkEqQ").oninput = e => { eqQ = e.target.value; PAGES.rackEquip = 1; searchRacks(); };
  $o("#rkEqSite").onchange = e => { eqSite = e.target.value; eqRack = "all"; PAGES.rackEquip = 1; loadRacks(); };
  $o("#rkEqRack").onchange = e => { eqRack = e.target.value; PAGES.rackEquip = 1; loadRacks(); };
  $o("#rkEqLayer").onchange = e => { eqLayer = e.target.value; PAGES.rackEquip = 1; loadRacks(); };
  $o("#rkEqLink").onchange = e => { eqLink = e.target.value; PAGES.rackEquip = 1; loadRacks(); };
  $o("#rkEqFace").onchange = e => { eqFace = e.target.value; PAGES.rackEquip = 1; loadRacks(); };
  $o("#rkEqCsv").onclick = async () => {
    if (!rkState) return;
    let rows;
    try{rows=filteredEquipmentRows((await api("/api/racks?view=export")).racks)}
    catch(e){toast(e.message,{type:"error"});return}
    const lines = [CSV_ITEM_HDR.map(csvCell).join(",")];
    rows.forEach(({ rack, item: it }) => lines.push(itemCsvRow(rack, it)));
    triggerCsvDownload(lines, "vault_rack_equipment.csv");
  };

  // Submenu 4 controls (Capacity & Power)
  $o("#rkCapQ").oninput = e => { capQ = e.target.value; PAGES.rackCap = 1; searchRacks(); };
  $o("#rkCapSite").onchange = e => { capSite = e.target.value; PAGES.rackCap = 1; loadRacks(); };
  $o("#rkCapTier").addEventListener("click", e => {
    const b = e.target.closest("[data-tier]");
    if (!b) return;
    capTier = b.dataset.tier;
    PAGES.rackCap = 1;
    syncSegActive("#rkCapTier", "tier", capTier);
    loadRacks();
  });
  $o("#rkCapCsv").onclick = async () => {
    if (!rkState) return;
    let pool;
    try { pool = filteredCapacityRacks((await api("/api/racks?view=export")).racks); }
    catch (e) { toast(e.message, {type:"error"}); return; }
    const hdr = ["Site", "Rack", "Room", "Height_U", "Occupied_U", "Free_U", "U_Utilization_Pct", "Power_W", "Power_Budget_W", "Power_Pct", "Mounted_Units", "Linked_Devices"];
    const lines = [hdr.map(csvCell).join(",")];
    pool.forEach(r => {
      const st = r.stats;
      lines.push([
        r.site, r.name, r.room, r.u_height, st.occupied_u, st.free_u, st.utilization_pct,
        st.power_w, r.power_budget_w || 0, st.power_pct ?? "", st.item_count, st.linked_devices,
      ].map(csvCell).join(","));
    });
    triggerCsvDownload(lines, "vault_rack_capacity_power.csv");
  };

  // Bind delegated actions on all 4 subpage body containers
  ["#rkMain", "#rkSitesBody", "#rkEqBody", "#rkCapTable"].forEach(sel => {
    $o(sel).addEventListener("click", handleRackActions);
  });

  /* ---- HTML5 Drag & Drop on 2D Elevation (#rkMain) ---- */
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
    hideHoverHud();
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
      renderActiveView();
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

  itemDlg?.addEventListener("close",()=>{
    clearTimeout(directoryTimer);
    editorState=null;
    editorRequest++;
    slotRequest++;
  });
  /* ---- Dialog form listeners ---- */
  itemFrm?.elements.rack_id.addEventListener("change", async e => {
    if (rkEditItemId != null || !editorState) return;
    const id=Number(e.target.value), seq=++slotRequest, state=editorState;
    const submit=itemFrm.querySelector("[type=submit]");
    submit.disabled=true;
    try{
      const target=await api("/api/racks/"+id);
      if(seq!==slotRequest||editorState!==state)return;
      state.racks=state.racks.map(r=>r.id===id?target:r);
      itemFrm.elements.start_u.value=nextFreeForForm(target,Number(itemFrm.elements.u_size.value||1),
                                                      itemFrm.elements.face.value);
    }catch(error){
      if(seq===slotRequest && editorState===state){
        e.target.value="";
        toast(error.message,{type:"error"});
      }
    }finally{
      if(seq===slotRequest || !editorState)submit.disabled=false;
    }
  });

  itemFrm?.elements.category.addEventListener("change", e => {
    if (rkEditItemId != null) return;
    const meta = editorState?.categories?.[e.target.value];
    if (!meta) return;
    itemFrm.elements.u_size.value = meta.default_u;
    itemFrm.elements.port_count.value = meta.default_ports;
  });

  itemFrm?.elements.device_id.addEventListener("change", e => {
    const id = Number(e.target.value);
    if (!id) return;
    applyDeviceDefaultsToItemForm(id, itemFrm.elements, { overwrite: rkEditItemId == null });
    if (rkEditItemId == null && editorState) {
      const target = editorState.racks.find(r => r.id === Number(itemFrm.elements.rack_id.value));
      if (target) {
        itemFrm.elements.start_u.value = nextFreeForForm(
          target,
          Number(itemFrm.elements.u_size.value || 1),
          itemFrm.elements.face.value
        );
      }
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
      vendor: f.vendor ? f.vendor.value.trim() : "",
      model_name: f.model_name.value.trim(),
      mgmt_ip: f.mgmt_ip ? f.mgmt_ip.value.trim() : "",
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

  window.loadRacks = loadRacks;
  window.renderRackSubpage = loadRacks;
})();
