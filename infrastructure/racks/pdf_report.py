"""Vector Engineering Rack Elevation PDF generator (ReportLab, zero system packages required)."""
from datetime import datetime
import io
import re
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

_XML_CTRL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def escape(text):
    return _xml_escape(_XML_CTRL_CHARS.sub("", str(text or "")))

from django.conf import settings
from django.utils import timezone
from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.platypus import Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_INK = "#0f172a"
_MUTE = "#475569"
_LINE = "#cbd5e1"
_BLUE = "#1d4ed8"
_BLUE_D = "#1e3a8a"
_SOFT = "#f8fafc"
_FRAME = "#1e293b"
_FRAME_TOP = "#0f172a"

_GROUP_ACCENT = {
    "network": "#2563eb",
    "security": "#d97706",
    "compute": "#7c3aed",
    "passive": "#0891b2",
    "power": "#059669",
}
_GROUP_FILL = {
    "network": "#eff6ff",
    "security": "#fffbeb",
    "compute": "#f5f3ff",
    "passive": "#ecfeff",
    "power": "#ecfdf5",
}
_CAT_SHORT = {
    "switch": "SW",
    "router": "RTR",
    "firewall": "FW",
    "olt": "OLT",
    "server": "SRV",
    "odf": "ODF",
    "patch": "CAT",
    "cable": "MGR",
    "pdu": "PDU",
    "ups": "UPS",
    "other": "EQP",
}


def _c(hex_):
    return colors.HexColor(hex_)


def _safe_filename(site, name):
    s = re.sub(r"[^A-Za-z0-9_-]+", "_", (site or "site").strip()).strip("_") or "site"
    n = re.sub(r"[^A-Za-z0-9_-]+", "_", (name or "rack").strip()).strip("_") or "rack"
    return f"{s[:40]}_{n[:40]}_elevation.pdf"


def _logo_path():
    base_dir = Path(settings.BASE_DIR) if settings.configured else Path(__file__).resolve().parents[2]
    p = base_dir / "presentation" / "static" / "img" / "bdren-logo.png"
    return str(p) if p.exists() else None


def _now_label():
    dt = timezone.localtime() if settings.configured else datetime.now()
    return dt.strftime("%d %b %Y, %H:%M")


def _clip(text, max_chars):
    t = str(text or "").strip()
    if len(t) <= max_chars:
        return t
    return t[: max(1, max_chars - 1)].rstrip() + "…"


def _draw_cabinet(rack, side, width, u_h, top_down=True):
    """Build one scalable ReportLab vector Drawing of a 19-inch EIA-310 rack face."""
    u_height = max(4, int(rack["u_height"]))
    hdr_h = 6.5 * mm
    ftr_h = 5.0 * mm
    bay_h = u_height * u_h
    total_h = hdr_h + bay_h + ftr_h
    rail_w = 8.5 * mm
    bay_x = rail_w
    bay_w = width - 2 * rail_w

    d = Drawing(width, total_h)

    # Outer chassis backdrop & borders
    d.add(Rect(0, 0, width, total_h, fillColor=_c("#ffffff"), strokeColor=_c(_FRAME), strokeWidth=1.2, rx=2, ry=2))
    d.add(Rect(0, total_h - hdr_h, width, hdr_h, fillColor=_c(_FRAME_TOP), strokeWidth=0))
    d.add(Rect(0, 0, width, ftr_h, fillColor=_c(_FRAME), strokeWidth=0))

    # Header text
    side_label = "REAR ELEVATION" if side == "rear" else "FRONT ELEVATION"
    hdr_txt = _clip(f"{rack['name'].upper()} · {u_height}U · {side_label}", int(width / 2.2))
    order_txt = f"U{u_height} -> U01" if top_down else f"U01 -> U{u_height}"
    d.add(String(3.2 * mm, total_h - hdr_h + 2.1 * mm, hdr_txt, fontName="Helvetica-Bold", fontSize=6.8, fillColor=colors.white))
    d.add(String(width - 3.2 * mm, total_h - hdr_h + 2.1 * mm, order_txt, fontName="Courier-Bold", fontSize=6.6, fillColor=_c("#93c5fd"), textAnchor="end"))

    # Footer text
    foot_txt = f"19\" EIA-310 · {rack.get('depth_mm', 1000)} mm"
    d.add(String(3.2 * mm, 1.6 * mm, foot_txt, fontName="Helvetica", fontSize=6.0, fillColor=_c("#cbd5e1")))
    d.add(String(width - 3.2 * mm, 1.6 * mm, "BdREN VAULT DCIM", fontName="Helvetica-Bold", fontSize=6.0, fillColor=_c("#93c5fd"), textAnchor="end"))

    # Left & Right EIA rails background + Light blueprint bay background
    bay_y0 = ftr_h
    d.add(Rect(0, bay_y0, rail_w, bay_h, fillColor=_c("#1e293b"), strokeWidth=0))
    d.add(Rect(width - rail_w, bay_y0, rail_w, bay_h, fillColor=_c("#1e293b"), strokeWidth=0))
    d.add(Rect(bay_x, bay_y0, bay_w, bay_h, fillColor=_c("#f8fafc"), strokeWidth=0))

    # Partition visible items for this face
    used_u = set()
    visible_items = []
    for it in rack.get("items", []):
        if it["face"] == side or it["face"] == "both":
            visible_items.append(it)
            for u in range(it["start_u"], min(u_height, it["end_u"]) + 1):
                used_u.add(u)

    def u_bottom_y(u_slot):
        # Returns the bottom Y coordinate of single 1U slot u_slot (1..u_height)
        idx_from_bottom = (u_slot - 1) if top_down else (u_height - u_slot)
        return bay_y0 + idx_from_bottom * u_h

    rail_fs = min(6.2, max(4.5, u_h * 0.56))
    for u in range(1, u_height + 1):
        y = u_bottom_y(u)
        # Slot horizontal divider
        d.add(Line(0, y, width, y, strokeColor=_c("#334155"), strokeWidth=0.35))
        d.add(Line(bay_x, y, bay_x + bay_w, y, strokeColor=_c("#e2e8f0"), strokeWidth=0.45))

        lbl = f"{u:02d}"
        col = _c("#f1f5f9") if u in used_u else _c("#94a3b8")
        ly = y + (u_h - rail_fs) * 0.42
        d.add(String(rail_w / 2, ly, lbl, fontName="Courier-Bold", fontSize=rail_fs, fillColor=col, textAnchor="middle"))
        d.add(String(width - rail_w / 2, ly, lbl, fontName="Courier-Bold", fontSize=rail_fs, fillColor=col, textAnchor="middle"))
        if u not in used_u and bay_w > 60 * mm:
            d.add(String(bay_x + 2.5 * mm, ly, f"U{lbl} free", fontName="Courier", fontSize=max(4.4, rail_fs - 0.8), fillColor=_c("#cbd5e1")))

    # Top divider under header
    d.add(Line(0, bay_y0 + bay_h, width, bay_y0 + bay_h, strokeColor=_c("#475569"), strokeWidth=0.6))

    # Draw mounted units
    pad_x = 1.2 * mm
    pad_y = 0.28 * mm
    badge_w = 7.2 * mm
    for it in visible_items:
        start_u = max(1, min(u_height, it["start_u"]))
        end_u = max(start_u, min(u_height, it["end_u"]))
        span_u = end_u - start_u + 1
        y1 = u_bottom_y(start_u) if top_down else u_bottom_y(end_u)
        box_x = bay_x + pad_x
        box_y = y1 + pad_y
        box_w = bay_w - 2 * pad_x
        box_h = span_u * u_h - 2 * pad_y

        grp = it.get("group") or "network"
        accent = _GROUP_ACCENT.get(grp, _BLUE)
        fill = _GROUP_FILL.get(grp, "#f1f5f9")
        is_ghost = side == "rear" and it.get("face") == "both"

        rect_kwargs = {
            "fillColor": _c("#f8fafc" if is_ghost else fill),
            "strokeColor": _c("#94a3b8" if is_ghost else accent),
            "strokeWidth": 0.65 if is_ghost else 0.75,
            "rx": 1.2,
            "ry": 1.2,
        }
        if is_ghost:
            rect_kwargs["strokeDashArray"] = [2.2, 1.5]
        d.add(Rect(box_x, box_y, box_w, box_h, **rect_kwargs))
        # Left category accent bar
        d.add(Rect(box_x, box_y, 1.8, box_h, fillColor=_c("#94a3b8" if is_ghost else accent), strokeWidth=0))

        # Category badge pill
        bh = min(box_h - 0.8, 3.2 * mm)
        by = box_y + (box_h - bh) / 2
        d.add(Rect(box_x + 3.0, by, badge_w, bh, fillColor=_c("#64748b" if is_ghost else accent), strokeWidth=0, rx=1, ry=1))
        cat_code = _CAT_SHORT.get(it.get("category"), "EQP")
        badge_fs = min(5.2, max(4.0, bh * 0.62))
        d.add(String(box_x + 3.0 + badge_w / 2, by + (bh - badge_fs) * 0.32, cat_code, fontName="Helvetica-Bold", fontSize=badge_fs, fillColor=colors.white, textAnchor="middle"))

        # Right engineering readout (Watts / Ports / Full depth)
        right_txt = ""
        if is_ghost:
            right_txt = "Full depth"
        elif it.get("power_w"):
            right_txt = f"{it['power_w']:,}W"
        elif it.get("port_count"):
            right_txt = f"{it['port_count']}p"

        right_fs = min(5.8, max(4.5, u_h * 0.56))
        right_w = stringWidth(right_txt, "Courier-Bold", right_fs) + 3.5 if right_txt else 0
        if right_txt:
            d.add(String(box_x + box_w - 2.2, box_y + (box_h - right_fs) * 0.42, right_txt, fontName="Courier-Bold", fontSize=right_fs, fillColor=_c(_MUTE), textAnchor="end"))

        # Main label + sub-info (exact PDF glyph width measurements prevent text collisions)
        tx_x = box_x + 3.0 + badge_w + 2.5
        avail_w = max(18, (box_x + box_w - 2.2 - right_w) - tx_x - 2.0)
        lbl_fs = min(6.6, max(4.8, u_h * 0.60))
        sub_fs = min(5.4, max(4.2, u_h * 0.48))

        def clip_to_w(text, font_name, fs, limit_w):
            t = str(text or "").strip()
            if not t or stringWidth(t, font_name, fs) <= limit_w:
                return t
            ell_w = stringWidth("…", font_name, fs)
            lo, hi = 0, len(t)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if stringWidth(t[:mid], font_name, fs) + ell_w <= limit_w:
                    lo = mid
                else:
                    hi = mid - 1
            return (t[: max(1, lo)].rstrip() + "…") if lo > 0 else ""

        dev = it.get("device")
        ip_str = it.get("display_ip") or it.get("mgmt_ip") or (dev["ip"] if dev else "")
        vendor_str = str(it.get("vendor") or "").strip()
        raw_model = str(it.get("model_name") or "").strip()
        if vendor_str and raw_model and not raw_model.lower().startswith(vendor_str.lower()):
            model_str = f"{vendor_str} {raw_model}"
        else:
            model_str = raw_model or vendor_str or it.get("category_label") or ""
        u_span = f"U{start_u}" if span_u == 1 else f"U{start_u}-U{end_u}"

        if span_u >= 2 and box_h >= 6.4 * mm:
            # 2-line rich chassis block
            top_y = box_y + box_h * 0.55
            bot_y = box_y + box_h * 0.22
            d.add(String(tx_x, top_y, clip_to_w(it["label"], "Helvetica-Bold", lbl_fs, avail_w), fontName="Helvetica-Bold", fontSize=lbl_fs, fillColor=_c(_MUTE if is_ghost else _INK)))
            sub = " · ".join([p for p in (ip_str, model_str, u_span) if p])
            d.add(String(tx_x, bot_y, clip_to_w(sub, "Courier", sub_fs, avail_w), fontName="Courier", fontSize=sub_fs, fillColor=_c(_MUTE)))
        else:
            # Compact 1U single line: exact glyph measurement avoids uppercase overlap with IP
            base_y = box_y + (box_h - lbl_fs) * 0.42
            name_limit = avail_w * 0.64 if (ip_str and avail_w > 34 * mm) else avail_w
            name_txt = clip_to_w(it["label"], "Helvetica-Bold", lbl_fs, name_limit)
            d.add(String(tx_x, base_y, name_txt, fontName="Helvetica-Bold", fontSize=lbl_fs, fillColor=_c(_MUTE if is_ghost else _INK)))
            if ip_str and avail_w > 34 * mm:
                name_w = stringWidth(name_txt, "Helvetica-Bold", lbl_fs)
                ip_x = tx_x + name_w + 4.5
                rem_w = (tx_x + avail_w) - ip_x
                if rem_w >= 16 * mm:
                    d.add(String(ip_x, base_y + 0.3, clip_to_w(ip_str, "Courier", sub_fs, rem_w), fontName="Courier", fontSize=sub_fs, fillColor=_c(_MUTE)))

    return d


def build_rack_pdf(rack, *, face="auto", top_down=True, generated_by=""):
    """Generate a vector A4 engineering elevation & equipment schedule PDF for one rack."""
    buf = io.BytesIO()
    page_w, page_h = A4
    margin = 14 * mm
    usable_w = page_w - 2 * margin

    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=margin,
        rightMargin=margin,
        topMargin=13 * mm,
        bottomMargin=14 * mm,
        title=f"{rack['site']} - {rack['name']} Rack Elevation",
        author="BdREN VAULT",
    )

    base = getSampleStyleSheet()
    s_ban_title = ParagraphStyle("banTitle", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=16, leading=19, textColor=colors.white)
    s_ban_sub = ParagraphStyle("banSub", parent=base["Normal"], fontName="Helvetica", fontSize=9.2, leading=12.5, textColor=_c("#dbeafe"))
    s_kpi_val = ParagraphStyle("kpiVal", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=14, leading=17, textColor=_c(_INK))
    s_kpi_lbl = ParagraphStyle("kpiLbl", parent=base["Normal"], fontName="Helvetica", fontSize=7.8, leading=10, textColor=_c(_MUTE))
    s_h2 = ParagraphStyle("rkH2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, leading=14, textColor=_c(_INK), spaceBefore=0, spaceAfter=5)
    s_small = ParagraphStyle("rkSmall", parent=base["Normal"], fontName="Helvetica", fontSize=8.2, leading=11, textColor=_c(_MUTE))
    s_cell = ParagraphStyle("rkCell", parent=base["Normal"], fontName="Helvetica", fontSize=8.0, leading=10.5, textColor=_c(_INK))
    s_cell_b = ParagraphStyle("rkCellB", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=8.0, leading=10.5, textColor=_c(_INK))
    s_cell_m = ParagraphStyle("rkCellM", parent=base["Normal"], fontName="Courier", fontSize=7.6, leading=10.0, textColor=_c(_INK))
    s_note = ParagraphStyle("rkNote", parent=base["Normal"], fontName="Helvetica", fontSize=8.5, leading=12, textColor=_c(_INK))

    now_str = _now_label()
    by_str = f" · By {escape(generated_by)}" if generated_by else ""
    room_str = f" · {escape(rack['room'])}" if rack.get("room") else ""

    # 1. Branded Top Banner
    logo = _logo_path()
    logo_cell = Image(logo, width=14.5 * mm, height=9.3 * mm) if logo else Paragraph("VAULT", s_ban_title)
    banner = Table(
        [[
            logo_cell,
            [
                Paragraph(f"{escape(rack['name'])} &mdash; {rack['u_height']}U Elevation Sheet", s_ban_title),
                Paragraph(
                    f"{escape(rack['site'])}{room_str} · {rack.get('depth_mm', 1000)} mm · {escape(now_str)}{by_str}",
                    s_ban_sub,
                ),
            ],
        ]],
        colWidths=[22 * mm, usable_w - 22 * mm],
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), colors.white),
        ("BACKGROUND", (1, 0), (1, 0), _c(_BLUE)),
        ("ALIGN", (0, 0), (0, 0), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("BOX", (0, 0), (-1, -1), 0.75, _c(_BLUE_D)),
    ]))

    # 2. 4 KPI Summary Tiles
    st = rack["stats"]
    pwr_str = f"{st['power_w']:,} / {rack['power_budget_w']:,} W" if rack.get("power_budget_w") else f"{st['power_w']:,} W"
    pwr_sub = f"{st['power_pct']}% of budget" if st.get("power_pct") is not None else "Estimated draw"
    kpis = [
        ("U CAPACITY USED", f"{st['occupied_u']} / {rack['u_height']} U", f"{st['utilization_pct']}% occupied", _BLUE),
        ("AVAILABLE SPACE", f"{st['free_u']} U", "Free rack slots", "#0891b2"),
        ("MOUNTED HARDWARE", f"{st['item_count']} unit{'s' if st['item_count'] != 1 else ''}", f"{st['linked_devices']} linked to VAULT", "#7c3aed"),
        ("ESTIMATED POWER", pwr_str, pwr_sub, "#059669"),
    ]
    gap = 3 * mm
    tile_w = (usable_w - 3 * gap) / 4
    kpi_cells = []
    kpi_widths = []
    for idx, (lbl, val, sub, col_hex) in enumerate(kpis):
        inner = Table(
            [
                [Paragraph(lbl, ParagraphStyle("kl", parent=s_kpi_lbl, textColor=_c(col_hex), fontName="Helvetica-Bold"))],
                [Paragraph(escape(val), s_kpi_val)],
                [Paragraph(escape(sub), s_kpi_lbl)],
            ],
            colWidths=[tile_w - 5.5 * mm],
        )
        inner.setStyle(TableStyle([
            ("TOPPADDING", (0, 0), (-1, -1), 1),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ]))
        kpi_cells.append(inner)
        kpi_widths.append(tile_w)
        if idx < 3:
            kpi_cells.append("")
            kpi_widths.append(gap)

    kpi_row = Table([kpi_cells], colWidths=kpi_widths)
    kpi_style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
    ]
    for idx in range(4):
        c_idx = idx * 2
        kpi_style.append(("BACKGROUND", (c_idx, 0), (c_idx, 0), _c(_SOFT)))
        kpi_style.append(("BOX", (c_idx, 0), (c_idx, 0), 0.5, _c(_LINE)))
    kpi_row.setStyle(TableStyle(kpi_style))

    # 3. 2D Vector Rack Elevation (auto-scaled so 4U..60U fits cleanly on Page 1)
    has_rear = any(it.get("face") == "rear" for it in rack.get("items", []))
    if face == "both":
        sides = ["front", "rear"]
    elif face in ("front", "rear"):
        sides = [face]
    else:
        sides = ["front", "rear"] if has_rear else ["front"]

    u_h = min(4.2 * mm, max(2.45 * mm, (170 * mm) / max(4, int(rack["u_height"]))))

    # Category legend & capacity breakdown helper
    groups_meta = rack.get("groups") or {}
    groups_u = st.get("groups_u") or {}

    def swatch_label(hex_color, text, total_w, para_style, size=6.5):
        sw = Drawing(size + 2, size + 2)
        sw.add(Rect(0, 1, size, size, fillColor=_c(hex_color), strokeWidth=0, rx=1, ry=1))
        t = Table([[sw, Paragraph(text, para_style)]], colWidths=[size + 4, max(20, total_w - size - 6)])
        t.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ]))
        return t

    if len(sides) == 2:
        cab_w = (usable_w - 6 * mm) / 2
        d_front = _draw_cabinet(rack, "front", cab_w, u_h, top_down=top_down)
        d_rear = _draw_cabinet(rack, "rear", cab_w, u_h, top_down=top_down)
        elev_block = Table([[d_front, "", d_rear]], colWidths=[cab_w, 6 * mm, cab_w])
        elev_block.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ]))
    else:
        cab_w = 122 * mm
        panel_w = usable_w - cab_w - 5 * mm
        d_single = _draw_cabinet(rack, sides[0], cab_w, u_h, top_down=top_down)
        cap_rows = [[Paragraph("<b>CAPACITY BY LAYER</b>", s_small), Paragraph("<b>U</b>", s_small)]]
        for g_key, g_label in groups_meta.items():
            short_lbl = g_label.split(",")[0].split("&")[0].strip()
            cap_rows.append([
                swatch_label(_GROUP_ACCENT.get(g_key, _BLUE), escape(short_lbl), panel_w - 17 * mm, s_cell, size=6),
                Paragraph(f"<b>{groups_u.get(g_key, 0)}U</b>", ParagraphStyle("cu", parent=s_cell, alignment=2)),
            ])
        cap_rows.append([Paragraph("Available Free", s_small), Paragraph(f"<b>{st['free_u']}U</b>", ParagraphStyle("cf", parent=s_cell, alignment=2))])
        cap_tbl = Table(cap_rows, colWidths=[panel_w - 13 * mm, 13 * mm])
        cap_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), _c("#eef2fb")),
            ("LINEBELOW", (0, 0), (-1, -1), 0.35, _c(_LINE)),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("BOX", (0, 0), (-1, -1), 0.5, _c(_LINE)),
        ]))
        side_parts = [cap_tbl]
        if rack.get("notes"):
            side_parts.append(Spacer(1, 4 * mm))
            note_box = Table(
                [[Paragraph("<b>CABINET NOTES</b>", s_small)], [Paragraph(escape(_clip(rack["notes"], 400)), s_small)]],
                colWidths=[panel_w],
            )
            note_box.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), _c(_SOFT)),
                ("BOX", (0, 0), (-1, -1), 0.5, _c(_LINE)),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]))
            side_parts.append(note_box)
        elev_block = Table([[d_single, "", side_parts]], colWidths=[cab_w, 5 * mm, panel_w])
        elev_block.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ]))

    # Horizontal category legend strip
    leg_col_w = usable_w / max(1, len(groups_meta))
    leg_cells = []
    for g_key, g_label in groups_meta.items():
        short_lbl = g_label.split(",")[0].split("&")[0].strip()
        leg_cells.append(swatch_label(_GROUP_ACCENT.get(g_key, _BLUE), f"{escape(short_lbl)} ({groups_u.get(g_key, 0)}U)", leg_col_w - 2 * mm, s_small, size=7))
    legend_strip = Table([leg_cells], colWidths=[leg_col_w] * max(1, len(groups_meta)))
    legend_strip.setStyle(TableStyle([
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
    ]))

    story = [
        banner,
        Spacer(1, 4.5 * mm),
        kpi_row,
        Spacer(1, 4.5 * mm),
        elev_block,
        Spacer(1, 2.5 * mm),
        legend_strip,
    ]

    # 4. Equipment Schedule Page
    items = rack.get("items", [])
    story.append(PageBreak())
    story.append(Paragraph(f"{escape(rack['name'])} &mdash; Equipment Schedule ({len(items)} mounted)", s_h2))
    story.append(Spacer(1, 1.5 * mm))

    if items:
        col_w = [17 * mm, 12 * mm, 33 * mm, 22 * mm, 33 * mm, 24 * mm, 24 * mm, 17 * mm]
        sched_rows = [[
            Paragraph("<b>U Slot</b>", ParagraphStyle("th", parent=s_small, textColor=colors.white, fontName="Helvetica-Bold")),
            Paragraph("<b>Side</b>", ParagraphStyle("th", parent=s_small, textColor=colors.white, fontName="Helvetica-Bold")),
            Paragraph("<b>Equipment</b>", ParagraphStyle("th", parent=s_small, textColor=colors.white, fontName="Helvetica-Bold")),
            Paragraph("<b>Type</b>", ParagraphStyle("th", parent=s_small, textColor=colors.white, fontName="Helvetica-Bold")),
            Paragraph("<b>Model / Chassis</b>", ParagraphStyle("th", parent=s_small, textColor=colors.white, fontName="Helvetica-Bold")),
            Paragraph("<b>Management IP</b>", ParagraphStyle("th", parent=s_small, textColor=colors.white, fontName="Helvetica-Bold")),
            Paragraph("<b>Serial / S/N</b>", ParagraphStyle("th", parent=s_small, textColor=colors.white, fontName="Helvetica-Bold")),
            Paragraph("<b>Power</b>", ParagraphStyle("thr", parent=s_small, textColor=colors.white, fontName="Helvetica-Bold", alignment=2)),
        ]]
        for it in items:
            span = f"U{it['start_u']}" if it["u_size"] == 1 else f"U{it['start_u']}-U{it['end_u']}"
            dev = it.get("device")
            ip_val = it.get("display_ip") or it.get("mgmt_ip") or (dev["ip"] if dev else "")
            v_str = str(it.get("vendor") or "").strip()
            m_str = str(it.get("model_name") or "").strip()
            if v_str and m_str and not m_str.lower().startswith(v_str.lower()):
                model_disp = f"{v_str} {m_str}"
            else:
                model_disp = m_str or v_str or "-"
            sched_rows.append([
                Paragraph(f"{span} ({it['u_size']}U)", s_cell_m),
                Paragraph(escape(it["face"].title()), s_cell),
                Paragraph(escape(it["label"]), s_cell_b),
                Paragraph(escape(it.get("category_label", "")), s_cell),
                Paragraph(escape(model_disp), s_cell),
                Paragraph(escape(ip_val or "Rack-only"), s_cell_m),
                Paragraph(escape(it.get("serial_number") or "-"), s_cell_m),
                Paragraph(f"{it['power_w']:,} W" if it.get("power_w") else "-", ParagraphStyle("pr", parent=s_cell_m, alignment=2)),
            ])
        sched_tbl = Table(sched_rows, colWidths=col_w, repeatRows=1)
        sched_style = [
            ("BACKGROUND", (0, 0), (-1, 0), _c(_BLUE)),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("LINEBELOW", (0, 0), (-1, -1), 0.35, _c(_LINE)),
            ("BOX", (0, 0), (-1, -1), 0.5, _c(_LINE)),
        ]
        for idx in range(2, len(sched_rows), 2):
            sched_style.append(("BACKGROUND", (0, idx), (-1, idx), _c(_SOFT)))
        sched_tbl.setStyle(TableStyle(sched_style))
        story.append(sched_tbl)
    else:
        story.append(Paragraph("No equipment mounted in this rack.", s_note))

    if rack.get("notes"):
        story.append(Spacer(1, 5 * mm))
        story.append(Paragraph("Cabinet &amp; Feed Notes", s_h2))
        story.append(Paragraph(escape(rack["notes"]), s_note))

    item_notes = [it for it in items if it.get("notes")]
    if item_notes:
        story.append(Spacer(1, 5 * mm))
        story.append(Paragraph("Cabling &amp; Uplink Notes", s_h2))
        for it in item_notes:
            span = f"U{it['start_u']}" if it["u_size"] == 1 else f"U{it['start_u']}-U{it['end_u']}"
            story.append(Paragraph(f"<b>{escape(span)} &middot; {escape(it['label'])}:</b> {escape(it['notes'])}", s_note))
            story.append(Spacer(1, 1.5 * mm))

    foot_left = f"BdREN VAULT · Data Center Racks (DCIM) · {rack['site']} / {rack['name']}"

    def draw_footer(canvas, doc_obj):
        canvas.saveState()
        canvas.setStrokeColor(_c(_LINE))
        canvas.setLineWidth(0.5)
        canvas.line(margin, 10.5 * mm, page_w - margin, 10.5 * mm)
        canvas.setFont("Helvetica", 7.8)
        canvas.setFillColor(_c(_MUTE))
        canvas.drawString(margin, 7 * mm, _clip(foot_left, 85))
        canvas.drawRightString(page_w - margin, 7 * mm, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=draw_footer, onLaterPages=draw_footer)
    return buf.getvalue(), _safe_filename(rack.get("site"), rack.get("name"))
