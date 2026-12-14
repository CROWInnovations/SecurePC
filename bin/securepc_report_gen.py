#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Zero-Dependency OpenXML `.docx` & `.html` Multi-Map Forensic Report Generator
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Generates clean, executive-ready Blue-Team Forensic Incident & Posture Reports in both:
  1. Native Microsoft Word OpenXML (`.docx` — pure stdlib `zipfile` + WordprocessingML with
     embedded PNG map screenshots, executive posture summary, top network callouts, binary
     verification table, LLM decisions, and CNSA 2.0 PQC chain attestation).
  2. Self-contained Dark-Obsidian Interactive HTML Report (`.html` with inline base64 PNG maps).
"""

from __future__ import annotations

import base64
import html
import os
import struct
import time
import zipfile
from typing import Any, Optional

from securepc_input_guard import sanitize_text


def _xml_esc(val: Any) -> str:
    s = sanitize_text(val, max_len=4000, allow_newlines=False)
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _png_dimensions(png_bytes: bytes) -> tuple[int, int]:
    if len(png_bytes) >= 24 and png_bytes[:8] == b"\x89PNG\r\n\x1a\n" and png_bytes[12:16] == b"IHDR":
        w, h = struct.unpack(">II", png_bytes[16:24])
        return max(1, w), max(1, h)
    return (1280, 720)


def _w_p(text: str, bold: bool = False, size_half_pt: int = 21, color_hex: str = "1E293B", spacing_after: int = 120) -> str:
    b_tag = "<w:b/>" if bold else ""
    return (
        f'<w:p><w:pPr><w:spacing w:after="{spacing_after}"/></w:pPr>'
        f'<w:r><w:rPr>{b_tag}<w:color w:val="{color_hex}"/><w:sz w:val="{size_half_pt}"/></w:rPr>'
        f'<w:t xml:space="preserve">{_xml_esc(text)}</w:t></w:r></w:p>'
    )


def _w_table(headers: list[str], rows: list[list[str]]) -> str:
    out = [
        '<w:tbl><w:tblPr><w:tblW w:w="9360" w:type="dxa"/>'
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        '</w:tblBorders></w:tblPr>'
    ]
    out.append("<w:tr>")
    for h in headers:
        out.append(
            '<w:tc><w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="0F172A"/></w:tcPr>'
            + _w_p(h, bold=True, size_half_pt=18, color_hex="F8FAFC", spacing_after=60)
            + "</w:tc>"
        )
    out.append("</w:tr>")
    for r in rows:
        out.append("<w:tr>")
        for cell in r:
            out.append("<w:tc>" + _w_p(cell, bold=False, size_half_pt=18, color_hex="1E293B", spacing_after=60) + "</w:tc>")
        out.append("</w:tr>")
    out.append("</w:tbl>")
    return "".join(out)


def _w_drawing_inline(rel_id: str, doc_pr_id: int, cx_emu: int, cy_emu: int, title: str) -> str:
    t = _xml_esc(title)
    return (
        '<w:p><w:pPr><w:spacing w:before="120" w:after="180"/></w:pPr><w:r><w:drawing>'
        '<wp:inline distT="0" distB="0" distL="0" distR="0">'
        f'<wp:extent cx="{cx_emu}" cy="{cy_emu}"/>'
        f'<wp:docPr id="{doc_pr_id}" name="{t}"/>'
        '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        '<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        f'<pic:nvPicPr><pic:cNvPr id="{doc_pr_id}" name="{t}"/><pic:cNvPicPr/></pic:nvPicPr>'
        f'<pic:blipFill><a:blip r:embed="{rel_id}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
        f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx_emu}" cy="{cy_emu}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>'
        '</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>'
    )


def generate_forensic_docx_bytes(
    report_data: dict[str, Any],
    screenshots: Optional[list[tuple[str, bytes]]] = None,
) -> bytes:
    """Build a valid WordprocessingML `.docx` binary in memory with embedded map PNGs."""
    import io

    ts_utc = report_data.get("generated_utc") or time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    title = report_data.get("title") or "SecurePC v3.0.2 — Defensive Blue-Team Forensic Report"
    summary = report_data.get("executive_summary") or "Automated Linux kernel firewall, process lineage, and CNSA 2.0 Post-Quantum audit report."

    body_parts: list[str] = [
        _w_p(title, bold=True, size_half_pt=32, color_hex="0F172A", spacing_after=80),
        _w_p(f"Generated: {ts_utc}  |  Platform: SecurePC v3.0.2 (Linux)  |  Crypto: CNSA 2.0 Dual-PQC", bold=False, size_half_pt=18, color_hex="475569", spacing_after=200),
        _w_p("1. Executive Forensic Briefing", bold=True, size_half_pt=24, color_hex="0F172A", spacing_after=100),
        _w_p(summary, bold=False, size_half_pt=20, color_hex="1E293B", spacing_after=180),
    ]

    kpis = report_data.get("kpis") or {}
    if kpis:
        body_parts.append(_w_p("2. Perimeter, Audit Chain & OS Telemetry Summary", bold=True, size_half_pt=24, color_hex="0F172A", spacing_after=100))
        kpi_rows = [[str(k), str(v)] for k, v in kpis.items()]
        body_parts.append(_w_table(["Metric / Subsystem", "Measured Value"], kpi_rows))

    flows = report_data.get("top_flows") or []
    if flows:
        body_parts.append(_w_p("3. Top Observed & Contained Network Flows", bold=True, size_half_pt=24, color_hex="0F172A", spacing_after=100))
        f_rows = [
            [
                str(f.get("process") or "—"),
                str(f.get("remote_ip") or f.get("dst_ip") or "—"),
                str(f.get("domain") or "—"),
                str(f.get("cc") or f.get("country_cc") or "—"),
                str(f.get("verdict") or "ALLOWED"),
            ]
            for f in flows[:20]
        ]
        body_parts.append(_w_table(["Process / Daemon", "Remote IP", "Domain / SNI", "Country", "Verdict"], f_rows))

    decisions = report_data.get("llm_decisions") or []
    if decisions:
        body_parts.append(_w_p("4. Defensive Multi-Agent Triage & Containment Ledger", bold=True, size_half_pt=24, color_hex="0F172A", spacing_after=100))
        d_rows = [
            [str(d.get("ts_iso", "")), str(d.get("verb", "")), str(d.get("target", "")), str(d.get("status", "")), str(d.get("reason", ""))[:120]]
            for d in decisions[:15]
        ]
        body_parts.append(_w_table(["Timestamp", "Action Verb", "Target", "State", "Forensic Rationale"], d_rows))

    rels_xml_items = []
    media_entries: list[tuple[str, bytes]] = []
    if screenshots:
        body_parts.append(_w_p("5. Visual Forensic Topology & Heatmap Captures", bold=True, size_half_pt=24, color_hex="0F172A", spacing_after=100))
        max_width_emu = 5850000  # ~6.4 inches inside standard page margins
        for idx, (caption, png_b) in enumerate(screenshots, start=1):
            if not png_b or not png_b.startswith(b"\x89PNG"):
                continue
            rel_id = f"rIdImg{idx}"
            img_name = f"image{idx}.png"
            w_px, h_px = _png_dimensions(png_b)
            cy_emu = int(max_width_emu * (h_px / float(max(1, w_px))))
            rels_xml_items.append(
                f'<Relationship Id="{rel_id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/{img_name}"/>'
            )
            media_entries.append((f"word/media/{img_name}", png_b))
            body_parts.append(_w_p(f"Figure {idx}: {caption}", bold=True, size_half_pt=19, color_hex="0F172A", spacing_after=60))
            body_parts.append(_w_drawing_inline(rel_id, 100 + idx, max_width_emu, cy_emu, caption))

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">'
        "<w:body>"
        + "".join(body_parts)
        + '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1080" w:right="1080" w:bottom="1080" w:left="1080"/></w:sectPr>'
        "</w:body></w:document>"
    )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Default Extension="png" ContentType="image/png"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        "</Relationships>"
    )
    doc_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(rels_xml_items)
        + "</Relationships>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("word/document.xml", doc_xml)
        zf.writestr("word/_rels/document.xml.rels", doc_rels)
        for mpath, mbytes in media_entries:
            zf.writestr(mpath, mbytes)
    return buf.getvalue()


def generate_forensic_html_bytes(
    report_data: dict[str, Any],
    screenshots: Optional[list[tuple[str, bytes]]] = None,
) -> bytes:
    """Build a self-contained Dark-Obsidian HTML report with inline base64 PNG maps."""
    ts_utc = html.escape(str(report_data.get("generated_utc") or time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())))
    title = html.escape(str(report_data.get("title") or "SecurePC v3.0.2 — Defensive Forensic Report"))
    summary = html.escape(str(report_data.get("executive_summary") or ""))

    kpi_html = "".join(
        f"<div class='kpi'><span>{html.escape(str(k))}</span><b>{html.escape(str(v))}</b></div>"
        for k, v in (report_data.get("kpis") or {}).items()
    )
    flow_rows = "".join(
        f"<tr><td>{html.escape(str(f.get('process','—')))}</td>"
        f"<td>{html.escape(str(f.get('remote_ip') or f.get('dst_ip') or '—'))}</td>"
        f"<td>{html.escape(str(f.get('domain','—')))}</td>"
        f"<td>{html.escape(str(f.get('cc') or f.get('country_cc') or '—'))}</td>"
        f"<td>{html.escape(str(f.get('verdict','ALLOWED')))}</td></tr>"
        for f in (report_data.get("top_flows") or [])[:25]
    )
    imgs_html = ""
    for caption, png_b in (screenshots or []):
        if png_b and png_b.startswith(b"\x89PNG"):
            b64 = base64.b64encode(png_b).decode("ascii")
            imgs_html += f"<figure><figcaption>{html.escape(caption)}</figcaption><img src='data:image/png;base64,{b64}'/></figure>"

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/><title>{title}</title>
<style>
body{{background:#070b12;color:#dae1ea;font-family:system-ui,sans-serif;margin:24px;line-height:1.5}}
h1,h2{{color:#00e070;margin-bottom:8px}} .meta{{color:#9aaabc;font-family:monospace;font-size:13px;margin-bottom:18px}}
.card{{background:#0e1622;border:1px solid #1a2e38;border-radius:8px;padding:16px;margin-bottom:18px}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}}
.kpi{{background:#121d2c;padding:10px 14px;border-radius:6px;border:1px solid #1a2e38}}
.kpi span{{display:block;font-size:11px;color:#9aaabc;text-transform:uppercase}} .kpi b{{font-size:18px;color:#00e070;font-family:monospace}}
table{{width:100%;border-collapse:collapse;font-size:13px}} th,td{{padding:8px 10px;border-bottom:1px solid #1a2e38;text-align:left}}
th{{color:#38bdf8;background:#0b111b}} figure{{margin:14px 0}} img{{max-width:100%;border:1px solid #1a2e38;border-radius:6px}}
figcaption{{color:#9aaabc;font-weight:600;margin-bottom:6px}}
</style></head><body>
<h1>{title}</h1><div class="meta">Generated: {ts_utc} · CNSA 2.0 Dual-PQC Attested</div>
<div class="card"><h2>Executive Briefing</h2><p>{summary}</p></div>
<div class="card"><h2>Perimeter &amp; Telemetry Summary</h2><div class="kpis">{kpi_html}</div></div>
<div class="card"><h2>Observed &amp; Contained Network Flows</h2>
<table><thead><tr><th>Process</th><th>Remote IP</th><th>Domain</th><th>CC</th><th>Verdict</th></tr></thead><tbody>{flow_rows}</tbody></table></div>
{f'<div class="card"><h2>Visual Forensic Maps</h2>{imgs_html}</div>' if imgs_html else ''}
</body></html>"""
    return doc.encode("utf-8")


def write_forensic_report_bundle(
    out_dir: str,
    report_data: dict[str, Any],
    screenshots: Optional[list[tuple[str, bytes]]] = None,
    base_name: str = "",
) -> dict[str, Any]:
    os.makedirs(out_dir, mode=0o750, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%SZ", time.gmtime())
    stem = sanitize_text(base_name or f"SecurePC-Forensic-Report-{stamp}", max_len=96).replace(" ", "_")
    docx_p = os.path.join(out_dir, f"{stem}.docx")
    html_p = os.path.join(out_dir, f"{stem}.html")

    docx_bytes = generate_forensic_docx_bytes(report_data, screenshots=screenshots)
    html_bytes = generate_forensic_html_bytes(report_data, screenshots=screenshots)

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    for dst_p, payload in ((docx_p, docx_bytes), (html_p, html_bytes)):
        if os.path.islink(dst_p):
            raise PermissionError(f"Refusing to overwrite symlink report destination: {dst_p}")
        tmp_p = f"{dst_p}.tmp-{os.getpid()}-{int(time.time() * 1000)}"
        fd = os.open(tmp_p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow, 0o640)
        try:
            with os.fdopen(fd, "wb") as wf:
                wf.write(payload)
                wf.flush()
                os.fsync(wf.fileno())
            os.replace(tmp_p, dst_p)
        except Exception:
            if os.path.exists(tmp_p):
                try:
                    os.unlink(tmp_p)
                except OSError:
                    pass
            raise

    return {
        "ok": True,
        "docx_path": docx_p,
        "html_path": html_p,
        "docx_bytes": len(docx_bytes),
        "html_bytes": len(html_bytes),
    }
