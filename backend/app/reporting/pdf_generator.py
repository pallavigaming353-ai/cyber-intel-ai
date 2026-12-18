"""Zero-dependency pure-Python PDF 1.4 case report generator for CYBER INTEL AI.

Produces deterministic, multi-page, standards-compliant PDF case intelligence
reports containing:
- Case metadata & lawful purpose
- Executive Intelligence Quality Summary (verified facts, indicators, hypotheses,
  duplicates, contradictions)
- Chronological OSINT runs & source-backed findings with per-finding SHA-256 hashes,
  source URLs, reliability tiers, confidence labels, and verification status
- Entity relationship summary
- Mandatory legal, compliance, and false-positive limitations notice
"""

from __future__ import annotations

import textwrap
from typing import Any


def _pdf_escape(text: str) -> str:
    """Escape characters for PDF literal strings using safe ASCII encoding."""
    safe = (text or "").encode("ascii", "replace").decode("ascii")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_lines(text: str, width: int = 92) -> list[str]:
    out: list[str] = []
    for para in (text or "").splitlines() or [""]:
        if not para.strip():
            out.append("")
        else:
            out.extend(textwrap.wrap(para, width=width, break_long_words=True, break_on_hyphens=False))
    return out or [""]


def render_case_report_pdf(
    *,
    export_id: str,
    generated_at: str,
    exported_by_officer_id: str,
    case: dict[str, Any],
    runs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    contradictions: list[dict[str, Any]],
    graph_summary: dict[str, Any],
    limitations_notice: str,
) -> bytes:
    """Render a multi-page PDF 1.4 byte stream for an authorised case report."""
    # Each line item is (text, font_tag, font_size, leading)
    # font_tag: "F1" = Helvetica, "F2" = Helvetica-Bold
    lines: list[tuple[str, str, int, int]] = []

    def add_heading(title: str) -> None:
        lines.append(("", "F1", 9, 6))
        lines.append((title.upper(), "F2", 11, 16))
        lines.append(("-" * 88, "F1", 8, 10))

    def add_kv(label: str, value: Any) -> None:
        wrapped = _wrap_lines(f"{label}: {value}", width=94)
        for i, w in enumerate(wrapped):
            lines.append((w, "F2" if i == 0 else "F1", 9, 13))

    def add_body(text: str, *, bold: bool = False, size: int = 9, width: int = 94) -> None:
        for w in _wrap_lines(text, width=width):
            lines.append((w, "F2" if bold else "F1", size, size + 4))

    # Header block
    lines.append(("CYBER INTEL AI - AUTHORISED OSINT INVESTIGATION REPORT", "F2", 14, 20))
    lines.append(("One Platform. Multiple Intelligence Sources. Smarter Investigations.", "F1", 9, 14))
    lines.append(("=" * 88, "F1", 8, 12))

    add_kv("Export ID", export_id)
    add_kv("Generated At (UTC)", generated_at)
    add_kv("Exported By Officer ID", exported_by_officer_id)
    add_kv("Case ID", case.get("case_id"))
    add_kv("Case Reference (FIR / Diary)", case.get("case_reference"))
    add_kv("Case Title", case.get("title"))
    add_kv("Target Identifier", f"{case.get('identifier_type')} : {case.get('identifier_value')}")
    add_kv("Case Status", case.get("status"))
    add_kv("Lawful Purpose", case.get("lawful_purpose"))

    # Executive Intelligence Quality Summary
    add_heading("1. Intelligence Quality Summary")
    cls_counts = {"verified_fact": 0, "indicator": 0, "hypothesis": 0}
    ver_counts = {"verified": 0, "unverified": 0, "rejected": 0}
    dup_count = 0
    for f in findings:
        cls_key = f.get("evidence_classification", "indicator")
        cls_counts[cls_key] = cls_counts.get(cls_key, 0) + 1
        v_key = f.get("verification_status", "unverified")
        ver_counts[v_key] = ver_counts.get(v_key, 0) + 1
        if f.get("is_duplicate"):
            dup_count += 1

    add_body(
        f"OSINT Runs Executed: {len(runs)} | Total Findings: {len(findings)} | "
        f"Duplicate Findings Flagged: {dup_count} | Contradictions Detected: {len(contradictions)}"
    )
    add_body(
        f"Classification Breakdown -> Verified Facts: {cls_counts['verified_fact']} | "
        f"Indicators: {cls_counts['indicator']} | Hypotheses: {cls_counts['hypothesis']}"
    )
    add_body(
        f"Officer Verification Status -> Verified: {ver_counts['verified']} | "
        f"Unverified: {ver_counts['unverified']} | Rejected: {ver_counts['rejected']}"
    )
    add_body(
        f"Entity Relationship Graph -> Nodes: {graph_summary.get('node_count', 0)} | "
        f"Relationships (Edges): {graph_summary.get('edge_count', 0)}"
    )

    # Contradictions
    if contradictions:
        add_heading("2. Cross-Source Contradictions & Discrepancies")
        for idx, c in enumerate(contradictions, start=1):
            add_body(
                f"[{idx}] ({str(c.get('severity', 'medium')).upper()}) {c.get('type')}: {c.get('description')}",
                bold=True,
            )
            add_body(f"    Related Finding IDs: {', '.join(c.get('finding_ids', []))}", size=8)

    # Source-Backed Findings
    add_heading("3. Source-Backed Evidence Findings & Integrity Hashes")
    if not findings:
        add_body("No OSINT findings recorded for this case at export time.")
    else:
        for idx, f in enumerate(findings, start=1):
            dup_tag = " [DUPLICATE]" if f.get("is_duplicate") else ""
            add_body(
                f"[{idx}] {f.get('finding_id')} | {f.get('module')}/{f.get('category')} | "
                f"Status: {str(f.get('data_status', '')).upper()}{dup_tag}",
                bold=True,
            )
            add_body(f"    Source: {f.get('source_name')} ({f.get('source_reliability', 'N/A')})", size=8)
            add_body(f"    Evidence URL: {f.get('source_url')}", size=8)
            add_body(
                f"    Collected: {f.get('collected_at')} | Class: {f.get('evidence_classification')} | "
                f"Confidence: {f.get('confidence')} | Officer Verification: {f.get('verification_status')}",
                size=8,
            )
            add_body(f"    Evidence SHA-256: {f.get('evidence_sha256', 'N/A')}", size=8)
            add_body(f"    Summary: {f.get('summary')}", size=9)
            if f.get("match_reasoning"):
                add_body(f"    Reasoning: {f.get('match_reasoning')}", size=8)
            for warn in (f.get("false_positive_warnings") or [])[:2]:
                add_body(f"    Caution: {warn}", size=8)
            lines.append(("", "F1", 8, 5))

    # Legal & Limitations Notice
    add_heading("4. Legal Compliance, Limitations & Chain-of-Custody Notice")
    add_body(limitations_notice)
    add_body(
        "This report was generated strictly from publicly accessible OSINT sources under lawful "
        "investigation authority. Username, email, phone, or IP matches are technical indicators only "
        "and MUST NOT be treated as standalone proof of individual identity or criminality without "
        "independent officer corroboration."
    )

    # Paginate into Letter pages (612 x 792 pt, margins 48 pt top/bottom/left/right)
    page_width = 612
    page_height = 792
    top_y = 744
    bottom_y = 56
    pages: list[list[tuple[str, str, int, int]]] = []
    current_page: list[tuple[str, str, int, int]] = []
    y = top_y

    for item in lines:
        leading = item[3]
        if y - leading < bottom_y and current_page:
            pages.append(current_page)
            current_page = []
            y = top_y
        current_page.append((item[0], item[1], item[2], y))
        y -= leading
    if current_page:
        pages.append(current_page)
    if not pages:
        pages.append([("Empty report", "F1", 10, top_y)])

    # Build PDF objects
    # 1: Catalog, 2: Pages, 3: Font F1 (Helvetica), 4: Font F2 (Helvetica-Bold)
    # Per page i: content stream obj = 5 + 2*i, page obj = 6 + 2*i
    objects: list[bytes] = []
    page_obj_nums: list[int] = []
    total_pages = len(pages)

    for i, page_lines in enumerate(pages):
        content_obj_num = 5 + 2 * i
        page_obj_num = 6 + 2 * i
        page_obj_nums.append(page_obj_num)

        cmds = ["BT"]
        for text, font_tag, font_size, pos_y in page_lines:
            if text:
                cmds.append(f"/{font_tag} {font_size} Tf")
                cmds.append(f"1 0 0 1 48 {pos_y} Tm")
                cmds.append(f"({_pdf_escape(text)}) Tj")
        # Footer with Export ID and Page number
        footer = f"CYBER INTEL AI | Export {export_id} | Case {case.get('case_id')} | Page {i + 1} of {total_pages}"
        cmds.append("/F1 8 Tf")
        cmds.append("1 0 0 1 48 30 Tm")
        cmds.append(f"({_pdf_escape(footer)}) Tj")
        cmds.append("ET")
        stream_bytes = "\n".join(cmds).encode("ascii")

        content_obj = (
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        page_obj = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_width} {page_height}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_obj_num} 0 R >>"
        ).encode("ascii")
        objects.append(content_obj)
        objects.append(page_obj)

    kids_str = " ".join(f"{n} 0 R" for n in page_obj_nums)
    header_objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{kids_str}] /Count {total_pages} >>".encode("ascii"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
    ]
    all_objs = header_objs + objects

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_num, body in enumerate(all_objs, start=1):
        offsets.append(len(buf))
        buf.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        buf.extend(body)
        buf.extend(b"\nendobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(all_objs) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        (
            f"trailer\n<< /Size {len(all_objs) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)
