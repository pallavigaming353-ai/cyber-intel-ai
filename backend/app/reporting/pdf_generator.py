"""Zero-dependency pure-Python PDF 1.4 & JSON investigation report generator."""

from __future__ import annotations

import hashlib
import json
import textwrap
from typing import Any


def _pdf_escape(text: str) -> str:
    safe = (text or "").encode("ascii", "replace").decode("ascii")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_lines(text: str, width: int = 92) -> list[str]:
    out: list[str] = []
    for para in (text or "").splitlines() or [""]:
        if not para.strip():
            out.append("")
        else:
            out.extend(
                textwrap.wrap(para, width=width, break_long_words=True, break_on_hyphens=False)
            )
    return out or [""]


def build_json_report(
    *,
    report_id: str,
    generated_at: str,
    generated_by_officer_id: str,
    case: dict[str, Any],
    runs: list[dict[str, Any]],
    observations: list[dict[str, Any]],
    evidence: list[dict[str, Any]],
    graph: dict[str, Any],
    timeline: list[dict[str, Any]],
) -> dict[str, Any]:
    unverified = [o for o in observations if o.get("verification_status") == "unverified"]
    mock_count = sum(1 for o in observations if o.get("source_type") == "mock")
    limitations = sorted({str(o.get("limitations", "")).strip() for o in observations if o.get("limitations")})
    body: dict[str, Any] = {
        "report_id": report_id,
        "generated_at": generated_at,
        "generated_by_officer_id": generated_by_officer_id,
        "case": case,
        "scope": {
            "identifier_type": case.get("identifier_type"),
            "identifier_value": case.get("identifier_value"),
            "lawful_purpose": case.get("lawful_purpose"),
        },
        "summary": {
            "total_runs": len(runs),
            "total_observations": len(observations),
            "unverified_observations": len(unverified),
            "mock_observations": mock_count,
            "evidence_artifacts": len(evidence),
            "entities": len(graph.get("nodes", [])),
            "relationships": len(graph.get("edges", [])),
            "timeline_events": len(timeline),
        },
        "runs": runs,
        "observations": observations,
        "evidence": evidence,
        "entity_graph": graph,
        "timeline": timeline,
        "unverified_leads": [
            {
                "id": o["id"],
                "provider_name": o["provider_name"],
                "summary": o["summary"],
                "confidence": o["confidence"],
                "source_url": o["source_url"],
            }
            for o in unverified[:100]
        ],
        "limitations": limitations
        + [
            "OSINT observations reflect publicly accessible sources at retrieval time only.",
            "Shared hosting, CDN IPs, or reused usernames do NOT prove common ownership or criminal responsibility.",
        ],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    body["integrity_sha256"] = hashlib.sha256(canonical).hexdigest()
    return body


def render_case_report_pdf(report_data: dict[str, Any]) -> bytes:
    """Render a deterministic, standards-compliant multi-page PDF 1.4 report."""
    case = report_data["case"]
    summary = report_data["summary"]
    lines: list[str] = [
        "CYBER INTEL AI — AUTHORISED OSINT INVESTIGATION REPORT",
        "=" * 70,
        f"Report ID: {report_data['report_id']}",
        f"Generated At (UTC): {report_data['generated_at']}",
        f"Exported By Officer ID: {report_data['generated_by_officer_id']}",
        f"Integrity SHA-256: {report_data.get('integrity_sha256', '')}",
        "",
        "1. CASE DETAILS & SCOPE",
        f"Case ID: {case.get('case_id')}  |  Reference: {case.get('case_reference')}",
        f"Title: {case.get('title')}",
        f"Status: {case.get('status')}  |  Owner: {case.get('owner_officer_id')}",
        f"Target: {case.get('identifier_type')} = {case.get('identifier_value')}",
        f"Lawful Purpose: {case.get('lawful_purpose')}",
        "",
        "2. SUMMARY",
        (
            f"Runs: {summary['total_runs']} | Observations: {summary['total_observations']} "
            f"(Unverified: {summary['unverified_observations']}, Mock: {summary['mock_observations']}) | "
            f"Evidence: {summary['evidence_artifacts']} | Entities: {summary['entities']} | "
            f"Links: {summary['relationships']}"
        ),
        "",
        "3. PROVIDERS EXECUTED",
    ]
    for run in report_data["runs"]:
        lines.append(
            f"- {run['run_id']} | {run['identifier_type']}={run['identifier_value']} | "
            f"status={run['status']} | mock={run['use_mock']}"
        )
        for ex in run.get("provider_executions", []):
            lines.append(
                f"    * {ex['provider_name']}: {ex['status']} ({ex['observation_count']} obs, {ex['duration_ms']}ms)"
                + (f" [{ex['error_message']}]" if ex.get("error_message") else "")
            )

    lines.extend(["", "4. OBSERVATIONS & PROVENANCE"])
    for obs in report_data["observations"][:80]:
        tag = "[MOCK] " if obs.get("source_type") == "mock" else ""
        lines.append(
            f"- {tag}[{obs['confidence'].upper()}/{obs['verification_status']}] "
            f"{obs['provider_name']} ({obs['data_status']}): {obs['summary']}"
        )
        lines.append(
            f"    Source: {obs['source_name']} | {obs['source_url']} | {obs['retrieved_at']}"
        )
        if obs.get("evidence_sha256"):
            lines.append(f"    SHA-256: {obs['evidence_sha256']}")

    lines.extend(["", "5. EVIDENCE ARTIFACTS"])
    for ev in report_data["evidence"][:50]:
        dup = f" (DUP of {ev['duplicate_of_evidence_id']})" if ev.get("is_duplicate") else ""
        lines.append(
            f"- {ev['evidence_id']}{dup} | {ev['artifact_name']} | {ev['byte_size']}B | SHA-256: {ev['sha256_hash']}"
        )

    lines.extend(["", "6. ENTITY RELATIONSHIPS"])
    for edge in report_data["entity_graph"].get("edges", [])[:50]:
        lines.append(
            f"- [{edge['match_strength']}] {edge['relation_type']} | {edge['explanation']}"
        )

    lines.extend(["", "7. TIMELINE"])
    for ev in report_data["timeline"][:50]:
        lines.append(f"- {ev['event_time']} | {ev['source_name']} | {ev['summary']}")

    lines.extend(["", "8. LIMITATIONS & LEGAL NOTICE"])
    for lim in report_data.get("limitations", []):
        lines.append(f"- {lim}")

    wrapped: list[str] = []
    for raw in lines:
        wrapped.extend(_wrap_lines(raw, width=90))

    lines_per_page = 48
    pages = [wrapped[i : i + lines_per_page] for i in range(0, max(1, len(wrapped)), lines_per_page)]

    # Build PDF 1.4 objects
    objs: list[bytes] = []

    def add_obj(data: bytes) -> int:
        objs.append(data)
        return len(objs)

    catalog_id = add_obj(b"")  # placeholder 1
    pages_id = add_obj(b"")  # placeholder 2
    font_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    page_ids: list[int] = []
    for page_lines in pages:
        stream_parts = ["BT", "/F1 9 Tf", "40 756 Td", "14 TL"]
        for pl in page_lines:
            stream_parts.append(f"({_pdf_escape(pl)}) Tj T*")
        stream_parts.append("ET")
        stream_bytes = "\n".join(stream_parts).encode("ascii")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        pid = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>".encode(
                "ascii"
            )
        )
        page_ids.append(pid)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objs[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    objs[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for idx, obj in enumerate(objs, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(obj)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)
