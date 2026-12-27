"""Report formatters for terminal text, JSON, and Markdown."""

from __future__ import annotations

import json
from apk_static_triage.analyzer import TriageReport


def format_text(report: TriageReport) -> str:
    lines = [
        f"Target      : {report.target}",
        f"Package     : {report.package_name or 'n/a (binary or missing)'}",
        f"SHA-256     : {report.sha256}",
        f"Size        : {report.size_bytes} bytes ({report.entry_count} entries, {report.dex_count} DEX)",
        f"Native ABIs : {', '.join(report.native_abis) if report.native_abis else 'none'}",
        f"Signing (v1): {', '.join(report.signed_entries) if report.signed_entries else 'none detected'}",
        "-" * 72,
    ]
    if not report.findings:
        lines.append("No findings triggered.")
    else:
        for f in report.findings:
            lines.append(f"[{f.severity.upper():8}] {f.rule_id} ({f.category}): {f.title}")
            lines.append(f"           Location: {f.location}")
            lines.append(f"           Detail  : {f.detail}")

    s = report.summary()
    lines.append("-" * 72)
    lines.append(
        f"Summary: total={s['total']} "
        f"(critical={s['critical']}, high={s['high']}, medium={s['medium']}, low={s['low']}, info={s['info']})"
    )
    return "\n".join(lines)


def format_json(report: TriageReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_markdown(report: TriageReport) -> str:
    lines = [
        f"# APK Static Triage: `{report.target}`",
        "",
        f"- **Package:** `{report.package_name or 'n/a'}`",
        f"- **SHA-256:** `{report.sha256}`",
        f"- **Size:** {report.size_bytes} bytes ({report.entry_count} entries, {report.dex_count} DEX)",
        f"- **Native ABIs:** {', '.join(report.native_abis) if report.native_abis else 'none'}",
        "",
        "| Severity | Rule | Category | Title | Location | Detail |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in report.findings:
        title = f.title.replace("|", "\\|")
        detail = f.detail.replace("|", "\\|")
        lines.append(
            f"| {f.severity.upper()} | `{f.rule_id}` | {f.category} | "
            f"{title} | `{f.location}` | {detail} |"
        )
    return "\n".join(lines)


def format_report(report: TriageReport, fmt: str) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "markdown":
        return format_markdown(report)
    return format_text(report)
