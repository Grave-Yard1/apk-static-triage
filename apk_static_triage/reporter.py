"""Report formatters: text, json, markdown, and sarif 2.1.0."""

from __future__ import annotations

import json

from apk_static_triage import __version__
from apk_static_triage.analyzer import TriageReport

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def format_text(report: TriageReport) -> str:
    pkg = report.package_name or "n/a"
    mode = f" [{report.manifest_mode}]" if report.manifest_mode else ""
    lines = [
        f"Target      : {report.target}",
        f"Package     : {pkg}{mode}",
        f"SHA-256     : {report.sha256}",
        f"Size        : {report.size_bytes} bytes ({report.entry_count} entries, {report.dex_count} DEX)",
        f"Native ABIs : {', '.join(report.native_abis) if report.native_abis else 'none'}",
        f"Signing (v1): {', '.join(report.signed_entries) if report.signed_entries else 'none detected'}",
    ]
    if report.deep_links:
        lines.append(f"Deep Links  : {', '.join(report.deep_links)}")
    lines.append("-" * 72)

    if not report.findings:
        lines.append("Nothing flagged.")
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
        f"- **Package:** `{report.package_name or 'n/a'}` ({report.manifest_mode or 'unknown'})",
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


def format_sarif(report: TriageReport) -> str:
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for f in report.findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.title},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "note")},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "note"),
                "message": {"text": f"{f.title} - {f.detail}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "apk-static-triage",
                        "version": __version__,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_report(report: TriageReport, fmt: str) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "markdown":
        return format_markdown(report)
    if fmt == "sarif":
        return format_sarif(report)
    return format_text(report)
