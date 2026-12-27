"""Core static triage analyzer for Android APK archives and decoded manifests."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
from pathlib import Path, PurePosixPath
import re
from urllib.parse import urlparse
import xml.etree.ElementTree as ET
import zipfile

from apk_static_triage.rules import (
    ANDROID_NS,
    BENIGN_HTTP_HOSTS,
    HTTP_URL_PATTERN,
    RISKY_PERMISSIONS,
    SECRET_RULES,
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SCANNABLE_EXTENSIONS = {".xml", ".json", ".properties", ".txt", ".cfg", ".conf", ".ini", ".js", ".html", ".dex"}
MAX_ZIP_RATIO = 100.0
ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{6,}")
UTF16_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    title: str
    location: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class TriageReport:
    target: str
    sha256: str
    size_bytes: int
    entry_count: int
    dex_count: int
    native_abis: list[str] = field(default_factory=list)
    signed_entries: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    package_name: str = ""
    findings: list[Finding] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": len(self.findings)}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, object]:
        return {
            "target": self.target,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "package_name": self.package_name,
            "entry_count": self.entry_count,
            "dex_count": self.dex_count,
            "native_abis": self.native_abis,
            "signed_entries": self.signed_entries,
            "permissions": self.permissions,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _redact(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "***"
    return f"{value[:4]}...{value[-4:]}"


def _extract_strings(data: bytes) -> str:
    parts: list[str] = []
    for m in ASCII_STR_RE.finditer(data):
        parts.append(m.group(0).decode("ascii", errors="ignore"))
    for m in UTF16_STR_RE.finditer(data):
        parts.append(m.group(0).decode("utf-16le", errors="ignore"))
    return "\n".join(parts)


def _is_plain_xml(data: bytes) -> bool:
    stripped = data.lstrip()
    return stripped.startswith(b"<")


def _analyze_plain_manifest(xml_bytes: bytes) -> tuple[str, list[str], list[Finding]]:
    findings: list[Finding] = []
    permissions: list[str] = []
    package_name = ""

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        findings.append(
            Finding(
                rule_id="MAN-000",
                category="manifest",
                severity="info",
                title="Could not parse AndroidManifest.xml as XML",
                location="AndroidManifest.xml",
                detail=str(exc),
            )
        )
        return package_name, permissions, findings

    package_name = root.attrib.get("package", "")

    for elem in root.findall("uses-permission"):
        perm = elem.attrib.get(f"{ANDROID_NS}name") or elem.attrib.get("name", "")
        if perm:
            permissions.append(perm)

    app = root.find("application")
    if app is not None:
        if app.attrib.get(f"{ANDROID_NS}debuggable", "").lower() == "true":
            findings.append(
                Finding(
                    rule_id="MAN-001",
                    category="manifest",
                    severity="high",
                    title="Application is marked debuggable",
                    location="AndroidManifest.xml",
                    detail="android:debuggable=\"true\" allows attaching debuggers and inspecting runtime memory/data.",
                )
            )
        if app.attrib.get(f"{ANDROID_NS}allowBackup", "").lower() == "true":
            findings.append(
                Finding(
                    rule_id="MAN-002",
                    category="manifest",
                    severity="medium",
                    title="Application allows device backups",
                    location="AndroidManifest.xml",
                    detail="android:allowBackup=\"true\" may expose private app data via adb/backup extraction.",
                )
            )
        if app.attrib.get(f"{ANDROID_NS}usesCleartextTraffic", "").lower() == "true":
            findings.append(
                Finding(
                    rule_id="MAN-003",
                    category="manifest",
                    severity="medium",
                    title="Cleartext HTTP traffic is permitted",
                    location="AndroidManifest.xml",
                    detail="android:usesCleartextTraffic=\"true\" permits unencrypted HTTP requests.",
                )
            )
        if app.attrib.get(f"{ANDROID_NS}testOnly", "").lower() == "true":
            findings.append(
                Finding(
                    rule_id="MAN-004",
                    category="manifest",
                    severity="low",
                    title="Application is flagged testOnly",
                    location="AndroidManifest.xml",
                    detail="android:testOnly=\"true\" indicates a non-production build.",
                )
            )

        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for comp in app.findall(tag):
                name = comp.attrib.get(f"{ANDROID_NS}name") or comp.attrib.get("name", "<unnamed>")
                exported = comp.attrib.get(f"{ANDROID_NS}exported", "").lower()
                if exported == "true":
                    sev = "medium" if tag in {"provider", "service", "receiver"} else "low"
                    findings.append(
                        Finding(
                            rule_id="MAN-005",
                            category="manifest",
                            severity=sev,
                            title=f"Exported {tag} component",
                            location="AndroidManifest.xml",
                            detail=f"{name} has android:exported=\"true\"; verify caller permission checks and input validation.",
                        )
                    )

    return package_name, sorted(set(permissions)), findings


def _analyze_binary_manifest_strings(data: bytes) -> tuple[list[str], list[Finding]]:
    """Best-effort heuristic scan on binary AXML when decoded XML is not available."""
    text = _extract_strings(data)
    permissions = sorted(set(re.findall(r"android\.permission\.[A-Z0-9_]+", text)))
    findings: list[Finding] = []
    if "debuggable" in text:
        findings.append(
            Finding(
                rule_id="MAN-101",
                category="manifest",
                severity="info",
                title="Binary manifest references 'debuggable' attribute",
                location="AndroidManifest.xml (binary AXML)",
                detail="Decode with apktool or aapt2 to verify whether android:debuggable is true.",
            )
        )
    if "usesCleartextTraffic" in text:
        findings.append(
            Finding(
                rule_id="MAN-102",
                category="manifest",
                severity="info",
                title="Binary manifest references 'usesCleartextTraffic'",
                location="AndroidManifest.xml (binary AXML)",
                detail="Decode with apktool or aapt2 to verify whether cleartext traffic is enabled.",
            )
        )
    return permissions, findings


def _check_permissions(permissions: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for perm in permissions:
        if perm in RISKY_PERMISSIONS:
            sev, rationale = RISKY_PERMISSIONS[perm]
            findings.append(
                Finding(
                    rule_id="PERM-001",
                    category="permission",
                    severity=sev,
                    title=f"Sensitive permission: {perm.rsplit('.', 1)[-1]}",
                    location="AndroidManifest.xml",
                    detail=f"{perm} — {rationale}",
                )
            )
    return findings


def _scan_text_for_secrets_and_urls(location: str, text: str, seen: set[tuple[str, str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, title, severity, pattern in SECRET_RULES:
        for match in pattern.finditer(text):
            raw_val = match.group(1) if match.groups() else match.group(0)
            redacted = _redact(raw_val)
            key = (rule_id, location, redacted)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    category="secret",
                    severity=severity,
                    title=title,
                    location=location,
                    detail=f"Matched value (redacted): {redacted}",
                )
            )

    for match in HTTP_URL_PATTERN.finditer(text):
        url = match.group(0).rstrip(".,);]")
        host = (urlparse(url).hostname or "").lower()
        if any(host == benign or host.endswith(f".{benign}") for benign in BENIGN_HTTP_HOSTS):
            continue
        key = ("NET-001", location, url)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            Finding(
                rule_id="NET-001",
                category="network",
                severity="low",
                title="Hardcoded cleartext HTTP URL",
                location=location,
                detail=f"URL: {url}",
            )
        )
    return findings


def _should_scan_entry(name: str, file_size: int, max_bytes: int) -> bool:
    if file_size == 0 or file_size > max_bytes:
        return False
    lower = name.lower()
    if lower == "androidmanifest.xml":
        return True
    suffix = PurePosixPath(lower).suffix
    return suffix in SCANNABLE_EXTENSIONS


def analyze_apk(path: Path, *, max_bytes: int = 5 * 1024 * 1024) -> TriageReport:
    """Run static security triage on an APK/ZIP archive."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    report = TriageReport(
        target=str(path),
        sha256=_sha256_file(path),
        size_bytes=path.stat().st_size,
        entry_count=0,
        dex_count=0,
    )
    findings: list[Finding] = []
    seen_secrets: set[tuple[str, str, str]] = set()
    abis: set[str] = set()
    has_manifest = False

    with zipfile.ZipFile(path, "r") as zf:
        infos = zf.infolist()
        report.entry_count = len(infos)

        for info in infos:
            name = info.filename
            posix = PurePosixPath(name)

            # Archive safety checks
            if name.startswith("/") or ".." in posix.parts:
                findings.append(
                    Finding(
                        rule_id="ZIP-001",
                        category="archive",
                        severity="high",
                        title="Suspicious archive entry path (Zip Slip risk)",
                        location=name,
                        detail="Entry contains an absolute path or '..' traversal segment.",
                    )
                )
            if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_ZIP_RATIO:
                ratio = info.file_size / info.compress_size
                findings.append(
                    Finding(
                        rule_id="ZIP-002",
                        category="archive",
                        severity="medium",
                        title="Unusually high compression ratio",
                        location=name,
                        detail=f"Compression ratio {ratio:.1f}x exceeds {MAX_ZIP_RATIO:.0f}x threshold.",
                    )
                )

            if re.fullmatch(r"classes\d*\.dex", name):
                report.dex_count += 1

            if name.startswith("lib/") and name.endswith(".so") and len(posix.parts) >= 3:
                abis.add(posix.parts[1])

            if name.upper().startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                report.signed_entries.append(name)

            if name == "AndroidManifest.xml":
                has_manifest = True
                data = zf.read(info)
                if _is_plain_xml(data):
                    pkg, perms, man_findings = _analyze_plain_manifest(data)
                    report.package_name = pkg
                    report.permissions = perms
                    findings.extend(man_findings)
                else:
                    perms, man_findings = _analyze_binary_manifest_strings(data)
                    report.permissions = perms
                    findings.extend(man_findings)

            if _should_scan_entry(name, info.file_size, max_bytes):
                data = zf.read(info)
                if name.lower().endswith(".dex"):
                    text = _extract_strings(data)
                else:
                    try:
                        text = data.decode("utf-8")
                    except UnicodeDecodeError:
                        text = _extract_strings(data)
                findings.extend(_scan_text_for_secrets_and_urls(name, text, seen_secrets))

    report.native_abis = sorted(abis)
    report.signed_entries.sort()

    if not has_manifest:
        findings.append(
            Finding(
                rule_id="MAN-099",
                category="manifest",
                severity="medium",
                title="AndroidManifest.xml not found in archive",
                location=str(path),
                detail="This archive may not be a valid APK.",
            )
        )

    if not report.signed_entries:
        findings.append(
            Finding(
                rule_id="SIG-001",
                category="signing",
                severity="info",
                title="No JAR v1 signature block found in META-INF/",
                location="META-INF/",
                detail="APK may use v2/v3 APK Signature Scheme only, or may be unsigned.",
            )
        )

    findings.extend(_check_permissions(report.permissions))
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.location))
    report.findings = findings
    return report
