"""Core static triage analyzer for Android APK archives."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import date
import hashlib
import math
from pathlib import Path, PurePosixPath
import re
from urllib.parse import urlparse
import xml.etree.ElementTree as ET
import zipfile

from apk_static_triage.axml import AxmlParseError, is_binary_xml, parse_axml
from apk_static_triage.rules import (
    ANDROID_NS,
    BENIGN_HTTP_HOSTS,
    ENTROPY_ASSIGN_RE,
    HTTP_URL_PATTERN,
    PLACEHOLDER_SUBSTRINGS,
    RISKY_PERMISSIONS,
    SECRET_RULES,
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SCANNABLE_EXTENSIONS = {".xml", ".json", ".properties", ".txt", ".cfg", ".conf", ".ini", ".js", ".html", ".dex"}
MAX_ZIP_RATIO = 100.0
CHUNK_SIZE = 512 * 1024
CHUNK_OVERLAP = 512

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
    deep_links: list[str] = field(default_factory=list)
    package_name: str = ""
    manifest_mode: str = ""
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
            "manifest_mode": self.manifest_mode,
            "entry_count": self.entry_count,
            "dex_count": self.dex_count,
            "native_abis": self.native_abis,
            "signed_entries": self.signed_entries,
            "permissions": self.permissions,
            "deep_links": self.deep_links,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _redact(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "***"
    return f"{value[:4]}...{value[-4:]}"


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(p in low for p in PLACEHOLDER_SUBSTRINGS):
        return True
    if len(set(low)) <= 2:
        return True
    return False


def _extract_strings(data: bytes) -> str:
    parts: list[str] = []
    for m in ASCII_STR_RE.finditer(data):
        parts.append(m.group(0).decode("ascii", errors="ignore"))
    for m in UTF16_STR_RE.finditer(data):
        parts.append(m.group(0).decode("utf-16le", errors="ignore"))
    return "\n".join(parts)


def _attr(elem: ET.Element, name: str) -> str:
    return elem.attrib.get(f"{ANDROID_NS}{name}") or elem.attrib.get(name, "")


def _parse_xml_any(data: bytes) -> tuple[ET.Element, str]:
    stripped = data.lstrip()
    if stripped.startswith(b"<"):
        return ET.fromstring(data), "xml"
    if is_binary_xml(data):
        return parse_axml(data), "axml"
    raise AxmlParseError("unknown xml format")


def _analyze_manifest_tree(root: ET.Element) -> tuple[str, list[str], list[str], list[Finding]]:
    findings: list[Finding] = []
    permissions: list[str] = []
    deep_links: list[str] = []
    package_name = root.attrib.get("package", "")

    for elem in root.findall("uses-permission"):
        perm = _attr(elem, "name")
        if perm:
            permissions.append(perm)

    app = root.find("application")
    if app is not None:
        if _attr(app, "debuggable").lower() == "true":
            findings.append(
                Finding(
                    rule_id="MAN-001",
                    category="manifest",
                    severity="high",
                    title="App is debuggable",
                    location="AndroidManifest.xml",
                    detail="android:debuggable=true lets attackers attach debuggers and dump app memory",
                )
            )
        if _attr(app, "allowBackup").lower() == "true":
            findings.append(
                Finding(
                    rule_id="MAN-002",
                    category="manifest",
                    severity="medium",
                    title="Device backups enabled",
                    location="AndroidManifest.xml",
                    detail="android:allowBackup=true can expose private app data via adb/backups",
                )
            )
        if _attr(app, "usesCleartextTraffic").lower() == "true":
            findings.append(
                Finding(
                    rule_id="MAN-003",
                    category="manifest",
                    severity="medium",
                    title="Cleartext HTTP traffic allowed",
                    location="AndroidManifest.xml",
                    detail="android:usesCleartextTraffic=true permits unencrypted http calls",
                )
            )
        if _attr(app, "testOnly").lower() == "true":
            findings.append(
                Finding(
                    rule_id="MAN-004",
                    category="manifest",
                    severity="low",
                    title="Build marked testOnly",
                    location="AndroidManifest.xml",
                    detail="android:testOnly=true usually means a dev/non-release build",
                )
            )

        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for comp in app.findall(tag):
                name = _attr(comp, "name") or "<unnamed>"
                exported_raw = _attr(comp, "exported").lower()
                guard_perm = _attr(comp, "permission")
                intent_filters = comp.findall("intent-filter")

                is_launcher = False
                for flt in intent_filters:
                    actions = {_attr(a, "name") for a in flt.findall("action")}
                    cats = {_attr(c, "name") for c in flt.findall("category")}
                    if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                        is_launcher = True
                    if "android.intent.action.VIEW" in actions:
                        for data_el in flt.findall("data"):
                            scheme = _attr(data_el, "scheme")
                            host = _attr(data_el, "host")
                            if not scheme:
                                continue
                            uri = f"{scheme}://{host}" if host else f"{scheme}://"
                            deep_links.append(uri)
                            if scheme.lower() not in {"http", "https"}:
                                findings.append(
                                    Finding(
                                        rule_id="DL-001",
                                        category="deeplink",
                                        severity="info",
                                        title="Custom URI scheme deep link",
                                        location="AndroidManifest.xml",
                                        detail=f"{name} handles {uri} (check for intent spoofing / hijacking)",
                                    )
                                )
                            if host in {"*", ".*"}:
                                findings.append(
                                    Finding(
                                        rule_id="DL-002",
                                        category="deeplink",
                                        severity="low",
                                        title="Wildcard deep-link host",
                                        location="AndroidManifest.xml",
                                        detail=f"{name} accepts {uri}",
                                    )
                                )

                if exported_raw == "true":
                    if not guard_perm and not is_launcher:
                        sev = "high" if tag in {"provider", "service", "receiver"} else "medium"
                        note = "exported without android:permission guard"
                    else:
                        sev = "low" if not is_launcher else "info"
                        note = f"exported=true (permission={guard_perm})" if guard_perm else "exported launcher activity"
                    findings.append(
                        Finding(
                            rule_id="MAN-005",
                            category="manifest",
                            severity=sev,
                            title=f"Exported {tag} component",
                            location="AndroidManifest.xml",
                            detail=f"{name}: {note}",
                        )
                    )
                elif not exported_raw and intent_filters and not is_launcher:
                    findings.append(
                        Finding(
                            rule_id="MAN-006",
                            category="manifest",
                            severity="low",
                            title=f"Implicitly exported {tag} (intent-filter without exported attr)",
                            location="AndroidManifest.xml",
                            detail=f"{name} has an intent-filter and omits android:exported",
                        )
                    )

    return package_name, sorted(set(permissions)), sorted(set(deep_links)), findings


def _analyze_network_security_config(data: bytes, location: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        root, _mode = _parse_xml_any(data)
    except (ET.ParseError, AxmlParseError) as exc:
        findings.append(
            Finding(
                rule_id="NSC-000",
                category="network",
                severity="info",
                title="Could not parse network_security_config.xml",
                location=location,
                detail=str(exc),
            )
        )
        return findings

    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag in {"base-config", "domain-config"}:
            if elem.attrib.get("cleartextTrafficPermitted", "").lower() == "true":
                findings.append(
                    Finding(
                        rule_id="NSC-001",
                        category="network",
                        severity="medium",
                        title="Network config allows cleartext traffic",
                        location=location,
                        detail=f"<{tag} cleartextTrafficPermitted=\"true\">",
                    )
                )
        elif tag == "certificates":
            if elem.attrib.get("src", "").lower() == "user":
                findings.append(
                    Finding(
                        rule_id="NSC-002",
                        category="network",
                        severity="medium",
                        title="App trusts user-installed CA certificates",
                        location=location,
                        detail="<certificates src=\"user\"> weakens TLS protection against MITM proxies",
                    )
                )
        elif tag == "pin-set":
            exp = elem.attrib.get("expiration", "").strip()
            if exp:
                try:
                    exp_date = date.fromisoformat(exp)
                    if exp_date < date.today():
                        findings.append(
                            Finding(
                                rule_id="NSC-003",
                                category="network",
                                severity="low",
                                title="Expired certificate pin-set",
                                location=location,
                                detail=f"pin-set expired on {exp}",
                            )
                        )
                except ValueError:
                    pass

    return findings


def _analyze_binary_manifest_strings(data: bytes) -> tuple[list[str], list[Finding]]:
    """Fallback heuristic if AXML parsing fails on a weird/corrupted manifest."""
    text = _extract_strings(data)
    permissions = sorted(set(re.findall(r"android\.permission\.[A-Z0-9_]+", text)))
    findings: list[Finding] = []
    if "debuggable" in text:
        findings.append(
            Finding(
                rule_id="MAN-101",
                category="manifest",
                severity="info",
                title="Binary manifest mentions 'debuggable'",
                location="AndroidManifest.xml (fallback scan)",
                detail="AXML parse failed; decode with apktool/aapt2 to verify value",
            )
        )
    if "usesCleartextTraffic" in text:
        findings.append(
            Finding(
                rule_id="MAN-102",
                category="manifest",
                severity="info",
                title="Binary manifest mentions 'usesCleartextTraffic'",
                location="AndroidManifest.xml (fallback scan)",
                detail="AXML parse failed; decode with apktool/aapt2 to verify value",
            )
        )
    return permissions, findings


def _check_permissions(permissions: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for perm in permissions:
        if perm in RISKY_PERMISSIONS:
            sev, note = RISKY_PERMISSIONS[perm]
            findings.append(
                Finding(
                    rule_id="PERM-001",
                    category="permission",
                    severity=sev,
                    title=f"Sensitive permission: {perm.rsplit('.', 1)[-1]}",
                    location="AndroidManifest.xml",
                    detail=f"{perm} - {note}",
                )
            )
    return findings


def _scan_text_for_secrets_and_urls(location: str, text: str, seen: set[tuple[str, str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, title, severity, pattern in SECRET_RULES:
        for match in pattern.finditer(text):
            raw_val = match.group(1) if match.groups() else match.group(0)
            if rule_id == "SEC-007" and _is_placeholder(raw_val):
                continue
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
                    detail=f"matched (redacted): {redacted}",
                )
            )

    for match in ENTROPY_ASSIGN_RE.finditer(text):
        val = match.group(1)
        if _is_placeholder(val):
            continue
        ent = _shannon_entropy(val)
        if ent >= 4.0:
            redacted = _redact(val)
            key = ("SEC-008", location, redacted)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id="SEC-008",
                    category="secret",
                    severity="low",
                    title="High-entropy key/token string",
                    location=location,
                    detail=f"redacted={redacted}, entropy={ent:.2f}",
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
                detail=url,
            )
        )
    return findings


def _should_scan_entry(name: str, file_size: int, max_bytes: int) -> bool:
    if file_size == 0 or file_size > max_bytes:
        return False
    lower = name.lower()
    if lower == "androidmanifest.xml":
        return True
    return PurePosixPath(lower).suffix in SCANNABLE_EXTENSIONS


def _scan_zip_entry_streaming(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    seen: set[tuple[str, str, str]],
) -> list[Finding]:
    """Read entry in chunks with overlap so we don't blow RAM on big DEX files."""
    findings: list[Finding] = []
    is_dex = info.filename.lower().endswith(".dex")
    carry = b""

    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                break
            buf = carry + chunk
            if is_dex:
                text = _extract_strings(buf)
            else:
                try:
                    text = buf.decode("utf-8")
                except UnicodeDecodeError:
                    text = _extract_strings(buf)
            findings.extend(_scan_text_for_secrets_and_urls(info.filename, text, seen))
            carry = buf[-CHUNK_OVERLAP:] if len(buf) > CHUNK_OVERLAP else buf
    return findings


def analyze_apk(path: Path, *, max_bytes: int = 16 * 1024 * 1024) -> TriageReport:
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

            if name.startswith("/") or ".." in posix.parts:
                findings.append(
                    Finding(
                        rule_id="ZIP-001",
                        category="archive",
                        severity="high",
                        title="Suspicious entry path (Zip Slip risk)",
                        location=name,
                        detail="entry has leading slash or '..' segment",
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
                        detail=f"ratio {ratio:.1f}x > {MAX_ZIP_RATIO:.0f}x",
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
                try:
                    root, mode = _parse_xml_any(data)
                    report.manifest_mode = mode
                    pkg, perms, links, man_findings = _analyze_manifest_tree(root)
                    report.package_name = pkg
                    report.permissions = perms
                    report.deep_links = links
                    findings.extend(man_findings)
                except (ET.ParseError, AxmlParseError):
                    report.manifest_mode = "fallback"
                    perms, man_findings = _analyze_binary_manifest_strings(data)
                    report.permissions = perms
                    findings.extend(man_findings)

            if name.lower().endswith("network_security_config.xml"):
                findings.extend(_analyze_network_security_config(zf.read(info), name))

            if _should_scan_entry(name, info.file_size, max_bytes):
                findings.extend(_scan_zip_entry_streaming(zf, info, seen_secrets))

    report.native_abis = sorted(abis)
    report.signed_entries.sort()

    if not has_manifest:
        findings.append(
            Finding(
                rule_id="MAN-099",
                category="manifest",
                severity="medium",
                title="AndroidManifest.xml missing from archive",
                location=str(path),
                detail="archive might not be a valid apk",
            )
        )

    if not report.signed_entries:
        findings.append(
            Finding(
                rule_id="SIG-001",
                category="signing",
                severity="info",
                title="No JAR v1 signature found in META-INF/",
                location="META-INF/",
                detail="might use v2/v3 signing only, or it's unsigned",
            )
        )

    findings.extend(_check_permissions(report.permissions))
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.location))
    report.findings = findings
    return report
