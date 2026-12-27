"""Unit tests for apk-static-triage using synthetic APK fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

from apk_static_triage.analyzer import analyze_apk
from apk_static_triage.axml import (
    NO_ENTRY,
    RES_STRING_POOL_TYPE,
    RES_XML_END_ELEMENT_TYPE,
    RES_XML_START_ELEMENT_TYPE,
    RES_XML_TYPE,
    TYPE_INT_BOOLEAN,
    TYPE_STRING,
    UTF8_FLAG,
    parse_axml,
)
from apk_static_triage.cli import main
from apk_static_triage.reporter import format_markdown, format_sarif, format_text

ANDROID_URI = "http://schemas.android.com/apk/res/android"

SAMPLE_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="edu.example.demo">
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" />
    <application
        android:debuggable="true"
        android:allowBackup="true"
        android:usesCleartextTraffic="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <data android:scheme="demoapp" android:host="*" />
            </intent-filter>
        </activity>
        <receiver android:name=".BootReceiver" android:exported="true" />
        <service android:name=".ImplicitSvc">
            <intent-filter>
                <action android:name="edu.example.SYNC" />
            </intent-filter>
        </service>
    </application>
</manifest>
"""

SAMPLE_NSC = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
        <pin-set expiration="2020-01-01">
            <pin digest="SHA-256">abc=</pin>
        </pin-set>
    </base-config>
</network-security-config>
"""


def _build_string_pool(strings: list[str], *, utf8: bool = False) -> bytes:
    encoded = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(len(encoded))
        if utf8:
            raw = s.encode("utf-8")
            encoded.append(len(s))
            encoded.append(len(raw))
            encoded.extend(raw)
            encoded.append(0)
        else:
            raw = s.encode("utf-16le")
            encoded.extend(struct.pack("<H", len(s)))
            encoded.extend(raw)
            encoded.extend(b"\x00\x00")
    while len(encoded) % 4:
        encoded.append(0)

    offsets_bytes = b"".join(struct.pack("<I", o) for o in offsets)
    strings_start = 28 + len(offsets_bytes)
    chunk_size = strings_start + len(encoded)
    flags = UTF8_FLAG if utf8 else 0
    header = struct.pack(
        "<HHIIIIII",
        RES_STRING_POOL_TYPE,
        28,
        chunk_size,
        len(strings),
        0,
        flags,
        strings_start,
        0,
    )
    return header + offsets_bytes + bytes(encoded)


def _build_axml_bytes(tree_spec: dict, *, utf8: bool = False) -> bytes:
    pool: list[str] = []

    def intern(val: str) -> int:
        if val not in pool:
            pool.append(val)
        return pool.index(val)

    chunks = bytearray()

    def emit(node: dict) -> None:
        tag_idx = intern(node["tag"])
        attrs = node.get("attrs", [])
        attr_bytes = bytearray()
        for ns, name, kind, val in attrs:
            ns_i = intern(ns) if ns else NO_ENTRY
            name_i = intern(name)
            if kind == "bool":
                attr_bytes.extend(
                    struct.pack("<IIIHBBI", ns_i, name_i, NO_ENTRY, 8, 0, TYPE_INT_BOOLEAN, 0xFFFFFFFF if val else 0)
                )
            else:
                val_i = intern(val)
                attr_bytes.extend(struct.pack("<IIIHBBI", ns_i, name_i, val_i, 8, 0, TYPE_STRING, val_i))

        start_size = 36 + len(attr_bytes)
        chunks.extend(struct.pack("<HHIII", RES_XML_START_ELEMENT_TYPE, 16, start_size, 1, NO_ENTRY))
        chunks.extend(struct.pack("<IIHHHHHH", NO_ENTRY, tag_idx, 20, 20, len(attrs), 0, 0, 0))
        chunks.extend(attr_bytes)

        for child in node.get("children", []):
            emit(child)

        chunks.extend(struct.pack("<HHIIIII", RES_XML_END_ELEMENT_TYPE, 16, 24, 1, NO_ENTRY, NO_ENTRY, tag_idx))

    emit(tree_spec)
    sp = _build_string_pool(pool, utf8=utf8)
    total = 8 + len(sp) + len(chunks)
    return struct.pack("<HHI", RES_XML_TYPE, 8, total) + sp + bytes(chunks)


def _sample_axml_spec() -> dict:
    return {
        "tag": "manifest",
        "attrs": [(None, "package", "str", "edu.example.binapp")],
        "children": [
            {
                "tag": "uses-permission",
                "attrs": [(ANDROID_URI, "name", "str", "android.permission.READ_SMS")],
            },
            {
                "tag": "application",
                "attrs": [
                    (ANDROID_URI, "debuggable", "bool", True),
                    (ANDROID_URI, "allowBackup", "bool", True),
                    (ANDROID_URI, "usesCleartextTraffic", "bool", True),
                ],
                "children": [
                    {
                        "tag": "receiver",
                        "attrs": [
                            (ANDROID_URI, "name", "str", ".RemoteReceiver"),
                            (ANDROID_URI, "exported", "bool", True),
                        ],
                    }
                ],
            },
        ],
    }


def _build_synthetic_apk(dest: Path, *, include_risks: bool = True, binary_mode: str = "") -> None:
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_pem = "-----BEGIN RSA " + "PRIVATE KEY-----"
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if binary_mode == "axml-utf16":
            zf.writestr("AndroidManifest.xml", _build_axml_bytes(_sample_axml_spec(), utf8=False))
        elif binary_mode == "axml-utf8":
            zf.writestr("AndroidManifest.xml", _build_axml_bytes(_sample_axml_spec(), utf8=True))
        elif binary_mode == "corrupt":
            zf.writestr(
                "AndroidManifest.xml",
                b"junk\x00android.permission.READ_SMS\x00debuggable\x00usesCleartextTraffic\x00",
            )
        else:
            zf.writestr(
                "AndroidManifest.xml",
                SAMPLE_MANIFEST
                if include_risks
                else """<?xml version="1.0"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="edu.example.clean">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false">
        <activity android:name=".MainActivity" android:exported="false" />
    </application>
</manifest>
""",
            )
        zf.writestr("classes.dex", b"dex\n035\x00" + (b"http://insecure.example.org/api\x00" if include_risks else b""))
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELFdummy")
        zf.writestr("META-INF/CERT.RSA", b"dummy-cert")
        if include_risks:
            zf.writestr("res/xml/network_security_config.xml", SAMPLE_NSC)
            cfg = {
                "aws_key": fake_aws,
                "note": fake_pem,
                "api_key": "YOUR_API_KEY_HERE",
                "secret": "a9K2mP7qR4tV8xZ1bN5cF3hJ6wL0",
            }
            zf.writestr("assets/config.json", json.dumps(cfg))
            zf.writestr("../escape.txt", b"bad-path")


class TestApkStaticTriage(unittest.TestCase):
    def test_detects_manifest_nsc_deeplinks_secrets_and_zip_slip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "risky.apk"
            _build_synthetic_apk(apk, include_risks=True)
            report = analyze_apk(apk)

            self.assertEqual(report.package_name, "edu.example.demo")
            self.assertEqual(report.manifest_mode, "xml")
            self.assertEqual(report.dex_count, 1)
            self.assertEqual(report.native_abis, ["arm64-v8a"])
            self.assertIn("demoapp://*", report.deep_links)

            rule_ids = {f.rule_id for f in report.findings}
            for expected in (
                "MAN-001",
                "MAN-002",
                "MAN-003",
                "MAN-005",
                "MAN-006",
                "DL-001",
                "DL-002",
                "NSC-001",
                "NSC-002",
                "NSC-003",
                "PERM-001",
                "SEC-001",
                "SEC-002",
                "SEC-008",
                "NET-001",
                "ZIP-001",
            ):
                self.assertIn(expected, rule_ids)

            # placeholder api_key should be skipped
            self.assertNotIn("SEC-007", rule_ids)

            # exported receiver without permission guard should be high
            recv = next(f for f in report.findings if f.rule_id == "MAN-005" and ".BootReceiver" in f.detail)
            self.assertEqual(recv.severity, "high")

            # matched AWS key redacted
            aws_finding = next(f for f in report.findings if f.rule_id == "SEC-002")
            self.assertNotIn("IOSFODNN7EXAMPLE", aws_finding.detail)

            self.assertIn("SHA-256", format_text(report))
            self.assertIn("| Severity | Rule |", format_markdown(report))
            sarif = json.loads(format_sarif(report))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreater(len(sarif["runs"][0]["results"]), 0)

    def test_parses_real_binary_axml_utf16_and_utf8(self) -> None:
        for mode in ("axml-utf16", "axml-utf8"):
            with self.subTest(mode=mode):
                with tempfile.TemporaryDirectory() as tmp:
                    apk = Path(tmp) / f"{mode}.apk"
                    _build_synthetic_apk(apk, include_risks=False, binary_mode=mode)
                    report = analyze_apk(apk)
                    self.assertEqual(report.manifest_mode, "axml")
                    self.assertEqual(report.package_name, "edu.example.binapp")
                    self.assertIn("android.permission.READ_SMS", report.permissions)
                    rule_ids = {f.rule_id for f in report.findings}
                    self.assertIn("MAN-001", rule_ids)
                    self.assertIn("MAN-002", rule_ids)
                    self.assertIn("MAN-003", rule_ids)
                    self.assertIn("MAN-005", rule_ids)

    def test_axml_direct_roundtrip(self) -> None:
        raw = _build_axml_bytes(_sample_axml_spec(), utf8=True)
        root = parse_axml(raw)
        self.assertEqual(root.attrib["package"], "edu.example.binapp")

    def test_fallback_heuristic_when_manifest_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "corrupt.apk"
            _build_synthetic_apk(apk, include_risks=False, binary_mode="corrupt")
            report = analyze_apk(apk)
            self.assertEqual(report.manifest_mode, "fallback")
            self.assertIn("android.permission.READ_SMS", report.permissions)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("MAN-101", rule_ids)
            self.assertIn("MAN-102", rule_ids)

    def test_clean_apk_has_no_high_or_critical_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "clean.apk"
            _build_synthetic_apk(apk, include_risks=False)
            report = analyze_apk(apk)
            self.assertEqual(report.summary()["critical"], 0)
            self.assertEqual(report.summary()["high"], 0)

    def test_cli_sarif_and_fail_on(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "risky.apk"
            out = Path(tmp) / "report.sarif"
            _build_synthetic_apk(apk, include_risks=True)
            code = main([str(apk), "--format", "sarif", "--output", str(out), "--fail-on", "high"])
            self.assertEqual(code, 2)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
