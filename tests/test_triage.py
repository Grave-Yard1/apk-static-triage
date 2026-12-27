"""Unit tests for apk-static-triage using synthetic APK ZIP fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from apk_static_triage.analyzer import analyze_apk
from apk_static_triage.cli import main
from apk_static_triage.reporter import format_markdown, format_text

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
        <activity android:name=".MainActivity" android:exported="true" />
        <receiver android:name=".BootReceiver" android:exported="true" />
    </application>
</manifest>
"""


def _build_synthetic_apk(dest: Path, *, include_risks: bool = True, binary_manifest: bool = False) -> None:
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_pem = "-----BEGIN RSA " + "PRIVATE KEY-----"
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if binary_manifest:
            payload = (
                b"\x03\x00\x08\x00"
                + b"android.permission.READ_SMS\x00"
                + b"debuggable\x00"
                + b"usesCleartextTraffic\x00"
            )
            zf.writestr("AndroidManifest.xml", payload)
        else:
            zf.writestr("AndroidManifest.xml", SAMPLE_MANIFEST if include_risks else """<?xml version="1.0"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="edu.example.clean">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false">
        <activity android:name=".MainActivity" android:exported="false" />
    </application>
</manifest>
""")
        zf.writestr("classes.dex", b"dex\n035\x00" + (b"http://insecure.example.org/api\x00" if include_risks else b""))
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELFdummy")
        zf.writestr("META-INF/CERT.RSA", b"dummy-cert")
        if include_risks:
            zf.writestr("assets/config.json", json.dumps({"aws_key": fake_aws, "note": fake_pem}))
            zf.writestr("../escape.txt", b"bad-path")


class TestApkStaticTriage(unittest.TestCase):
    def test_detects_manifest_permissions_secrets_and_zip_slip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "risky.apk"
            _build_synthetic_apk(apk, include_risks=True)
            report = analyze_apk(apk)

            self.assertEqual(report.package_name, "edu.example.demo")
            self.assertEqual(report.dex_count, 1)
            self.assertEqual(report.native_abis, ["arm64-v8a"])
            self.assertEqual(report.signed_entries, ["META-INF/CERT.RSA"])

            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("MAN-001", rule_ids)  # debuggable
            self.assertIn("MAN-002", rule_ids)  # allowBackup
            self.assertIn("MAN-003", rule_ids)  # cleartext
            self.assertIn("MAN-005", rule_ids)  # exported components
            self.assertIn("PERM-001", rule_ids)  # READ_SMS / SYSTEM_ALERT_WINDOW
            self.assertIn("SEC-001", rule_ids)  # PEM header
            self.assertIn("SEC-002", rule_ids)  # AWS key
            self.assertIn("NET-001", rule_ids)  # http URL
            self.assertIn("ZIP-001", rule_ids)  # path traversal

            # Ensure matched AWS secret is redacted in detail output
            aws_finding = next(f for f in report.findings if f.rule_id == "SEC-002")
            self.assertNotIn("IOSFODNN7EXAMPLE", aws_finding.detail)
            self.assertIn("...", aws_finding.detail)

            self.assertIn("SHA-256", format_text(report))
            self.assertIn("| Severity | Rule |", format_markdown(report))

    def test_clean_apk_has_no_high_or_critical_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "clean.apk"
            _build_synthetic_apk(apk, include_risks=False)
            report = analyze_apk(apk)
            self.assertEqual(report.summary()["critical"], 0)
            self.assertEqual(report.summary()["high"], 0)

    def test_binary_manifest_heuristic_extracts_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "bin.apk"
            _build_synthetic_apk(apk, include_risks=False, binary_manifest=True)
            report = analyze_apk(apk)
            self.assertIn("android.permission.READ_SMS", report.permissions)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("MAN-101", rule_ids)
            self.assertIn("MAN-102", rule_ids)

    def test_cli_json_and_fail_on(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "risky.apk"
            out = Path(tmp) / "report.json"
            _build_synthetic_apk(apk, include_risks=True)
            code = main([str(apk), "--format", "json", "--output", str(out), "--fail-on", "high"])
            self.assertEqual(code, 2)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertGreater(data["summary"]["high"], 0)


if __name__ == "__main__":
    unittest.main()
