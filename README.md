# apk-static-triage

A lightweight, **zero-dependency** Python CLI tool for fast static security triage of Android APK archives and decoded manifests.

Useful as a first-pass check before deeper inspection in `jadx`, `apktool`, or MobSF — no Java SDK or heavy dependencies required.

> **Authorized use only:** Analyze only APKs you own or are authorized to assess (e.g., your own apps, CTF challenges, or approved malware-lab samples).

## Features

- **Archive metadata & safety:** Computes SHA-256, entry count, DEX count (`classes*.dex`), native ABIs (`lib/<abi>/*.so`), v1 signing blocks (`META-INF/*.RSA|DSA|EC`), Zip Slip traversal paths, and suspicious compression ratios.
- **Manifest checks:**
  - Full XML parsing for decoded `AndroidManifest.xml` (`debuggable`, `allowBackup`, `usesCleartextTraffic`, `testOnly`, and exported activities/services/receivers/providers).
  - Best-effort ASCII/UTF-16 string extraction for binary AXML manifests inside raw APKs.
- **Permission triage:** Flags high-risk and sensitive Android permissions (e.g., `BIND_ACCESSIBILITY_SERVICE`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`, SMS/call-log/location/storage permissions).
- **Secret & endpoint scan:** Scans manifest, config, asset, and DEX strings for PEM private keys, cloud/API token patterns, JWTs, generic hardcoded credentials (automatically **redacted** in output), and cleartext `http://` URLs.
- **CI-friendly output:** Terminal text, JSON, and Markdown reports plus `--fail-on critical|high|medium|low` exit codes.

## Installation

No external packages required (Python 3.10+):

```bash
git clone https://github.com/Grave-Yard1/apk-static-triage.git
cd apk-static-triage
python3 -m unittest discover -s tests -v
```

Optional editable install:

```bash
pip install -e .
```

## Usage

```bash
python3 -m apk_static_triage sample.apk
python3 -m apk_static_triage sample.apk --format markdown -o triage.md
python3 -m apk_static_triage sample.apk --format json --fail-on high
```

## Running Tests

Tests generate synthetic APK archives in temporary directories so no real APKs are stored in the repository:

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- [ ] Binary AXML structural decoder (read exact boolean attribute values without `apktool`)
- [ ] Network Security Config (`res/xml/network_security_config.xml`) parser
- [ ] Exported deep-link / intent-filter enumeration
- [ ] SARIF report output

## License

MIT — see [LICENSE](LICENSE).
