# apk-static-triage

![CI](https://github.com/Grave-Yard1/apk-static-triage/actions/workflows/ci.yml/badge.svg)

quick zero-dependency python cli for first-pass static triage on android apks.

good for checking things before opening a bigger tool like jadx or mobsf, and it doesn't need java or apktool.

> only analyze apks you own or are allowed to test (own apps, ctf challenges, lab samples)

## what it checks

- apk metadata: sha256, entry count, dex count, native abis, v1 signing files, zip slip paths, high compression ratios
- manifest parsing:
  - reads both plain xml (apktool output) **and** compiled binary axml directly (utf-8 / utf-16 string pools, bool + string attributes)
  - flags `debuggable`, `allowBackup`, `usesCleartextTraffic`, `testOnly`
  - checks `exported="true"` components (bumps severity if there's no `android:permission` guard) and implicit exports via intent filters
  - pulls out deep links (`VIEW` intent filters) and flags custom schemes + wildcard hosts
- `network_security_config.xml`: cleartext allowed, `<certificates src="user"/>`, expired `pin-set`
- risky android permissions (accessibility, overlay, install packages, sms, location, etc.)
- streaming secret/url scan across configs, xml, and dex strings (skips obvious placeholders like `YOUR_API_KEY`, redacts matches, adds a Shannon entropy check for high-entropy token assignments)
- output formats: `text`, `json`, `markdown`, and `sarif` (2.1.0)

## quick start

python 3.10+, stdlib only:

```bash
git clone https://github.com/Grave-Yard1/apk-static-triage.git
cd apk-static-triage
python3 -m unittest discover -s tests -v
```

optional editable install:

```bash
pip install -e .
```

## usage

```bash
python3 -m apk_static_triage sample.apk
python3 -m apk_static_triage sample.apk --format markdown -o triage.md
python3 -m apk_static_triage sample.apk --format sarif -o triage.sarif --fail-on high
```

## sample output

```text
Target      : sample_demo.apk
Package     : edu.example.demo [xml]
Size        : 1647 bytes (7 entries, 1 DEX)
Native ABIs : arm64-v8a
Deep Links  : demoapp://*
------------------------------------------------------------------------
[CRITICAL] SEC-001 (secret): Embedded PEM private key header
           Location: assets/config.json
[HIGH    ] MAN-001 (manifest): App is debuggable
[HIGH    ] MAN-005 (manifest): Exported receiver component
           Detail  : .BootReceiver: exported without android:permission guard
[HIGH    ] PERM-001 (permission): Sensitive permission: READ_SMS
[HIGH    ] SEC-002 (secret): Possible AWS access key ID
           Detail  : matched (redacted): AKIA...MPLE
[HIGH    ] ZIP-001 (archive): Suspicious entry path (Zip Slip risk)
[MEDIUM  ] NSC-002 (network): App trusts user-installed CA certificates
[LOW     ] SEC-008 (secret): High-entropy key/token string
           Detail  : redacted=a9K2...6wL0, entropy=4.81
------------------------------------------------------------------------
Summary: total=18 (critical=1, high=6, medium=5, low=5, info=1)
```

## tests

tests build synthetic apk zips in temp dirs (including generated binary axml manifests) so there are no real apks sitting in the repo:

```bash
python3 -m unittest discover -s tests -v
```

## license

MIT - see [LICENSE](LICENSE)
