# apk-static-triage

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

## tests

tests build synthetic apk zips in temp dirs (including generated binary axml manifests) so there are no real apks sitting in the repo:

```bash
python3 -m unittest discover -s tests -v
```

## license

MIT - see [LICENSE](LICENSE)
