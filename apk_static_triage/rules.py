"""Rules for Android permissions, manifest checks, and secret scanning."""

from __future__ import annotations

import re

# permission -> (severity, short note)
RISKY_PERMISSIONS: dict[str, tuple[str, str]] = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "high",
        "can read the screen and drive UI actions; often abused by malware",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "high",
        "can prompt installs of arbitrary APKs outside the store",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "high",
        "overlay permission (tapjacking / phishing overlay risk)",
    ),
    "android.permission.READ_SMS": ("high", "reads SMS including OTP codes"),
    "android.permission.RECEIVE_SMS": ("high", "intercepts incoming SMS"),
    "android.permission.SEND_SMS": ("high", "sends SMS without user typing"),
    "android.permission.READ_CALL_LOG": ("medium", "reads call history"),
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("medium", "broad access across shared storage"),
    "android.permission.QUERY_ALL_PACKAGES": ("medium", "enumerates all installed apps"),
    "android.permission.RECORD_AUDIO": ("medium", "microphone access"),
    "android.permission.CAMERA": ("medium", "camera access"),
    "android.permission.ACCESS_FINE_LOCATION": ("medium", "precise GPS location"),
    "android.permission.READ_CONTACTS": ("medium", "reads contacts"),
    "android.permission.READ_EXTERNAL_STORAGE": ("low", "reads shared storage"),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("low", "writes shared storage"),
    "android.permission.READ_PHONE_STATE": ("low", "reads device/SIM identifiers"),
}

# (rule_id, title, severity, regex)
SECRET_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "SEC-001",
        "Embedded PEM private key header",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "SEC-002",
        "Possible AWS access key ID",
        "high",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "SEC-003",
        "Possible Google API key",
        "high",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    (
        "SEC-004",
        "Possible GitHub token",
        "high",
        re.compile(r"\b(?:ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,})\b"),
    ),
    (
        "SEC-005",
        "Possible Slack token",
        "high",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b"),
    ),
    (
        "SEC-006",
        "Hardcoded JWT token",
        "medium",
        re.compile(r"\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"),
    ),
    (
        "SEC-007",
        "Hardcoded credential assignment",
        "medium",
        re.compile(
            r"(?i)\b(?:api[_-]?key|client[_-]?secret|auth[_-]?token|password|passwd)"
            r"['\"]?\s*[:=]\s*['\"]([A-Za-z0-9\-_/.+=!@#$%^&*]{8,})['\"]"
        ),
    ),
]

PLACEHOLDER_SUBSTRINGS = (
    "your_api_key",
    "your-api-key",
    "your_token",
    "your_secret",
    "changeme",
    "placeholder",
    "replace_me",
    "todo",
    "dummy",
    "xxxxxxxx",
    "00000000",
    "sample_key",
)

ENTROPY_ASSIGN_RE = re.compile(
    r"(?i)\b(?:secret|token|key|bearer)['\"]?\s*[:=]\s*['\"]([A-Za-z0-9\-_/.+=]{20,120})['\"]"
)

HTTP_URL_PATTERN = re.compile(r"http://[a-zA-Z0-9][a-zA-Z0-9.\-]*\.[a-zA-Z]{2,}(?::\d+)?(?:/[^\s'\"<>]*)?")

BENIGN_HTTP_HOSTS = (
    "schemas.android.com",
    "www.w3.org",
    "xml.org",
    "ns.adobe.com",
    "purl.org",
    "apache.org",
    "www.apache.org",
    "localhost",
    "127.0.0.1",
)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
