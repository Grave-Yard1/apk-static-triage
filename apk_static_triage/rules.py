"""Detection rules for Android permissions, manifest flags, and secret patterns."""

from __future__ import annotations

import re

# Mapping of dangerous/sensitive Android permissions to (severity, rationale).
RISKY_PERMISSIONS: dict[str, tuple[str, str]] = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "high",
        "Grants full screen reading and UI automation capabilities; frequently abused by malware.",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "high",
        "Allows requesting installation of arbitrary APKs outside app stores.",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "high",
        "Enables drawing overlays on top of other apps (tapjacking / phishing overlay risk).",
    ),
    "android.permission.READ_SMS": ("high", "Reads SMS messages, including one-time passwords (OTPs)."),
    "android.permission.RECEIVE_SMS": ("high", "Intercepts incoming SMS messages."),
    "android.permission.SEND_SMS": ("high", "Sends SMS messages without explicit user typing."),
    "android.permission.READ_CALL_LOG": ("medium", "Reads incoming/outgoing call history."),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (
        "medium",
        "Broad access to all shared storage files across the device.",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "medium",
        "Allows enumerating all installed apps on the device.",
    ),
    "android.permission.RECORD_AUDIO": ("medium", "Can record audio via the microphone."),
    "android.permission.CAMERA": ("medium", "Can access the device camera."),
    "android.permission.ACCESS_FINE_LOCATION": ("medium", "Can track precise GPS location."),
    "android.permission.READ_CONTACTS": ("medium", "Reads the user's contacts database."),
    "android.permission.READ_EXTERNAL_STORAGE": ("low", "Reads shared external storage."),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("low", "Writes to shared external storage."),
    "android.permission.READ_PHONE_STATE": ("low", "Reads device/SIM state identifiers."),
}

# Compiled secret/credential patterns: (rule_id, title, severity, regex).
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
            r"\s*[:=]\s*['\"]([A-Za-z0-9\-_/.+=!@#$%^&*]{8,})['\"]"
        ),
    ),
]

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
