"""
APK Static Analyzer
Parses an APK's manifest, permissions, and signing info to produce a
human-readable risk assessment. No dynamic execution — pure static analysis,
so it's safe to run on unknown/untrusted APKs.
"""

import hashlib
from dataclasses import dataclass, field
from androguard.core.apk import APK


# ---------------------------------------------------------------------------
# Permission risk knowledge base
# ---------------------------------------------------------------------------

# Permissions that are individually a strong red flag for consumer apps
HIGH_RISK_PERMISSIONS = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "Can read everything on your screen and simulate taps/swipes on your "
        "behalf. This is the #1 technique used by malware to auto-click ads, "
        "steal 2FA codes, or grant itself more permissions without you noticing."
    ),
    "android.permission.BIND_DEVICE_ADMIN": (
        "Makes the app very hard to uninstall — it can block or intercept the "
        "uninstall action entirely."
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "Can draw on top of other apps (overlay attacks) — used to show fake "
        "login screens or hide malicious activity behind an invisible layer."
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "Can install other APKs on your device without going through the Play "
        "Store — a common way malware installs additional malicious apps."
    ),
    "android.permission.READ_SMS": "Can read your text messages, including OTP/2FA codes.",
    "android.permission.RECEIVE_SMS": "Can intercept incoming text messages, including OTP/2FA codes.",
    "android.permission.SEND_SMS": "Can send text messages (often used for premium-rate SMS fraud).",
    "android.permission.CALL_PHONE": "Can place phone calls without confirmation.",
    "android.permission.READ_CONTACTS": "Can read your entire contact list.",
    "android.permission.RECORD_AUDIO": "Can record audio from the microphone.",
    "android.permission.CAMERA": "Can access the camera.",
    "android.permission.ACCESS_FINE_LOCATION": "Can access precise GPS location.",
    "android.permission.WRITE_SECURE_SETTINGS": "Can change protected system settings — not normally available to apps at all.",
    "android.permission.QUERY_ALL_PACKAGES": "Can see every other app installed on your device.",
    "android.permission.PACKAGE_USAGE_STATS": "Can see which apps you use and for how long.",
}

# Permission combinations that are especially dangerous together
DANGEROUS_COMBOS = [
    (
        {"android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW"},
        "critical",
        "Screen-reading + overlay access together is the classic pattern for "
        "auto-clicking malware and fake-login overlay attacks — exactly the "
        "kind of behavior that causes a phone to 'click things by itself'.",
    ),
    (
        {"android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.BIND_DEVICE_ADMIN"},
        "critical",
        "Screen control + device admin makes an app extremely hard to remove "
        "while it retains full control of the screen.",
    ),
    (
        {"android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.RECEIVE_BOOT_COMPLETED"},
        "high",
        "Can silently install more apps and relaunch itself after every reboot.",
    ),
    (
        {"android.permission.READ_SMS", "android.permission.INTERNET"},
        "high",
        "Can read OTP/2FA codes and send them off the device.",
    ),
]

DANGEROUS_PERMISSION_COUNT_THRESHOLD = 8  # apps requesting more than this get flagged


@dataclass
class Finding:
    severity: str  # "critical" | "high" | "medium" | "info"
    title: str
    detail: str


@dataclass
class AnalysisResult:
    app_name: str
    package_name: str
    version_name: str
    version_code: str
    sha256: str
    is_signed: bool
    signers: list
    permissions: list
    dangerous_permissions: list
    findings: list = field(default_factory=list)
    risk_score: int = 0
    verdict: str = "Unknown"

    def to_dict(self):
        return {
            "app_name": self.app_name,
            "package_name": self.package_name,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "sha256": self.sha256,
            "is_signed": self.is_signed,
            "signers": self.signers,
            "permissions": self.permissions,
            "dangerous_permissions": self.dangerous_permissions,
            "findings": [f.__dict__ for f in self.findings],
            "risk_score": self.risk_score,
            "verdict": self.verdict,
        }


def _sha256_of_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def analyze_apk(file_path: str) -> AnalysisResult:
    apk = APK(file_path)

    sha256 = _sha256_of_file(file_path)
    permissions = list(apk.get_permissions())
    perm_set = set(permissions)

    is_signed = apk.is_signed()
    signers = []
    try:
        for cert in apk.get_certificates():
            signers.append(cert.sha256_fingerprint if hasattr(cert, "sha256_fingerprint") else str(cert))
    except Exception:
        pass

    findings = []
    risk_score = 0

    # Unsigned APK
    if not is_signed:
        findings.append(Finding(
            "critical",
            "APK is not signed",
            "Android requires apps to be cryptographically signed. An unsigned "
            "APK is either corrupted or has been deliberately stripped — treat "
            "with extreme caution.",
        ))
        risk_score += 40

    # Individually risky permissions
    dangerous_permissions = []
    for perm in permissions:
        if perm in HIGH_RISK_PERMISSIONS:
            dangerous_permissions.append(perm)
            findings.append(Finding("high", perm.split(".")[-1], HIGH_RISK_PERMISSIONS[perm]))
            risk_score += 10

    # Dangerous combos
    for combo, severity, explanation in DANGEROUS_COMBOS:
        if combo.issubset(perm_set):
            findings.append(Finding(
                severity,
                "Dangerous permission combination",
                explanation,
            ))
            risk_score += 25 if severity == "critical" else 15

    # Too many permissions overall
    if len(permissions) > DANGEROUS_PERMISSION_COUNT_THRESHOLD:
        findings.append(Finding(
            "medium",
            "Requests an unusually large number of permissions",
            f"This app requests {len(permissions)} permissions. Broad permission "
            "requests increase the attack surface even if no single permission "
            "looks alarming on its own.",
        ))
        risk_score += 10

    # Cap score at 100
    risk_score = min(risk_score, 100)

    if risk_score >= 60:
        verdict = "Dangerous"
    elif risk_score >= 25:
        verdict = "Caution"
    else:
        verdict = "Likely Safe (static checks only)"

    if not findings:
        findings.append(Finding(
            "info",
            "No high-risk permission patterns detected",
            "Static analysis found no red-flag permissions or combinations. "
            "This does not guarantee the app is safe — always install from "
            "trusted sources.",
        ))

    return AnalysisResult(
        app_name=apk.get_app_name() or "Unknown",
        package_name=apk.get_package() or "Unknown",
        version_name=apk.get_androidversion_name() or "Unknown",
        version_code=apk.get_androidversion_code() or "Unknown",
        sha256=sha256,
        is_signed=is_signed,
        signers=signers,
        permissions=permissions,
        dangerous_permissions=dangerous_permissions,
        findings=findings,
        risk_score=risk_score,
        verdict=verdict,
    )
