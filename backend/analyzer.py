"""
APK Static Analyzer
Parses an APK's manifest, permissions, and signing info to produce a
human-readable risk assessment. No dynamic execution — pure static analysis,
so it's safe to run on unknown/untrusted APKs.
"""

import hashlib
import re
from datetime import datetime, timezone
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


# ---------------------------------------------------------------------------
# Impersonation / clone detection
#
# A huge share of malicious APKs work by cloning a popular app's name and
# icon while shipping under a completely different package ID — "WhatsApp"
# that isn't com.whatsapp, "Netflix" that isn't com.netflix.mediaclient.
# The app label is whatever the attacker wants; the package name is much
# harder to fake convincingly, so a mismatch here is a strong signal.
#
# This list is intentionally small and high-confidence (major apps people
# are commonly tricked into "sideloading" a fake version of) rather than
# exhaustive — a false accusation of impersonation is worse than a miss.
# ---------------------------------------------------------------------------
KNOWN_APP_PACKAGES = {
    "whatsapp": ["com.whatsapp"],
    "whatsapp business": ["com.whatsapp.w4b"],
    "instagram": ["com.instagram.android"],
    "facebook": ["com.facebook.katana", "com.facebook.lite"],
    "facebook messenger": ["com.facebook.orca"],
    "telegram": ["org.telegram.messenger"],
    "netflix": ["com.netflix.mediaclient"],
    "youtube": ["com.google.android.youtube"],
    "gmail": ["com.google.android.gm"],
    "google chrome": ["com.android.chrome"],
    "paytm": ["net.one97.paytm"],
    "phonepe": ["com.phonepe.app"],
    "google pay": ["com.google.android.apps.nbu.paisa.user"],
    "amazon": ["in.amazon.mShop.android.shopping", "com.amazon.mShop.android.shopping"],
    "spotify": ["com.spotify.music"],
    "snapchat": ["com.snapchat.android"],
    "tiktok": ["com.zhiliaoapp.musically", "com.ss.android.ugc.trill"],
    "twitter": ["com.twitter.android"],
    "x": ["com.twitter.android"],
}


def _normalize_app_name(name: str) -> str:
    """Lowercase, strip whitespace/punctuation for loose name matching."""
    return re.sub(r"[^a-z0-9 ]", "", (name or "").lower()).strip()


def _check_impersonation(app_name: str, package_name: str):
    """
    If the app's displayed name matches (or closely matches) a well-known
    app, but the package name doesn't match any of that app's known
    legitimate package IDs, this is very likely an impersonation/clone.
    Returns a Finding or None.
    """
    normalized = _normalize_app_name(app_name)
    squeezed = normalized.replace(" ", "")
    if not normalized:
        return None

    for known_name, legit_packages in KNOWN_APP_PACKAGES.items():
        known_squeezed = known_name.replace(" ", "")
        # Substring matching is useful for catching name variations, but for
        # very short known names (like "x") it causes false positives on
        # unrelated apps that merely contain that letter — require an exact
        # match in that case instead.
        is_match = (
            squeezed == known_squeezed
            or (len(known_squeezed) >= 4 and known_squeezed in squeezed)
        )
        if is_match:
            if not any(package_name.startswith(p) for p in legit_packages):
                return Finding(
                    "critical",
                    "Possible impersonation of a well-known app",
                    f"This app is named '{app_name}', which matches "
                    f"'{known_name.title()}', but its package ID "
                    f"('{package_name}') doesn't match the real app's known "
                    f"package ID(s). This is a common technique for tricking "
                    f"people into installing a fake version of a trusted app. "
                    f"If you wanted the real app, install it from the Play "
                    f"Store instead.",
                )
            break  # name matched a known app and package checks out — done
    return None


# ---------------------------------------------------------------------------
# Certificate heuristics
#
# These are pattern-based signals, not a verdict on their own — self-signed
# certs are completely normal for indie/hobby apps, so these are informational
# flags rather than automatic "dangerous" verdicts, except where a specific
# combination is genuinely unusual for a public-distribution app.
# ---------------------------------------------------------------------------

def _check_certificate(cert) -> list:
    """Given an asn1crypto x509 Certificate, return a list of Findings."""
    findings = []
    try:
        subject = cert.subject.native or {}
        common_name = (subject.get("common_name") or "").strip()

        # The default Android SDK debug keystore is commonly left with the
        # template CN "Android Debug" — apps signed this way were never
        # meant to leave a developer's own device.
        if common_name.lower() in ("android debug", "androiddebugkey"):
            findings.append(Finding(
                "medium",
                "Signed with an Android debug certificate",
                "This app appears to be signed with a debug certificate, "
                "which is meant for a developer's own testing — not for "
                "sharing or public distribution. This alone isn't proof of "
                "anything malicious, but it does mean the app didn't go "
                "through a normal release process.",
            ))

        not_before = getattr(cert, "not_valid_before", None)
        not_after = getattr(cert, "not_valid_after", None)
        if not_before and not_after:
            validity_days = (not_after - not_before).days
            # Legitimate app certs are commonly valid 25-30 years (Play
            # Store's own guidance), so only flag truly extreme outliers.
            if validity_days > 100 * 365:
                findings.append(Finding(
                    "info",
                    "Unusually long certificate validity",
                    f"This app's signing certificate is valid for "
                    f"{validity_days // 365} years, far beyond typical "
                    f"practice. Not inherently dangerous, but slightly "
                    f"unusual.",
                ))
    except Exception:
        pass  # certificate parsing quirks shouldn't break the whole scan
    return findings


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

    app_name = apk.get_app_name() or "Unknown"
    package_name = apk.get_package() or "Unknown"

    is_signed = apk.is_signed()
    signers = []
    cert_objects = []
    try:
        cert_objects = apk.get_certificates()
        for cert in cert_objects:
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

    # Certificate heuristics (debug-signed, unusual validity window, etc.)
    for cert in cert_objects:
        for finding in _check_certificate(cert):
            findings.append(finding)
            risk_score += {"critical": 25, "high": 15, "medium": 10, "info": 0}.get(finding.severity, 0)

    # Impersonation / clone detection — app name matches a well-known app
    # but the package ID doesn't match that app's real package.
    impersonation_finding = _check_impersonation(app_name, package_name)
    if impersonation_finding:
        findings.append(impersonation_finding)
        risk_score += 35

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
        app_name=app_name,
        package_name=package_name,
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