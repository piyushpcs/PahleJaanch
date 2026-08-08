"""
PahleJaanch API
----------------
POST /analyze  -> upload an .apk file, get back a risk report.

Flow:
1. Save upload to a temp file, cap size (default 50MB).
2. Run local static analysis (androguard) - instant, free, no API calls.
3. Look up the file's SHA-256 on VirusTotal (free tier: hash lookup does
   NOT count against the daily upload quota as heavily as a full upload/scan).
4. Merge both results into one response.

Env vars:
  VT_API_KEY - optional. If unset, VirusTotal step is skipped gracefully.
               Set this via a local .env file for development, or via your
               hosting platform's environment variable settings in production
               (e.g. Render's dashboard). Never commit the actual key —
               .env is gitignored for exactly this reason.
"""

import os
import re
import tempfile
import shutil
import json
import time
import sqlite3
from pathlib import Path
from contextlib import contextmanager

from fastapi import FastAPI, UploadFile, File, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import httpx
from dotenv import load_dotenv

from analyzer import analyze_apk, _sha256_of_file

# Loads variables from a local .env file if one exists (development).
# In production (Render, etc.) there is no .env file — the platform injects
# environment variables directly, and this call is simply a no-op there.
load_dotenv()

MAX_FILE_SIZE_MB = 50
VT_API_KEY = os.environ.get("VT_API_KEY", "")
VT_HASH_URL = "https://www.virustotal.com/api/v3/files/{sha256}"

# ---------------------------------------------------------------------------
# Cache — SQLite instead of a single JSON file.
#
# A JSON file re-written on every request has a real race condition: if two
# people scan different APKs at nearly the same moment, both requests read
# the file, both hold it in memory, and whichever writes last silently
# discards the other's entry. SQLite handles concurrent access safely and
# is still a single local file — no external database, no extra cost, works
# fine on Render's free tier.
# ---------------------------------------------------------------------------
DB_PATH = os.environ.get("CACHE_DB_PATH", "cache.db")
CACHE_TTL_SECONDS = 60 * 60 * 24 * 7  # 1 week — VT verdicts don't change fast


@contextmanager
def _db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _init_db():
    with _db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cache (
                sha256 TEXT PRIMARY KEY,
                cached_at REAL NOT NULL,
                result TEXT NOT NULL
            )
            """
        )


def _cache_get(sha256: str):
    with _db() as conn:
        row = conn.execute(
            "SELECT cached_at, result FROM cache WHERE sha256 = ?", (sha256,)
        ).fetchone()
    if not row:
        return None
    cached_at, result_json = row
    if time.time() - cached_at > CACHE_TTL_SECONDS:
        return None
    try:
        return json.loads(result_json)
    except json.JSONDecodeError:
        return None


def _cache_set(sha256: str, result: dict):
    try:
        with _db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO cache (sha256, cached_at, result) VALUES (?, ?, ?)",
                (sha256, time.time(), json.dumps(result)),
            )
    except sqlite3.Error:
        pass  # cache is a nice-to-have, never fail the request over it


_init_db()

# ---------------------------------------------------------------------------
# Rate limiting — protects the shared VirusTotal quota (500/day free tier)
# from being burned by one script hammering the endpoint. Keyed by IP,
# in-process (no Redis needed) — fine for a single free-tier instance.
# ---------------------------------------------------------------------------
limiter = Limiter(key_func=get_remote_address)

app = FastAPI(title="PahleJaanch API")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten to your frontend's real domain in production
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/report/{sha256}")
def get_report(sha256: str):
    """
    Serves a previously-cached scan result by hash, so a report can be
    shared via a link (e.g. ?hash=...) without re-uploading the file.
    Only ever returns something for files that have actually been scanned
    before — this is not a way to look up arbitrary hashes against VT.
    """
    sha256 = sha256.lower().strip()
    if not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise HTTPException(400, "Not a valid SHA-256 hash")

    cached = _cache_get(sha256)
    if cached is None:
        raise HTTPException(
            404,
            "No report found for this hash — it may have expired from the "
            "cache, or was never scanned. Upload the APK again to check it.",
        )
    cached["from_cache"] = True
    return cached


async def _vt_lookup(sha256: str):
    """Query VirusTotal for a known hash. Returns None if unavailable/unknown."""
    if not VT_API_KEY:
        return None
    headers = {"x-apikey": VT_API_KEY}
    async with httpx.AsyncClient(timeout=15) as client:
        try:
            resp = await client.get(VT_HASH_URL.format(sha256=sha256), headers=headers)
        except httpx.RequestError:
            return {"error": "VirusTotal lookup failed (network error)"}

    if resp.status_code == 404:
        return {"known": False}
    if resp.status_code != 200:
        return {"error": f"VirusTotal returned status {resp.status_code}"}

    data = resp.json()
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {
        "known": True,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "undetected": stats.get("undetected", 0),
        "total_engines": sum(stats.values()) if stats else 0,
    }


@app.post("/analyze")
@limiter.limit("10/minute")
async def analyze(request: Request, file: UploadFile = File(...)):
    if not file.filename.lower().endswith(".apk"):
        raise HTTPException(400, "Please upload a .apk file")

    tmp_dir = tempfile.mkdtemp()
    tmp_path = os.path.join(tmp_dir, "upload.apk")

    try:
        size = 0
        with open(tmp_path, "wb") as out:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_FILE_SIZE_MB * 1024 * 1024:
                    raise HTTPException(413, f"File exceeds {MAX_FILE_SIZE_MB}MB limit")
                out.write(chunk)

        # Hash first (cheap) so a repeat scan of an already-known APK can skip
        # both the manifest parse and the VirusTotal call entirely.
        sha256 = _sha256_of_file(tmp_path)
        cached = _cache_get(sha256)
        if cached is not None:
            cached["from_cache"] = True
            return cached

        try:
            result = analyze_apk(tmp_path)
        except Exception as e:
            raise HTTPException(422, f"Could not parse APK — file may be corrupted or not a valid APK ({e})")

        result_dict = result.to_dict()

        vt_result = await _vt_lookup(result.sha256)
        result_dict["virustotal"] = vt_result

        # Surface ANY VirusTotal hit as an explicit finding — even 1-2 engines
        # matters and shouldn't be buried in a meta-data row where a non-expert
        # user could easily miss it. Severity and verdict scale with how many
        # engines agree.
        if vt_result and vt_result.get("known"):
            malicious = vt_result.get("malicious", 0)
            suspicious = vt_result.get("suspicious", 0)
            total_flags = malicious + suspicious
            total_engines = vt_result.get("total_engines", 0)

            if malicious >= 3:
                severity = "critical"
                result_dict["verdict"] = "Dangerous"
                result_dict["risk_score"] = max(result_dict["risk_score"], 90)
                title = "Flagged by multiple antivirus engines"
            elif total_flags >= 1:
                severity = "high"
                # Don't downgrade an already-worse verdict, but ensure at
                # least "Caution" so a flagged file never shows as fully safe.
                if result_dict["verdict"] not in ("Dangerous",):
                    result_dict["verdict"] = "Caution"
                result_dict["risk_score"] = max(result_dict["risk_score"], 35)
                title = "Flagged by antivirus engine(s)"
            else:
                severity = None
                title = None

            if severity:
                detail = (
                    f"{malicious} vendor(s) on VirusTotal flag this exact file as "
                    f"malicious"
                    + (f", {suspicious} more as suspicious" if suspicious else "")
                    + f", out of {total_engines} engines checked. Even a small "
                      "number of detections is worth taking seriously — false "
                      "positives happen, but so does slow detection of new malware."
                )
                result_dict["findings"].insert(0, {
                    "severity": severity,
                    "title": title,
                    "detail": detail,
                })

        result_dict["from_cache"] = False
        _cache_set(sha256, result_dict)

        return result_dict

    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)