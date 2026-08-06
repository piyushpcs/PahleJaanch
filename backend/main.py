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


"""

import os
import tempfile
import shutil
import json
import time
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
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

# Simple on-disk cache keyed by SHA-256, so repeat scans of the same APK
# (very common — the same forwarded WhatsApp APK gets checked by many people)
# don't burn VirusTotal's free-tier quota or re-parse the file needlessly.
# For a low-traffic public tool a JSON file is plenty; swap for Redis/Postgres
# if this scales up.
CACHE_PATH = Path(os.environ.get("CACHE_PATH", "cache.json"))
CACHE_TTL_SECONDS = 60 * 60 * 24 * 7  # 1 week — VT verdicts don't change fast


def _load_cache() -> dict:
    if not CACHE_PATH.exists():
        return {}
    try:
        return json.loads(CACHE_PATH.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


def _save_cache(cache: dict):
    try:
        CACHE_PATH.write_text(json.dumps(cache))
    except OSError:
        pass  # cache is a nice-to-have, never fail the request over it


def _cache_get(sha256: str):
    cache = _load_cache()
    entry = cache.get(sha256)
    if not entry:
        return None
    if time.time() - entry.get("cached_at", 0) > CACHE_TTL_SECONDS:
        return None
    return entry.get("result")


def _cache_set(sha256: str, result: dict):
    cache = _load_cache()
    cache[sha256] = {"cached_at": time.time(), "result": result}
    _save_cache(cache)

app = FastAPI(title="PahleJaanch API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten to your frontend's real domain in production
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {"status": "ok"}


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
async def analyze(file: UploadFile = File(...)):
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