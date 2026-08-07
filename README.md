# PahleJaanch (पहले जांच)

*"Check first, install later."*

A free public tool that lets anyone check whether an APK is safe *before*
installing it. Static analysis of permissions + signing, plus a VirusTotal
hash lookup — with results cached so repeat checks are instant and don't
burn API quota.

**Live now:**
- App: [pahle-jaanch.vercel.app](https://pahle-jaanch.vercel.app)
- API: `https://pahlejaanch.onrender.com` (backend only — not meant to be
  opened directly, the app calls it automatically)

**This does not install or run the APK.** It only inspects the manifest and
checks the file's hash against known malware databases — completely safe to
run on suspicious files.

## How it works

1. **`backend/analyzer.py`** — parses the APK with `androguard`, extracts
   permissions and signing info, flags dangerous permissions and dangerous
   permission *combinations* (e.g. Accessibility Service + Overlay access,
   which is the pattern behind "phone clicks things by itself" malware).
2. **`backend/main.py`** — FastAPI server. Accepts an upload, hashes it,
   checks an on-disk cache first, and if the hash isn't cached: runs the
   analyzer and queries VirusTotal (free tier) for that hash. Any VirusTotal
   detection — even a single engine — is surfaced as an explicit finding and
   bumps the verdict to at least "Caution," so it's never buried in the
   metadata. Results are cached by SHA-256 for a week.
3. **`frontend/index.html`** — plain HTML/CSS/JS upload UI, no build step.
   Calls the backend, aborts and shows a clear error if the request takes
   longer than 45 seconds (rather than hanging forever), and renders the
   report.

## Project structure

```
pahlejaanch/
├── backend/
│   ├── analyzer.py       # APK static analysis (permissions, signing, hash)
│   ├── main.py            # FastAPI app: /analyze and /health endpoints
│   ├── requirements.txt
│   ├── .env.example       # template — copy to .env and fill in your key
│   └── cache.json          # auto-created; gitignored, holds cached results
├── frontend/
│   └── index.html          # the whole frontend, no build step
├── .gitignore
└── README.md
```

## Running it locally

```
cd backend
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # then edit .env and add your VT_API_KEY
uvicorn main:app --reload --port 8000
```

Then open `frontend/index.html` directly in a browser (double-click it, no
server needed). It talks to `http://localhost:8000` by default when opened
this way.

**Notes if you hit setup issues:**
- Use Python 3.9–3.12. Very new Python versions (3.13+) may not yet have
  compatible wheels for `androguard` and its dependencies.
- If `uvicorn` fails with "Address already in use," something is already
  running on that port — find and stop it with `lsof -ti:8000 | xargs kill -9`
  (Mac/Linux) before retrying.
- Get a free VirusTotal key at
  [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us)
  (500 lookups/day, 4/min — plenty for this tool). Without a key, the app
  still works, just without the VirusTotal check.

## Environment variables

| Variable | Required | Where it's set |
|---|---|---|
| `VT_API_KEY` | Optional (recommended) | Locally: `backend/.env` (gitignored, never commit it). In production: your host's environment variable settings (e.g. Render's dashboard) — never a committed file. |

`backend/.env.example` is committed as a template so anyone cloning the repo
knows what to set, without ever exposing a real key.
<!--
## How it's deployed (free tier, for reference / redeploying)

**Backend — Render**
1. New → Web Service → connect this repo
2. Root Directory: `backend`
3. Build Command: `pip install -r requirements.txt`
4. Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
5. Instance Type: Free
6. Environment Variables → add `VT_API_KEY`

Render's free tier sleeps after ~15 min idle; the first request after that
takes 30-60s to wake up. Fine for a low-traffic public tool.

**Frontend — Vercel**
1. Add New → Project → import this repo
2. Framework Preset: Other (it's plain HTML, no framework)
3. Root Directory: `frontend`
4. Deploy — no build command needed

The frontend's backend URL is hardcoded in `frontend/index.html`:
```html
<script>window.PAHLEJAANCH_API = "https://pahlejaanch.onrender.com";</script>
```
Update this line and redeploy if you ever move the backend elsewhere.
-->
## Free tier limits to keep in mind
- **VirusTotal free API**: 4 requests/min, 500/day. The hash cache means
  repeat scans of the same APK (common — the same forwarded file gets
  checked by many people) don't call VirusTotal again, which stretches this
  quota a long way.
- **Render free web service**: sleeps when idle, 750 hrs/month included.
- **Vercel free tier**: generous bandwidth for static sites, no practical
  limit for this project.

## Known limitations
- Static analysis only — the APK is never installed or executed, which is
  safer but means behavior that only shows up at runtime (e.g. code that
  decrypts and loads a malicious payload after install) can be missed.
- A clean "Likely Safe" result means no red flags were found by these
  specific checks — it is not a guarantee of safety. Always prefer official
  app stores when possible.
- VirusTotal detection counts can shift over time as engines rescan files —
  a small mismatch between two scans of the same file a few days apart is
  normal, not a bug.

## Roadmap / ideas for contributors
- Rate limiting on `/analyze` to prevent abuse of the shared VirusTotal quota
- Move the cache from a local JSON file to a small hosted database (e.g.
  Supabase free tier) if traffic grows enough that a single Render instance's
  disk becomes a bottleneck
- "Report this APK" button so users can flag files for manual review
- Surface *which* VirusTotal engines flagged a file, not just the count