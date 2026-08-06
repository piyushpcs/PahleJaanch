# PahleJaanch (पहले जांच)

*"Check first, install later."*

A free public tool that lets anyone check whether an APK is safe *before*
installing it. Static analysis of permissions + signing, plus an optional
VirusTotal hash lookup.

**This does not install or run the APK.** It only inspects the manifest and
checks the file's hash against known malware databases — completely safe to
run on suspicious files.

## How it works

1. `backend/analyzer.py` — parses the APK with `androguard`, extracts
   permissions and signing info, flags dangerous permissions and dangerous
   permission *combinations* (e.g. Accessibility Service + Overlay access,
   which is the pattern behind "phone clicks things by itself" malware).
2. `backend/main.py` — FastAPI server. Accepts an upload, runs the analyzer,
   optionally checks the file's SHA-256 against VirusTotal (free tier),
   returns a JSON report.
3. `frontend/index.html` — plain HTML/CSS/JS upload UI, no build step. Calls
   the backend and renders the report.

## Deploy for free — step by step

### 1. Push this to GitHub
```
cd pahlejaanch
git init
git add .
git commit -m "PahleJaanch — APK safety checker"
gh repo create pahlejaanch --public --source=. --push
# or create the repo on github.com and git push manually
```

### 2. Deploy the backend on Render (free tier)
1. Go to [render.com](https://render.com) → New → Web Service
2. Connect your GitHub repo, set **root directory** to `backend`
3. Build command: `pip install -r requirements.txt`
4. Start command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
5. Instance type: **Free**
6. (Optional but recommended) Add environment variable `VT_API_KEY` — get a
   free key at [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us)
   (500 lookups/day free, more than enough for a low-traffic tool)
7. Deploy. Note the URL Render gives you, e.g. `https://pahlejaanch.onrender.com`

   Note: Render's free tier sleeps after 15 min idle and takes ~30-60s to
   wake on the next request. Fine for a low-traffic public tool; upgrade
   later ($7/mo) only if it takes off.

### 3. Deploy the frontend on Vercel/Netlify (free tier)
Before deploying, point the frontend at your backend URL. Open
`frontend/index.html` and add this line right before the closing `</head>` tag
(or just before the `<script>` block):
```html
<script>window.PAHLEJAANCH_API = "https://pahlejaanch.onrender.com";</script>
```

Then:
1. Go to [vercel.com](https://vercel.com) or [netlify.com](https://netlify.com)
2. New Project → import the same GitHub repo → set root directory to `frontend`
3. No build command needed (it's static HTML) — deploy
4. You'll get a free `.vercel.app` / `.netlify.app` URL. That's your public site.

### 4. Test it end-to-end
Once both are deployed, upload a real APK on your live site and confirm the
report renders. If you don't have a VT_API_KEY set, the VirusTotal row will
just be omitted — permission analysis still works fully without it.

## Free tier limits to keep in mind
- **VirusTotal free API**: 4 requests/min, 500/day — fine for this use case
  since we only look up hashes (not full re-uploads)
- **Render free web service**: sleeps when idle, 750 hrs/month included
- **Vercel/Netlify free**: generous bandwidth for static sites, no practical
  limit for this project

## Extending it later
- Cache VirusTotal results by hash in a small database (Supabase free tier)
  so repeat lookups of the same known-bad APK don't burn your VT quota
- Add a "report this APK" button so users can flag files for you to review
- Add rate limiting on `/analyze` to prevent abuse of your VT quota
