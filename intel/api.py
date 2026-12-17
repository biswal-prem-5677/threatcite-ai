"""Web API and page."""
import base64, hashlib, os, re, time
from collections import defaultdict, deque
from pathlib import Path
from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from . import cve, defend, detect, match
from .query import ask

DB = os.environ.get("INTEL_DB", "data/attack.db")
LIMIT, WINDOW = int(os.environ.get("RATE_LIMIT", "60")), 60  # requests per minute per client
PAGE = Path(__file__).with_name("index.html").read_text(encoding="utf-8")
SCRIPT_HASH = base64.b64encode(hashlib.sha256(re.search(r"<script>(.*?)</script>", PAGE, re.S).group(1).encode()).digest()).decode()
CSP = (f"default-src 'none'; script-src 'sha256-{SCRIPT_HASH}'; style-src 'unsafe-inline'; connect-src 'self'; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
hits = defaultdict(deque)
app = FastAPI(title="threatcite-ai", docs_url=None, redoc_url=None)
Q = Query(..., min_length=2, max_length=500)

@app.middleware("http")
async def guard(request: Request, call_next):
    ip = request.client.host if request.client else "unknown"
    if os.environ.get("TRUST_PROXY") and request.headers.get("x-forwarded-for"):  # only behind your own proxy
        ip = request.headers["x-forwarded-for"].split(",")[0].strip()
    if request.url.path.startswith("/api/"):
        now, recent = time.monotonic(), hits[ip]
        while recent and now - recent[0] > WINDOW:
            recent.popleft()
        if len(recent) >= LIMIT:
            return JSONResponse({"error": "Too many requests. Try again in a minute."}, status_code=429)
        recent.append(now)
    response = await call_next(request)
    response.headers.update({"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff",
                             "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
    return response

@app.get("/", response_class=HTMLResponse)
def page():
    return PAGE

@app.get("/health")
def health():
    return {"ok": os.path.exists(DB)}

@app.get("/api/ask")
def api_ask(q: str = Q):
    ids = cve.PATTERN.findall(q)
    if ids:
        return {"kind": "cve", "items": [{"id": i.upper(), "record": cve.lookup(DB, i)} for i in ids[:5]]}
    return {"kind": "facts", **ask(DB, q)}

@app.get("/api/plan")
def api_plan(q: str = Q):
    return defend.plan(DB, q)

@app.get("/api/match")
def api_match(q: str = Q):
    return match.match(DB, q)

@app.get("/api/detect")
def api_detect(q: str = Q):
    return detect.guide(DB, q)
