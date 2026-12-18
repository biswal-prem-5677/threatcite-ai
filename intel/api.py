"""Web API and page."""
import base64, hashlib, json, logging, os, re, sqlite3, time, uuid
from collections import defaultdict, deque
from pathlib import Path
from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from contextlib import asynccontextmanager
from . import cve, defend, detect, info, match, refresh
from .query import ask

DB = os.environ.get("INTEL_DB", "data/attack.db")
LIMIT, WINDOW = int(os.environ.get("RATE_LIMIT", "60")), 60  # requests per minute per client
PAGE = Path(__file__).with_name("index.html").read_text(encoding="utf-8")
SCRIPT_HASH = base64.b64encode(hashlib.sha256(re.search(r"<script>(.*?)</script>", PAGE, re.S).group(1).encode()).digest()).decode()
CSP = (f"default-src 'none'; script-src 'sha256-{SCRIPT_HASH}'; style-src 'unsafe-inline'; connect-src 'self'; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
hits = defaultdict(deque)
log = logging.getLogger("intel")
logging.basicConfig(level=logging.INFO, format="%(message)s")
@asynccontextmanager
async def lifespan(_app):
    hours = float(os.environ.get("KEV_REFRESH_HOURS", "0"))  # 0 = off
    if hours > 0:
        refresh.start(DB, hours)
    yield

app = FastAPI(title="threatcite-ai", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
Q = Query(..., min_length=2, max_length=500)

async def safe(call_next, request, rid):
    try:
        return await call_next(request)
    except Exception:
        log.exception("unhandled error %s", rid)
        return JSONResponse({"error": "Something went wrong. Try again.", "request_id": rid}, status_code=500)

@app.middleware("http")
async def guard(request: Request, call_next):
    start, rid = time.monotonic(), uuid.uuid4().hex[:12]
    ip = request.client.host if request.client else "unknown"
    if os.environ.get("TRUST_PROXY") and request.headers.get("x-forwarded-for"):  # only behind your own proxy
        ip = request.headers["x-forwarded-for"].split(",")[-1].strip()  # last entry = the one your own proxy added
    if request.url.path.startswith("/api/"):
        if len(hits) > 10000:
            hits.clear()
        now, recent = time.monotonic(), hits[ip]
        while recent and now - recent[0] > WINDOW:
            recent.popleft()
        if len(recent) >= LIMIT:
            response = JSONResponse({"error": "Too many requests. Try again in a minute."}, status_code=429)
        else:
            recent.append(now)
            response = await safe(call_next, request, rid)
    else:
        response = await safe(call_next, request, rid)
    response.headers.update({"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff",
                             "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=(), camera=(), microphone=()", "Cache-Control": "no-store", "X-Request-ID": rid})
    # Log the path only, never the question text.
    log.info(json.dumps({"id": rid, "method": request.method, "path": request.url.path, "status": response.status_code,
                         "ms": round((time.monotonic() - start) * 1000, 1), "ip": ip}))
    return response

@app.get("/", response_class=HTMLResponse)
def page():
    return PAGE

@app.get("/health")
def health():
    return {"ok": os.path.exists(DB)}

@app.get("/ready")
def ready():
    try:
        data = info.get(DB)
    except Exception:
        return JSONResponse({"ready": False}, status_code=503)
    return {"ready": data["entities"] > 0, **data}

@app.get("/api/ask")
def api_ask(q: str = Q, limit: int = Query(25, ge=1, le=200)):
    ids = cve.PATTERN.findall(q)
    if ids:
        return {"kind": "cve", "items": [{"id": i.upper(), "record": cve.lookup(DB, i)} for i in ids[:5]]}
    return {"kind": "facts", **ask(DB, q, limit)}

@app.get("/api/plan")
def api_plan(q: str = Q, p: str = Query("", max_length=200)):
    return defend.plan(DB, q, platforms=[x.strip() for x in p.split(",")])

@app.get("/api/platforms")
def api_platforms():
    db = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    try:
        rows = db.execute("SELECT platform FROM platform WHERE platform != 'PRE' GROUP BY platform ORDER BY COUNT(*) DESC").fetchall()
    finally:
        db.close()
    return {"platforms": [r[0] for r in rows]}

@app.get("/api/new")
def api_new(days: int = Query(30, ge=1, le=365), q: str = Query("", max_length=200)):
    return cve.recent(DB, days, q.split(","))

@app.get("/api/match")
def api_match(q: str = Q):
    return match.match(DB, q)

@app.get("/api/detect")
def api_detect(q: str = Q):
    return detect.guide(DB, q)
