"""Web API and page."""
import base64, hashlib, html, json, logging, os, re, sqlite3, time, uuid
from collections import defaultdict, deque
from pathlib import Path
from fastapi import FastAPI, Query, Request, Response
from xml.sax.saxutils import escape, quoteattr
from fastapi.responses import HTMLResponse, JSONResponse
from contextlib import asynccontextmanager
from . import cve, defend, detect, info, match, refresh, report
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
logging.getLogger("uvicorn.access").disabled = True  # its lines include the query string, i.e. the question text
@asynccontextmanager
async def lifespan(_app):
    hours = float(os.environ.get("KEV_REFRESH_HOURS", "0"))  # 0 = off
    if hours > 0:
        refresh.start(DB, hours)
    if os.environ.get("USERS_ENABLED") == "1":
        accounts_api.start_briefs(DB)
    yield

app = FastAPI(title="threatcite-ai", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
if os.environ.get("USERS_ENABLED") == "1":  # accounts add write endpoints and personal data, so they are opt-in
    from . import accounts_api
    accounts_api.check_config()
    app.include_router(accounts_api.router)
Q = Query(..., min_length=2, max_length=500)
_memo = {}

def memo(kind, key, compute):
    """Reuse answers until the database file changes (for example after the CISA refresh)."""
    try:
        version = os.stat(DB).st_mtime_ns
    except OSError:
        version = 0
    k = (kind, version, key)
    if k not in _memo:
        if len(_memo) >= 2048:
            _memo.clear()
        _memo[k] = compute()
    return _memo[k]

def client_ip(request: Request) -> str:
    """The connection's address. Forwarded headers count only when TRUST_PROXY is set, and then only the entry
    added by your own proxies (TRUST_PROXY_HOPS from the right, default 1). Earlier entries are client-controlled."""
    ip = request.client.host if request.client else "unknown"
    if os.environ.get("TRUST_PROXY") and request.headers.get("x-forwarded-for"):
        parts = [p.strip() for p in request.headers["x-forwarded-for"].split(",") if p.strip()]
        hops = max(1, int(os.environ.get("TRUST_PROXY_HOPS", "1")))
        if parts:
            ip = parts[-hops] if len(parts) >= hops else parts[0]
    return ip

async def safe(call_next, request, rid):
    try:
        return await call_next(request)
    except Exception:
        log.exception("unhandled error %s", rid)
        return JSONResponse({"error": "Something went wrong. Try again.", "request_id": rid}, status_code=500)

@app.middleware("http")
async def guard(request: Request, call_next):
    start, rid = time.monotonic(), uuid.uuid4().hex[:12]
    ip = client_ip(request)
    if request.url.path.startswith(("/api/", "/auth/")):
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
                             "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=(), camera=(), microphone=()", "Cache-Control": "no-store", "X-Request-ID": rid,
                             **({"Strict-Transport-Security": "max-age=31536000"} if os.environ.get("TRUST_PROXY") else {})})
    # Log the path only, never the question text.
    log.info(json.dumps({"id": rid, "method": request.method, "path": request.url.path, "status": response.status_code,
                         "ms": round((time.monotonic() - start) * 1000, 1), "ip": ip}))
    return response

def interest_html():
    url = os.environ.get("INTEREST_URL", "")  # link to your own form; the app collects nothing itself
    if not url.startswith("https://"):
        return ""
    return ('<p><a href="' + html.escape(url, quote=True) + '" target="_blank" rel="noopener noreferrer">'
            "Want weekly briefs for the products you run, or exportable reports? Tell us what you need.</a></p>")

@app.get("/", response_class=HTMLResponse)
def page():
    return PAGE.replace("<!--interest-->", interest_html())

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
    return {"kind": "facts", **memo("ask", (q, limit), lambda: ask(DB, q, limit))}

@app.get("/api/plan")
def api_plan(q: str = Q, p: str = Query("", max_length=200)):
    plats = [x.strip() for x in p.split(",")]
    return memo("plan", (q, tuple(plats)), lambda: defend.plan(DB, q, platforms=plats))

@app.get("/api/config")
def config():
    https = lambda v: v if v.startswith("https://") else None  # only https links are ever shown
    return {"accounts": os.environ.get("USERS_ENABLED") == "1", "privacy": https(os.environ.get("PRIVACY_URL", "")), "terms": https(os.environ.get("TERMS_URL", ""))}

@app.get("/api/whoami")
def whoami(request: Request):
    """How this server sees your connection. Use it after deploying to check the proxy settings."""
    return {"ip": client_ip(request), "forwarded_for": request.headers.get("x-forwarded-for"),
            "proxy_hops": int(os.environ.get("TRUST_PROXY_HOPS", "1")) if os.environ.get("TRUST_PROXY") else None}

@app.get("/api/report")
def api_report(q: str = Q, p: str = Query("", max_length=200)):
    """A downloadable Markdown brief for one threat."""
    result = report.brief(DB, q, [x.strip() for x in p.split(",")])
    if isinstance(result, dict):  # nothing to report, e.g. an unknown name
        return JSONResponse(result, status_code=404)
    name = re.sub(r"[^a-z0-9]+", "-", result.split("\n", 1)[0].lower()).strip("-")[:60] or "threat-brief"
    return Response(result, media_type="text/markdown; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{name}.md"'})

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

@app.get("/api/new.atom")
def api_new_atom(days: int = Query(30, ge=1, le=365), q: str = Query("", max_length=200)):
    """The same list as an Atom feed: alerts in any feed reader, Slack or email-from-RSS tool, with no account."""
    terms = [t for t in (x.strip() for x in q.split(",")) if t][:10]
    data = cve.recent(DB, days, terms, limit=100)
    if data["status"] != "ok":
        return Response("Data not loaded", status_code=503, media_type="text/plain")
    clean = lambda s: escape(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(s)))
    day = lambda d: (d or "1970-01-01") + "T00:00:00Z"
    feed_id = uuid.uuid5(uuid.NAMESPACE_URL, "threatcite-ai/new/" + ",".join(sorted(t.lower() for t in terms)))
    entries = []
    for c in data["items"]:
        url = "https://nvd.nist.gov/vuln/detail/" + c["cveID"]
        note = f"{c['vulnerabilityName']}. CISA says: {c['requiredAction']}"
        if c["knownRansomwareCampaignUse"] == "Known":
            note += " Known use in ransomware campaigns."
        entries.append(f"<entry><id>{clean(url)}</id><title>{clean(c['cveID'] + ' ' + c['vendorProject'] + ' ' + c['product'])}</title>"
                       f"<updated>{day(c['dateAdded'])}</updated><link rel=\"alternate\" href={quoteattr(url)}/>"
                       f"<summary>{clean(note)}</summary></entry>")
    title = "Newly exploited CVEs" + (" for " + ", ".join(terms) if terms else "")
    newest = data["items"][0]["dateAdded"] if data["items"] else data["newest"]
    xml = ('<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom">'
           f"<id>urn:uuid:{feed_id}</id><title>{clean(title)}</title><updated>{day(newest)}</updated>"
           "<author><name>threatcite-ai</name></author>" + "".join(entries) + "</feed>")
    return Response(xml, media_type="application/atom+xml; charset=utf-8")

@app.get("/api/match")
def api_match(q: str = Q):
    return memo("match", q, lambda: match.match(DB, q))

@app.get("/api/detect")
def api_detect(q: str = Q):
    return memo("detect", q, lambda: detect.guide(DB, q))
