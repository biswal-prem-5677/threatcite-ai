"""Keep the CISA list fresh while the server runs. Only the server starts this; requests cannot trigger it."""
import datetime, json, logging, threading, time, urllib.request
from . import cve, info

URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
log = logging.getLogger("intel")

def once(db_path, url=URL, opener=urllib.request.urlopen):
    with opener(url, timeout=30) as r:
        data = json.loads(r.read(20_000_000))
    items = data.get("vulnerabilities")
    if not items or not all(cve.PATTERN.fullmatch(v.get("cveID", "")) for v in items):
        raise ValueError("unexpected list format")
    known = int(info.get(db_path).get("kev_count", 0))
    if len(items) < known * 0.9:  # the list only grows; a big drop means bad data
        raise ValueError(f"list shrank from {known} to {len(items)}")
    cve.load(db_path, data)
    info.put(db_path, kev_count=len(items), kev_released=data.get("dateReleased", ""),
             kev_refreshed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
    return len(items)

def start(db_path, hours):
    def loop():
        while True:
            try:
                log.info(json.dumps({"event": "kev_refresh", "count": once(db_path)}))
            except Exception:
                log.exception("kev refresh failed, keeping the current list")
            time.sleep(hours * 3600)
    threading.Thread(target=loop, daemon=True, name="kev-refresh").start()
