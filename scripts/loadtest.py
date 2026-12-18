"""Load test. Start the server with RATE_LIMIT=1000000, then:
python scripts/loadtest.py http://localhost:8000 [clients] [requests per client]"""
import sys, threading, time, urllib.parse, urllib.request

COLD = "--cold" in sys.argv  # add a unique word to every question so the answer cache cannot help
sys.argv = [a for a in sys.argv if a != "--cold"]
BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
CLIENTS = int(sys.argv[2]) if len(sys.argv) > 2 else 8
EACH = int(sys.argv[3]) if len(sys.argv) > 3 else 50
CASES = [("ask", "Which groups use Mimikatz?"), ("ask", "Is CVE-2021-44228 exploited?"), ("plan", "APT29"),
         ("match", "T1566.001 T1059.001 T1003.001"), ("detect", "T1059.001")]
results, lock = [], threading.Lock()

def worker():
    for i in range(EACH):
        mode, q = CASES[i % len(CASES)]
        q = q + (f" zz{threading.get_ident()}x{i}" if COLD else "")
        start = time.perf_counter()
        try:
            with urllib.request.urlopen(f"{BASE}/api/{mode}?q={urllib.parse.quote(q)}", timeout=10) as r:
                r.read()
                ok = r.status == 200
        except Exception:
            ok = False
        with lock:
            results.append((f"{mode}: {q}", (time.perf_counter() - start) * 1000, ok))

def pct(values, p):
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * p))]

begin = time.perf_counter()
threads = [threading.Thread(target=worker) for _ in range(CLIENTS)]
[t.start() for t in threads]
[t.join() for t in threads]
took = time.perf_counter() - begin
ms = [r[1] for r in results]
print(f"{len(results)} requests, {sum(not r[2] for r in results)} errors, {len(results) / took:.0f} req/s")
print(f"p50 {pct(ms, .5):.0f} ms  p95 {pct(ms, .95):.0f} ms  p99 {pct(ms, .99):.0f} ms")
for name in dict.fromkeys(r[0] for r in results):
    print(f"  {name}: p95 {pct([r[1] for r in results if r[0] == name], .95):.0f} ms")
