# Testing

How the project is tested, what each test file covers, what is checked by hand, and what has not been checked yet.

## Run

```
pip install -r requirements.txt -r requirements-dev.txt
python -m unittest discover -s tests -t .      # 93 tests, about a second, no network needed
```

Measure coverage: `pip install coverage`, then `coverage run --source=intel -m unittest discover -s tests -t .` and `coverage report -m`.
When last measured, 94% of the lines in `intel/` were run by the tests. The uncovered lines are mostly defensive branches and the `fetch` command, which needs the network.

## What each test file covers

| File | Covers |
|---|---|
| `test_query.py` | Finding names in a question, answers in both directions, refusals, punctuation and possessives |
| `test_suggest.py` | "Did you mean" typo suggestions, and no suggestions for nonsense |
| `test_defend.py` | Defence plans, techniques with no mitigation, unknown threats, CISA lookup |
| `test_env_new.py` | Platform filtering ("My environment") and recently exploited CVEs |
| `test_match_detect.py` | Group matching, rarity weighting, ties, detection guidance |
| `test_api.py` | Routes, security headers, rate limit, forwarded addresses, answer cache, generic errors, readiness |
| `test_abuse.py` | Hostile input on every route, read-only database, only GET allowed, no hidden routes |
| `test_feed.py` | Atom feed validity and hostile text in feed entries |
| `test_deploy.py` | Proxy hops, HSTS, the optional interest link, question text kept out of logs |
| `test_refresh.py` | CISA refresh safety: bad or shrunken data is rejected, failed loads roll back, readers never see a missing table |
| `test_accounts.py` | Sign-in links, sessions, plan limits, cross-site blocking, delete, unsubscribe, digest emails and caps, accounts off by default |
| `test_report.py` | The Markdown report: contents, platform filter, nothing faked, safe filename, user text kept out |
| `test_ui_accounts.py` | The signed-in screens in a simulated browser against a real server: plan-limit message, save, reload, sign out, sign-in form, delete account. Skipped unless Node and `npm ci` in `tests/ui` are available |
| `test_cli.py` | The command line: ingest, ask, plan, match, detect, grant, brief |
| `test_ops.py` | The SMTP sender (using a fake server), background loops, startup, account settings check |
| `test_docs.py` | Every route and setting is documented, every doc link resolves, every test file is listed here |

The tests use small fixtures, never the real data.

## Beyond the unit tests

| What | Checks | Run |
|---|---|---|
| `scripts/verify_source.py` | Answers against the raw ATT&CK file for every entity with an unambiguous name (2,575 of 2,580 match; the rest are names that are ordinary words) | `python scripts/verify_source.py` after `fetch` and `ingest` |
| `tests/ui/accounts.js` | The signed-in screens (run by `test_ui_accounts.py`, which starts a server and signs two people in) | `cd tests/ui && npm ci`, then the unit tests run it |
| `tests/ui/a11y.js` | Accessibility audit with axe-core (WCAG 2.0/2.1 A and AA plus best practices) over 8 screen states, with a self-check that it catches known problems. Colour contrast is excluded because it needs a real browser; it is checked by calculation | `cd tests/ui && npm ci && node a11y.js http://localhost:8000 [accounts-server-url]` |
| `tests/ui/flows.js` | 13 browser flows in a simulated browser against a running server with the real data: tabs, cited facts, show all, typo suggestion, shared link, platform filter, What's new, stale-response protection | `cd tests/ui && npm ci && node flows.js http://localhost:8000` (also works against a deployed address) |
| `scripts/loadtest.py` | Latency under load | Start the server with a high `RATE_LIMIT`, then `python scripts/loadtest.py http://localhost:8000 8 100 --cold` |

## Manual checklist

Automation cannot see these. "Done" means checked in a simulated browser or on a test server, not on your deployment.

| Check | Steps and what you should see | Status |
|---|---|---|
| Signed-in screens | Sign in, save more products than the plan allows (message appears), save within the limit, reload (list is kept), sign out, delete the account | Automated in a simulated browser (`test_ui_accounts.py`); not yet done in a real browser |
| Real-browser look and feel | Open on desktop and at phone width; nothing overlaps or clips | Not yet done |
| Dark mode | Switch the system to dark; text stays readable (contrast was computed, not viewed) | Not yet done |
| Print layout | Print or save as PDF from the Defend tab: tabs and form are hidden, links show their addresses | Not yet done |
| Keyboard only | Tab through tabs, box, buttons and results; Enter searches; focus is always visible | Not yet done |
| Screen reader | Tabs, results and the sign-in form are announced sensibly | Not yet done (axe-core found no violations in a simulated browser) |
| Copy as text | Click it in a real browser on https or localhost; paste shows the link and results | Not yet done |
| My environment is remembered | Tick a platform, reload; it stays ticked | Not yet done |
| Feed in a reader | Subscribe to `/api/new.atom?q=microsoft` in a feed reader app | Parsed by a feed library only |
| Real email | With your SMTP service: request a sign-in link, open it from a mail client, receive a digest, use the one-click unsubscribe | Not yet done |
| Docker | `docker build -t threatcite .` and run it; `/health` and `/ready` respond; the process is not root | Not yet done (steps run outside Docker only) |
| Behind a proxy | `/api/whoami` shows your real address; the 61st request in a minute gets a 429; the HSTS header is present | Not yet done |
| Data refresh | After deploying, logs show `kev_refresh`, and `/ready` shows `kev_refreshed_at` advancing | Checked as a non-root user outside Docker |
| Persistence | With accounts on, create an account, redeploy, sign in again | Not yet done |

## Known gaps

- The browser flows run in a simulated browser (jsdom), not Chrome, Firefox or Safari.
- Nothing downloads real data in the tests; `fetch` is only checked by hand.
- No automated test of the CISA refresh against the live source; it was run once by hand.
