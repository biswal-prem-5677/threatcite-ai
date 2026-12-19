<p align="center"><img src="https://raw.githubusercontent.com/biswal-prem-5677/threatcite-ai/main/assets/banner.svg" alt="threatcite-ai" width="100%"/></p>

# threatcite-ai

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)
[![Python: 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.168+-emerald.svg)](https://fastapi.tiangolo.com/)
[![SQLite](https://img.shields.io/badge/SQLite-read--only-003B57.svg)](docs/ARCHITECTURE.md)
[![Data: MITRE ATT&CK + CISA KEV](https://img.shields.io/badge/data-MITRE%20ATT%26CK%20%2B%20CISA%20KEV-0f766e.svg)](NOTICE.md)
[![Status: beta](https://img.shields.io/badge/status-beta-orange.svg)](docs/ROADMAP.md)

Plain-language answers about attackers, malware, techniques, CVEs and defences, built on MITRE ATT&CK® and CISA data. Every result links to its source.

**For:** the person who is the whole security team: IT generalists, sysadmins, small-team engineers and technicians at managed IT providers.

> **Status:** working and tested; not yet deployed or tried by real users. See [Status and Roadmap](#status-and-roadmap).

---

## Key Features

- **Two-way answers with sources**: "Which groups use Mimikatz?" and "What does APT29 use?" are the same question over the same facts. Every name links to its MITRE page.
- **Defence plans that say what to do first**: mitigations ranked by how many of a threat's techniques they cover, techniques with no mapped mitigation flagged for detection instead, and everything trimmed to the platforms you run ("My environment").
- **A report you can hand on**: one click turns a defence plan into a Markdown brief with what to do first, what to detect, data versions and source links.
- **CVE urgency**: look up any CVE in CISA's exploited list, or see what was newly listed for your products, with an Atom feed you can follow in any feed reader. No account needed.
- **Match what you see to known groups**: rank groups by the techniques you observed, weighting rare techniques higher, and say honestly when many groups tie.
- **Detection guidance**: the log sources and channels to collect for a technique, by platform, from ATT&CK detection strategies.
- **No generated text**: answers are queries over MITRE and CISA data, so nothing is invented. (The source data can still be incomplete.)
- **Easy to use and share**: typo suggestions ("Did you mean Mimikatz?"), shareable links, copy as text, print-friendly pages.
- **Hardened by default**: read-only database, parameterised SQL, strict Content-Security-Policy, rate limiting, question text never logged, generic error messages.
- **Opt-in accounts**: emailed sign-in links (no passwords), a saved product watchlist and digest emails, with Free and Pro limits. Payments are not wired yet.
- **Always fresh where it matters**: the CISA list refreshes in the background with safety checks, and `/ready` shows exactly which data versions are loaded.

## What it does

| Tab | You give | You get |
|---|---|---|
| Ask | "Which groups use Mimikatz?", "Is CVE-2021-44228 exploited?" | Cited facts in either direction, or CISA's exploited-CVE record |
| Defend | a group, tool or technique | The mitigations that cover the most of its techniques, which techniques need detection instead, and a downloadable Markdown report to hand on |
| Match | techniques you observed | Known groups that use them (a lead, not attribution) |
| Detect | a technique | The logs and events to watch, by platform |
| What's new | optional product names | CISA's newly listed exploited CVEs from the last 30 days, plus an Atom feed |
| My alerts | your email (opt-in) | A saved product list and an email when something new affects it |

## Architecture Overview

```mermaid
flowchart LR
  A["MITRE ATT&CK file"] -->|ingest| D[("attack.db, read-only")]
  B["CISA exploited-CVE list"] -->|ingest + background refresh| D
  D --> S["FastAPI app"]
  S --> P["Single-page UI"]
  S --> F["Atom feed"]
  U[("users.db, optional")] --> S
  S -->|digest emails| M["SMTP service"]
```

- **Facts, not generated text.** About 1,800 entities and 21,000 relationships fit comfortably in SQLite, so there is no graph database and no AI model to run or trust.
- **Read-only by default.** Requests never write. The only writes are the CISA refresh and, if enabled, accounts (a separate database file).
- **One small app.** A FastAPI service and a single HTML page with no external resources.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quickstart

```bash
pip install -r requirements.txt
python -m intel fetch && python -m intel ingest
uvicorn intel.api:app --port 8000 --no-access-log     # open http://localhost:8000
```

Docker: `docker build -t threatcite . && docker run -p 8000:8000 threatcite`. Hosting on Render, running behind a proxy and turning on accounts are covered in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
Command line: `python -m intel ask "Which groups use Mimikatz?"` (also `plan`, `match`, `detect`).

## API

Every route is a read-only `GET` that returns JSON (the Atom feed excepted):

| Route | Purpose |
|---|---|
| `/api/ask?q=` | Cited facts, or a CISA record when the question has a CVE ID |
| `/api/plan?q=&p=` | Ranked defence plan, optionally for given platforms |
| `/api/report?q=&p=` | The same plan as a downloadable Markdown report |
| `/api/match?q=` | Groups that use the techniques you list |
| `/api/detect?q=` | Detection guidance for a technique |
| `/api/new?days=&q=` · `/api/new.atom` | Newly exploited CVEs, as JSON and as a feed |
| `/health` · `/ready` | Liveness, and data readiness with versions |

Full reference with real example responses: [docs/API.md](docs/API.md).

## Project Layout

```
intel/               the application
  api.py             web app, API, middleware, Atom feed
  query.py           name lookup and two-way answers, typo suggestions
  defend.py match.py detect.py cve.py      the four jobs and the CISA list
  ingest.py refresh.py info.py             data loading, background refresh, provenance
  accounts.py accounts_api.py              opt-in accounts and digest emails
  index.html         the whole UI
tests/               unit, abuse and documentation tests
scripts/             verify_source.py (checks answers against the raw data), loadtest.py
docs/                API, configuration, deployment, architecture, roadmap
Dockerfile render.yaml requirements*.txt
```

## Verification (the honest version)

- **Tests:** unit, command-line, mail, hostile-input and documentation tests (95% line coverage when last measured), plus a 13-step browser-flow script. Run `python -m unittest discover -s tests -t .` (needs `requirements-dev.txt`). What each test covers and the manual checklist are in [docs/TESTING.md](docs/TESTING.md).
- **Correctness:** `scripts/verify_source.py` recomputes answers from the raw ATT&CK file. 2,575 of 2,580 match; the other five are names that are also everyday words (such as "Net"), skipped on purpose. Use the ATT&CK ID for those.
- **Speed**, on a shared test machine: 95th percentile 37 ms with 2 clients and 105 ms with 8 clients sending new questions nonstop; 12 ms for repeat questions.
- **Not yet confirmed:** a full Docker image build, real email delivery through a mail service, and use by real people.

## Documentation Links

| | |
|---|---|
| [API reference](docs/API.md) | Every route, parameters and real example responses |
| [Configuration](docs/CONFIGURATION.md) | Every setting, command and script |
| [Deployment and operations](docs/DEPLOYMENT.md) | Docker, Render, proxies, accounts, logs, data freshness |
| [Architecture](docs/ARCHITECTURE.md) | How it works and why it is built this way |
| [Security](SECURITY.md) | Controls, limits, how to report a problem |
| [Testing](docs/TESTING.md) | What each test covers, the manual checklist, how to measure coverage |
| [Roadmap](docs/ROADMAP.md) | What is built, what is not, what is next |
| [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Data notices](NOTICE.md) | |

## Data and Licences

Code: MIT ([LICENSE](LICENSE)). Data: MITRE ATT&CK Enterprise (commercial use allowed with MITRE's copyright notice) and CISA's Known Exploited Vulnerabilities list. See [NOTICE.md](NOTICE.md). Not affiliated with or endorsed by MITRE or CISA.

## Status and Roadmap

Working and tested. Next: deploy, try it with five real users, and only then decide on payments and report export. Answers are leads, not proof: ATT&CK mappings do not guarantee defensive coverage, and it covers Enterprise ATT&CK only. The full list of limits is in [docs/ROADMAP.md](docs/ROADMAP.md).

## Author

Built by [@biswal-prem-5677](https://github.com/biswal-prem-5677).
