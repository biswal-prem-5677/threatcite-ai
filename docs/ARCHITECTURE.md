# Architecture

## Overview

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

There is no AI model and no graph database. Answers are SQL over facts taken from MITRE and CISA, so every statement can point to its source. SQLite is enough: the whole graph is about 1,800 entities and 21,000 relationships.

## Modules (`intel/`)

| Module | Job |
|---|---|
| `ingest.py` | Reads the ATT&CK STIX file into SQLite (`entity`, `alias`, `fact`, `platform`, `meta`), skipping revoked and deprecated objects. Builds into a temporary file, then swaps it in. |
| `cve.py` | CISA list: atomic `load`, `lookup`, `recent`. |
| `detect.py` | Detection strategies, analytics and log sources into the `detection` table. |
| `info.py` | Data provenance (`info` table) used by `/ready`. |
| `query.py` | Finds names in a question (word n-gram lookup, longest match first), picks the wanted kind from words like "group" or "mitigation", and answers in both directions. `suggest` finds near matches for typos. |
| `defend.py` | Defence plan: rank mitigations by techniques covered. |
| `match.py` | Rank groups by observed techniques, rarer techniques weighted higher. |
| `refresh.py` | Background refresh of the CISA list with safety checks. |
| `api.py` | The FastAPI app, middleware, answer cache and Atom feed. |
| `index.html` | The whole UI: one file, no external resources. |
| `accounts.py`, `accounts_api.py` | Optional accounts, watchlist and digest emails (own database). |
| `__main__.py` | Command line. |

## Data

`attack.db` tables: `entity(id, attack_id, name, kind)`, `alias(name, entity_id)`, `fact(id, src, rel, dst, note)` with relations `uses`, `mitigates`, `attributed-to`, `subtechnique-of`, `platform(technique, platform)`, `detection(...)`, `kev(...)`, `info(key, value)`, `meta(version)`. Kinds are group, software, technique, mitigation and campaign.
`users.db` (only with accounts): `user`, `watch`, `sent`, `link`, `session`. It is a separate file so the data file can stay read-only.

## Request path

Every request passes one middleware: it resolves the client address, applies the rate limit on `/api/` and `/auth/`, turns any unexpected error into a generic 500 with a request ID, adds the security headers (a Content-Security-Policy that allows only the page's own script by hash, `nosniff`, no-referrer, and HSTS behind a TLS proxy), and writes one log line with the path only.
Query routes open the database read-only and reuse answers from an in-memory cache keyed by the data file's modification time, so a data refresh invalidates it.

## Decisions worth knowing

- **Facts, not generated text.** Nothing is invented. The cost is that answers read like lists.
- **Both directions.** "Which groups use X" and "what does X use" are the same question over the same facts; the wanted kind decides which side is filtered.
- **Plans count direct techniques only,** to avoid overstating coverage. Techniques reachable through a group's software are shown but not ranked. The one exception: a threat with nothing reported directly uses its software's techniques, and every surface says so (`basis`).
- **Match reports ties.** Many groups share common techniques; the response says how many tie instead of presenting an arbitrary order as a ranking.
- **Read-only by default.** Requests never write. The only writes are the CISA refresh and, if enabled, accounts.
- **Detection rows pair an analytic's platform with its log sources.** ATT&CK v20.1 has 1,773 analytics and each lists exactly one platform, so this is exact. If a future version lists several, `detect.load` logs a warning.
- **Plain-text UI.** Results are built with `textContent`, never HTML, so data cannot inject markup.

## Verification

`tests/` holds the unit and abuse tests. `scripts/verify_source.py` recomputes answers from the raw ATT&CK file for every entity with an unambiguous name (2,575 of 2,580 match; the rest are names that are ordinary words). `tests/test_docs.py` fails if a route or setting is missing from the docs.
