# Plan

**Users:** anyone who must act on a threat, at any experience level: analysts, responders, IT and security leads, small-team admins.

**Jobs:** 1 understand a threat; 2 know what to do first (defence plan); 3 decide if a CVE is urgent; 4 match what I see to known actors; 5 detect it; 6 ask in plain language.

**Status:** jobs 1 to 5 built and tested, with the web app, deployment files and background CISA refresh. Accounts, watchlist and email digest built (opt-in). Not done: payments, report export, live deployment, real-user validation, AI answers, mobile and ICS data.

## Features, in build order (each stage must pass its check before the next)
| Stage | Features | Done when |
|---|---|---|
| 1 (built) | ATT&CK loader, names and aliases, both directions, refusal, command line | Tests pass; counts match the source data |
| 2 | Multi-step questions (group to technique to mitigation), typo suggestions | 30 hand-written questions, 90%+ correct |
| 3 | AI-written answers citing fact IDs, facts-only fallback | Unknown citations rejected; citation accuracy measured on a real model |
| 4 | CISA Known Exploited Vulnerabilities (CVE details; group links only if sourced) | CVE questions answer or say what is unknown |
| 5 | Web API and one web page: ask, evidence, history | Browser test of the main tasks |
| 6 | Login, rate limits, logs, Docker, CI, deployment | Public HTTPS demo, restore and rollback tried |

Not planned: payments, plans, profiles, admin dashboards, separate graph or cache servers.

## Code structure
    intel/ingest.py   STIX file -> SQLite
    intel/query.py    question -> facts
    intel/__main__.py command line
    tests/            offline tests
    data/             downloaded files, not committed
    later: intel/answer.py (AI), intel/api.py, web/index.html

## Data flow
    ATT&CK file -> loader -> SQLite (entity, alias, fact)
    question -> length check -> find names -> pick wanted type -> SQL -> facts or refusal
    stage 3: facts -> AI -> citation check -> answer (on failure: facts only)

## Security
- Now: parameterised SQL, read-only queries, input length limit, atomic data load.
- Stage 3: data text is treated as untrusted in prompts; the AI gets no tools; keys only in environment variables.
- Stage 6: hashed passwords, expiring and revocable sessions, rate and spend limits, generic errors, dependency and secret scans.
- Never commit keys or `.env`.

## Latency targets (p95)
Fact lookup under 100 ms. Full AI answer under 6 s, 15 s timeout. API startup under 5 s.

## Limits
Citations show where a statement came from, not that the wording is right. That is why stage 3 measures it.
