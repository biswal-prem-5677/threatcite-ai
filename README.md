# threatcite-ai

Plain-language answers about attackers, malware, techniques, CVEs and defences, built on MITRE ATT&CK(R) and CISA data. Every result links to its source.

**For:** the person who is the whole security team: IT generalists, sysadmins, small-team engineers, and technicians at managed IT providers.

## What it does

| Tab | You give | You get |
|---|---|---|
| Ask | "Which groups use Mimikatz?", "Is CVE-2021-44228 exploited?" | Cited facts in either direction, or CISA's exploited-CVE record |
| Defend | a group, tool or technique | The mitigations that cover the most of its techniques, and which techniques need detection instead |
| Match | techniques you observed | Known groups that use them, rare techniques weighted higher (a lead, not attribution) |
| Detect | a technique | The logs and events to watch, by platform |
| What's new | optional product names | CISA's newly listed exploited CVEs from the last 30 days, plus an Atom feed (`/api/new.atom?q=microsoft,fortinet`) for alerts in any feed reader, with no account |

Also: "My environment" trims plans to the platforms you run (kept in your browser only), shareable links, copy as text, "Did you mean" for typos, and print-friendly pages (use your browser's Print or Save as PDF for a report).

## Run it

    pip install -r requirements.txt
    python -m intel fetch && python -m intel ingest
    uvicorn intel.api:app --port 8000 --no-access-log     # open http://localhost:8000
    python -m unittest discover -s tests -t .              # needs requirements-dev.txt

Command line: `python -m intel ask "..."`, `plan`, `match`, `detect`.

## Deploy

See `render.yaml`. Any host that runs Docker and sets `PORT` works.
After the first deploy open `/api/whoami` from your own device; the `ip` must be your real address, otherwise set `TRUST_PROXY_HOPS` (see docs below).
Move `docs/ci.yml` to `.github/workflows/ci.yml` (GitHub's web editor) to run the tests on every push.

| Setting | Meaning |
|---|---|
| `PORT` | Port to listen on (default 8000) |
| `RATE_LIMIT` | Requests per minute per client (default 60) |
| `TRUST_PROXY`, `TRUST_PROXY_HOPS` | Use forwarded addresses added by your own proxies (hops counted from the right, default 1) |
| `KEV_REFRESH_HOURS` | Refresh the CISA list in the background (0 = off; Docker image sets 6) |
| `INTEL_DB` | Database path |
| `INTEREST_URL` | Optional https link to your own sign-up form, shown in the footer. The app collects no emails |

## Access and security

No accounts, no uploads, no write endpoints: every API route is a read-only GET and requests open the database read-only.
The only write is the server's own scheduled refresh of the CISA list, which no request can trigger.
Inputs are length-limited and parameterised, results are rendered as plain text under a strict Content-Security-Policy, requests are rate limited, questions are never logged, and errors return a generic message with a request ID.
`tests/test_abuse.py` checks hostile input. See SECURITY.md.

## Data and licences

Code: MIT (LICENSE). Data: MITRE ATT&CK Enterprise (commercial use allowed with MITRE's copyright notice) and CISA's Known Exploited Vulnerabilities list. See NOTICE.md. Not affiliated with or endorsed by MITRE or CISA.

## Status and limits

Working and tested (see `tests/` and `scripts/verify_source.py`, which checks answers against the raw ATT&CK file). Not yet done: a live deployment, real-user validation, accounts or billing, mobile and ICS ATT&CK data, AI-written answers.
ATT&CK is a build-time snapshot (rebuild the image to update); the CISA list refreshes in the background. Names that are ordinary words (such as "Net") are skipped; use the ATT&CK ID instead.
Results are leads, not proof: ATT&CK mappings do not guarantee defensive coverage.
