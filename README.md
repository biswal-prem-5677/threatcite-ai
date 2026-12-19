# threatcite-ai

Plain-language answers about attackers, malware, techniques, CVEs and defences, built on MITRE ATT&CK® and CISA data. Every result links to its source.

**For:** the person who is the whole security team: IT generalists, sysadmins, small-team engineers and technicians at managed IT providers.

> **Status:** working and tested; not yet deployed or tried by real users. See the [roadmap](docs/ROADMAP.md).

## What it does

| Tab | You give | You get |
|---|---|---|
| Ask | "Which groups use Mimikatz?", "Is CVE-2021-44228 exploited?" | Cited facts in either direction, or CISA's exploited-CVE record |
| Defend | a group, tool or technique | The mitigations that cover the most of its techniques, and which techniques need detection instead |
| Match | techniques you observed | Known groups that use them, rare techniques weighted higher (a lead, not attribution) |
| Detect | a technique | The logs and events to watch, by platform |
| What's new | optional product names | CISA's newly listed exploited CVEs from the last 30 days, plus an Atom feed for any feed reader |
| My alerts | your email (opt-in) | A saved product list and an email when something new affects it |

Also: "My environment" trims plans to the platforms you run (kept in your browser), shareable links, copy as text, "Did you mean" for typos, and print-friendly pages for a quick report.

## Quick start

```
pip install -r requirements.txt
python -m intel fetch && python -m intel ingest
uvicorn intel.api:app --port 8000 --no-access-log    # open http://localhost:8000
```

Tests: `pip install -r requirements-dev.txt`, then `python -m unittest discover -s tests -t .`
Command line: `python -m intel ask "Which groups use Mimikatz?"` (also `plan`, `match`, `detect`).

## Documentation

| | |
|---|---|
| [API reference](docs/API.md) | Every route, parameters and real example responses |
| [Configuration](docs/CONFIGURATION.md) | Every setting, command and script |
| [Deployment and operations](docs/DEPLOYMENT.md) | Docker, Render, proxies, accounts, logs, data freshness |
| [Architecture](docs/ARCHITECTURE.md) | How it works and why it is built this way |
| [Security](SECURITY.md) | Controls, limits, how to report a problem |
| [Roadmap](docs/ROADMAP.md) | What is built, what is not, what is next |
| [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Data notices](NOTICE.md) | |

## Data and licences

Code: MIT ([LICENSE](LICENSE)). Data: MITRE ATT&CK Enterprise (commercial use allowed with MITRE's copyright notice) and CISA's Known Exploited Vulnerabilities list. See [NOTICE.md](NOTICE.md). Not affiliated with or endorsed by MITRE or CISA.

## Limits

Answers are leads, not proof: ATT&CK mappings do not guarantee defensive coverage. It covers Enterprise ATT&CK only, and skips a few names that are ordinary words (use the ATT&CK ID). The full list is in the [roadmap](docs/ROADMAP.md).
