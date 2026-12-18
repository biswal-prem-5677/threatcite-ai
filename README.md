# Threat intelligence questions, answered from MITRE ATT&CK

Needs Python 3.10+. No packages to install. See docs/PLAN.md.

    mkdir -p data
    curl -L -o data/attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
    python -m intel ingest
    python -m intel ask "Which groups use Mimikatz?"
    python -m unittest discover -s tests -t .

Good questions: "What techniques does APT29 use?", "How do I mitigate phishing?"
Not yet: AI-written answers, CVEs, multi-step questions, web page.

ATT&CK data © The MITRE Corporation, used under its terms of use.

## More commands

    curl -L -o data/kev.json https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json
    python -m intel ingest
    python -m intel plan "APT29"                 # ranked mitigations for a threat
    python -m intel ask "Is CVE-2021-44228 exploited?"
    python -m intel match "T1566.001 T1059.001 T1003.001"   # which groups use these?
    python -m intel detect "T1059.001"                      # logs and events to watch

## Web app

    pip install -r requirements.txt
    python -m intel fetch && python -m intel ingest
    uvicorn intel.api:app --port 8000 --no-access-log          # open http://localhost:8000
    docker build -t threatcite . && docker run -p 8000:8000 threatcite

Settings: `RATE_LIMIT` (requests per minute per client, default 60), `TRUST_PROXY=1` only behind your own proxy, `INTEL_DB` (database path).
Data is a snapshot from build time. Rebuild the image to refresh it.

The page also has "My environment" (plans hide techniques that do not apply to the platforms you run, saved in the browser only) and "What's new" (recently listed exploited CVEs, filtered by product).

`KEV_REFRESH_HOURS` (0 = off; the Dockerfile sets 6) refreshes the CISA list in the background. It needs outbound access to raw.githubusercontent.com. ATT&CK itself changes a few times a year, so rebuild the image to update it.

## Deploy (Render)

1. In Render choose New, then Blueprint, and select this repository. It reads `render.yaml`. Any host that runs Docker and sets `PORT` also works.
2. After the first deploy open `https://YOUR-APP/api/whoami` from your own device. The `ip` shown must be your real public address. If it is not, set `TRUST_PROXY_HOPS=2` (or remove `TRUST_PROXY`), because otherwise the rate limiter would treat everyone as one visitor.
3. Optional: set `INTEREST_URL` to a link to your own sign-up form (Tally, Google Forms). It adds a "weekly briefs and reports" link to the footer. The app itself collects no emails.
4. Automatic tests: move `docs/ci.yml` to `.github/workflows/ci.yml` using GitHub's web editor.

Free instances sleep when idle. The CISA list refreshes as soon as the app wakes.
