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
