# Security

Report problems privately through GitHub: Security tab, then "Report a vulnerability". Please don't open a public issue.

What the app does: it reads public data (MITRE ATT&CK, CISA KEV) from a read-only local database. It has no accounts, no stored user data and no secrets.
Question text is never written to the logs. Responses carry a strict Content-Security-Policy, and the page builds results as plain text.
Known limits: the rate limiter lives in one process, so run one instance or add a gateway limit. Data is a build-time snapshot.

Run uvicorn with `--no-access-log` (the Dockerfile does). Its default access log prints the query string, which would put question text in the logs. The app writes its own log line with the path only.
