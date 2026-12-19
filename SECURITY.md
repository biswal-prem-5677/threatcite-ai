# Security

## Reporting a problem

Report vulnerabilities privately through GitHub: Security tab, then "Report a vulnerability". Please do not open a public issue. Only the latest code on `main` is supported.

## Default mode (public, read-only)

The app serves public data (MITRE ATT&CK and CISA's exploited-CVE list) from a database file that requests open read-only. It has no accounts, no uploads, no write endpoints and no secrets.

- Inputs are length-limited, SQL is parameterised, and results are built as plain text, never HTML.
- A strict Content-Security-Policy allows only the page's own script (by hash). Other headers: `nosniff`, no-referrer, a permissions policy, and HSTS when `TRUST_PROXY` is set.
- Requests are rate limited per client. Behind a proxy, only the address your own proxy added is trusted.
- Question text is never logged: the app turns off uvicorn's access log (its lines include the query string) and logs the path only. A test checks this, so it does not depend on a start-up flag.
- Errors return a generic message and a request ID; no internals are exposed. The API schema and docs pages are not served.
- The only write is the server's own scheduled refresh of the CISA list, which no request can trigger. A refresh that is empty, malformed or much smaller than the current list is rejected.
- `tests/test_abuse.py` sends SQL-injection, script and malformed input to every route and checks that nothing errors or changes.
- Dependencies are pinned. When last run, `pip-audit` reported no known vulnerabilities and `bandit` reported only notes that were reviewed (neither is automated yet). Dependabot is configured for updates.

## Accounts mode (`USERS_ENABLED=1`)

Off by default, because it adds write endpoints and personal data (email addresses). When on: sign-in links are single use, expire in 15 minutes, are stored hashed, and need a button press (so mail scanners cannot use them up); sessions are random, hashed, HttpOnly and SameSite=Lax (Secure on https); state-changing requests from another origin are refused; sign-in answers never reveal whether an address exists; link requests are limited per address and per day; email sending is capped per day; every email has a one-click unsubscribe; users can delete their data. The accounts database is a separate file.

## Known limits

- The rate limiter and cache live in one process. Run one instance or add a limit at your gateway.
- There is no web application firewall and no audit log.
- Secrets (`SECRET_KEY`, SMTP password) are managed by your host. Changing `SECRET_KEY` breaks unsubscribe links already emailed.
- The accounts database needs persistent storage and your own backups.
- The ATT&CK snapshot is fixed at build time; rebuild to update it.
- Email delivery has been tested with a fake outbox, not a real mail service.

## For operators

Serve over https only. Set `TRUST_PROXY` only behind your own proxy and confirm it with `/api/whoami`. Keep `RATE_LIMIT` low enough for your host. Publish a privacy policy before collecting emails. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
