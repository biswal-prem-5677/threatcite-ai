# Security

Report problems privately through GitHub: Security tab, then "Report a vulnerability". Please don't open a public issue.

What the app does: it reads public data (MITRE ATT&CK, CISA KEV) from a read-only local database. It has no accounts, no stored user data and no secrets.
Question text is never written to the logs. Responses carry a strict Content-Security-Policy, and the page builds results as plain text.
Known limits: the rate limiter lives in one process, so run one instance or add a gateway limit. Data is a build-time snapshot.

## Access model
There are no accounts and no write paths: every endpoint is a read-only GET, the database is opened read-only, and the only write is the server's own scheduled refresh of the CISA list, which no request can trigger. `tests/test_abuse.py` checks this with hostile input.
Behind a proxy set `TRUST_PROXY=1`; the app then uses the last X-Forwarded-For entry, which is the one your proxy added.

The app switches off uvicorn's access log, whose lines include the query string, and writes its own log line with the path only. A test checks this, so it does not depend on a start-up flag.

## Accounts mode (USERS_ENABLED=1)

This adds write endpoints and personal data (email addresses), so it is off by default. When on: sign-in links are single use, expire in 15 minutes, are stored hashed, and need a button press to redeem; sessions are random, hashed, HttpOnly and SameSite=Lax (Secure on https); state-changing requests from other origins are refused; sign-in answers never reveal whether an address exists; link requests are limited per address and per day; email sending is capped per day; every email carries an unsubscribe link; users can delete their data. The users database must be on persistent storage and backed up if you care about keeping accounts.
