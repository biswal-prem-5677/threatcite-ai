# Configuration

All settings are environment variables. Everything is optional except where noted.

## Server

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8000` | Port the container listens on. Most hosts set this for you. |
| `INTEL_DB` | `data/attack.db` | Path of the read-only data file. The Docker image sets `/app/data/attack.db`. |
| `RATE_LIMIT` | `60` | Requests a minute per client on `/api/` and `/auth/` routes. Held in memory per process. |
| `TRUST_PROXY` | off | Set to `1` only behind your own proxy. Then forwarded addresses are used for rate limiting, and HSTS is sent. |
| `TRUST_PROXY_HOPS` | `1` | How many of your proxies sit in front, counted from the right of `X-Forwarded-For`. Check with `/api/whoami`. |
| `KEV_REFRESH_HOURS` | `0` | Refresh the CISA list in the background this often. `0` is off. The Docker image sets `6`. Needs outbound access to `raw.githubusercontent.com`. |
| `INTEREST_URL` | unset | An `https://` link to your own sign-up form. Adds a footer link. The app itself collects nothing. |

## Accounts and email (only with `USERS_ENABLED=1`)

| Variable | Default | Meaning |
|---|---|---|
| `USERS_ENABLED` | off | `1` switches accounts on. The app refuses to start if a required setting below is missing. |
| `SECRET_KEY` | required | 32 or more random characters. Signs unsubscribe links. Changing it breaks unsubscribe links already sent. |
| `BASE_URL` | required | Your public `https://` address (or `http://localhost...` for development). Used in emails. |
| `SMTP_HOST`, `MAIL_FROM` | required | Mail server and sender address. Without `SMTP_HOST`, emails are only printed to the log, and only on a `localhost` base URL. |
| `SMTP_PORT` | `587` | `587` uses STARTTLS, `465` uses TLS. |
| `SMTP_USER`, `SMTP_PASSWORD` | unset | Mail server login. |
| `PRIVACY_URL` | required on a public address | `https://` link to your privacy policy. Shown in the footer and on the sign-in form. The app refuses to start with accounts on a public address without it. |
| `TERMS_URL` | unset | `https://` link to your terms. Shown with the privacy link. |
| `INTEL_USERS_DB` | `data/users.db` | Accounts database. Keep it on persistent storage. |
| `MAX_EMAILS_PER_DAY` | `500` | Cap on digest emails sent in any 24 hours. |
| `MAX_LINKS_PER_DAY` | `300` | Cap on sign-in links requested per day. |

Plans: Free allows 3 products and at most one email a week. Pro allows 50 and one a day.

## Command line

Run from the project folder as `python -m intel <command>`.

| Command | What it does |
|---|---|
| `fetch` | Downloads the ATT&CK file and the CISA list into `data/`. |
| `ingest` | Builds `data/attack.db` from them. Safe to repeat: the old file stays until the new one is complete. |
| `ask "question"`, `plan "threat"`, `match "T... T..."`, `detect "T..."` | The same answers as the web app. |
| `grant EMAIL PLAN [DAYS]` | Sets a plan by hand (`free` or `pro`, default 30 days). A payment provider's webhook would call the same function. |
| `brief` | Sends due digest emails once. The running app also does this hourly. |

## Scripts

| Script | What it does |
|---|---|
| `scripts/verify_source.py` | Checks answers against the raw ATT&CK file for every entity with an unambiguous name. |
| `scripts/loadtest.py URL [clients] [requests] [--cold]` | Measures latency. Start the server with a high `RATE_LIMIT` first; `--cold` defeats the answer cache. |
