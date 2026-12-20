# Deployment and operations

## What you need

A host that runs a Docker container, sets `PORT`, and allows outbound internet access (the CISA list refresh and the image build download data). About 90 MB of memory while running; the image build peaks near 300 MB while it loads the ATT&CK file.

## Docker

```
docker build -t threatcite .
docker run -p 8000:8000 threatcite
```

The build downloads the ATT&CK file and the CISA list and bakes them into the image. The container runs as a non-root user, listens on `PORT`, and refreshes the CISA list every 6 hours. ATT&CK changes a few times a year: rebuild the image to update it.

## Render

1. In Render choose New, then Blueprint, and pick this repository. It reads `render.yaml`.
2. After the first deploy, open `https://YOUR-APP/ready`. It should report the data versions.
3. Open `https://YOUR-APP/api/whoami` from your own device. The `ip` must be your real public address (see the next section).

The blueprint uses the free plan. Free instances sleep when idle and the CISA list refreshes when the app wakes; use a paid plan once people rely on it. Any host that runs Docker and sets `PORT` works the same way.

## Behind a proxy

Hosts put their own proxy in front of the app. Set `TRUST_PROXY=1` so the app rate limits each visitor separately instead of treating everyone as the proxy. The app trusts only the entry your proxies added (`TRUST_PROXY_HOPS` from the right of `X-Forwarded-For`), because entries to the left can be forged.
Check it: open `/api/whoami` from your own device. If `ip` is not your address, set `TRUST_PROXY_HOPS=2`. If you are not behind a proxy, leave `TRUST_PROXY` unset.
`TRUST_PROXY` also turns on the HSTS header, so use it only when the public address is https.

## Tests on every push

Move `docs/ci.yml` to `.github/workflows/ci.yml` using GitHub's web editor. It runs the unit tests on Python 3.12.

## Accounts and email alerts

Off by default. To turn them on set `USERS_ENABLED=1`, `SECRET_KEY`, `BASE_URL`, `SMTP_HOST`, `MAIL_FROM` and `PRIVACY_URL` (the link to your published privacy policy; also set `TERMS_URL` if you have terms) (see [CONFIGURATION.md](CONFIGURATION.md)), and put `INTEL_USERS_DB` on a persistent disk, because most hosts wipe a container's files on redeploy. Back that file up.
Until a payment provider is connected, set plans by hand: `python -m intel grant someone@example.com pro 30`.

**What is stored:** email address, plan and expiry, product list, which CVEs were emailed, and when. Sign-in links and sessions are stored only as hashes. No IP addresses, question text or tracking are stored. Users can delete their data from the page and unsubscribe from any email.
**Before collecting emails publicly:** publish a privacy policy and terms that match the list above (the app will not start on a public address without `PRIVACY_URL`), and check the email and data-protection rules where your users live. This is not legal advice.

## Running it

- **Logs:** one JSON line per request on standard output with `id`, `method`, `path`, `status`, `ms` and `ip`. Question text is never logged. A 500 response's `request_id` matches the `id` of one line.
- **Health:** `/health` for liveness, `/ready` for data. `/ready` shows `loaded_at`, `kev_released` and `kev_refreshed_at`, so you can see how fresh the data is.
- **Data refresh:** the CISA list refreshes in the background. A refresh that is empty, malformed or at least 10% smaller than the current list is rejected, and the old list stays. Failures are logged as `kev refresh failed`.
- **Scaling:** the rate limiter and answer cache live in one process. Run one instance, or add a limit at your gateway.
- **If answers look stale:** check `/ready`, then the logs for refresh failures, then rebuild the image.
- **If sign-in emails do not arrive:** check the logs for `sign-in email failed` and your SMTP settings.
