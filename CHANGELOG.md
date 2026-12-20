# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/). There are no tagged releases yet; entries are grouped by day.

## Unreleased

### 2026-12-18
- Added `PRIVACY_URL` and `TERMS_URL`: links in the footer and on the sign-in form, and accounts on a public address now refuse to start without a privacy link.
- Added an axe-core accessibility audit (`tests/ui/a11y.js`) over 8 screen states with a self-check; it found no violations.
- Changed `plan`, the report and the page: a threat with no directly reported techniques now gets a plan from its software's techniques, clearly labelled, instead of "nothing recorded".
- Added typo suggestions to the Match tab, and a repeatable test of the signed-in screens (`tests/test_ui_accounts.py` with `tests/ui/accounts.js`). `docs/ci.yml` now installs Node so CI runs it.
- Added a downloadable Markdown threat report (`/api/report`, linked from Defend results) and typo suggestions for the Detect tab.
- Added tests for the command line, the SMTP sender, the background loops and startup (line coverage 78% to 94%), a repeatable 12-step browser-flow script (`tests/ui/flows.js`), and `docs/TESTING.md` with a per-file test guide and a manual checklist.
- Fixed `plan` failing, and the page showing "null", for an entity without an ATT&CK ID; it now falls back to the name.
- Refreshed the README to match the owner's other projects: banner, badge row, key features, architecture overview, verification section and docs table. Added `assets/banner.svg` and `assets/social-preview.png`.
- Added documentation: API reference with real example responses, configuration guide, deployment and operations guide, architecture notes, roadmap, contributing guide, issue and pull request templates, and a test that fails when the docs drift from the code.
- Fixed the digest email cap to cover the last 24 hours instead of each hourly run.
- Added opt-in accounts: emailed sign-in links, a saved product watchlist, Free and Pro limits, digest emails, one-click unsubscribe and account deletion.
- Added an Atom feed for newly exploited CVEs, print-friendly pages, "Did you mean" typo suggestions and an answer cache.
- Added a Render blueprint, a container that follows `PORT`, adjustable proxy hops with a `/api/whoami` self-check, and HSTS behind a TLS proxy.
- Added a background refresh of the CISA list with safety checks.
- Added the MIT licence, data notices and MITRE attribution.
- Fixed question text reaching the server's access log: it is now switched off inside the app.
- Fixed stale responses overwriting newer ones, old text carrying over between tabs, and shared Defend links losing the platform filter.
- Fixed a faint search-box border (now meets WCAG contrast).

### 2026-12-17
- Added the web app and API with rate limiting, strict security headers, request IDs, readiness and data provenance.
- Added cited facts, "show all", shareable links, "My environment" platform filtering and a "What's new" list.
- Added a load test and `scripts/verify_source.py`, which checks answers against the raw ATT&CK file.
- Fixed a spoofable rate-limit address and a publicly visible API schema.

### 2026-12-16
- Added the ATT&CK loader, two-way questions, defence plans and CISA exploited-CVE lookup.
- Added technique-to-group matching and detection guidance.
