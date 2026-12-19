# Roadmap and decisions

## Who it is for

The person who is the whole security team: IT generalists, sysadmins, small-team engineers and technicians at managed IT providers. They need to know what to do this week, not read research.
The jobs: understand a threat, know what to do first, decide whether a CVE is urgent, match what they see to known groups, know what to detect, and hear when something new affects their products.

## Built

Plain questions in both directions; a downloadable Markdown report per threat; defence plans filtered to the platforms you run; CISA exploited-CVE lookup and a "What's new" list with an Atom feed; group matching; detection guidance; typo suggestions; shareable links and print-friendly pages; opt-in accounts with a product watchlist and digest emails (Free and Pro limits); a Docker image and Render blueprint.

## Not built, on purpose

- **Payments.** Plans are set by hand. Wire a provider only after someone has said they would pay. Options are a merchant-of-record service or a payment gateway that supports your legal setup; ask an accountant which fits.
- **AI-written answers.** They need a model and a way to measure their accuracy. Add them only if users ask for sentences instead of lists.
- **Mobile and ICS ATT&CK.** Their names collide with Enterprise ones, which needs a design decision.
- **Branded or PDF reports.** The Markdown report is built; a logo, organisation name or PDF would be a Pro candidate.

## Next, in order

1. Deploy, then check `/ready` and `/api/whoami` (see [DEPLOYMENT.md](DEPLOYMENT.md)).
2. Build the Docker image once to confirm it. Its steps have run outside Docker; a full image build has not been confirmed.
3. Turn on CI by moving `docs/ci.yml` to `.github/workflows/ci.yml`.
4. Put it in front of five people from the target group and watch where they get stuck.
5. If they would pay: test real email delivery, choose a payment provider, wire its webhook to `grant`, and decide what a Pro report adds.

## How to tell whether it is working

Interview 10 to 15 people from the target group about the last time a major CVE hit them. Count returning weekly users and how many follow the feed or sign up for alerts. As a rough rule, if almost nobody returns or signs up, change the idea before building billing.

## Known limits

- Names that are ordinary words (`Net`, `Tool`, `Malware`, `Software`, `Server`, `Domains`, `Exploits`, `Vulnerabilities`) are skipped; use the ATT&CK ID.
- Plans rank directly reported techniques only. ATT&CK mappings do not guarantee defensive coverage.
- Enterprise ATT&CK only. The ATT&CK snapshot is fixed at build time; the CISA list refreshes in the background.
- Rate limiting and caching are per process.
- Measured on a shared test machine: 95th-percentile response 37 ms with 2 clients and 105 ms with 8 clients sending new questions nonstop.
- Color contrast was computed (WCAG thresholds met); there has been no screen-reader testing, and the print layout has not been checked visually.
- Digest emails were tested with a fake outbox and a log, not a real mail service.
