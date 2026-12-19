# Contributing

Thanks for helping. This is a small project; clear, tested changes are easiest to review.

## Set up

```
pip install -r requirements.txt -r requirements-dev.txt
python -m intel fetch && python -m intel ingest      # real data, for scripts and manual checks
python -m unittest discover -s tests -t .            # the tests use small fixtures and need no download
```

## Before you open a pull request

- Add or update a test for any behaviour you change. Tests use small fixtures, not the real data.
- Add new test files to the table in [docs/TESTING.md](docs/TESTING.md); `tests/test_docs.py` checks it.
- Keep the docs true. `tests/test_docs.py` fails if a route or setting is missing from [docs/API.md](docs/API.md) or [docs/CONFIGURATION.md](docs/CONFIGURATION.md), or if a relative link is broken. Update [CHANGELOG.md](CHANGELOG.md).
- If you change answers, run `python scripts/verify_source.py` (needs `data/attack.json`): it compares answers with the raw ATT&CK file.
- Keep the standard library first. A new dependency needs a reason, a pin and a clean `pip-audit`.
- Keep the security properties: no request may write to the data file, results are rendered as text, and question text must stay out of logs.

## Not here

- Wrong ATT&CK or CISA data: report it to MITRE or CISA. This project only displays it.
- Security problems: use the private route in [SECURITY.md](SECURITY.md).

## Commit messages

One line saying what changed and why it matters, in the imperative ("Add typo suggestions").
