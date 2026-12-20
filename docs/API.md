# API reference

Every route is on the same origin as the page. Read-only routes use `GET` and return JSON unless noted. Responses are not versioned yet and may change.
Example responses below are real output, shortened to the first two items of each list.

## Conventions

- **Questions:** `q` must be 2 to 500 characters (except `/api/new`, where it is optional). Anything else returns `422`.
- **Rate limit:** 60 requests a minute per client by default (`RATE_LIMIT`), on every `/api/` and `/auth/` route. Over the limit returns `429` with `{"error": "..."}`.
- **Errors:** an unexpected failure returns `500` with a generic message and a `request_id` (also sent as the `X-Request-ID` header) that matches one log line. Details are never returned.
- **Caching:** answers are kept in memory until the data file changes. Responses carry `Cache-Control: no-store`.
- **Names:** a name is an ATT&CK name, alias or ID (`APT29`, `Mimikatz`, `T1059.001`). A few names that are also everyday words (such as `Net`) are skipped; use the ID.

## Public routes

### `GET /api/ask`

Parameters: `q` (required), `limit` (1 to 200, default 25).

Questions that contain a CVE ID return its CISA record. Other questions return facts about the named things, in both directions ("which groups use X" and "what does X use"). Words such as group, tool, technique, mitigation or campaign narrow the answer to that kind. Two named things return how they are connected.

`status` is `ok`, `unknown_entity` (with `suggestions` for likely typos), `no_facts` or `too_long`. `total` is the full count, `facts` is capped by `limit`.

```json
{
  "kind": "facts",
  "status": "ok",
  "total": 51,
  "facts": [
    {
      "id": "relationship--630dedba-136b-4ea3-956e-f8f38e96653d",
      "subject": "APT1",
      "relation": "uses",
      "object": "Mimikatz",
      "subject_id": "G0006",
      "object_id": "S0002"
    },
    {
      "id": "relationship--5cfcbf60-454a-4673-aa93-9020d04efab7",
      "subject": "APT28",
      "relation": "uses",
      "object": "Mimikatz",
      "subject_id": "G0007",
      "object_id": "S0002"
    }
  ]
}
```

A CVE question (`record` is `null` when CISA does not list it, and `"not_loaded"` if no CISA data is loaded):

```json
{
  "kind": "cve",
  "items": [
    {
      "id": "CVE-2021-44228",
      "record": {
        "cveID": "CVE-2021-44228",
        "vendorProject": "Apache",
        "product": "Log4j2",
        "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
        "dateAdded": "2021-12-10",
        "requiredAction": "For all affected software assets for which updates exist, the only acceptable re...",
        "knownRansomwareCampaignUse": "Known"
      }
    }
  ]
}
```

A typo gets a suggestion that keeps the rest of the question:

```json
{
  "kind": "facts",
  "status": "unknown_entity",
  "total": 0,
  "facts": [],
  "suggestions": [
    {
      "name": "Mimikatz",
      "question": "Which groups use Mimikatz?"
    }
  ]
}
```

### `GET /api/plan`

Parameters: `q` (a group, software, campaign or technique), `p` (optional, comma-separated platforms from `/api/platforms`).

Ranks mitigations by how many of the threat's directly reported techniques they cover, and lists the techniques with no mapped mitigation (`unmitigated_ids`) so you can plan detection for them. `through_software` counts extra techniques its tools could use; they are not counted in the ranking. If nothing is reported for the threat directly, the plan uses the techniques of its software instead and says so: `basis` is `software` (and `through_software` is 0); otherwise it is `direct`. `filtered_out` counts techniques hidden by `p`. `actions` rows are `[mitigation ID, name, techniques covered]`.

`status`: `ok`, `unknown_entity` (with `suggestions`), `no_techniques`, `none_for_platforms`. The page offers the same result as a downloadable report (`/api/report`).

```json
{
  "status": "ok",
  "matched": [
    "APT29"
  ],
  "techniques": 36,
  "through_software": 113,
  "unmitigated": 5,
  "unmitigated_ids": [
    "T1016.001",
    "T1027.001"
  ],
  "filtered_out": 30,
  "actions": [
    [
      "M1032",
      "Multi-factor Authentication"
    ],
    [
      "M1018",
      "User Account Management"
    ]
  ]
}
```

### `GET /api/report`

Parameters: `q` (a group, software, campaign or technique), `p` (optional platforms, as for `/api/plan`).

Returns a Markdown brief as a file download (`Content-Disposition: attachment`): a summary, the mitigations to do first, and for techniques with no mapped mitigation the log sources to collect, plus the data versions, source links and limits. Only names from the data and real platform names appear in the document, never the question text. Returns `404` with the same `status` values as `/api/plan` when there is nothing to report.

### `GET /api/match`

Parameter: `q` (technique IDs or names; at least two are needed).

Ranks known groups by how many of those techniques they use, weighting techniques few groups use more heavily. This is a lead, not attribution. `tied` is how many groups share the top score; when it is more than 1, the order among them is arbitrary. `groups` rows are `[name, ID, techniques matched, score]`.

`status`: `ok`, `need_more` (with `found`, and `suggestions` of technique names for likely typos), `no_groups`.

```json
{
  "status": "ok",
  "observed": 3,
  "tied": 18,
  "groups": [
    [
      "APT28",
      "G0007"
    ],
    [
      "APT32",
      "G0050"
    ]
  ]
}
```

### `GET /api/detect`

Parameter: `q` (up to three techniques are answered).

Returns ATT&CK detection strategies: which log sources and channels to collect, by platform. `rows` are `[strategy ID, title, platform, source, channel]`. `status`: `ok`, `unknown_technique` (with `suggestions` of technique names), `not_loaded`.

```json
{
  "status": "ok",
  "techniques": [
    {
      "technique": "T1059.001 PowerShell",
      "rows": [
        [
          "DET0455",
          "Abuse of PowerShell for Arbitrary Execution"
        ],
        [
          "DET0455",
          "Abuse of PowerShell for Arbitrary Execution"
        ]
      ]
    }
  ]
}
```

### `GET /api/new`

Parameters: `days` (1 to 365, default 30), `q` (optional product or vendor names, comma-separated, up to 10 terms of 40 characters, matched as plain substrings).

CISA's newly listed exploited CVEs, newest first, up to 100. `newest` is the latest listing date in the loaded data.

```json
{
  "status": "ok",
  "newest": "2026-12-11",
  "items": [
    {
      "cveID": "CVE-2026-105519",
      "vendorProject": "Microsoft",
      "product": "Windows",
      "vulnerabilityName": "Microsoft Windows Improper Resolution of Path Equivalence Vulnerability",
      "dateAdded": "2026-12-10",
      "requiredAction": "Apply mitigations in accordance with vendor instructions, ensuring compliance wi...",
      "knownRansomwareCampaignUse": "Unknown"
    },
    {
      "cveID": "CVE-2026-142748",
      "vendorProject": "Microsoft",
      "product": ".NET Framework",
      "vulnerabilityName": "Microsoft .NET Framework Code Injection Vulnerability",
      "dateAdded": "2026-12-09",
      "requiredAction": "Apply mitigations in accordance with vendor instructions, ensuring compliance wi...",
      "knownRansomwareCampaignUse": "Known"
    }
  ]
}
```

### `GET /api/new.atom`

Same parameters as `/api/new`. Returns the list as an Atom feed (`application/atom+xml`) so it can be followed in any feed reader. Each entry links to the NVD page for the CVE.

### `GET /api/platforms`

`{"platforms": ["Windows", "macOS", ...]}`: the platforms ATT&CK lists, most common first, without the pre-attack `PRE` value. Use them for `p` on `/api/plan`.

### `GET /api/config`

`{"accounts": false, "privacy": null, "terms": null}`: whether accounts are switched on, and the privacy-policy and terms links if configured (https only).

### `GET /api/whoami`

`{"ip": "...", "forwarded_for": "...", "proxy_hops": 1}`: how the server sees your connection. Use it after deploying behind a proxy; see [DEPLOYMENT.md](DEPLOYMENT.md).

### `GET /health`

`{"ok": true}` when the database file exists. Use it for container health checks.

### `GET /ready`

Data readiness and provenance. Returns `503` with `{"ready": false}` if the data cannot be read.

```json
{
  "ready": true,
  "entities": 1827,
  "facts": 20957,
  "attack_version": "20.1",
  "kev_count": "1826",
  "kev_released": "2026-12-11T20:18:40.5654Z",
  "loaded_at": "2026-12-18T03:04:15+00:00"
}
```

### `GET /`

The single-page app (HTML).

## Account routes (only when `USERS_ENABLED=1`)

State-changing requests are refused with `403` when an `Origin` header is present and differs from the host. Sessions are carried in an HttpOnly `tc_session` cookie.

| Route | Needs sign-in | What it does |
|---|---|---|
| `POST /api/auth/request` | no | Body `{"email": "..."}`. Emails a single-use sign-in link. Always answers the same way, whether or not the address is valid or limited. |
| `GET /auth/verify` | no | `?token=`. Shows a button. Opening the link does not sign anyone in. |
| `POST /auth/verify` | no | `?token=`. Redeems the link, sets the session cookie and redirects to `/?m=alerts`. `400` if used or expired. |
| `POST /api/auth/logout` | no | Ends the session. |
| `GET /api/me` | yes | `{"email", "plan", "limit", "terms", "subscribed"}`. `401` if not signed in. |
| `PUT /api/me/watch` | yes | Body `{"terms": ["microsoft", ...]}`. Saves the product list; `422` if it exceeds the plan limit. |
| `DELETE /api/me` | yes | Deletes the account and all its data. |
| `GET /auth/unsubscribe` | no | `?u=&t=`. Shows a button to stop all email. |
| `POST /auth/unsubscribe` | no | `?u=&t=`. One-click unsubscribe, as used by mail clients. `400` if the link was altered. |
