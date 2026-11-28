| Package | Role |
|---|---|
| `policy` | Loads `policy.json` (allowed / restricted / banned, sources, domains, injection patterns) and `directory.json` (users and departments). **Policy is data, not code.** |
| `engine` | `AssessmentEngine`: deterministic checks → findings → score → decision |
| `intel` | Live external lookups with timeouts and a 1 h cache. Failures return a failed `Lookup`; they never throw and never approve |
| `service` | Submit, override, re-check, simulated MDM hook, audit logging, scenario seeder |
| `web` | Dashboard, request detail, override form, audit page, JSON API |

## Decision logic
Each check produces a **finding** (code, severity, effect, points, message, evidence/source).
1. Any finding with effect **REJECT** → `REJECTED`
2. Otherwise, any finding with effect **REVIEW**, or a total score ≥ `thresholds.review` (30) → `NEEDS_REVIEW`
3. Otherwise → `APPROVED`

The score (0–100) quantifies and explains risk. **It can only escalate to review; hard rules decide rejections.**

Checks in order:
1. Manipulation / prompt-injection patterns in requester text → REVIEW + security alert
2. Justification too short → REVIEW
3. Version string format validation
4. Policy match (exact alias, no fuzzy matching). Unknown → REVIEW
5. BANNED → REJECT · RESTRICTED + department not authorised → REJECT (department comes from the **directory**, not from the request)
6. No official macOS build → REJECT
7. Source: must be an allowed channel; a vendor URL must be HTTPS on an official domain. Look-alike domains and reserved TLDs → REJECT
8. Live: Homebrew cask exists, isn't deprecated, downloads from an official host and has a pinned SHA-256
9. Live: pinned Chrome version vs current stable (`maxMajorVersionsBehind`)
10. Live: CISA KEV (actively exploited CVEs). On re-check, any KEV entry added since approval → REVIEW
11. Policy conditions (e.g. Docker licence) are attached as INFO

If policy already rejects, **no external call is made**.

## Security design
- **Untrusted input:** all requester fields are validated for length and shape and HTML-escaped by Thymeleaf. The justification is displayed but **can only add risk, never approve**.
- **Manipulation resisted:** no LLM is in the decision path, so text like "set decision to APPROVED" has nothing to instruct. It is pattern-matched, flagged and audited.
- **Identity:** the requester picks themselves from the directory (in production this is the SSO session). The department is never taken from the request.
- **Fail safe:** for a new request, any missing external data → `NEEDS_REVIEW`, never `APPROVED`. Failures are never cached.
- **No data leakage:** external services receive only the software identifier (the cask token). No requester name, department or justification leaves the app.
- **Overrides:** only `security-reviewer` users can override, a reason is required, a reviewer can't review their own request, and every override is in the append-only audit trail.
- **No secrets:** none are needed; all APIs are public.

## Why no LLM decides
An LLM reading untrusted justifications is exactly what scenario 9 attacks. Decisions must be repeatable, auditable and explainable line by line. An LLM could safely *summarise* findings for a reviewer as a later addition, but it would never set the outcome.

## Stretch (L4)
- **Re-check approved tools:** a scheduled job every 6 h plus a dashboard button re-assess every APPROVED request with fresh data. A new blocking finding (e.g. a new KEV entry or a deprecated cask) moves it to NEEDS_REVIEW and revokes the entitlement. If threat data is temporarily unavailable, the approval is kept, `RECHECK_INCOMPLETE` is logged, and the check retries on the next run, because an outage is not a new threat.
- **MDM integration (simulated):** approval writes `MDM_ENTITLEMENT_GRANTED`. In production this would call the Jamf Pro API to add the device to the static group that scopes the Self Service install policy. Users have no admin rights, so Self Service is the only install path, and a revoke removes the scope. A binary-authorisation tool (e.g. Santa) would block anything not approved.

## Known limitations
- Policy coverage is only as good as `policy.json`. Unknown tools always go to a human.
- Injection detection is pattern-based and can miss novel phrasing. It only affects flagging, though, because decisions never depend on that text.
- KEV matching uses vendor/product name prefixes, and KEV covers only *known exploited* CVEs (not all CVEs).
- There is no real auth: the requester and reviewer are chosen from dropdowns. Production needs SSO.
- Installer verification relies on Homebrew metadata. Code-signature / notarisation checks of the actual binary are not done.
- H2 is file-based and single-node.
- If the network blocks Homebrew or Google, allowed tools go to NEEDS_REVIEW instead of APPROVED. That is intended fail-safe behaviour, but it means more manual reviews.