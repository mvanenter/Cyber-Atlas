# Cyber Atlas 5.0 — Intelligence Lab

The existing five workspaces remain; a sixth workspace, **Intelligence Lab**, adds country and industry profiles, disclosure-surge screening, infrastructure categories, a statistical intelligence briefing, recovery evidence and field completeness. The Live Monitor adds a rotatable orthographic traffic globe and retained hourly samples with daily/monthly mean views and CSV exports. Responsive layouts include horizontally scrollable navigation and tables. All dates and history bins are UTC.

## Update existing installations

Use `Update_Cyber_Atlas_5.py` beside `server.py` in the local 4.1 installation AND in the separate GitHub checkout. Stop the local Python server first. The updater checks source hashes, backs up affected files and does not access SQLite, environment credentials, or GitHub. It deliberately refuses unfamiliar modifications. Local credentials remain available only in the PowerShell session where they were set. Run `py server.py` again after updating. Use `py -m unittest discover -v` to verify the update.

For the public checkout, `py publish.py --no-fetch` is a local offline build check; it creates a separate ignored cache/site. Commit the modified source and docs (never caches, credentials or recovery notes) and push to main. The existing GitHub Actions workflow publishes automatically. The same cache namespace is retained to preserve best-effort historical incident backfill. No new GitHub secrets are required. Public historical telemetry starts with V5; delayed or missed schedules and cache eviction may cause gaps.

## Local historical ransomware archive (opt-in)

Stop the local server before the initial archive import to avoid competing API requests; use the same PowerShell session that contains `RANSOMWARE_LIVE_API_KEY`. For example:

```powershell
py atlas5.py --start 2026-01 --end 2026-12
```

Start with a single month if desired. Months are checkpointed in SQLite and upserted using the existing claim IDs. Requests are spaced, stop on errors, and do not automatically retry a rate limit. `--retry` revisits attempted months. The monthly Pro API endpoint is documented by the provider ecosystem; the real response and any access limits must be verified with your key. A successful month does not establish full coverage or pagination completeness. The current month continues to be refreshed by the recent feed. No raw leak links/content are stored, and Ransomware.live stays local-only. Never use the public build cache for this import. Check provider access and usage terms first.

## Recovery evidence (local)

Optional `recovery.local.json` beside `server.py` is ignored by Git. Add evidence only after checking a public victim statement, regulator notice or other reliable source. Example structure (placeholders, not data):

```json
[{"id":"REPLACE_WITH_INCIDENT_ID","date":"YYYY-MM-DD","status":"contained","note":"REPLACE_WITH_SOURCED_EVIDENCE","url":"https://example.com/replace-with-source"}]
```

Valid statuses: contained, resolved, recovering, ongoing, unknown. A dated HTTPS source and note are required. Notes appear in Intelligence Lab for selected incidents, separately from the source status; they do not overwrite it. No automated recovery facts are invented. Public edition publishes source classifications only.

## Optional AI briefing (local only)

Existing environment variables `OPENAI_API_KEY` and `CYBER_ATLAS_AI_MODEL` enable the local AI button. It sends up to 12 latest confirmed public records for the selected country to the configured OpenAI API, independent of the profile period. API usage may cost money. The generated briefing can contain mistakes and should be checked against the linked records. No public AI endpoint, key, automatic paid calls or fabricated intelligence. The free statistical briefing works in both editions.

## Interpretation / quality

- Cloudflare percentages refer to provider-reported top pairs in rolling windows. Hourly observations are not independent hourly attack counts. Daily/monthly means average returned observations only, with missing values explicitly excluded and sample counts visible. No retrospective telemetry is invented.
- Disclosure trends compare the last seven completed UTC days to the four preceding weeks. Thresholds are heuristic, not predictive; source changes and backfill can distort them. Industry frequencies lack exposure denominators, so are not risk probabilities.
- Infrastructure screening is based on sector keywords and is not an official designation. Multi-country incidents can count once per country but once in overall population totals.
- NZ/Australia profiles use affected country codes and separate advisory links. NZ NCSC may still block automated access; no access restriction bypass. Additional official guidance and breach-reporting resources are linked, not automatically ingested.
- Quality indicators measure populated fields and source age, not independent factual verification or deduplication across all providers.

## Tests

`py -m unittest discover -v` (18 tests on the release baseline), `node --check static/atlas5.js` if Node is installed. Public snapshot build and browser interactions were tested with synthetic fixtures, not live source data. External network calls, actual monthly API access, AI requests, and the V5 GitHub deployment need verification after installation.
