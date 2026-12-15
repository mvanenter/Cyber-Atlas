# Cyber Atlas 5.0 | Global Cyber Threat Observatory

A defensive, geospatial intelligence portfolio project. Interactive country-level aggregate threat traffic, incident investigation, geographic analytics, regional NZ/Australia monitoring and evidence-based recovery intelligence. No attack execution, scanning or leaked material. No claim of complete global coverage.

## Public website (GitHub Pages)

Create an empty public repository named `Cyber-Atlas`. Push this clean project folder (not your existing local working directory). Under **Settings → Pages → Build and deployment → Source**, select **GitHub Actions**. Under **Settings → Secrets and variables → Actions → New repository secret**, add `CLOUDFLARE_API_TOKEN` with the existing Radar read-only token. In **Actions → Publish Cyber Atlas snapshot**, click **Run workflow**. The expected project URL is `https://<username>.github.io/Cyber-Atlas/` once deployed. The schedule is hourly at minute 17 UTC, not guaranteed; delayed or skipped runs are possible and inactive public repository schedules can be disabled. Visitors need no key and no Python. The public build uses relative snapshot URLs; the local server continues to use local API endpoints. 

The publisher uses a separate cached SQLite archive to progressively backfill. Caches can expire or be evicted, so archive persistence is best-effort, not a production database. Only the generated `site` directory is deployed. No local database, keys, logs or source backups are included. A failed provider retains its previous public cache when available. Source timestamps and snapshot age are visible. A fresh first build may contain no incidents if sources fail; no demo incidents are substituted on the public site. A continuously running hosted backend with persistent storage is a separate deployment.

## Data and attribution

- [Incident Details](https://www.incidentdetails.com/en/data), CC BY 4.0, normalized records; cite original incident ID and link. Incidents include reports and claims as well as confirmed records. Unknown response remains unknown. Historical list fallback cannot guarantee a complete archive.
- [Cloudflare Radar](https://radar.cloudflare.com/about), CC BY-NC 4.0, noncommercial portfolio use only. Normalized country-pair percentages, not event counts or attack attribution. For commercial use obtain appropriate permission or remove Radar data.
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), public US government catalog; not a victim incident register.
- Natural Earth public domain world geography. Map locations are approximate country representative points.
- Other feeds are local-only pending redistribution review. No Ransomware.live data or raw leak links are published. Source health indicates this explicitly. NZ NCSC [alerts](https://www.ncsc.govt.nz/alerts/) and [subscriptions](https://www.ncsc.govt.nz/home/subscribe/) are linked; the blocked RSS feed is not bypassed.

## Local application

Keep the existing working local installation and database. This clean distribution includes the 4.1 repair and can run separately using `py server.py` (Windows) or `python3 server.py`. Configure `CLOUDFLARE_API_TOKEN` in the environment. For the separate Ransomware.live Pro API, request a key via the provider and set `RANSOMWARE_LIVE_API_KEY` locally. See `LOCAL-DASHBOARD.md` for original interface instructions (its older API descriptions are superseded by version 4.1). Local AI is optional and not available on Pages. Recovery classifications must come from verified source records; no AI-inferred statuses are written. 

## Testing

`python -m unittest discover -v` runs backend unit tests. `python publish.py --no-fetch` builds a snapshot from the dedicated cache without network calls. `python publish.py` requires network access. Never publish a local API key, database, or token in source code. Public data are intentionally limited to licensed sources. The deployment workflow and live providers must be verified after enabling Actions.

## Version 5 — Intelligence Lab

Country and sector profiles, disclosure-surge signals, data completeness, source-based recovery evidence, a rotatable 3D threat globe and retained hourly telemetry with daily and monthly means. [Read the V5 guide](ATLAS5.md) for installation, local archive imports, AI and interpretation limits.
