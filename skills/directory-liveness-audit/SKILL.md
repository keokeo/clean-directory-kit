---
name: directory-liveness-audit
description: Audit a list of SaaS/AI/startup directory URLs for HTTP liveness, Cloudflare bot challenges, cross-domain hijacks, casino/gambling/parked poison domains, and GitHub awesome-list repository activity using zero-dependency Python.
---

# Directory Liveness & Poison-Hijack Audit Skill

Use this skill whenever an indie developer, SEO practitioner, or coding agent (Claude Code, Codex, Cursor, Antigravity) needs to verify a batch of web directory URLs before submitting a product—filtering out dead endpoints, expired domains hijacked by casino/gambling operators, parked domains, cross-domain redirects, and archived GitHub repositories.

## Prerequisites

- Python 3.9+ (standard library only; zero `pip install` required).
- Optional: `GITHUB_TOKEN` environment variable when passing `--check-github-activity` against large lists containing many `github.com/<owner>/<repo>` links (avoids unauthenticated GitHub REST API rate limits).

## Step-by-Step Workflow

1. **Prepare or point to your directory list** (`.csv` with a `url` column, `.json` array of strings or objects with `url`, or `.txt` with one URL per line).
   - Built-in verified baseline dataset (123 entries): `data/tier-s-clean.csv` or `data/tier-s-clean.json`.
2. **Run the zero-dependency batch auditor**:
   ```bash
   python3 scripts/check_directories.py \
     --input data/tier-s-clean.csv \
     --workers 8 \
     --timeout 10 \
     --out report.json \
     --markdown report.md
   ```
3. **Optional — verify GitHub list maintenance & archive status**:
   ```bash
   python3 scripts/check_directories.py \
     --input data/tier-s-clean.csv \
     --workers 8 \
     --timeout 10 \
     --check-github-activity \
     --out report.json \
     --markdown report.md
   ```
4. **Inspect `report.md` and `report.json` before submitting**:
   - Prioritize `alive` entries first.
   - Verify `cf_challenge` entries manually in a real desktop browser (Cloudflare JS challenge does not mean the directory is dead).
   - Remove `HIGH_RISK_POISON`, `dead`, and unverified `suspicious_redirect` entries from your submission queue immediately.
   - Skip `archived_repo` entries (PRs cannot be merged on archived repositories).

## CLI Flag Reference

| Flag | Default | Purpose |
| --- | --- | --- |
| `-i`, `--input` | *(required)* | Input file path (`.csv`, `.json`, or `.txt`). |
| `--workers` | `8` | Max concurrent worker threads (`1`–`64`). |
| `--timeout` | `10` | Per-request socket/HTTP timeout in seconds. |
| `--check-github-activity` | `false` | Query GitHub REST API for `archived` flag and commits in the past 90 days. |
| `--github-api-base` | `https://api.github.com` | Override GitHub REST API base URL (useful for enterprise or local mock testing). |
| `--out` | *(none)* | Write full structured JSON audit report (`summary` + `results`). |
| `--markdown` | *(none)* | Write human-readable Markdown summary and flagged table. |

## Status Classification Matrix

| Status | Meaning | Recommended Action |
| --- | --- | --- |
| `alive` | HTTP `2xx` on the same registrable domain (ignoring `www.`) with no poison or parking signatures. | Safe candidate for white-hat submission. |
| `cf_challenge` | HTTP `403`, `503`, or `429` with Cloudflare challenge headers (`cf-mitigated`, `cf-ray` + `server: cloudflare`) or challenge HTML markers. | Open manually in a browser; do not auto-blacklist as dead. |
| `suspicious_redirect` | HTTP `2xx`/`3xx` resolved to a different registrable domain without explicit poison keywords. | Inspect `redirect_chain` and `final_url` manually before trusting. |
| `archived_repo` | GitHub repository is reachable (`200`) but `archived: true` via `--check-github-activity`. | Skip PR submission; repo is read-only. |
| `dead` | HTTP `404`, `410`, `5xx`, DNS failure, SSL error, timeout, redirect loop (>8 hops), or unsupported scheme. | Remove from active submission queue. |
| `HIGH_RISK_POISON` | `<title>` or stripped visible text (first 32 KB, excluding `<script>`/`<style>`/HTML tags) matched gambling/casino hijack or parked-domain signatures. | Permanently blacklist; never submit or link back. |

## Interpretation Guardrails

- **No HTML-tag false positives**: The parser strips `<script>`, `<style>`, and `<...>` tags before keyword scanning, so modern sites using Web Component `<slot>` tags or `data-slot` attributes are not falsely flagged as gambling sites.
- **Bounded memory**: Each HTTP response reads at most 32 KB (`32768` bytes) and follows at most 8 redirect hops.
- **Snapshot drift**: Directory ownership and SSL certificates change continuously. Always re-run `check_directories.py` right before starting a new launch campaign.
