# Clean Directory Kit

**English** | [简体中文](./README.zh-CN.md)

**A sanitized, white-hat SaaS/indie/AI directory dataset, 100% offline submission tracker, and zero-dependency Python liveness & poison-hijack auditor.**

---

## Audit Funnel

Before launching a new web product, indie developers often waste days submitting to stale spreadsheet lists full of dead links, expired domains hijacked by online casinos, and coercive badge traps. This repository distills a real-world audit of **1,124** global SaaS, startup, developer, and AI directories down to **54** verified-live, free, no-mandatory-badge core targets. A separate December 2026 batch adds **37** re-verified directories, and a gated sync adds **32** more, for **123** in total:

| Stage | Count | Share | What Happened |
| --- | ---: | ---: | --- |
| **1. Directories Audited** | `1,124` | `100.0%` | Global SaaS review portals, indie launchpads, AI directories, and open-source lists |
| **2. Blacklisted & Purged** | `333` | `29.6%` | Dead endpoints, spam scrapers, clones, and **22 High-Risk Poison domains** |
| **3. Alive Pool** | `791` | `70.4%` | Exposed **75.1% free-queue ghosting** (`214/285` unreviewed; `5/36` Awesome PRs merged) and **70 badge traps** |
| **4. Tier-S Free & No-Badge Core** | `54` | `4.8%` | Curated clean baseline split across Group A (SaaS entities), Group B (Indie & GitHub), and Group C (AI directories) |
| **5. Re-verified Additions** | `+37` | — | Screened from a separate upstream list, outside the 1,124 audit; see [Dataset Sources](#dataset-sources) |
| **6. Gated Sync** | `+32` | — | Imported from the maintainer's own list after passing the automated gates; see [Dataset Sources](#dataset-sources) |

---

## Quick Start

```bash
git clone https://github.com/keokeo/clean-directory-kit.git
cd clean-directory-kit

# 1. Open the 100% offline interactive filter & submission tracker
open index.html

# 2. Run zero-dependency batch liveness & poison-hijack audit
python3 scripts/check_directories.py --input data/tier-s-clean.csv --workers 8 --timeout 10 --out report.json --markdown report.md

# 3. (Optional) Also verify GitHub repository archive status & 90-day commit activity
python3 scripts/check_directories.py --input data/tier-s-clean.csv --workers 8 --timeout 10 --check-github-activity --out report.json --markdown report.md
```

> On Linux use `xdg-open index.html`; on Windows use `start index.html`. [`index.html`](./index.html) enforces a strict offline Content Security Policy (`connect-src 'none'`), makes zero external requests, persists your submission status and notes in `localStorage`, and exports formula-safe CSV files.

### CLI Reference

- `-h`, `--help` and `--version` print information and exit.
- `-i`, `--input` requires one UTF-8 CSV (with a `url` column), JSON (array or `items` array of strings or objects with `url`), or TXT file (one URL per line, ignoring blank lines and `#` comments). Use HTTP(S) URLs. The limits are 2 MiB and 5,000 entries per file.
- `--workers` accepts 1–64 threads (default 8). `--timeout` sets a positive per-request timeout in seconds (default 10).
- `--check-github-activity` enables repository checks. `--github-api-base` sets the GitHub API endpoint (default `https://api.github.com`). Use HTTP or HTTPS with a hostname. With `GITHUB_TOKEN` set, HTTPS is required except for `localhost`, `127.0.0.1` and `::1`. Redirects do not forward the token.
- `--out` writes JSON and `--markdown` writes Markdown. Use separate files. Both slash styles work as path separators. Directory arguments and trailing separators are rejected. The CLI never walks directories.

Exit code `0` indicates success, `1` indicates invalid content or a dead or high-risk URL, and `2` indicates usage or file errors. Audit findings still produce reports. Run the offline tests with `python3 -m unittest discover`.

---

## Repository Structure

```text
clean-directory-kit/
├── index.html                                # Single-file 100% offline filter & progress tracker (<250 KB)
├── data/
│   ├── tier-s-clean.json                     # 123 curated free, no-badge directories (JSON)
│   ├── tier-s-clean.csv                      # Identical 123-row dataset (RFC-4180 CSV)
│   └── sync-exclusions.csv                   # Domains reviewed and kept out of the dataset, with reasons
├── scripts/
│   ├── check_directories.py                  # Zero-dependency Python 3 liveness, CF & poison auditor
│   └── sync_from_master.py                   # Maintainer tool: gated import from a private CSV, with a leak check
├── skills/
│   └── directory-liveness-audit/
│       └── SKILL.md                          # Agent skill guide (Claude Code, Codex, Cursor, etc.)
├── tests/
│   ├── test_cli.py                           # Offline unit tests for the audit CLI and dataset
│   └── test_sync.py                          # Offline unit tests for the import gates and leak check
├── README.md                                 # English documentation (default)
├── README.zh-CN.md                           # Simplified Chinese documentation
├── LICENSE                                   # MIT License
└── .gitignore
```

> Using an AI coding agent? See the [Directory Liveness Audit Skill](./skills/directory-liveness-audit/SKILL.md).

---

## Dataset Schema

Both [`data/tier-s-clean.json`](./data/tier-s-clean.json) and [`data/tier-s-clean.csv`](./data/tier-s-clean.csv) share an identical 12-column schema across 123 verified entries (28 in Group A, 51 in Group B, 44 in Group C; 79 accept non-AI products and 44 are AI-only):

| Field | Type | Description |
| --- | --- | --- |
| `id` | integer (`1`–`123`) | Stable row identifier; new entries are appended so saved progress keeps its mapping |
| `name` | string | Official directory or platform name |
| `url` | string (`https://...`) | Unique homepage or repository URL |
| `submit_url` | string (`https://...`) | Direct submission, vendor onboarding, or `CONTRIBUTING.md` URL |
| `group` | enum | `"Group A"` (General SaaS & brand entities), `"Group B"` (Indie launchpads & active GitHub lists), or `"Group C"` (Free, no-badge AI directories) |
| `ref_dr` | integer (`0`–`100`) or null | Public reference Domain Rating snapshot; null in JSON and empty in CSV when not measured (all of `55`–`91`, some later rows) |
| `dr_tier` | enum | `"DR 90+"`, `"DR 80-89"`, `"DR 70-79"`, `"DR 50-69"`, `"DR <50"`, or `"unknown"` |
| `accepts_non_ai` | boolean | `true` for Group A & B (non-AI tools welcome); `false` for Group C (AI-focused) |
| `no_badge_required` | boolean | `true` for all 123 entries in this clean Tier-S pool |
| `link_type` | enum | `"dofollow"`, `"nofollow"`, `"mixed"`, or `"unknown"`. For `55`–`91` this is the `rel` observed on sampled public listings, not a platform guarantee; later rows use `"unknown"` when it was not checked |
| `review_speed` | enum | `"fast"`, `"medium"`, `"slow"`, or `"unknown"`. For `55`–`91`: up to 3 days, up to 7 days, longer, or no stated time; later rows use the same scale |
| `notes` | string | Generic, practical white-hat submission tip |

### Dataset Sources

- **`1`–`54`:** the original audit of 1,124 directories.
- **`55`–`91`:** candidates came from the verified platform list in [bluescorpio/seo-backlinks](https://github.com/bluescorpio/seo-backlinks). Thanks to its maintainers. Each was then checked independently in December 2026: `check_directories.py` returned `alive` with no poison signatures for both the homepage and the submission page, and the submission page was read, and linked pricing, FAQ, and policy pages scanned, to confirm a stated free path with no mandatory badge or reciprocal link. No upstream DR or dofollow claims were copied. No forms were submitted during this check, so acceptance and review times remain as stated by each site.
- **`92`–`123`:** imported by [`scripts/sync_from_master.py`](./scripts/sync_from_master.py) from the maintainer's own directory list. A row is added only if the list marks it as free, the homepage and submission page both audit as `alive`, and the site's own pages state a free path with no required badge or backlink and no free queue longer than 60 days. Pages that need JavaScript or a login to show their terms are left out. `ref_dr` is a third-party snapshot from that list, and no forms were submitted during these checks.

---

## 6 Blacklist Categories & The 70 Badge Traps

Why 333 domains were purged from the 1,124 audited candidates:

1. **161 Dead & Abandoned Endpoints (48.3%)** — `404`/`410`/`5xx` errors, expired SSL certificates, or broken `/submit` flows.
2. **101 Irrelevant Spam & Scraped Noise (30.3%)** — off-topic automated directories with zero editorial oversight or human visitors.
3. **24 Duplicate Mirrors & Thin Clones (7.2%)** — identical directory databases reskinned across throwaway domains.
4. **22 High-Risk Poison Domains (6.6%)** — **14** cloned PBN link farms plus **8** expired directory domains hijacked by online casino, slot, and sports betting operators.
5. **18 Zero-SEO Pure Lookup Scrapers (5.4%)** — automated WHOIS/stat lookup pages with no genuine editorial discovery value.
6. **7 Strict Anti-Self-Promotion Forum Networks (2.1%)** — large forum networks that rapidly remove promotional threads and domain-ban across sister communities.

**Beware the 70 Badge-Trap Directories:** Roughly 70 alive directories stall free submissions for 7–15 days and then push founders to embed a sitewide homepage/footer `dofollow` badge—or pay `$14.99+` fast-track fees. Embedding sitewide promotional badges farms your domain equity to inflate third-party DR while risking search engine link-scheme penalties.

---

## Honest Measurement Boundaries

- **Point-in-time snapshot (Dec 2026):** Directory ownership, SSL certificates, free-queue policies, and GitHub archive states drift continuously. Always re-run [`scripts/check_directories.py`](./scripts/check_directories.py) (`python3 scripts/check_directories.py`) right before starting a launch campaign.
- **No claimed single-directory ranking lift:** Submitting to clean directories builds brand entities, discovery surfaces, and safe baseline links, but individual directory impact on Google search rankings is unmeasured and varies by niche and content quality.
- **Paid-only directories excluded:** `$99+` paid-only directories were not purchased or benchmarked in this kit; this dataset focuses strictly on genuinely free, no-mandatory-badge white-hat paths.

---

## License

MIT License — see [LICENSE](./LICENSE).
