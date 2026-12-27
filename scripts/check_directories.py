#!/usr/bin/env python3
"""Zero-dependency directory liveness, Cloudflare challenge, and poison-hijack auditor.

Uses only the Python 3 standard library. Supports CSV, JSON, and TXT input files,
records redirect chains and cross-domain redirects, detects gambling/casino hijacks
and parked domains without false positives on HTML <slot> tags, distinguishes
Cloudflare challenges from dead endpoints, and optionally audits GitHub repository
archive status and 90-day commit activity.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime
import html
import http.client
import ipaddress
import json
import os
import pathlib
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

MAX_BODY_BYTES = 32768
MAX_REDIRECT_HOPS = 8
USER_AGENT = "Mozilla/5.0 (compatible; CleanDirectoryKitAudit/1.0)"

TWO_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp",
    "com.cn", "net.cn", "org.cn",
    "com.br", "com.mx", "co.in", "co.nz", "co.za", "co.kr",
}

POISON_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("casino_keyword", re.compile(r"\bcasino\b", re.IGNORECASE)),
    ("sportsbook_keyword", re.compile(r"\bsportsbook\b", re.IGNORECASE)),
    ("gambling_keyword", re.compile(r"\bgambling\b", re.IGNORECASE)),
    ("online_betting", re.compile(r"\bonline\s+betting\b", re.IGNORECASE)),
    ("sports_betting", re.compile(r"\bsports\s+betting\b", re.IGNORECASE)),
    (
        "slot_gambling_phrase",
        re.compile(
            r"\bslot\s*(?:gacor|online|machine|games?|jackpot|bonus|casino)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "gambling_hijack_term",
        re.compile(
            r"\b(?:gacor|togel|judi|sbobet|bet88|maxwin|poker\s+online|roulette\s+online)\b",
            re.IGNORECASE,
        ),
    ),
]

TITLE_SLOT_RE = re.compile(r"\bslots?\b", re.IGNORECASE)
TITLE_BET_SUPPORT_RE = re.compile(
    r"\b(?:bet(?:ting)?|win|spin|jackpot|casino|gacor|bonus|deposit|wager)\b",
    re.IGNORECASE,
)

PARKED_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("domain_for_sale", re.compile(r"\bdomain\s+(?:is\s+|may\s+be\s+)?for\s+sale\b", re.IGNORECASE)),
    ("buy_this_domain", re.compile(r"\bbuy\s+this\s+domain\b", re.IGNORECASE)),
    ("sedoparking", re.compile(r"sedoparking", re.IGNORECASE)),
    ("hugedomains", re.compile(r"hugedomains", re.IGNORECASE)),
    ("afternic", re.compile(r"afternic\.com", re.IGNORECASE)),
    ("dan_buy_domain", re.compile(r"dan\.com/buy-domain", re.IGNORECASE)),
    ("parked_free", re.compile(r"\bparked\s+free\b", re.IGNORECASE)),
]

CF_BODY_MARKERS = (
    "just a moment...",
    "_cf_chl_opt",
    "cf-browser-verification",
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
)

TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
SCRIPT_STYLE_RE = re.compile(
    r"<(?:script|style|noscript|template)\b[^>]*>.*?</(?:script|style|noscript|template)>",
    re.IGNORECASE | re.DOTALL,
)
COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
TAG_RE = re.compile(r"<[^>]+>")
WHITESPACE_RE = re.compile(r"\s+")
GITHUB_REPO_RE = re.compile(r"^/([^/]+)/([^/]+?)(?:\.git)?(?:/.*)?$")


class _RecordingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Stop automatic redirects so hops are recorded explicitly with scheme checks."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def registrable_domain(hostname: str) -> str:
    """Return a normalized registrable domain ignoring leading www."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    if host.startswith("www."):
        host = host[4:]
    if host == "localhost":
        return host
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in TWO_LEVEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def extract_title_and_visible_text(raw_bytes: bytes) -> tuple[str, str]:
    """Decode bounded HTML bytes, extract <title>, and strip scripts/styles/tags."""
    text = raw_bytes.decode("utf-8", errors="replace")
    title_match = TITLE_RE.search(text)
    title = ""
    if title_match:
        title = WHITESPACE_RE.sub(" ", html.unescape(title_match.group(1))).strip()

    cleaned = SCRIPT_STYLE_RE.sub(" ", text)
    cleaned = COMMENT_RE.sub(" ", cleaned)
    cleaned = TAG_RE.sub(" ", cleaned)
    cleaned = html.unescape(cleaned)
    visible = WHITESPACE_RE.sub(" ", cleaned).strip()
    return title, visible


def detect_poison(title: str, visible_text: str) -> list[str]:
    """Check title and stripped visible text for gambling hijacks or parked domains."""
    reasons: list[str] = []
    combined = f"{title} {visible_text}"

    for label, pattern in POISON_PATTERNS:
        if pattern.search(combined):
            reasons.append(label)

    if title and TITLE_SLOT_RE.search(title) and TITLE_BET_SUPPORT_RE.search(title):
        if "title_slot_betting" not in reasons:
            reasons.append("title_slot_betting")

    for label, pattern in PARKED_PATTERNS:
        if pattern.search(combined):
            reasons.append(label)

    return reasons


def is_cloudflare_challenge(status_code: int | None, headers: dict[str, str], raw_body: bytes) -> bool:
    """Distinguish Cloudflare challenge pages (403/503/429) from dead endpoints."""
    if status_code not in (403, 503, 429):
        return False
    lower_headers = {k.lower(): v.lower() for k, v in headers.items()}
    if "cf-mitigated" in lower_headers:
        return True
    if "cf-ray" in lower_headers and "cloudflare" in lower_headers.get("server", ""):
        return True
    body_lower = raw_body.decode("utf-8", errors="replace").lower()
    return any(marker in body_lower for marker in CF_BODY_MARKERS)


def parse_github_repo(url: str) -> tuple[str, str] | None:
    """Return (owner, repo) if URL points to a public GitHub repository."""
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if host not in ("github.com", "www.github.com"):
        return None
    match = GITHUB_REPO_RE.match(parsed.path or "")
    if not match:
        return None
    owner, repo = match.group(1), match.group(2)
    reserved = {
        "features", "explore", "topics", "collections", "events", "sponsors",
        "marketplace", "pricing", "login", "signup", "settings", "orgs",
        "new", "about", "security",
    }
    if owner.lower() in reserved:
        return None
    return owner, repo


def check_github_activity(
    owner: str,
    repo: str,
    timeout: float,
    api_base: str,
) -> dict[str, Any]:
    """Query GitHub REST API for archive state and 90-day commit activity."""
    base = api_base.rstrip("/")
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    def _get_json(endpoint: str) -> tuple[int, Any]:
        req = urllib.request.Request(endpoint, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(MAX_BODY_BYTES)
                return resp.status, json.loads(body.decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            return exc.code, None

    result: dict[str, Any] = {
        "github_repo": f"{owner}/{repo}",
        "github_archived": None,
        "github_active_90d": None,
        "github_status": "ok",
    }

    try:
        code, repo_data = _get_json(f"{base}/repos/{owner}/{repo}")
        if code in (403, 429):
            result["github_status"] = "rate_limited"
            return result
        if code != 200 or not isinstance(repo_data, dict):
            result["github_status"] = f"http_{code}"
            return result

        archived = bool(repo_data.get("archived", False))
        result["github_archived"] = archived

        since_dt = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=90)
        since_iso = since_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        commit_url = (
            f"{base}/repos/{owner}/{repo}/commits?"
            + urllib.parse.urlencode({"since": since_iso, "per_page": 1})
        )
        c_code, commits_data = _get_json(commit_url)
        if c_code in (403, 429):
            result["github_status"] = "rate_limited"
            return result
        if c_code == 200 and isinstance(commits_data, list):
            result["github_active_90d"] = len(commits_data) > 0
        else:
            result["github_status"] = f"commits_http_{c_code}"
    except Exception as exc:  # noqa: BLE001
        result["github_status"] = f"error:{type(exc).__name__}"

    return result


def audit_single_entry(
    entry: dict[str, Any],
    timeout: float,
    check_github: bool,
    github_api_base: str,
) -> dict[str, Any]:
    """Audit one directory entry with bounded body reads and redirect tracking."""
    started = time.monotonic()
    url = entry["url"].strip()
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "").lower()

    base_result: dict[str, Any] = {
        "id": entry.get("id"),
        "name": entry.get("name", ""),
        "url": url,
        "submit_url": entry.get("submit_url", ""),
        "status": "dead",
        "http_status": None,
        "final_url": url,
        "redirect_chain": [],
        "cross_domain_redirect": False,
        "title": "",
        "risk_flag": None,
        "poison_reasons": [],
        "warning": None,
        "error": None,
        "elapsed_ms": 0,
    }

    if scheme not in ("http", "https") or not parsed.hostname:
        base_result["error"] = f"Unsupported or invalid URL scheme: {scheme or 'empty'}"
        base_result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        return base_result

    initial_domain = registrable_domain(parsed.hostname)
    opener = urllib.request.build_opener(_RecordingRedirectHandler())
    current_url = url
    redirect_chain: list[dict[str, Any]] = []
    http_status: int | None = None
    response_headers: dict[str, str] = {}
    raw_body = b""
    error_msg: str | None = None

    for _hop in range(MAX_REDIRECT_HOPS + 1):
        req = urllib.request.Request(
            current_url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            },
            method="GET",
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                http_status = resp.status
                response_headers = {k: v for k, v in resp.headers.items()}
                raw_body = resp.read(MAX_BODY_BYTES)
                break
        except urllib.error.HTTPError as exc:
            http_status = exc.code
            response_headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
            if http_status in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location") if exc.headers else None
                try:
                    exc.read(1024)
                except Exception:  # noqa: BLE001
                    pass
                if not location:
                    error_msg = f"HTTP {http_status} redirect missing Location header"
                    break
                next_url = urllib.parse.urljoin(current_url, location.strip())
                next_scheme = urllib.parse.urlsplit(next_url).scheme.lower()
                if next_scheme not in ("http", "https"):
                    error_msg = f"Disallowed redirect scheme: {next_scheme}"
                    break
                redirect_chain.append({"status": http_status, "url": next_url})
                if len(redirect_chain) > MAX_REDIRECT_HOPS:
                    error_msg = f"Too many redirects (>{MAX_REDIRECT_HOPS} hops)"
                    break
                current_url = next_url
                continue
            try:
                raw_body = exc.read(MAX_BODY_BYTES)
            except Exception:  # noqa: BLE001
                raw_body = b""
            break
        except (urllib.error.URLError, ssl.SSLError, socket.timeout, TimeoutError, http.client.HTTPException, OSError) as exc:
            error_msg = f"{type(exc).__name__}: {exc}"
            break

    final_parsed = urllib.parse.urlsplit(current_url)
    final_domain = registrable_domain(final_parsed.hostname or "")
    cross_domain = bool(initial_domain and final_domain and final_domain != initial_domain)

    title, visible_text = extract_title_and_visible_text(raw_body) if raw_body else ("", "")
    poison_reasons = detect_poison(title, visible_text) if raw_body else []

    base_result["http_status"] = http_status
    base_result["final_url"] = current_url
    base_result["redirect_chain"] = redirect_chain
    base_result["cross_domain_redirect"] = cross_domain
    base_result["title"] = title[:200]
    base_result["poison_reasons"] = poison_reasons
    base_result["error"] = error_msg

    # Deterministic classification priority:
    # 1. HIGH_RISK_POISON -> 2. cf_challenge -> 3. dead -> 4. suspicious_redirect -> 5. alive / archived_repo
    if poison_reasons:
        base_result["status"] = "HIGH_RISK_POISON"
        base_result["risk_flag"] = "HIGH_RISK_POISON"
    elif is_cloudflare_challenge(http_status, response_headers, raw_body):
        base_result["status"] = "cf_challenge"
    elif error_msg is not None or http_status is None or http_status >= 400:
        base_result["status"] = "dead"
    elif cross_domain:
        base_result["status"] = "suspicious_redirect"
    else:
        base_result["status"] = "alive"

    if check_github:
        gh_pair = parse_github_repo(url) or parse_github_repo(current_url)
        if gh_pair:
            gh_info = check_github_activity(
                gh_pair[0], gh_pair[1], timeout=timeout, api_base=github_api_base
            )
            base_result.update(gh_info)
            if gh_info.get("github_archived") is True:
                base_result["warning"] = "github_archived"
                if base_result["status"] == "alive":
                    base_result["status"] = "archived_repo"
            elif gh_info.get("github_active_90d") is False:
                base_result["warning"] = "github_inactive_90d"
            elif gh_info.get("github_status") == "rate_limited":
                base_result["warning"] = "github_rate_limited"

    base_result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return base_result


def load_input_entries(path: pathlib.Path) -> list[dict[str, Any]]:
    """Load directory entries from .csv, .json, or .txt."""
    suffix = path.suffix.lower()
    entries: list[dict[str, Any]] = []

    if suffix == ".csv":
        with path.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            for idx, row in enumerate(reader, 1):
                url = (row.get("url") or "").strip()
                if not url:
                    continue
                entries.append({
                    "id": row.get("id") or idx,
                    "name": (row.get("name") or "").strip(),
                    "url": url,
                    "submit_url": (row.get("submit_url") or "").strip(),
                })
    elif suffix == ".json":
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, dict) and isinstance(payload.get("items"), list):
            payload = payload["items"]
        if not isinstance(payload, list):
            raise ValueError("JSON input must be a list of URL strings or objects with a 'url' field.")
        for idx, item in enumerate(payload, 1):
            if isinstance(item, str):
                url = item.strip()
                if url:
                    entries.append({"id": idx, "name": "", "url": url, "submit_url": ""})
            elif isinstance(item, dict):
                url = str(item.get("url") or "").strip()
                if url:
                    entries.append({
                        "id": item.get("id", idx),
                        "name": str(item.get("name") or "").strip(),
                        "url": url,
                        "submit_url": str(item.get("submit_url") or "").strip(),
                    })
    elif suffix == ".txt":
        idx = 0
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            idx += 1
            entries.append({"id": idx, "name": "", "url": line, "submit_url": ""})
    else:
        raise ValueError(f"Unsupported input format '{suffix}'. Use .csv, .json, or .txt.")

    return entries


def build_summary(results: list[dict[str, Any]]) -> dict[str, int]:
    """Aggregate audit counts across all statuses."""
    counts = {
        "total": len(results),
        "alive": 0,
        "cf_challenge": 0,
        "dead": 0,
        "suspicious_redirect": 0,
        "HIGH_RISK_POISON": 0,
        "archived_repo": 0,
    }
    for row in results:
        status = row.get("status", "dead")
        counts[status] = counts.get(status, 0) + 1
    return counts


def md_escape(value: Any) -> str:
    """Escape pipes and newlines so any value renders cleanly inside a Markdown table cell."""
    if value is None:
        return ""
    text = str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    text = text.replace("|", "\\|")
    return text.strip()


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a clean Markdown report with summary, flagged entries, and full table."""
    s = report["summary"]
    lines = [
        "# Directory Liveness & Poison-Hijack Audit Report",
        "",
        f"- **Generated (UTC)**: `{md_escape(report.get('generated_at'))}`",
        f"- **Input**: `{md_escape(report.get('input'))}`",
        f"- **Total Checked**: `{md_escape(s.get('total', 0))}`",
        "",
        "## Summary",
        "",
        "| Status | Count |",
        "| --- | ---: |",
        f"| `alive` | {md_escape(s.get('alive', 0))} |",
        f"| `cf_challenge` | {md_escape(s.get('cf_challenge', 0))} |",
        f"| `suspicious_redirect` | {md_escape(s.get('suspicious_redirect', 0))} |",
        f"| `archived_repo` | {md_escape(s.get('archived_repo', 0))} |",
        f"| `dead` | {md_escape(s.get('dead', 0))} |",
        f"| `HIGH_RISK_POISON` | {md_escape(s.get('HIGH_RISK_POISON', 0))} |",
        "",
    ]

    flagged = [r for r in report["results"] if r.get("status") != "alive"]
    if flagged:
        lines.extend([
            "## Flagged & Non-Alive Entries",
            "",
            "| Name | URL | Status | HTTP | Details |",
            "| --- | --- | --- | --- | --- |",
        ])
        for r in flagged:
            details_parts = []
            if r.get("poison_reasons"):
                details_parts.append("poison=" + ",".join(str(x) for x in r["poison_reasons"]))
            if r.get("cross_domain_redirect"):
                details_parts.append(f"redirect->{r.get('final_url', '')}")
            if r.get("warning"):
                details_parts.append(f"warning={r['warning']}")
            if r.get("error"):
                details_parts.append(str(r["error"]))
            name_cell = md_escape(r.get("name")) or "-"
            url_cell = md_escape(r.get("url")) or "-"
            status_cell = md_escape(r.get("status")).replace("`", "") or "-"
            http_cell = md_escape(r.get("http_status")) or "-"
            details_cell = md_escape("; ".join(details_parts)) or "-"
            lines.append(
                f"| {name_cell} | {url_cell} | `{status_cell}` | {http_cell} | {details_cell} |"
            )
        lines.append("")

    lines.extend([
        "## Full Audit Results",
        "",
        "| ID | Name | URL | Status | HTTP | Cross-Domain | Elapsed (ms) |",
        "| ---: | --- | --- | --- | ---: | --- | ---: |",
    ])
    for r in report["results"]:
        id_cell = md_escape(r.get("id")) or "-"
        name_cell = md_escape(r.get("name")) or "-"
        url_cell = md_escape(r.get("url")) or "-"
        status_cell = md_escape(r.get("status")).replace("`", "") or "-"
        http_cell = md_escape(r.get("http_status")) or "-"
        cross_cell = md_escape("yes" if r.get("cross_domain_redirect") else "no")
        elapsed_cell = md_escape(r.get("elapsed_ms")) or "-"
        lines.append(
            f"| {id_cell} | {name_cell} | {url_cell} | `{status_cell}` | "
            f"{http_cell} | {cross_cell} | {elapsed_cell} |"
        )
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Zero-dependency batch directory liveness, Cloudflare challenge, and poison-hijack auditor."
    )
    parser.add_argument(
        "-i", "--input",
        required=True,
        help="Input file path (.csv, .json, or .txt).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=8,
        help="Maximum concurrent worker threads (default: 8).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-request timeout in seconds (default: 10).",
    )
    parser.add_argument(
        "--check-github-activity",
        action="store_true",
        help="For github.com/<owner>/<repo> URLs, inspect archive state and 90-day commit activity via GitHub REST API.",
    )
    parser.add_argument(
        "--github-api-base",
        default="https://api.github.com",
        help="GitHub REST API base URL (default: https://api.github.com).",
    )
    parser.add_argument(
        "--out",
        help="Write structured JSON audit report to this path.",
    )
    parser.add_argument(
        "--markdown",
        help="Write clean Markdown audit report to this path.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    input_path = pathlib.Path(args.input)
    if not input_path.is_file():
        print(f"Error: input file not found: {input_path}", file=sys.stderr)
        return 2

    try:
        entries = load_input_entries(input_path)
    except Exception as exc:  # noqa: BLE001
        print(f"Error reading input file: {exc}", file=sys.stderr)
        return 2

    workers = max(1, min(args.workers, 64))
    results: list[dict[str, Any]] = [None] * len(entries)  # type: ignore[list-item]

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(
                audit_single_entry,
                entry,
                args.timeout,
                args.check_github_activity,
                args.github_api_base,
            ): idx
            for idx, entry in enumerate(entries)
        }
        for future in concurrent.futures.as_completed(future_map):
            idx = future_map[future]
            try:
                results[idx] = future.result()
            except Exception as exc:  # noqa: BLE001
                entry = entries[idx]
                results[idx] = {
                    "id": entry.get("id"),
                    "name": entry.get("name", ""),
                    "url": entry.get("url", ""),
                    "submit_url": entry.get("submit_url", ""),
                    "status": "dead",
                    "http_status": None,
                    "final_url": entry.get("url", ""),
                    "redirect_chain": [],
                    "cross_domain_redirect": False,
                    "title": "",
                    "risk_flag": None,
                    "poison_reasons": [],
                    "warning": None,
                    "error": f"Unhandled worker error: {exc}",
                    "elapsed_ms": 0,
                }

    summary = build_summary(results)
    report = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input": input_path.name,
        "summary": summary,
        "results": results,
    }

    if args.out:
        out_path = pathlib.Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.markdown:
        md_path = pathlib.Path(args.markdown)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown_report(report), encoding="utf-8")

    print(
        f"Audited {summary['total']} URLs -> "
        f"alive={summary['alive']}, cf_challenge={summary['cf_challenge']}, "
        f"suspicious_redirect={summary['suspicious_redirect']}, "
        f"archived_repo={summary['archived_repo']}, "
        f"dead={summary['dead']}, HIGH_RISK_POISON={summary['HIGH_RISK_POISON']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
