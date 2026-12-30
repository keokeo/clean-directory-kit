#!/usr/bin/env python3
"""Maintainer tool: gated, append-only import from a private CSV into the public dataset.

data/tier-s-clean.json is the source of truth. New rows are appended with the next id,
existing rows are never rewritten, and the CSV, dashboard, and docs are re-rendered from it.

Source paths, column names, source-specific rules, and the private denylist live in a config
file outside this repository. Without that file the script refuses to run, so a sync or a
leak check can never pass by skipping the denylist.

Exit codes: 0 success, 1 dataset or template error, 2 usage or config error, 3 leak gate hit.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import csv
import datetime
import html
import io
import json
import math
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_directories as audit  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = "~/.config/clean-directory-kit/sync.json"
DATA_JSON = "data/tier-s-clean.json"
DATA_CSV = "data/tier-s-clean.csv"
EXCLUSIONS = "data/sync-exclusions.csv"
FIELDS = ["id", "name", "url", "submit_url", "group", "ref_dr", "dr_tier", "accepts_non_ai",
          "no_badge_required", "link_type", "review_speed", "notes"]
AUDIT_ROWS, UPSTREAM_ROWS = 54, 37  # Fixed earlier batches; everything after them is a sync row.
LINK_TYPES = ("dofollow", "nofollow", "mixed", "unknown")
MAX_PAGE_BYTES = 1024 * 1024
MAX_POLICY_PAGES = 4
MAX_QUEUE_DAYS = 60


class SyncError(Exception):
    """Dataset or template problem (exit 1)."""


class ConfigError(Exception):
    """Missing or invalid private config or input file (exit 2)."""


# --- Private config -----------------------------------------------------------------------

def load_config(path: pathlib.Path) -> dict[str, Any]:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
        terms = [str(t).strip() for t in config["deny_terms"] if str(t).strip()]
        if config.get("deny_registry"):
            registry = json.loads(pathlib.Path(config["deny_registry"]).expanduser().read_text(encoding="utf-8"))
            for site in registry["sites"]:
                host = urllib.parse.urlsplit(site["url"]).hostname
                terms += [site["name"], host.removeprefix("www.")]
        for section in ("columns", "require", "reject", "link_types"):
            if not isinstance(config[section], dict):
                raise TypeError(f"{section} must be an object")
        if not terms:
            raise ValueError("deny_terms is empty")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ConfigError(f"private config is missing or invalid ({type(exc).__name__}: {exc})") from None
    config["deny_terms"] = sorted(set(terms), key=str.casefold)
    return config


def resolve_columns(path: pathlib.Path, columns: dict[str, str]) -> dict[str, str]:
    """Match configured names exactly, or by unique prefix for headers that carry a date."""
    try:
        with path.open(encoding="utf-8-sig", newline="") as stream:
            headers = next(csv.reader(stream), [])
    except (OSError, UnicodeError, csv.Error) as exc:
        raise ConfigError(f"cannot read input CSV ({type(exc).__name__})") from None
    resolved = {}
    for key, name in columns.items():
        matches = [h for h in headers if h == name] or [h for h in headers if h.startswith(name)]
        if len(matches) != 1:
            raise ConfigError(f"column for '{key}' matched {len(matches)} headers in the master CSV")
        resolved[key] = matches[0]
    return resolved


def read_rows(path: pathlib.Path, required: list[str]) -> list[dict[str, str]]:
    try:
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, strict=True)
            missing = [name for name in required if name not in (reader.fieldnames or [])]
            if missing:
                raise ConfigError(f"input CSV lacks {len(missing)} configured column(s)")
            return [{k: (v or "").strip() for k, v in row.items() if isinstance(k, str)} for row in reader]
    except (OSError, UnicodeError, csv.Error) as exc:
        raise ConfigError(f"cannot read input CSV ({type(exc).__name__})") from None


# --- Leak gate ----------------------------------------------------------------------------

EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
SAFE_EMAIL_HOSTS = ("users.noreply.github.com", "example.com", "anthropic.com")
HOME_PATH_RE = re.compile(r"(?:/(?:Users|home)/|[A-Z]:\\Users\\)[^\s/\\]+", re.IGNORECASE)
CJK_RE = re.compile(r"[\u3000-\u30ff\u3400-\u9fff\uac00-\ud7af\uff00-\uffef]")
# Existing public Chinese text. Any other CJK character outside these places is a hit.
CJK_ALLOWED = {
    "README.zh-CN.md": re.compile(r".*", re.DOTALL),
    "README.md": re.compile("\u7b80\u4f53\u4e2d\u6587"),
    "index.html": re.compile("\u7c7b\u5916\u94fe\u9ed1\u540d\u5355\u907f\u5751\u6307\u5357"
                             "|\u975e AI \u53ef\u6295|\u514d\u6302\u5fbd\u7ae0|\u5feb\u5ba1\u4f18\u5148"),
}


def compile_terms(terms: list[str]) -> list[re.Pattern[str]]:
    """Short words match whole words only; longer names also match with separators inserted."""
    patterns = []
    for term in terms:
        plain = re.escape(term)
        if not term.isascii() or not re.fullmatch(r"[A-Za-z0-9 ]+", term):
            pattern = plain
        elif len(term) < 7:
            pattern = rf"(?<![A-Za-z0-9]){plain}(?![A-Za-z0-9])"
        else:
            letters = r"[\s._-]*".join(map(re.escape, term.replace(" ", "")))
            pattern = rf"{plain}|(?<![A-Za-z0-9]){letters}"
        patterns.append(re.compile(pattern, re.IGNORECASE))
    return patterns


def scan_text(label: str, text: str, terms: list[re.Pattern[str]]) -> list[str]:
    """Return hits as label:line plus rule. The matched text is never printed."""
    text = html.unescape(urllib.parse.unquote(text))
    checks: list[tuple[str, re.Pattern[str]]] = [(f"private term #{i}", p) for i, p in enumerate(terms, 1)]
    checks.append(("home path", HOME_PATH_RE))
    hits = [f"{label}:{text.count(chr(10), 0, m.start()) + 1} {rule}" for rule, p in checks for m in p.finditer(text)]
    for m in EMAIL_RE.finditer(text):
        if m[1].lower() not in SAFE_EMAIL_HOSTS:
            hits.append(f"{label}:{text.count(chr(10), 0, m.start()) + 1} email address")
    allowed = CJK_ALLOWED.get(label)
    for number, line in enumerate(text.split("\n"), 1):
        if CJK_RE.search(allowed.sub("", line) if allowed else line):
            hits.append(f"{label}:{number} CJK text")
    return hits


def git(*args: str) -> bytes:
    result = subprocess.run(["git", "-C", str(ROOT), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise SyncError(f"git {args[0]} failed")
    return result.stdout


def changed_blobs(sha: str) -> list[tuple[str, str]]:
    """Return (blob, path) for each file a commit adds or changes, against every parent."""
    fields = git("diff-tree", "--root", "--no-commit-id", "-r", "-m", "-z", "--no-renames", "--raw",
                 sha).decode("utf-8", errors="replace").split("\0")
    blobs = []
    for meta, name in zip(fields[::2], fields[1::2]):
        _old_mode, new_mode, _old_blob, new_blob, _status = meta.split()
        if new_mode not in (":000000", "000000", "160000"):  # Skip deletions and submodules.
            blobs.append((new_blob, name))
    return blobs


def scan_repository(terms: list[re.Pattern[str]], pending: dict[str, str]) -> tuple[list[str], int, int]:
    """Scan every tracked or unignored file (pending content wins) and all unpushed commits.

    Commits are scanned by message, identity, and every file version they introduce, because a
    push publishes text that a later commit already removed.
    """
    names = {n for n in git("ls-files", "-coz", "--exclude-standard").decode().split("\0") if n} | set(pending)
    hits: list[str] = []
    for name in sorted(names):
        path = ROOT / name
        if name not in pending and not path.is_file():
            continue  # Deleted in the working tree.
        text = pending[name] if name in pending else path.read_bytes().decode("utf-8", errors="replace")
        hits += scan_text(name, text, terms) + scan_text(f"file name {name}", name, terms)
    log = git("log", "--format=%H%x00%an <%ae>%n%cn <%ce>%n%B%x01", "HEAD", "--not", "--remotes=origin").decode()
    commits = [entry.strip().split("\0", 1) for entry in log.split("\x01") if entry.strip()]
    seen: set[tuple[str, str]] = set()
    for sha, message in commits:
        hits += scan_text(f"commit {sha[:9]}", message, terms)
        for blob, name in changed_blobs(sha):
            if (blob, name) in seen:
                continue
            seen.add((blob, name))
            text = git("cat-file", "blob", blob).decode("utf-8", errors="replace")
            hits += [f"commit {sha[:9]} {hit}" for hit in
                     scan_text(name, text, terms) + scan_text(f"file name {name}", name, terms)]
    return hits, len(names), len(commits)


# --- Source gates (no network) ------------------------------------------------------------

def host_of(url: str) -> str:
    return (urllib.parse.urlsplit(url).hostname or "").lower().removeprefix("www.")


def listed(host: str, domains: set[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def submit_url_problem(url: str, domain: str) -> str | None:
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return "submit URL is invalid"
    if parts.scheme != "https" or not parts.hostname or parts.username or port:
        return "submit URL is not plain HTTPS"
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain):
        return "no standalone domain"
    if audit.registrable_domain(parts.hostname) != audit.registrable_domain(domain):
        return "submit URL is on another domain"
    if not parts.path.strip("/"):
        return "no specific submit page"
    if re.search(r"/@|/(?:users?|profile|u|dashboard)/", parts.path, re.IGNORECASE):
        return "submit URL is a personal page"
    return None


def source_problem(row: dict[str, str], config: dict[str, Any], blocked: set[str], excluded: set[str]) -> str | None:
    """Return the first failed gate, or None. Source text is read here but never copied."""
    col = config["columns"]
    domain = row[col["domain"]].lower().removeprefix("www.")
    for key, pattern in config["reject"].items():
        if re.search(pattern, row[col[key]]):
            return f"source {key} rejected"
    for key, pattern in config["require"].items():
        if not re.search(pattern, row[col[key]]):
            return f"source {key} not confirmed"
    hosts = (domain.split("/")[0], host_of(row[col["submit_url"]]))
    if any(listed(h, blocked) for h in hosts):
        return "on source blacklist"
    if listed(hosts[0], excluded):
        return "on repository exclusion list"
    return submit_url_problem(row[col["submit_url"]], domain)


# --- Live gates ---------------------------------------------------------------------------

FREE_RE = re.compile(
    r"\bfree (?:standard |basic )?(?:listing|submission|launch|editorial|review)\b"
    r"|\b(?:submit|list|launch|publish|add)\b[^.!?]{0,60}\bfor free\b"
    r"|\bfree to (?:list|submit|launch)\b|\b(?:listings?|submissions?|submitting|listing) (?:is|are) (?:always )?free\b"
    r"|\bpublish free\b|\bit.s free\b|\blaunch free\b|\bapps? for free\b"
    # A bare $0 may be the price of another product, so it must sit next to a listing word.
    r"|\$0(?![.\d])[^.!?$]{0,60}\b(?:listing|launch|submission|review|publish)"
    r"|\b(?:listing|launch|submission)\b[^.!?$]{0,40}\$0(?![.\d])",
    re.IGNORECASE)
SUBMIT_RE = re.compile(r"\b(?:submit|add|list|launch|publish)\b", re.IGNORECASE)
LINK_NOUN = r"(?:badge|back-?link|link back|reciprocal (?:link|listing))"
DEMAND_RE = re.compile(
    rf"\b(?:must|required to|need to|have to)\b[^.!?]{{0,50}}\b{LINK_NOUN}"
    rf"|\b{LINK_NOUN}s?\b[^.!?]{{0,30}}\b(?:required|mandatory)\b"
    r"|\badd an? [\w.-]+ link to your (?:web)?site\b|\bwith a link from your (?:web)?site\b"
    r"|\bto your (?:web)?site(?:.s)? (?:homepage|footer)\b[^.!?]{0,20}\bthen\b", re.IGNORECASE)
# Wording that makes a badge a condition of the free tier even when a negation is nearby.
HARD_DEMAND_RE = re.compile(
    rf"\bfree: add our {LINK_NOUN}|\badding our {LINK_NOUN} first|\bmoment we find the {LINK_NOUN}"
    rf"|\bwithout our (?:link|{LINK_NOUN})[^.!?]{{0,30}}\bskipped|\badd our {LINK_NOUN}[^.!?]{{0,40}}\bverify\b",
    re.IGNORECASE)
NEGATION_RE = re.compile(r"\b(?:no|not|never|without|optional(?:ly)?|isn.t|aren.t|don.t)\b", re.IGNORECASE)
QUEUE_RE = re.compile(
    r"\b(\d{1,4})[ -]?(day|week|month)s?[ -](?:free )?(?:queue|wait)"
    r"|\blive in about (\d{1,4}) (day|week|month)s?", re.IGNORECASE)
POLICY_PATH_RE = re.compile(r"/(?:pricing|plans?|faq|guidelines?|submission-guidelines|about)/?$", re.IGNORECASE)


def policy_problem(submit_text: str, all_text: str) -> str | None:
    if not SUBMIT_RE.search(submit_text):
        return "submit page not readable"
    if HARD_DEMAND_RE.search(all_text):
        return "badge or backlink required"
    for match in DEMAND_RE.finditer(all_text):
        if not NEGATION_RE.search(all_text[max(0, match.start() - 25):match.end()]):
            return "badge or backlink required"
    if not FREE_RE.search(all_text):
        return "no free path stated on site"
    for match in QUEUE_RE.finditer(all_text):
        count, unit = (match[1], match[2]) if match[1] else (match[3], match[4])
        if int(count) * {"day": 1, "week": 7, "month": 30}[unit.lower()] > MAX_QUEUE_DAYS:
            return "free queue too long"
    return None


class HttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only over HTTPS and within the same registrable domain."""

    max_redirections = audit.MAX_REDIRECT_HOPS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        same_site = audit.registrable_domain(host_of(newurl)) == audit.registrable_domain(host_of(req.full_url))
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https" or not same_site:
            raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_page(url: str, timeout: float) -> tuple[str, str]:
    """Return raw HTML and visible text, or empty strings when the page cannot be read."""
    request = urllib.request.Request(url, headers={"User-Agent": audit.USER_AGENT, "Accept": "text/html",
                                                   "Accept-Language": "en-US,en;q=0.9"})
    try:
        with urllib.request.build_opener(HttpsRedirectHandler()).open(request, timeout=timeout) as response:
            raw = response.read(MAX_PAGE_BYTES)
    except (OSError, ValueError, audit.http.client.HTTPException):
        return "", ""
    title, text = audit.extract_title_and_visible_text(raw)
    return raw.decode("utf-8", errors="replace"), f"{title} {text}"


def live_check(home: str, submit: str, timeout: float) -> dict[str, Any]:
    """Audit both pages, then read the submit page and linked policy pages for the terms."""
    results = [audit.audit_single_entry({"url": url}, timeout, False, "") for url in (home, submit)]
    for label, result in zip(("homepage", "submit page"), results):
        if result["status"] != "alive":
            return {"problem": f"{label} {result['status']}"}
        if any(urllib.parse.urlsplit(hop["url"]).scheme.lower() != "https" for hop in result["redirect_chain"]):
            return {"problem": f"{label} redirects over plain HTTP"}
    markup, submit_text = fetch_page(submit, timeout)
    links = {urllib.parse.urljoin(submit, html.unescape(h)).split("#")[0]
             for h in re.findall(r"""href=["']([^"'#]+)""", markup)}
    links = {u for u in links if u.startswith("https://") and host_of(u) == host_of(submit)
             and POLICY_PATH_RE.search(urllib.parse.urlsplit(u).path)}
    # Pricing pages carry the terms most often, so read them first.
    pages = sorted(links, key=lambda u: ("pric" not in u and "plan" not in u, len(u), u))[:MAX_POLICY_PAGES]
    text = " . ".join([submit_text, *(fetch_page(u, timeout)[1] for u in pages)])
    final = urllib.parse.urlsplit(results[0]["final_url"])
    return {
        "problem": policy_problem(submit_text, text),
        "url": f"https://{final.hostname}" if final.hostname else home,
        "title": results[1]["title"],
        "account": bool(re.search(r"\b(?:sign|log) ?in to (?:submit|launch|continue|your account)\b", submit_text, re.I)),
        "no_account": bool(re.search(r"\b(?:no|without an?) (?:account|sign-?up|login)\b", submit_text, re.I)),
    }


# --- Public row ---------------------------------------------------------------------------

AI_NAME_RE = re.compile(r"(?<![a-z])(?:ai|gpts?|llms?|agents?)(?![a-z])|^ai|ai$|^agent", re.IGNORECASE)
AI_TITLE_RE = re.compile(r"\bAI (?:tools?|agents?|products?|startups?|infrastructure)\b", re.IGNORECASE)
GENERIC_NAME_RE = re.compile(r"\b(?:sign in|log ?in|submit|home|get featured|landing page|launch your|list your|directory of)\b",
                             re.IGNORECASE)


def dr_tier(value: int | None) -> str:
    if value is None:
        return "unknown"
    for floor, tier in ((90, "DR 90+"), (80, "DR 80-89"), (70, "DR 70-79"), (50, "DR 50-69")):
        if value >= floor:
            return tier
    return "DR <50"


def build_row(row: dict[str, str], live: dict[str, Any], config: dict[str, Any], row_id: int) -> dict[str, Any]:
    """Build a public row from allowlisted facts only. Notes come from fixed English templates."""
    col = config["columns"]
    domain = row[col["domain"]].lower().removeprefix("www.")
    name = re.sub(r"\s+", " ", row[col["name"]]).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 .&'()+!-]{1,39}", name) or GENERIC_NAME_RE.search(name):
        name = domain
    label = domain.rsplit(".", 1)[0]
    ai_only = config.get("ai_only") and re.search(config["ai_only"], row[col["notes"]])
    if ai_only or AI_NAME_RE.search(name) or AI_NAME_RE.search(label) or AI_TITLE_RE.search(live["title"]):
        group, scope = "Group C", "AI tool"
    elif re.search(r"\b(?:software|b2b|web app)\b", live["title"], re.IGNORECASE):
        group, scope = "Group A", "software"
    else:
        group, scope = "Group B", "product"
    ref_dr = int(row[col["dr"]]) if re.fullmatch(r"\d{1,3}", row[col["dr"]]) and int(row[col["dr"]]) <= 100 else None
    link_type = next((v for p, v in config["link_types"].items() if re.search(p, row[col["link"]])), "unknown")
    if link_type not in LINK_TYPES:
        raise ConfigError("link_types maps to an unsupported value")
    account = ("no account is needed" if live["no_account"] else "an account is required" if live["account"]
               else "check the account requirement on the form")
    return dict(zip(FIELDS, [
        row_id, name, live["url"], row[col["submit_url"]], group, ref_dr, dr_tier(ref_dr), group != "Group C", True,
        link_type, "unknown",
        f"Free {scope} listing path stated on the site; {account}, and any paid upgrade is optional.",
    ]))


# --- Rendering ----------------------------------------------------------------------------

FORMULA_RE = re.compile(r"[=+\-@\t\r]")


def render(rows: list[dict[str, Any]], month: datetime.date | None) -> dict[str, str]:
    """Render every derived file. A template that no longer matches is an error, not a skip."""
    for row in rows:
        for field in FIELDS:
            if FORMULA_RE.match(str(row[field])):
                raise SyncError(f"row {row['id']}: {field} starts with a spreadsheet formula character")
    total, added = len(rows), len(rows) - AUDIT_ROWS - UPSTREAM_ROWS
    a, b, c = (sum(r["group"] == f"Group {g}" for r in rows) for g in "ABC")
    first = AUDIT_ROWS + UPSTREAM_ROWS + 1
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(FIELDS)
    for row in rows:
        writer.writerow(["" if v is None else str(v).lower() if isinstance(v, bool) else v
                         for v in (row[f] for f in FIELDS)])
    compact = json.dumps(rows, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    edits: dict[str, list[tuple[str, str]]] = {
        "index.html": [
            (r"(?<=Clean Directory Kit \u2014 )\d+(?= Verified)", f"{total}"),
            (r"(?<=<h1>)\d+(?= Verified)", f"{total}"),
            (r"54 targets filtered from 1,124 audited domains plus 37 independently re-verified additions sourced from "
             r"bluescorpio/seo-backlinks and \d+ imported through a gated sync, \d+ in total\.",
             "54 targets filtered from 1,124 audited domains plus 37 independently re-verified additions sourced from "
             f"bluescorpio/seo-backlinks and {added} imported through a gated sync, {total} in total."),
            (r"54 \+ 37 \+ \d+ = \d+", f"54 + 37 + {added} = {total}"),
            (r"(?<=\+ 37 and )\d+(?= re-verified additions)", f"{added}"),
            (r'(?<=id="count-todo">)\d+', f"{total}"),
            (r"(?<=Start with the )\d+(?= clean)", f"{total}"),
            (r'(?<=data-count="all">\()\d+', f"{total}"),
            (r"Showing \d+ of \d+ directories", f"Showing {total} of {total} directories"),
            (r"(?<=view all )\d+(?= verified)", f"{total}"),
            (r"var DIRECTORIES = \[.*?\];(?=\n)", f"var DIRECTORIES = {compact};"),
        ],
        "README.md": [
            (r"(?<=a gated sync adds \*\*)\d+(?=\*\* more, for)", f"{added}"),
            (r"(?<=more, for \*\*)\d+(?=\*\* in total)", f"{total}"),
            (r"(?<=Gated Sync\*\* \| `\+)\d+", f"{added}"),
            (r"(?<=# )\d+(?= curated free)", f"{total}"),
            (r"(?<=Identical )\d+(?=-row)", f"{total}"),
            (r"\d+ verified entries \(\d+ in Group A, \d+ in Group B, \d+ in Group C; \d+ accept non-AI products and \d+ are AI-only\)",
             f"{total} verified entries ({a} in Group A, {b} in Group B, {c} in Group C; "
             f"{a + b} accept non-AI products and {c} are AI-only)"),
            (r"(?<=integer \(`1`\u2013`)\d+", f"{total}"),
            (r"(?<=`true` for all )\d+", f"{total}"),
            (rf"(?<=`{first}`\u2013`)\d+", f"{total}"),
        ],
        "README.zh-CN.md": [
            (r"(?<=\u540c\u6b65\u8865\u5145 \*\*)\d+(?=\*\*)", f"{added}"),
            (r"(?<=\u5408\u8ba1 \*\*)\d+(?=\*\*)", f"{total}"),
            (r"(?<=\u95f8\u95e8\u540c\u6b65\u589e\u8865\*\* \| `\+)\d+", f"{added}"),
            (r"(?<=# )\d+(?= \u4e2a\u7cbe\u9009)", f"{total}"),
            (r"(?<=\u5b8c\u5168\u4e00\u81f4\u7684 )\d+(?= \u884c)", f"{total}"),
            (r"\d+ \u6761\u5b9e\u6d4b\u8bb0\u5f55\uff08Group A \d+ \u6761\u3001Group B \d+ \u6761\u3001Group C \d+ \u6761\uff1b"
             r"\d+ \u6761\u63a5\u53d7\u975e AI \u4ea7\u54c1\uff0c\d+ \u6761",
             f"{total} \u6761\u5b9e\u6d4b\u8bb0\u5f55\uff08Group A {a} \u6761\u3001Group B {b} \u6761\u3001Group C {c} \u6761\uff1b"
             f"{a + b} \u6761\u63a5\u53d7\u975e AI \u4ea7\u54c1\uff0c{c} \u6761"),
            (r"(?<=\u6574\u6570\uff08`1`\u2013`)\d+", f"{total}"),
            (r"(?<=\u5168\u90e8 )\d+(?= \u6761\u8bb0\u5f55\u5747\u4e3a)", f"{total}"),
            (rf"(?<=`{first}`\u2013`)\d+", f"{total}"),
        ],
        "skills/directory-liveness-audit/SKILL.md": [(r"(?<=dataset \()\d+(?= entries)", f"{total}")],
    }
    if month:
        english = month.strftime("%b %Y")
        edits["index.html"].append((r"(?<=dataset snapshot \()[A-Z][a-z]{2} \d{4}", english))
        edits["README.md"].append((r"(?<=Point-in-time snapshot \()[A-Z][a-z]{2} \d{4}", english))
        edits["README.zh-CN.md"].append((r"(?<=\u65f6\u95f4\u70b9\u5feb\u7167\uff08)\d{4} \u5e74 \d+ \u6708",
                                         f"{month.year} \u5e74 {month.month} \u6708"))
    output = {DATA_JSON: json.dumps(rows, ensure_ascii=False, indent=2) + "\n", DATA_CSV: buffer.getvalue()}
    for name, replacements in edits.items():
        text = (ROOT / name).read_text(encoding="utf-8")
        for pattern, value in replacements:
            text, count = re.subn(pattern, lambda _m, v=value: v, text)
            if not count:
                raise SyncError(f"{name}: count template not found: {pattern}")
        output[name] = text
    return output


# --- Command ------------------------------------------------------------------------------

def collect(config: dict[str, Any], args: argparse.Namespace, rows: list[dict[str, Any]],
            terms: list[re.Pattern[str]], check: Callable[..., dict[str, Any]]) -> tuple[list[dict[str, Any]], collections.Counter[str]]:
    config["columns"] = col = resolve_columns(args.master_csv, config["columns"])
    source = read_rows(args.master_csv, list(col.values()))
    block_col = config["blacklist_domain_column"]
    blocked = {r[block_col].lower().removeprefix("www.") for r in read_rows(args.blacklist_csv, [block_col])} - {""}
    excluded = {r["domain"].lower() for r in read_rows(ROOT / EXCLUSIONS, ["domain", "reason", "checked"])}
    known = {host_of(r["url"]) for r in rows}
    names = {r["name"].casefold() for r in rows}
    stats: collections.Counter[str] = collections.Counter()
    queue: dict[str, dict[str, str]] = {}
    for row in source:
        domain = row[col["domain"]].lower().removeprefix("www.")
        if domain in known:
            stats["already in dataset"] += 1
            if re.search(config["reject"].get("tier", r"(?!)"), row[col["tier"]]) or listed(domain, blocked):
                print(f"  review existing entry: {domain} is now rejected by the source")
            continue
        problem = source_problem(row, config, blocked, excluded)
        if problem or domain in queue:
            stats[problem or "duplicate in source"] += 1
        else:
            queue[domain] = row
    print(f"Source rows: {len(source)}. Passed offline gates: {len(queue)}. Checking live pages...")
    added: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(args.workers) as pool:
        checks = pool.map(lambda d: check(f"https://{d}", queue[d][col["submit_url"]], args.timeout), queue)
        for (domain, row), live in zip(queue.items(), checks):
            problem = live["problem"]
            if not problem:
                entry = build_row(row, live, config, len(rows) + len(added) + 1)
                if entry["name"].casefold() in names or host_of(entry["url"]) in known:
                    problem = "duplicate name or homepage"
                elif scan_text("candidate", json.dumps(entry, ensure_ascii=False), terms):
                    problem = "candidate matched the leak gate"
            if problem:
                stats[f"live: {problem}"] += 1
                print(f"  - {domain}: {problem}")
                continue
            names.add(entry["name"].casefold())
            known.add(host_of(entry["url"]))
            added.append(entry)
            print(f"  + {domain}: {entry['group']}, {entry['dr_tier']}, {entry['link_type']}")
    return added, stats


def positive_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        seconds = math.nan
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("must be a positive, finite number of seconds")
    return seconds


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0], allow_abbrev=False)
    parser.add_argument("--config", type=pathlib.Path,
                        default=pathlib.Path(os.environ.get("CDK_SYNC_CONFIG") or DEFAULT_CONFIG),
                        help=f"private config outside the repository (default: $CDK_SYNC_CONFIG or {DEFAULT_CONFIG})")
    parser.add_argument("--master-csv", type=pathlib.Path, help="source CSV (default: master_csv in the config)")
    parser.add_argument("--blacklist-csv", type=pathlib.Path, help="blacklist CSV (default: blacklist_csv in the config)")
    parser.add_argument("--workers", type=int, choices=range(1, 33), default=32, metavar="1-32")
    parser.add_argument("--timeout", type=positive_seconds, default=10.0, help="per-request timeout in seconds")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="run every gate and report, but write nothing")
    mode.add_argument("--render-only", action="store_true", help="re-render derived files from the JSON, no import")
    mode.add_argument("--check", action="store_true", help="only run the leak gate on files and unpushed commits")
    return parser.parse_args(argv)


def run(args: argparse.Namespace, check: Callable[..., dict[str, Any]] = live_check) -> int:
    config = load_config(args.config.expanduser())
    terms = compile_terms(config["deny_terms"])
    pending: dict[str, str] = {}
    if not args.check:
        rows = json.loads((ROOT / DATA_JSON).read_text(encoding="utf-8"))
        added: list[dict[str, Any]] = []
        if not args.render_only:
            for name in ("master_csv", "blacklist_csv"):
                value = getattr(args, name) or config.get(name)
                if not value:
                    raise ConfigError(f"{name} is not set")
                setattr(args, name, pathlib.Path(value).expanduser())
            added, stats = collect(config, args, rows, terms, check)
            print("Filtered:")
            for reason, count in stats.most_common():
                print(f"  {count:4d}  {reason}")
        rendered = render(rows + added, datetime.date.today() if added else None)
        # Bytes, not text: the CSV uses CRLF line endings.
        pending = {n: t for n, t in rendered.items() if (ROOT / n).read_bytes() != t.encode("utf-8")}
        print(f"Dataset: {len(rows)} + {len(added)} = {len(rows) + len(added)}. Files to update: {len(pending)}")
    hits, files, commits = scan_repository(terms, pending)
    if hits:
        print(f"LEAK GATE FAILED: {len(hits)} hit(s). Nothing was written.", file=sys.stderr)
        print("\n".join(f"  {hit}" for hit in hits[:50]), file=sys.stderr)
        return 3
    print(f"Leak gate passed: 0 hits in {files} files and {commits} unpushed commits, {len(terms)} private terms.")
    if not args.dry_run:
        for name, text in pending.items():
            (ROOT / name).write_bytes(text.encode("utf-8"))
            print(f"  wrote {name}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return run(args)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (SyncError, OSError, ValueError, KeyError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
