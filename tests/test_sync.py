import csv
import datetime
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import sync_from_master as sync

ROOT = Path(__file__).resolve().parents[1]
HEADERS = ["tier", "name", "domain", "dr", "fee", "link", "entry", "state (2026-01-01)", "memo", "private site"]
GOOD = ["S", "Good Tools", "good.example", "61", "free", "follow", "https://good.example/submit", "ok",
        "SECRET MEMO", "SECRET PROGRESS"]
LIVE = {"problem": None, "url": "https://good.example", "title": "Submit your product", "account": False,
        "no_account": True}


class PolicyTests(unittest.TestCase):
    def check(self, text):
        return sync.policy_problem(text, text)

    def test_required_links_are_rejected(self):
        for text in (
            "Submit for free by adding our backlink first; entries without our link are skipped automatically",
            "Launch for free. Paste your link, add our badge to your site and press verify",
            "Submit for free. You must display our badge on your homepage",
            "List for free. A reciprocal link is required",
            "Publish for free. Publishing requirement Add a Launchpad link to your website and verify it",
            "Add the code to your website homepage, And then you can submit your website for free",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.check(text), "badge or backlink required")

    def test_optional_badges_pass(self):
        for text in (
            "Submit your site for free. No backlink required",
            "Submit for free. Optionally add a link to https://dir.example/ on your website",
            "Launch for free after a 60-day queue, or immediately when you embed the badge",
            "Free Standard $0 always. Submit a tool. Nofollow link, unless your site shows the badge. A free listing",
        ):
            with self.subTest(text=text):
                self.assertIsNone(self.check(text))

    def test_free_path_must_be_about_listing(self):
        for text in ("Submit your tool. Verified listing $149", "Add your company. Pro $49.00 Free $0.00 Save companies",
                     "Submit a tool. The API has its own plans: Free $0, Pro $49 a month"):
            with self.subTest(text=text):
                self.assertEqual(self.check(text), "no free path stated on site")
        self.assertIsNone(self.check("Submit. Zero cost, join the line $0 ~30 days review"))

    def test_queue_and_empty_pages(self):
        self.assertEqual(self.check("Submit for free. Free review: live in about 193 days"), "free queue too long")
        self.assertEqual(self.check("Submit for free after a 10-week queue"), "free queue too long")
        self.assertEqual(self.check(""), "submit page not readable")


class LeakGateTests(unittest.TestCase):
    terms = sync.compile_terms(["acmewidgets", "Zed", "plan.file"])

    def hits(self, text, label="file.md"):
        return sync.scan_text(label, text, self.terms)

    def test_private_terms(self):
        for text in ("acmewidgets.com", "AcmeWidgets", "my-acmewidgets-app", "Acme Widgets", "acme_widgets",
                     "%61cmewidgets", "a zed b", "plan.file"):
            with self.subTest(text=text):
                self.assertTrue(self.hits(text))
        self.assertFalse(self.hits("organized amazed plan file"))

    def test_generic_rules(self):
        for text in ("someone" + "@" + "mail.test", "/Us" + "ers/name/x", "/ho" + "me/name", "note \u5907\u6ce8"):
            with self.subTest(text=text):
                self.assertTrue(self.hits(text))
        self.assertFalse(self.hits("\u5907\u6ce8", "README.zh-CN.md"))
        self.assertTrue(self.hits("\u5907\u6ce8", "README.md"))

    def test_hits_never_print_the_term(self):
        self.assertNotIn("acme", " ".join(self.hits("acmewidgets")))


class SyncTests(unittest.TestCase):
    """Run the whole command against a throwaway repository and a stubbed live check."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.repo, self.private = base / "repo", base / "private"
        self.private.mkdir()
        shutil.copytree(ROOT, self.repo, ignore=shutil.ignore_patterns(".git", "__pycache__", "test_sync.py"))
        for command in (["init", "-q"], ["add", "-A"],
                        ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "base"]):
            subprocess.run(["git", "-C", str(self.repo), *command], check=True)
        patcher = patch.object(sync, "ROOT", self.repo)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.config = {
            "master_csv": str(self.private / "master.csv"), "blacklist_csv": str(self.private / "black.csv"),
            "blacklist_domain_column": "domain",
            "columns": {"tier": "tier", "name": "name", "domain": "domain", "dr": "dr", "fee": "fee", "link": "link",
                        "submit_url": "entry", "status": "state", "notes": "memo"},
            "require": {"tier": "^(S|A)$", "fee": "^free", "status": "^ok"},
            "reject": {"tier": "^D", "fee": "badge|paid"}, "link_types": {"^follow": "dofollow"},
            "deny_terms": ["acmewidgets", "SECRET"],
        }
        self.write([GOOD])

    def write(self, rows, blacklist=("bad.example",)):
        for name, header, body in (("master.csv", HEADERS, rows), ("black.csv", ["domain"], [[d] for d in blacklist])):
            with (self.private / name).open("w", encoding="utf-8-sig", newline="") as stream:
                csv.writer(stream).writerows([header, *body])

    def sync(self, *flags, live=None):
        path = self.private / "sync.json"
        path.write_text(json.dumps(self.config), encoding="utf-8")
        with patch("sys.stdout"), patch("sys.stderr"):
            return sync.run(sync.parse_args(["--config", str(path), *flags]), lambda *a: dict(live or LIVE))

    def rows(self):
        return json.loads((self.repo / sync.DATA_JSON).read_text(encoding="utf-8"))

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.repo.rglob("*") if p.is_file() and ".git" not in p.parts}

    def test_adds_only_public_facts_and_is_idempotent(self):
        before = self.rows()
        self.assertEqual(self.sync(), 0)
        after = self.rows()
        self.assertEqual(after[:-1], before)
        self.assertEqual(list(after[-1]), sync.FIELDS)
        self.assertEqual((after[-1]["id"], after[-1]["name"], after[-1]["ref_dr"], after[-1]["dr_tier"],
                          after[-1]["link_type"]), (len(before) + 1, "Good Tools", 61, "DR 50-69", "dofollow"))
        first = self.snapshot()
        for name in ("tier-s-clean.json", "tier-s-clean.csv", "index.html"):
            self.assertNotIn(b"SECRET", first[name])
        self.assertIn(f"Showing {len(after)} of {len(after)}", first["index.html"].decode())
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.snapshot(), first)

    def test_dry_run_writes_nothing(self):
        before = self.snapshot()
        self.assertEqual(self.sync("--dry-run"), 0)
        self.assertEqual(self.snapshot(), before)

    def test_source_gates(self):
        def row(**changes):
            return [changes.get(h.split(" ")[0], v) for h, v in zip(HEADERS, GOOD)]

        self.write([
            row(tier="D1"), row(tier="D2"), row(fee="paid"), row(fee="free with badge"), row(fee="unconfirmed"),
            row(state="gone"), row(domain="bad.example", entry="https://bad.example/submit"),
            row(domain="sub.bad.example", entry="https://sub.bad.example/submit"),
            row(entry="http://good.example/submit"), row(entry="https://good.example/"),
            row(entry="https://forms.example.org/submit"), row(entry="https://good.example/@someone/projects"),
            row(domain="good.example/a", entry="https://good.example/submit"),
        ])
        count = len(self.rows())
        self.assertEqual(self.sync(), 0)
        self.assertEqual(len(self.rows()), count)

    def test_live_failure_and_exclusion_block_a_row(self):
        count = len(self.rows())
        self.assertEqual(self.sync(live={**LIVE, "problem": "homepage dead"}), 0)
        self.assertEqual(len(self.rows()), count)
        with (self.repo / sync.EXCLUSIONS).open("a", encoding="utf-8", newline="") as stream:
            stream.write("good.example,Test,2026-01-01\r\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(len(self.rows()), count)

    def test_leak_anywhere_blocks_every_write(self):
        (self.repo / "notes.txt").write_text("acmewidgets", encoding="utf-8")
        before = self.snapshot()
        self.assertEqual(self.sync(), 3)
        self.assertEqual(self.sync("--check"), 3)
        self.assertEqual(self.snapshot(), before)

    def test_leaky_candidate_is_dropped(self):
        count = len(self.rows())
        self.write([["S", "AcmeWidgets", *GOOD[2:]]])
        self.assertEqual(self.sync(), 0)
        self.assertEqual(len(self.rows()), count)

    def test_leak_in_unpushed_commit_message(self):
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.com", "commit",
                        "-q", "--allow-empty", "-m", "sync acmewidgets"], check=True)
        self.assertEqual(self.sync("--check"), 3)

    def test_missing_private_config_fails_closed(self):
        for change in ({"deny_terms": []}, {"deny_registry": str(self.private / "none.json")}):
            with self.subTest(change=change), patch.dict(self.config, change):
                with self.assertRaises(sync.ConfigError):
                    self.sync("--check")
        with patch("sys.stderr"):
            self.assertEqual(sync.main(["--config", str(self.private / "none.json"), "--check"]), 2)

    def test_changed_template_is_an_error(self):
        page = self.repo / "index.html"
        page.write_text(page.read_text(encoding="utf-8").replace("view all", "see all"), encoding="utf-8")
        with self.assertRaises(sync.SyncError):
            sync.render(self.rows(), datetime.date(2026, 1, 1))


if __name__ == "__main__":
    unittest.main()
