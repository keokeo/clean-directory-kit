import http.server
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from scripts import check_directories as audit

ROOT = Path(__file__).resolve().parents[1]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/repos/"):
            self.server.auth.append(self.headers.get("Authorization"))
            self.send_response(302)
            self.send_header("Location", "/commits" if "/commits?" in self.path else "/repo")
            self.end_headers()
            return
        if self.path in ("/repo", "/commits"):
            self.server.auth.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"[]" if self.path == "/commits" else b"{}")
            return
        self.send_response(404 if self.path == "/missing" else 200)
        self.end_headers()
        self.wfile.write(b"<title>Example</title>")

    def log_message(self, *args):
        pass


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        cls.addClassCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(server.shutdown)
        cls.server = server
        cls.url = f"http://127.0.0.1:{server.server_port}"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "urls.txt"
        self.source.write_text(self.url, encoding="utf-8")

    def cli(self, code, *args):
        result = subprocess.run(
            [sys.executable, audit.__file__, *args], cwd=self.root, timeout=6,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=dict(os.environ, NO_PROXY="*", no_proxy="*"),
        )
        self.assertEqual(result.returncode, code, result)
        self.assertNotIn("Traceback", result.stderr)
        if code and not result.stdout:
            self.assertTrue(result.stderr.strip())
        return result.stdout

    def test_help_matches_readme(self):
        flags = r"(?<![\w-])--?[a-z][a-z-]*"
        docs = (ROOT / "README.md").read_text(encoding="utf-8")
        section = docs.split("### CLI reference")[1].split("Exit code")[0]
        self.assertEqual(set(re.findall(flags, self.cli(0, "--help"))),
                         set(re.findall(flags, section)))
        self.assertIn("1.0", self.cli(0, "--version"))

    def test_file_separators(self):
        folder = self.root / "foo/bar"
        folder.mkdir(parents=True)
        (folder / "baz.json").write_text(json.dumps([self.url]), encoding="utf-8")
        for name in (r"foo\bar\baz.json", r".\foo/bar\baz.json", "foo/bar/baz.json"):
            self.cli(0, "--input", name, "--out", r"out\report.json", "--markdown", r".\out/a.md")
            report = json.loads((self.root / "out/report.json").read_bytes())
            self.assertEqual(report["summary"]["alive"], 1)
            self.assertIn(self.url, (self.root / "out/a.md").read_text(encoding="utf-8"))

    def test_empty_directories(self):
        folder = self.root / "dir"
        folder.mkdir()
        self.cli(2, "-i", "dir")
        (folder / "sub").mkdir()
        self.cli(2, "-i", "dir")
        self.cli(2, "-i", r".\dir\sub")
        (folder / "sub/.hidden").touch()
        self.cli(2, "-i", "dir/sub")
        for name in ("dir/", "urls.txt/", "urls.txt\\"):
            self.cli(2, "-i", name)

    def test_oversize(self):
        for ext in ("json", "txt", "csv", "md"):
            path = self.root / ("big." + ext)
            with path.open("wb") as stream:
                stream.truncate(11 * 1024 * 1024)
            with self.assertRaisesRegex(ValueError, "2 MiB"):
                audit.load_input_entries(path)
            self.cli(1, "-i", path)

    def test_malformed(self):
        for ext, data in [
            ("json", b'["unfinished'), ("json", b'{"items":[{}]}'),
            ("json", b"[" * 3000), ("json", b"[]"), ("txt", b"# empty"),
            ("txt", b"http://["), ("txt", b"\xff"), ("csv", b'url\n"unfinished'),
            ("csv", b"name\nx"), ("txt", b"http://example.org/\x00"),
            ("yaml", b"---\nx: ["), ("md", b"---\nbad: ["),
            ("txt", (self.url.encode() + b"\n") * (audit.MAX_ENTRIES + 1)),
        ]:
            with self.subTest(ext=ext, sample=data[:20]):
                path = self.root / ("bad." + ext)
                path.write_bytes(data)
                self.cli(1, "-i", path)

    def test_symlinks(self):
        try:
            (self.root / "loop").symlink_to(".", target_is_directory=True)
        except OSError as exc:
            if os.name == "nt" and exc.winerror == 1314:
                self.skipTest("Windows symlink privilege unavailable")
            raise
        for name, dest in (("a", "b"), ("b", "a"), ("broken", "absent")):
            (self.root / name).symlink_to(dest, target_is_directory=True)
        (self.root / "broken.txt").symlink_to("absent.txt")
        for name, dest in (("left", "../right"), ("right", "../left")):
            (self.root / name).mkdir()
            (self.root / name / "next").symlink_to(dest, target_is_directory=True)
        self.cli(2, "-i", "left/next/next")
        for name in ("loop", "a/urls.txt", "broken/list.txt", "broken.txt"):
            self.cli(2, "-i", name)
        self.cli(0, "-i", "loop/urls.txt")

    def test_invalid_api_base(self):
        for base in ("file:///etc/passwd", "ftp://example.com", "custom://example.com",
                     "https:///missing", "http://", "http://[", "https://example.com:bad"):
            with self.subTest(base=base):
                self.cli(2, "-i", "urls.txt", "--github-api-base", base)

    @patch.dict(os.environ, GITHUB_TOKEN="mock-token", NO_PROXY="*", no_proxy="*")
    def test_api_token_transport(self):
        base = "http://example.com"
        self.cli(2, "-i", "urls.txt", "--github-api-base", base, "--check-github-activity")
        with self.assertRaisesRegex(ValueError, "requires HTTPS"):
            audit.check_github_activity("owner", "repo", 2, base)
        for accepted in ("http://localhost", "http://[::1]", "https://example.com"):
            audit.validate_github_api_base(accepted, True)
        audit.validate_github_api_base(base, False)
        self.cli(0, "-i", "urls.txt", "--github-api-base", self.url)
        self.server.auth = []
        result = audit.check_github_activity("owner", "repo", 2, self.url)
        self.assertEqual(result["github_status"], "ok")
        self.assertEqual(self.server.auth, ["Bearer mock-token", None] * 2)

    def test_usage_errors(self):
        for args in ([], ["--root", "."], ["-i", "missing.txt"], ["-i", "urls.txt", "--bad"],
                     ["--inp", "urls.txt"], ["-i", "urls.txt", "--timeout", "nan"],
                     ["-i", "urls.txt", "--workers", "0"]):
            self.cli(2, *args)

    def test_report_errors(self):
        for path in (".", "urls.txt", "urls.txt/out.json"):
            self.cli(2, "-i", "urls.txt", "--out", path)
        self.assertEqual(self.source.read_text(), self.url)

    def test_failed_audit_writes_report(self):
        self.source.write_text(self.url + "/missing")
        self.cli(1, "-i", "urls.txt", "--out", "report.json")
        self.assertEqual(json.loads((self.root / "report.json").read_bytes())["summary"]["dead"], 1)

    def test_bundled_inputs(self):
        for ext in ("csv", "json"):
            self.assertEqual(len(audit.load_input_entries(ROOT / f"data/tier-s-clean-54.{ext}")), 54)
