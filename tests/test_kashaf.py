import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyze import safe, tags  # noqa: E402
from scope import Scope, ScopeError, clean_host  # noqa: E402

spec = importlib.util.spec_from_file_location("kashaf", ROOT / "kashaf.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

# Stand-in for every tool: logs its targets, then prints canned results.
FAKE = r'''#!%s
import json, pathlib, sys
name, a = pathlib.Path(sys.argv[0]).name, sys.argv[1:]
flag = next((f for f in ("-l", "-dL", "-list") if f in a), None)
items = (open(a[a.index(flag) + 1]) if flag else sys.stdin).read().split()
with open(pathlib.Path(sys.argv[0]).parent / "log", "a") as f:
    f.writelines(json.dumps([name, i]) + "\n" for i in items)
UP = ("www", "shop", "app", "san", "api", "js", "page", "mx")
def out(**k): print(json.dumps(k))
if name == "subfinder":
    print("www.example.com\nevil.com\nstatus.example.com\nnotexample.com\ndead.example.com\na.wild.example.com\ngone.example.com")
elif name == "gau":
    print("https://shop.example.com:443/x?u=evil.com\nhttps://shop.example.com/x?u=2\nhttps://evil.com/?z=1\nhttps://www.example.com/a.js")
elif name == "tlsx":
    print("*.san.example.com\nother.net")
elif name == "alterx":
    print("b.wild.example.com\ndev.www.example.com")
elif name == "dnsx" and "-mx" in a:
    for i in items: out(host=i, mx=["mx.example.com", "mx.evil.com"])
elif name == "dnsx":
    for i in items:
        if ".wild." in i or i.split(".")[0] in UP: out(host=i, a=["192.0.2.1"])
        if i.startswith("gone."): out(host=i, cname=["x.hosting.test"])
elif name == "httpx":
    for i in items:
        out(url="https://" + i, status_code=200, title="<script>alert(1)</script>\x1b[31m Login",
            tech=["Nginx"], body_fqdn=["page.example.com", "evil.com"], location="https://evil.com/")
elif name == "naabu":
    for i in items: out(host=i, port=443); out(host=i, port=8443)
elif name == "katana":
    for i in items: print(i + "/p?id=1")
    print("https://evil.com/\nhttps://js.example.com/app.js")
''' % sys.executable


class ScopeTests(unittest.TestCase):
    def test_matching(self):
        s = Scope("*.example.com # c\napp.example.org\napi-*.example.net\n"
                  "!status.example.com\n!*.corp.example.com")
        for h in ("a.example.com", "a.b.example.com", "app.example.org", "api-1.example.net",
                  "corp.example.com"):
            self.assertTrue(s.allows(h), h)
        for h in ("example.com", "notexample.com", "example.com.evil.com", "x.app.example.org",
                  "status.example.com", "x.status.example.com", "x.corp.example.com",
                  "web.example.net"):
            self.assertFalse(s.allows(h), h)
        self.assertEqual(s.roots, {"example.com", "example.net"})

    def test_bad_rules(self):
        for bad in ("", "!a.com", "*.com", "example.*", "10.0.0.0/8", "1.2.3.4",
                    "example.com/app", "example.com:8443", "a.com b.com", "*"):
            with self.assertRaises(ScopeError, msg=bad):
                Scope(bad)

    def test_clean_host(self):
        self.assertEqual(clean_host("HTTPS://evil.com@a.Example.com.:8443/x"), "a.example.com")
        self.assertEqual(clean_host("https://evil.com?@a.example.com"), "evil.com")
        for bad in ("1.2.3.4", "-l", "a b.com", "localhost", "a..com"):
            self.assertIsNone(clean_host(bad), bad)


class AnalyzeTests(unittest.TestCase):
    def test_tags(self):
        self.assertEqual(tags("api-dev2.example.com", [{"status_code": 403}], {443, 8080}),
                         ["non-prod", "api", "restricted", "unusual port"])
        self.assertEqual(tags("device.example.com", [{"status_code": 200, "title": None}], {443}), [])

    def test_safe_strips_control_characters(self):
        self.assertEqual(safe("a\x1b[31m\r\nb\u202ec\x9b"), "a [31m b c")


class PipelineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        for t in ("subfinder", "gau", "dnsx", "httpx", "tlsx", "alterx", "naabu", "katana"):
            (self.bin / t).write_text(FAKE)
            (self.bin / t).chmod(0o755)
        self.scope = self.dir / "prog.txt"
        self.scope.write_text("*.example.com\napp.example.org\n!status.example.com\n")
        self.err = io.StringIO()
        for p in (mock.patch.object(app, "BIN", self.bin),
                  mock.patch.object(app, "crtsh", lambda d: ["*.example.com", "evil.com"]),
                  mock.patch("sys.stderr", self.err), mock.patch("sys.stdout", io.StringIO())):
            p.start()
            self.addCleanup(p.stop)

    def run_app(self, *flags):
        code = app.main([str(self.scope), "-o", str(self.dir / "out"), *flags])
        return code, max((self.dir / "out" / "prog").iterdir())

    def calls(self):
        return [json.loads(x) for x in (self.bin / "log").read_text().splitlines()]

    def test_full_run_stays_in_scope(self):
        code, out = self.run_app("--full")
        self.assertEqual(code, 0, self.err.getvalue())
        scope = Scope(self.scope.read_text())
        for tool, item in self.calls():
            if tool not in ("subfinder", "gau"):  # those only query public sources
                self.assertTrue(scope.allows(clean_host(item)), (tool, item))
        live = set((out / "live-hosts.txt").read_text().split())
        self.assertEqual(live, {"www.example.com", "shop.example.com", "app.example.org",
                                "san.example.com", "a.wild.example.com", "api.example.com",
                                "app.example.com", "mx.example.com", "page.example.com",
                                "js.example.com"})
        for f in ("urls.txt", "hosts.txt", "sites.txt"):
            self.assertNotIn("//evil.com", (out / f).read_text())
        self.assertIn("https://www.example.com:8443", (out / "sites.txt").read_text())
        # Hosts found late, inside pages or by the crawler, are probed too.
        self.assertIn("https://js.example.com", (out / "sites.txt").read_text())

    def test_reports(self):
        _, out = self.run_app("--full")
        page = (out / "report.html").read_text()
        self.assertNotIn("<script>alert", page)
        self.assertNotIn("\x1b", page + self.err.getvalue())
        self.assertEqual((out / "dangling-cnames.txt").read_text(), "gone.example.com x.hosting.test\n")
        self.assertEqual((out / "params.txt").read_text().split(), ["id", "u"])
        self.assertEqual((out / "js.txt").read_text().split(),
                         ["https://js.example.com/app.js", "https://www.example.com/a.js"])
        self.assertEqual((out / "urls-with-params.txt").read_text().count("shop.example.com/x?"), 1)

    def test_passive_never_runs_active_tools(self):
        _, out = self.run_app("--passive")
        self.assertEqual({t for t, _ in self.calls()}, {"subfinder", "gau"})
        self.assertIn("dead.example.com", (out / "hosts.txt").read_text())

    def test_new_hosts_since_last_active_run(self):
        self.run_app()
        self.run_app("--passive")
        _, out = self.run_app("--guess")
        self.assertEqual((out / "new.txt").read_text().split(),
                         ["api.example.com", "app.example.com", "mx.example.com"])

    def test_tool_failure_is_reported(self):
        (self.bin / "gau").write_text("#!/bin/sh\nexit 3\n")
        code, out = self.run_app()
        self.assertEqual(code, 1)
        self.assertIn("gau exited with 3", (out / "results.json").read_text())


if __name__ == "__main__":
    unittest.main()
