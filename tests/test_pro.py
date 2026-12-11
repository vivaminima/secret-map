"""Tests for Secret Map Pro 2.0.0. Run:  python -m unittest discover -s tests"""
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

PKG = Path(__file__).resolve().parents[1]
ENGINE = PKG / "engine"
sys.path.insert(0, str(ENGINE))
import secret_map as core
import secret_map_pro as pro
import secret_report

ABS = re.compile(r"[A-Za-z]:\\|/Users/|/home/|/tmp/|/var/")


def fake_value(n):
    """A long random-looking value, put together at run time so that no key-shaped string is in this file."""
    return "".join(["Zx9", "Qm4", "Lp7", "Vr2", "Tk8", "Wb5", "Ny3", "%02d" % n])


def secret_line(n, name="service_token"):
    return name + ' = "' + fake_value(n) + '"\n'


def weak_line(word="hunter" + "2pass"):
    return "db_" + "pass" + 'word = "' + word + '"\n'                         # short, guessable: gets no hash at all


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "shop 가게"
        self.root.mkdir()
        (self.root / "README.md").write_text("# sample\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def put(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = pro.main([str(self.root)] + [str(a) for a in args])
        return code, out.getvalue(), err.getvalue()

    def result(self, **kw):
        return pro.run(self.root, **kw)

    def everything_written(self):
        """Every byte this run could have left behind, as one string."""
        blob = ""
        for path in list(self.root.rglob("*")) + list(Path(self._tmp.name).glob("*.*")):
            if path.is_file() and path.suffix in (".json", ".html", ".txt", ""):
                blob += path.read_text(encoding="utf-8", errors="replace")
        return blob


class Baseline(Base):
    def test_without_a_baseline_everything_is_new(self):
        self.put("app/config.ini", secret_line(1) + secret_line(2, "api_key"))
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("Baseline: none yet.", out)
        self.assertIn("New: 2   known: 0   gone since baseline: 0   allowed: 0", out)

    def test_after_a_baseline_only_new_findings_show(self):
        self.put("app/config.ini", secret_line(1) + secret_line(2, "api_key"))
        code, out, _ = self.run_main("--baseline")
        self.assertEqual(code, 0)
        self.assertIn("Baseline saved: .secretmap-baseline.json, 2 findings", out)
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)                                              # nothing new: clean exit
        self.assertIn("New: 0   known: 2", out)
        self.assertIn("Nothing new.", out)
        self.assertNotIn("app/config.ini:", out)                               # known findings are not listed
        self.put("deploy/notes.txt", secret_line(3, "backup_token"))
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("New: 1   known: 2", out)
        self.assertIn("MEDIUM deploy/notes.txt:1  secret-assignment:", out)
        self.assertIn("[backup_token]", out)
        self.assertNotIn("app/config.ini:", out)

    def test_all_lists_the_known_ones_too(self):
        self.put("app/config.ini", secret_line(1))
        self.run_main("--baseline")
        code, out, _ = self.run_main("--all")
        self.assertIn("KNOWN (in the baseline)", out)
        self.assertIn("MEDIUM app/config.ini:1", out)

    def test_moved_line_is_known_changed_value_is_new_removed_is_gone(self):
        self.put("app/config.ini", secret_line(1) + secret_line(2, "api_key"))
        self.run_main("--baseline")
        self.put("app/config.ini", "# comment\n\n" + secret_line(1) + secret_line(2, "api_key"))
        r = self.result()
        self.assertEqual((len(r["new"]), len(r["known"]), r["gone"]), (0, 2, 0))
        self.put("app/config.ini", secret_line(9) + secret_line(2, "api_key"))   # the first value was rotated
        r = self.result()
        self.assertEqual((len(r["new"]), len(r["known"]), r["gone"]), (1, 1, 1))
        self.assertEqual(r["new"][0]["name"], "service_token")
        self.put("app/config.ini", secret_line(2, "api_key"))
        r = self.result()
        self.assertEqual((len(r["new"]), len(r["known"]), r["gone"]), (0, 1, 1))

    def test_second_copy_of_a_known_weak_secret_in_the_same_file_is_new(self):
        self.put("app/config.ini", weak_line())
        self.run_main("--baseline")
        self.put("app/config.ini", weak_line() + "\n[other]\n" + weak_line())
        r = self.result()
        self.assertEqual((len(r["new"]), len(r["known"])), (1, 1))
        self.assertEqual(r["new"][0]["line"], 4)

    def test_baseline_file_holds_no_value_and_at_most_six_hash_characters(self):
        self.put("app/config.ini", secret_line(1) + weak_line())
        self.run_main("--baseline")
        blob = (self.root / pro.BASELINE_FILE).read_text(encoding="utf-8")
        for secret in (fake_value(1), fake_value(1)[:10], "hunter" + "2pass"):
            self.assertNotIn(secret, blob)
        data = json.loads(blob)
        self.assertEqual(sorted(data["entries"][0]), ["file", "line", "name", "rule", "vhash"])
        hashes = [e["vhash"] for e in data["entries"]]
        self.assertEqual(sorted(len(h) for h in hashes if h), [6])              # only the long random value has one
        self.assertIn(None, hashes)                                             # the guessable one has none
        full = core.fingerprint(fake_value(1))
        self.assertEqual([h for h in hashes if h], [full[:6]])
        self.assertNotIn(full, blob)                                            # not even the engine's 12-character id

    def test_baseline_file_is_not_scanned_as_a_finding_and_other_place_works(self):
        self.put("app/config.ini", secret_line(1))
        self.run_main("--baseline")
        self.assertEqual(len(self.result()["known"]), 1)
        elsewhere = Path(self._tmp.name) / "base.json"
        self.run_main("--baseline", "--baseline-file", elsewhere)
        self.assertTrue(elsewhere.is_file())
        self.put("b.ini", secret_line(2))
        self.assertEqual(len(pro.run(self.root, baseline_file=elsewhere)["new"]), 1)

    def test_broken_baseline_is_an_error_not_a_clean_run(self):
        self.put("app/config.ini", secret_line(1))
        self.put(pro.BASELINE_FILE, "{ not json")
        code, out, err = self.run_main()
        self.assertEqual(code, 2)
        self.assertIn("cannot be read as a baseline", err)

    def test_only_new_findings_decide_the_exit_code(self):
        self.put("app/.env", "PORT=8080\n")                                     # a low finding: environment file
        self.assertEqual(self.run_main()[0], 0)                                 # low is below the default level
        self.assertEqual(self.run_main("--fail-on", "low")[0], 1)
        self.run_main("--baseline")
        self.assertEqual(self.run_main("--fail-on", "low")[0], 0)               # known now
        empty = Path(self._tmp.name) / "empty"
        empty.mkdir()
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(pro.main([str(empty)]), 2)                         # nothing scanned is never "clean"


class AllowList(Base):
    def test_accepted_entry_hides_its_findings_and_counts_them(self):
        self.put("tests/fixtures/fake.env", secret_line(1))
        self.put("app/config.ini", secret_line(2))
        self.put(pro.ALLOW_FILE, "# reviewed\ntests/fixtures/   # test data\n")
        r = self.result()
        self.assertEqual(([f["file"] for f in r["new"]], [f["file"] for f in r["allowed"]]),
                         (["app/config.ini"], ["tests/fixtures/fake.env"]))
        self.assertEqual((r["allow"][0]["pattern"], r["allow"][0]["used"], r["refused"]), ("tests/fixtures/", 1, []))

    def test_too_wide_patterns_are_refused_and_allow_nothing(self):
        self.put("app/config.ini", secret_line(1))
        for wide in ("*", "**", "**/*", "*/*", "*.*", ".", "/", "./", "a*", "*.py", "*.ini"):
            self.put(pro.ALLOW_FILE, wide + "\n")
            r = self.result()
            self.assertEqual(len(r["refused"]), 1, wide)
            self.assertIn("too wide", r["refused"][0]["why"])
            self.assertEqual((len(r["new"]), len(r["allowed"])), (1, 0), wide)   # the finding is still reported

    def test_refusal_is_said_out_loud(self):
        self.put("app/config.ini", secret_line(1))
        self.put(pro.ALLOW_FILE, "**/*\n")
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("Allow entries that were refused (1) - they allow nothing:", out)
        self.assertIn("line 1  **/*  - too wide: a pattern needs at least 3 letters or digits", out)
        code, out, err = self.run_main("--baseline")
        self.assertIn("Refused allow entry, line 1: **/*", err)

    def test_pattern_that_covers_most_of_the_folder_is_refused(self):
        for i in range(6):
            self.put("src/module%d.ini" % i, secret_line(i))
        self.put(pro.ALLOW_FILE, "src/\n")
        r = self.result()
        self.assertIn("it covers 6 of the 7 files in this folder", r["refused"][0]["why"])
        self.assertEqual(len(r["new"]), 6)
        self.put(pro.ALLOW_FILE, "src/module0.ini\n")
        self.assertEqual((len(self.result()["new"]), len(self.result()["allowed"])), (5, 1))

    def test_extension_pattern_needs_a_rule_and_then_covers_only_that_kind(self):
        self.put("docs/a.md", secret_line(1))
        self.put("docs/.env", "PORT=1\n")
        self.put("docs/b.md", "notes\n")
        self.put(pro.ALLOW_FILE, "*.md secret-assignment\n")
        r = self.result()
        self.assertEqual(r["refused"], [])
        self.assertEqual(([f["rule"] for f in r["allowed"]], [f["rule"] for f in r["new"]]),
                         (["secret-assignment"], ["sensitive-file"]))

    def test_unknown_rule_id_is_refused(self):
        self.put("docs/a.md", secret_line(1))
        self.put(pro.ALLOW_FILE, "docs/a.md secret-asignment\n")
        r = self.result()
        self.assertIn("unknown rule id 'secret-asignment'", r["refused"][0]["why"])
        self.assertEqual(len(r["new"]), 1)

    def test_path_with_a_space_and_korean_name(self):
        self.put("테스트 자료/가짜.env", secret_line(1))
        self.put("app/config.ini", secret_line(2))
        self.put(pro.ALLOW_FILE, "테스트 자료/\n")
        r = self.result()
        self.assertEqual((r["refused"], [f["file"] for f in r["allowed"]]), ([], ["테스트 자료/가짜.env"]))

    def test_allowed_findings_stay_out_of_the_baseline(self):
        self.put("tests/fixtures/fake.env", secret_line(1))
        self.put("app/config.ini", secret_line(2))
        self.put(pro.ALLOW_FILE, "tests/fixtures/\n")
        self.run_main("--baseline")
        files = [e["file"] for e in json.loads((self.root / pro.BASELINE_FILE).read_text(encoding="utf-8"))["entries"]]
        self.assertEqual(files, ["app/config.ini"])


class NoValuesAnywhere(Base):
    def make(self):
        self.put("app/config.ini", secret_line(1) + weak_line() + secret_line(2, "api_key"))
        self.put("app/.env", secret_line(3, "SESSION_SECRET"))
        self.put(pro.ALLOW_FILE, "**/*\n")
        self.secrets = [fake_value(1), fake_value(2), fake_value(3), "hunter" + "2pass", fake_value(1)[:9],
                        fake_value(2)[4:14]]

    def test_text_json_html_baseline_and_logs_hold_no_value(self):
        self.make()
        seen = ""
        for args in ((), ("--all",), ("--format", "json"), ("--baseline",), ("--all",), ("--format", "json"),
                     ("--format", "html", "--out", Path(self._tmp.name) / "r.html", "--no-open", "--all"),
                     ("--format", "text", "--out", Path(self._tmp.name) / "r.txt"),
                     ("--format", "json", "--out", Path(self._tmp.name) / "r.json")):
            code, out, err = self.run_main(*args)
            seen += out + err
        seen += self.everything_written().replace((self.root / "app" / "config.ini").read_text(encoding="utf-8"), "") \
            .replace((self.root / "app" / ".env").read_text(encoding="utf-8"), "")
        self.assertIn("api_key", seen)                                          # names and places are there ...
        self.assertIn("app/config.ini", seen)
        for secret in self.secrets:                                             # ... values are not
            self.assertNotIn(secret, seen)
        for n in (1, 2, 3):
            self.assertNotIn(core.fingerprint(fake_value(n)), seen)             # nor the 12-character id
            self.assertIn(core.fingerprint(fake_value(n))[:6], seen)            # only its first 6 characters

    def test_json_has_no_value_fields(self):
        self.make()
        code, out, _ = self.run_main("--format", "json")
        data = json.loads(out)
        self.assertEqual(sorted(data["new"][0]), ["description", "example_like", "file", "line", "name", "rule",
                                                  "severity", "vhash"])
        self.assertNotIn(str(self.root), out)
        self.assertEqual(data["scanned"], "shop 가게")


class Html(Base):
    def page(self, *extra):
        target = Path(self._tmp.name) / "report.html"
        code, out, err = self.run_main("--format", "html", "--out", target, "--force", "--no-open", *extra)
        return code, out, target.read_text(encoding="utf-8")

    def test_page_lists_place_and_kind_and_is_self_contained(self):
        self.put("app/config.ini", secret_line(1))
        self.run_main("--baseline")
        self.put("deploy/notes.txt", secret_line(2, "backup_token"))
        self.put(pro.ALLOW_FILE, "**/*\ndeploy/old/\n")
        code, out, page = self.page()
        self.assertEqual(code, 1)
        low = page.lower()
        for bad in ("<script", "<link", "url(", "@import", "<iframe", "<img", "<object", "<embed", "http://", "https://"):
            self.assertNotIn(bad, low, bad)
        self.assertIsNone(re.search(r"<[a-z][^>]*\s(src|href)\s*=", low))
        self.assertIn("default-src 'none'", page)
        for text in ("deploy/notes.txt:1", "<code>secret-assignment</code>", "<code>backup_token</code>",
                     "<div class=k>New</div><div class=v>1</div>", "<div class=k>Known</div><div class=v>1</div>",
                     '<span class="chip high">REFUSED</span>', "too wide: a pattern needs at least 3 letters or digits",
                     "This page holds no secret value"):
            self.assertIn(text, page)
        self.assertNotIn("app/config.ini:1", page)                               # known: listed only with --all
        self.assertIn("app/config.ini:1", self.page("--all")[2])
        order = [page.index(s) for s in ('id="new"', 'id="known"', 'id="allow"')]
        self.assertEqual(order, sorted(order))

    def test_no_absolute_path_unless_asked(self):
        self.put("app/config.ini", secret_line(1))
        code, out, page = self.page()
        self.assertIsNone(ABS.search(page), ABS.search(page))
        self.assertNotIn(self._tmp.name, page + out)
        self.assertIn("scanned shop 가게", page)
        code, out, page = self.page("--show-paths")
        self.assertIn(str(self.root), page)

    def test_untrusted_names_are_escaped(self):
        evil = "<img src=x onerror=alert(1)>"
        folder = "a&b <dir>" if os.name != "nt" else "a&b dir"
        self.put(folder + "/config.ini", secret_line(1))
        self.put(pro.ALLOW_FILE, evil + "/keep/this\n")
        code, out, page = self.page()
        self.assertNotIn("<img", page)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;/keep/this", page)
        self.assertIn("a&amp;b", page)

    def test_browser_opens_unless_no_open_and_reports_are_never_replaced(self):
        self.put("app/config.ini", secret_line(1))
        home = Path(self._tmp.name) / "home"
        with mock.patch.object(pro.webbrowser, "open", return_value=True) as opened, \
                mock.patch.object(pro.Path, "home", return_value=home):
            code, out, _ = self.run_main("--format", "html")
            self.assertEqual((code, opened.call_count), (1, 1))
            self.assertRegex(out, r"Report: ~/\.secret-map/reports/secret-map-\d{8}-\d{6}\.html")
            self.assertNotIn(self._tmp.name, out)
            self.run_main("--format", "html", "--no-open")
            self.assertEqual(opened.call_count, 1)
        target = Path(self._tmp.name) / "mine.html"
        self.run_main("--format", "html", "--out", target, "--no-open")
        code, out, err = self.run_main("--format", "html", "--out", target, "--no-open")
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)

    def test_scanned_folder_is_only_read_unless_a_baseline_is_asked_for(self):
        self.put("app/config.ini", secret_line(1))
        before = sorted((p.relative_to(self.root).as_posix(), p.read_bytes(), p.stat().st_mtime_ns)
                        for p in self.root.rglob("*") if p.is_file())
        self.run_main()
        self.run_main("--format", "json")
        self.page()
        self.assertEqual(before, sorted((p.relative_to(self.root).as_posix(), p.read_bytes(), p.stat().st_mtime_ns)
                                        for p in self.root.rglob("*") if p.is_file()))
        self.run_main("--baseline")
        added = sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*") if p.is_file())
        self.assertEqual(added, [pro.BASELINE_FILE, "README.md", "app/config.ini"])


class Package(Base):
    def test_engine_is_the_free_engine(self):
        free = PKG.parents[1] / "secret-map" / "secret-map" / "secret_map.py"
        if not free.exists():
            self.skipTest("free package not next to this one (shipped ZIP)")
        self.assertEqual(free.read_bytes(), (ENGINE / "secret_map.py").read_bytes())

    def test_pro_never_touches_the_free_tools_last_run_memory(self):
        self.put("app/config.ini", secret_line(1))
        home = Path(self._tmp.name) / "memory"
        with mock.patch.dict(os.environ, {"SECRET_MAP_HOME": str(home)}):
            self.run_main()
            self.run_main("--baseline")
        self.assertFalse(home.exists())

    def test_engine_uses_only_the_standard_library_and_no_network(self):
        import ast
        allowed = {"__future__", "argparse", "datetime", "fnmatch", "hashlib", "html", "json", "math", "os", "re", "sys",
                   "unicodedata", "webbrowser", "pathlib", "secret_map", "secret_report"}
        for path in ENGINE.glob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module] if isinstance(node, ast.ImportFrom) else []
                for name in names:
                    self.assertIn(name.split(".")[0], allowed, path.name)

    def test_this_package_ships_no_key_shaped_string_and_no_hook_file(self):
        report = core.scan(PKG)
        self.assertEqual([(f["file"], f["line"], f["rule"]) for f in report["findings"]], [])
        names = [p.name for p in PKG.rglob("*") if p.is_file()]
        self.assertFalse(any(n.startswith("pre-commit") for n in names))        # the hook is a README snippet only
        self.assertFalse((PKG / "examples" / "sample-site").exists())           # the sample is made when you run it

    def test_sample_maker_gives_the_run_the_readme_shows(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("make_sample", str(PKG / "examples" / "make_sample.py"))
        maker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(maker)
        maker.SITE = self.root / "sample-site"
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.object(maker, "HERE", self.root):
            maker.build()
            first = pro.run(maker.SITE)
            pro.save_baseline(first["baseline_path"], first["current"])
            maker.add()
        second = pro.run(maker.SITE)
        self.assertEqual((len(first["new"]), len(first["allowed"]), len(first["refused"])), (4, 1, 1))
        self.assertEqual((len(second["new"]), len(second["known"]), second["new"][0]["file"]), (1, 4, "deploy/notes.md"))
        readme = (PKG / "README.md").read_text(encoding="utf-8")
        for line in pro.render_text(second).split("\n"):
            if line.strip() and not line.startswith("Baseline:"):               # that line carries today's date
                self.assertIn(line.rstrip(), readme, line)

    def test_readme_starts_with_the_beginner_block_and_gives_the_hook_as_text_only(self):
        text = (PKG / "README.md").read_text(encoding="utf-8")
        self.assertLess(text.index("New to this? Start here"), 800)
        for phrase in ("Who it is for", "The problem", "Code tab", "Say this to Claude", "What you get back",
                       "pre-commit", ".secretmap-allow", "--baseline", "6 characters"):
            self.assertIn(phrase, text)
        low = text.lower()
        for word in ("re" + "fund", "money" + " back", "buy now", "$" + "19", "http://", "https://"):
            # the page top and the footer of this repository README carry links on purpose; check the body only
            self.assertNotIn(word, low[low.index("new to this? start here"):].split("## more from vivaminima")[0])

    def test_cp949_and_ascii_consoles_exit_cleanly(self):
        self.put("설정/앱.ini", secret_line(1, "서비스_token") + secret_line(2))
        for enc in ("cp949", "ascii"):
            env = dict(os.environ, PYTHONIOENCODING=enc, PYTHONUTF8="0")
            for args, want in (([], 1), (["--format", "json"], 1),
                               (["--format", "html", "--out", str(Path(self._tmp.name) / ("r-%s.html" % enc)), "--no-open"], 1)):
                r = subprocess.run([sys.executable, str(ENGINE / "secret_map_pro.py"), str(self.root)] + args,
                                   capture_output=True, env=env)
                self.assertEqual(r.returncode, want, (enc, args, r.stderr))


if __name__ == "__main__":
    unittest.main()
