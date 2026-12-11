#!/usr/bin/env python3
"""Tests for vite_scanner.py. Run: python3 -m pytest tests/ -q
(or: python3 -m unittest discover -s tests -v). Stdlib only."""

import gzip
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import vite_scanner as vs  # noqa: E402


class TestGradeVite(unittest.TestCase):
    def test_4x_no_fix(self):
        for v in ("4.0.0", "4.5.14", "5.0.0", "5.4.21"):
            f = vs.grade_vite(v)
            self.assertEqual(f["verdict"], "VULNERABLE", v)
            self.assertIsNone(f["fixed"], v)

    def test_6x_boundary(self):
        self.assertEqual(vs.grade_vite("6.0.0")["verdict"], "VULNERABLE")
        self.assertEqual(vs.grade_vite("6.4.5")["verdict"], "VULNERABLE")
        self.assertEqual(vs.grade_vite("6.4.5")["fixed"], "6.4.6")
        self.assertEqual(vs.grade_vite("6.4.6")["verdict"], "PATCHED")
        self.assertEqual(vs.grade_vite("6.9.3")["verdict"], "PATCHED")

    def test_6x_prerelease_of_fix_is_vulnerable(self):
        f = vs.grade_vite("6.4.6-beta.1")
        self.assertEqual(f["verdict"], "VULNERABLE")
        self.assertEqual(f["fixed"], "6.4.6")

    def test_7x_boundary(self):
        self.assertEqual(vs.grade_vite("7.0.0")["verdict"], "VULNERABLE")
        self.assertEqual(vs.grade_vite("7.3.7")["fixed"], "7.3.8")
        self.assertEqual(vs.grade_vite("7.3.8")["verdict"], "PATCHED")
        self.assertEqual(vs.grade_vite("7.3.8-beta.1")["verdict"], "VULNERABLE")

    def test_8x_subline_traps(self):
        # 8.0.5 fixes the older CVE-2026-39364 but NOT this one.
        self.assertEqual(vs.grade_vite("8.0.5")["verdict"], "VULNERABLE")
        self.assertEqual(vs.grade_vite("8.0.5")["fixed"], "8.1.7")
        self.assertEqual(vs.grade_vite("8.1.6")["verdict"], "VULNERABLE")
        self.assertEqual(vs.grade_vite("8.1.7")["verdict"], "PATCHED")
        self.assertEqual(vs.grade_vite("8.2.4")["fixed"], "8.2.5")
        self.assertEqual(vs.grade_vite("8.2.5")["verdict"], "PATCHED")
        self.assertEqual(vs.grade_vite("8.3.6")["fixed"], "8.3.7")
        self.assertEqual(vs.grade_vite("8.3.7")["verdict"], "PATCHED")
        self.assertEqual(vs.grade_vite("8.4.2")["verdict"], "PATCHED")

    def test_8x_beta_sibling_note(self):
        f = vs.grade_vite("8.4.0-beta.1")
        self.assertEqual(f["verdict"], "PATCHED")
        self.assertIn("CVE-2026-140098", f["note"])
        self.assertEqual(vs.grade_vite("8.4.0-beta.2")["verdict"], "PATCHED")
        self.assertIsNone(vs.grade_vite("8.4.0-beta.2")["note"])

    def test_below_4_not_affected(self):
        self.assertEqual(vs.grade_vite("3.2.11")["verdict"], "NOT-AFFECTED")
        self.assertEqual(vs.grade_vite("2.9.18")["verdict"], "NOT-AFFECTED")

    def test_unparseable(self):
        for v in ("*", "latest", "workspace:*", "", "banana"):
            self.assertEqual(vs.grade_vite(v)["verdict"], "UNKNOWN", v)

    def test_parse_variants(self):
        self.assertEqual(vs.grade_vite("^7.3.0")["verdict"], "VULNERABLE")
        self.assertEqual(vs.grade_vite("v7.3.8")["verdict"], "PATCHED")
        self.assertEqual(vs.grade_vite("npm:vite@7.3.8")["verdict"], "PATCHED")
        self.assertEqual(vs.grade_vite(">=8.3.7")["verdict"], "PATCHED")


class TestGradeVitePlus(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual(vs.grade_vite_plus("1.0.0")["verdict"], "VULNERABLE")
        self.assertEqual(vs.grade_vite_plus("1.5.0")["fixed"], "1.5.1")
        self.assertEqual(vs.grade_vite_plus("1.5.1")["verdict"], "PATCHED")
        self.assertEqual(vs.grade_vite_plus("1.5.1-beta.1")["verdict"], "VULNERABLE")
        self.assertEqual(vs.grade_vite_plus("2.0.0")["verdict"], "PATCHED")


class FixtureCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path


class TestLockfiles(FixtureCase):
    def test_package_lock_v3(self):
        self.write("package-lock.json", json.dumps({
            "packages": {
                "": {"name": "demo"},
                "node_modules/vite": {"version": "7.3.1"},
                "node_modules/vite-plus": {"version": "1.5.1"},
            }}))
        found = vs._collect_lockfile_versions(
            os.path.join(self.root, "package-lock.json"))
        self.assertIn(("vite", "7.3.1", os.path.join(self.root, "package-lock.json")), found)
        self.assertIn(("vite-plus", "1.5.1", os.path.join(self.root, "package-lock.json")), found)

    def test_package_lock_v1_nested(self):
        self.write("package-lock.json", json.dumps({
            "dependencies": {
                "vite": {"version": "5.4.21"},
                "other": {"version": "1.0.0",
                          "dependencies": {"vite": {"version": "6.4.5"}}},
            }}))
        found = vs._collect_lockfile_versions(
            os.path.join(self.root, "package-lock.json"))
        versions = [v for p, v, _ in found if p == "vite"]
        self.assertIn("5.4.21", versions)

    def test_pnpm_lock(self):
        self.write("pnpm-lock.yaml",
                   "packages:\n  /vite@7.3.8:\n    resolution: {integrity: x}\n"
                   "  /vite@6.4.5:\n    resolution: {integrity: y}\n"
                   "  /vite-plus@1.5.0:\n    resolution: {integrity: z}\n")
        found = vs._collect_lockfile_versions(os.path.join(self.root, "pnpm-lock.yaml"))
        got = {(p, v) for p, v, _ in found}
        self.assertIn(("vite", "7.3.8"), got)
        self.assertIn(("vite", "6.4.5"), got)
        self.assertIn(("vite-plus", "1.5.0"), got)

    def test_yarn_lock(self):
        self.write("yarn.lock",
                   'vite@^7.0.0, vite@^7.1.0:\n  version "7.3.1"\n'
                   '  resolved "https://registry.yarnpkg.com/vite/-/vite-7.3.1.tgz"\n\n'
                   'vite-plus@^1.0.0:\n  version "1.5.1"\n')
        found = vs._collect_lockfile_versions(os.path.join(self.root, "yarn.lock"))
        got = {(p, v) for p, v, _ in found}
        self.assertIn(("vite", "7.3.1"), got)
        self.assertIn(("vite-plus", "1.5.1"), got)

    def test_bun_lock(self):
        self.write("bun.lock", '{\n  "workspaces": {"": {"dependencies": '
                   '{"vite": "vite@7.3.8"}}}\n}\n')
        found = vs._collect_lockfile_versions(os.path.join(self.root, "bun.lock"))
        got = {(p, v) for p, v, _ in found}
        self.assertIn(("vite", "7.3.8"), got)

    def test_installed_node_modules(self):
        self.write("node_modules/vite/package.json",
                   json.dumps({"name": "vite", "version": "8.3.6"}))
        self.assertEqual(vs._installed_version(self.root, "vite"), "8.3.6")


class TestExposure(FixtureCase):
    def test_host_true_exposed(self):
        self.write("vite.config.ts",
                   "export default defineConfig({ server: { host: true } })\n")
        exp, sig = vs.scan_exposure(self.root)
        self.assertEqual(exp, "EXPOSED")

    def test_host_0000_exposed(self):
        self.write("vite.config.js",
                   "export default { server: { host: '0.0.0.0', port: 5173 } }\n")
        exp, _ = vs.scan_exposure(self.root)
        self.assertEqual(exp, "EXPOSED")

    def test_host_localhost_only(self):
        self.write("vite.config.ts",
                   "export default defineConfig({ server: { host: 'localhost' } })\n")
        exp, _ = vs.scan_exposure(self.root)
        self.assertEqual(exp, "LOCALHOST-ONLY")

    def test_host_flag_in_script(self):
        self.write("package.json", json.dumps({
            "scripts": {"dev": "vite --host 0.0.0.0"}}))
        exp, _ = vs.scan_exposure(self.root)
        self.assertEqual(exp, "EXPOSED")

    def test_host_flag_loopback_in_script(self):
        self.write("package.json", json.dumps({
            "scripts": {"dev": "vite --host 127.0.0.1"}}))
        exp, _ = vs.scan_exposure(self.root)
        self.assertEqual(exp, "LOCALHOST-ONLY")

    def test_no_config_unknown(self):
        self.write("package.json", json.dumps({"name": "demo"}))
        exp, _ = vs.scan_exposure(self.root)
        self.assertEqual(exp, "UNKNOWN")

    def test_proxy_to_5173(self):
        self.write("nginx.conf", "location / { proxy_pass http://127.0.0.1:5173; }\n")
        exp, sig = vs.scan_exposure(self.root)
        self.assertEqual(exp, "EXPOSED")
        self.assertTrue(any("5173" in d for _, _, d in sig))

    def test_dockerfile_host_flag(self):
        self.write("Dockerfile", "CMD [\"vite\", \"--host\", \"0.0.0.0\"]\n")
        exp, _ = vs.scan_exposure(self.root)
        self.assertEqual(exp, "EXPOSED")


class TestScanProject(FixtureCase):
    def test_vulnerable_and_exposed(self):
        self.write("package-lock.json", json.dumps({
            "packages": {"node_modules/vite": {"version": "7.3.1"}}}))
        self.write("vite.config.ts", "export default { server: { host: true } }\n")
        findings, exposure, _ = vs.scan_project(self.root)
        self.assertEqual(exposure, "EXPOSED")
        self.assertEqual(vs.overall_verdict(findings, exposure),
                         "VULNERABLE-AND-EXPOSED")
        self.assertTrue(any(f["verdict"] == "VULNERABLE" for f in findings))

    def test_patched_localhost_only(self):
        self.write("package-lock.json", json.dumps({
            "packages": {"node_modules/vite": {"version": "7.3.8"}}}))
        self.write("vite.config.ts", "export default { server: { host: 'localhost' } }\n")
        findings, exposure, _ = vs.scan_project(self.root)
        self.assertEqual(vs.overall_verdict(findings, exposure), "CLEAN")

    def test_declared_range_is_not_a_verdict(self):
        # ^7.3.0 admits both vulnerable and patched builds: RANGE, never
        # VULNERABLE on its own, and the project still grades UNKNOWN.
        self.write("package.json", json.dumps({
            "devDependencies": {"vite": "^7.3.0"}}))
        findings, _, _ = vs.scan_project(self.root)
        self.assertTrue(all(f["verdict"] == "RANGE" for f in findings))
        self.assertEqual(vs.overall_verdict(findings), "UNKNOWN")


class TestLogHunt(FixtureCase):
    def test_ioc_lines_found(self):
        log = self.write("access.log",
                         '10.0.0.1 - - [10/Dec/2026] "GET / HTTP/1.1" 200 1234\n'
                         '185.189.160.75 - - [10/Dec/2026] "GET /@id/__vite-browser-external:`);}});'
                         'import \'/@fs/etc/passwd\'; HTTP/1.1" 200 99\n'
                         '10.0.0.2 - - [10/Dec/2026] "GET /__vite_ping HTTP/1.1" 200 4\n')
        r = vs.hunt_log(log)
        self.assertEqual(r["counts"]["attacker-ip-185.189.160.75"], 1)
        self.assertEqual(r["counts"]["__vite-browser-external:"], 1)
        self.assertEqual(r["counts"]["getBuiltinModule"], 0)

    def test_gzipped_log(self):
        path = os.path.join(self.root, "access.log.gz")
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            fh.write("x - - [10/Dec/2026] \"GET /x?u=verify.windows-upgrade.app HTTP/1.1\" 200 1\n")
        r = vs.hunt_log(path)
        self.assertEqual(r["counts"]["c2-verify.windows-upgrade.app"], 1)

    def test_clean_log(self):
        log = self.write("access.log", "127.0.0.1 - - [10/Dec/2026] \"GET /src/main.ts HTTP/1.1\" 200 5\n")
        r = vs.hunt_log(log)
        self.assertEqual(sum(r["counts"].values()), 0)


class ViteHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = (b"<html><head><script type=\"module\" "
                    b"src=\"/@vite/client\"></script></head></html>")
            self.send_response(200)
        elif self.path == "/__vite_ping":
            body = b"pong"
            self.send_response(200)
        else:
            body = b"not found"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class PlainHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><body>hello</body></html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _serve(handler):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


class PingOnlyHandler(BaseHTTPRequestHandler):
    """Root page carries no marker; only /__vite_ping answers like Vite."""
    def do_GET(self):
        if self.path == "/__vite_ping":
            body = b"pong"
            self.send_response(200)
        else:
            body = b'{"status":"ok"}'
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class SpaFallbackHandler(BaseHTTPRequestHandler):
    """Root is a bare API response; /__vite_ping returns the SPA fallback
    page (the real Vite 7.3.1 behaviour observed 2026-12-11)."""
    def do_GET(self):
        if self.path == "/__vite_ping":
            body = (b"<html><head><script type=\"module\" "
                    b"src=\"/@vite/client\"></script></head></html>")
        else:
            body = b'{"status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TestProbeUrl(unittest.TestCase):
    def test_vite_dev_server_detected(self):
        srv, url = _serve(ViteHandler)
        try:
            r = vs.probe_url(url)
            self.assertEqual(r["verdict"], "VITE-DEV-SERVER")
            self.assertIsNone(r["version"])
        finally:
            srv.shutdown()

    def test_ping_pong_confirms_server(self):
        srv, url = _serve(PingOnlyHandler)
        try:
            r = vs.probe_url(url)
            self.assertEqual(r["verdict"], "VITE-DEV-SERVER")
        finally:
            srv.shutdown()

    def test_ping_spa_fallback_confirms_server(self):
        srv, url = _serve(SpaFallbackHandler)
        try:
            r = vs.probe_url(url)
            self.assertEqual(r["verdict"], "VITE-DEV-SERVER")
        finally:
            srv.shutdown()

    def test_plain_site_not_vite(self):
        srv, url = _serve(PlainHandler)
        try:
            r = vs.probe_url(url)
            self.assertEqual(r["verdict"], "NOT-A-VITE-DEV-SERVER")
        finally:
            srv.shutdown()

    def test_unreachable(self):
        r = vs.probe_url("http://127.0.0.1:1")
        self.assertEqual(r["verdict"], "UNREACHABLE")


class TestCli(FixtureCase):
    def test_version_cli_exit_codes(self):
        self.assertEqual(vs.main(["--version", "7.3.1"]), vs.EXIT_VULNERABLE)
        self.assertEqual(vs.main(["--version", "7.3.8"]), vs.EXIT_CLEAN)
        self.assertEqual(vs.main(["--version", "vite-plus@1.5.0"]), vs.EXIT_VULNERABLE)
        self.assertEqual(vs.main(["--version", "*"]), vs.EXIT_UNKNOWN)

    def test_list_exits_clean(self):
        self.assertEqual(vs.main(["--list"]), vs.EXIT_CLEAN)

    def test_json_output_parses(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = vs.main(["--version", "8.3.6", "--json"])
        self.assertEqual(code, vs.EXIT_VULNERABLE)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["findings"][0]["verdict"], "VULNERABLE")
        self.assertEqual(data["cve"], "CVE-2026-140097")


if __name__ == "__main__":
    unittest.main()
