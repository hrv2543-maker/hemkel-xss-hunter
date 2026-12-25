#!/usr/bin/env python3
"""Tes fitur lanjutan v2: WAF bypass, double-encode, polyglot/custom,
JSON API, login otomatis, blind XSS (+via header), DOM diperluas,
GUI settings lanjutan + preview proxy."""
import argparse
import importlib.util
import json
import re
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import gui  # noqa: E402
import xss_hunter as xh  # noqa: E402

spec = importlib.util.spec_from_file_location("lab", ROOT / "lab" / "vulnerable_lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


def make_args(**over):
    base = dict(param=None, data=None, depth=0, max_pages=20, no_crawl=True,
                waf_bypass=False, polyglot=False, custom_payloads=[],
                json_template=None, json_method="POST", login_url=None,
                login_username=None, login_password=None,
                login_success_text="", login_user_field="",
                login_pass_field="", blind_url=None, blind_admin_url=None,
                blind_admin_token="", blind_wait=0, header_xss=False,
                header_names=[])
    base.update(over)
    return argparse.Namespace(**base)


class LabMixin:
    @classmethod
    def start_lab(cls):
        cls.lab = ThreadingHTTPServer(("127.0.0.1", 0), lab.Lab)
        cls.port = cls.lab.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        threading.Thread(target=cls.lab.serve_forever, daemon=True).start()

    def setUp(self):
        urllib.request.urlopen(self.base + "/__reset", timeout=5).read()

    def scan(self, urls, **over):
        scope = {f"127.0.0.1:{self.port}"}
        client = xh.Client(scope, {"User-Agent": "test"}, timeout=5, delay=0,
                           max_requests=2000, insecure=False)
        scanner = xh.Scanner(client, make_args(**over))
        scanner.run(urls)
        return scanner

    @staticmethod
    def confirmed(scanner):
        return [f for f in scanner.findings
                if f["verdict"] in ("REFLECTION-CONFIRMED",
                                    "EXECUTION-CONFIRMED",
                                    "BLIND-CONFIRMED",
                                    "BLIND-RENDER-CONFIRMED")]


class TestWafPolyglotCustom(LabMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.start_lab()

    @classmethod
    def tearDownClass(cls):
        cls.lab.shutdown()

    def test_waf_blocks_standard_but_bypass_wins(self):
        off = self.scan([self.base + "/waf?q=hi"])
        self.assertEqual(self.confirmed(off), [])
        on = self.scan([self.base + "/waf?q=hi"], waf_bypass=True)
        hits = self.confirmed(on)
        self.assertEqual(len(hits), 1)
        self.assertIn("ontoggle", hits[0]["payload"])
        self.assertNotIn("alert", hits[0]["payload"].lower())

    def test_double_encoding_sink(self):
        on = self.scan([self.base + "/double?q=hi"], waf_bypass=True)
        hits = self.confirmed(on)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["evidence"]["encoding"], "double-url-encode")

    def test_custom_payload_token_substitution(self):
        s = self.scan([self.base + "/waf?q=hi"],
                      custom_payloads=["<details open ontoggle=confirm(`{TOKEN}`)>"])
        hits = self.confirmed(s)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["evidence"]["technique"], "custom-user-payload")
        self.assertNotIn("{TOKEN}", hits[0]["payload"])

    def test_safe_controls_survive_aggressive_mode(self):
        # regresi: polyglot/varian tidak boleh false-positive di kontrol aman
        for path in ("/safe?q=hi", "/attr-safe?name=hi"):
            s = self.scan([self.base + path], waf_bypass=True, polyglot=True,
                          custom_payloads=["<svg onload=alert('{TOKEN}')>"])
            self.assertEqual(self.confirmed(s), [], path)

    def test_polyglot_builders_and_fuzzy_encoded_rejection(self):
        polys = xh.polyglot_payloads("hx1234abcd")
        self.assertGreaterEqual(len(polys), 4)
        self.assertTrue(all("hx1234abcd" in p for p, _, _ in polys))
        payload = "<svg id=hx1234abcd onload=alert('hx1234abcd')>"
        encoded = "&lt;svg id=hx1234abcd onload=alert('hx1234abcd')&gt;"
        self.assertIsNone(xh.fuzzy_reflected(encoded, payload, "hx1234abcd"))
        self.assertEqual(xh.fuzzy_reflected(payload, payload, "hx1234abcd"),
                         "verbatim")


class TestJsonAndLogin(LabMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.start_lab()

    @classmethod
    def tearDownClass(cls):
        cls.lab.shutdown()

    def test_json_nested_params(self):
        tpl = {"q": "test", "user": {"name": "x"}, "items": [{"id": 1}]}
        s = self.scan([self.base + "/api/search"], json_template=tpl)
        params = {f["param"] for f in self.confirmed(s)}
        self.assertIn("q", params)
        self.assertIn("user.name", params)
        self.assertTrue(all("json_value" in f["context"]
                            for f in self.confirmed(s)))

    def test_json_safe_control(self):
        s = self.scan([self.base + "/api/safe"],
                      json_template={"q": "test", "user": {"name": "x"}})
        self.assertEqual(self.confirmed(s), [])

    def test_login_then_dashboard_finding(self):
        s = self.scan([self.base + "/dashboard"], depth=1, no_crawl=False,
                      login_url=self.base + "/login",
                      login_username="admin", login_password="labpass")
        self.assertIn("sukses", s.login_status)
        hits = [f for f in self.confirmed(s)
                if "dashboard-search" in f["url"]]
        self.assertTrue(hits)
        blob = json.dumps([xh.public(f) for f in s.findings] + s.observations)
        self.assertNotIn("labpass", blob)

    def test_login_wrong_password(self):
        s = self.scan([self.base + "/dashboard"], depth=1, no_crawl=False,
                      login_url=self.base + "/login",
                      login_username="admin", login_password="salah")
        self.assertIn("gagal", s.login_status)
        self.assertFalse([f for f in self.confirmed(s)
                          if "dashboard-search" in f["url"]])


class TestBlindAndHeaders(LabMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.start_lab()
        xh.BLIND_HITS.clear()
        cls.blind = xh.create_blind_server(0, "127.0.0.1", "admintest")
        cls.blind_port = cls.blind.server_address[1]
        cls.blind_base = f"http://127.0.0.1:{cls.blind_port}"
        threading.Thread(target=cls.blind.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.lab.shutdown()
        cls.blind.shutdown()

    def test_blind_server_auth_and_script(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(self.blind_base + "/hits", timeout=5)
        self.assertEqual(cm.exception.code, 401)
        body = urllib.request.urlopen(
            self.blind_base + "/c/bxtest1234.js", timeout=5).read().decode()
        self.assertIn("/hit/bxtest1234?via=script-exec", body)
        self.assertIn("document.domain", body)
        self.assertNotIn("document.cookie", body)
        hits = json.loads(urllib.request.urlopen(
            self.blind_base + "/hits?admin=admintest", timeout=5).read())
        self.assertTrue(any(h["token"] == "bxtest1234" for h in hits["hits"]))

    def test_blind_stored_then_admin_callback_confirms(self):
        s = self.scan([self.base + "/"], depth=0, no_crawl=False,
                      blind_url=self.blind_base)
        blind = [f for f in s.findings if f["verdict"] == "BLIND-SENT"
                 and f["param"] == "name"
                 and "blind-comment" in f["url"]]
        self.assertTrue(blind, [f["url"] + str(f["param"]) for f in s.findings])
        # simulasi admin membuka panel: payload tersimpan dirender raw
        admin = urllib.request.urlopen(self.base + "/admin-blind",
                                       timeout=5).read().decode()
        self.assertIn(blind[0]["evidence"]["blind_token"], admin)
        # simulasi browser admin memuat script callback
        urllib.request.urlopen(blind[0]["evidence"]["callback_script"],
                               timeout=5).read()
        upgraded = xh.check_blind_hits(s.findings, self.blind_base, "admintest")
        self.assertGreaterEqual(upgraded, 1)
        self.assertEqual(blind[0]["verdict"], "BLIND-CONFIRMED")

    def test_header_reflected_and_blind_via_header(self):
        s = self.scan([self.base + "/header-echo"], header_xss=True,
                      header_names=xh.HEADER_XSS_DEFAULT,
                      blind_url=self.blind_base)
        header_hits = [f for f in self.confirmed(s)
                       if str(f["param"]).startswith("header:")]
        self.assertTrue(any(f["param"] == "header:User-Agent"
                            for f in header_hits))
        blind_header = [f for f in s.findings
                        if f["type"] == "blind-header"]
        self.assertTrue(blind_header)
        # simulasi log viewer: payload header masuk Referer log lalu dirender
        payload = blind_header[0]["payload"]
        req = urllib.request.Request(self.base + "/",
                                     headers={"Referer": payload})
        urllib.request.urlopen(req, timeout=5).read()
        admin = urllib.request.urlopen(self.base + "/admin-blind",
                                       timeout=5).read().decode()
        self.assertIn(blind_header[0]["evidence"]["blind_token"], admin)
        urllib.request.urlopen(
            blind_header[0]["evidence"]["callback_script"], timeout=5).read()
        xh.check_blind_hits(s.findings, self.blind_base, "admintest")
        self.assertEqual(blind_header[0]["verdict"], "BLIND-CONFIRMED")


class TestDomExpanded(unittest.TestCase):
    def test_many_sources_sinks_confidence(self):
        scripts = [
            "window.addEventListener('message', e => { el.innerHTML = e.data; });",
            "var q = new URLSearchParams(location.search).get('q'); $('#o').html(q);",
            "var v = localStorage.getItem('p'); document.write(v);",
            "el.insertAdjacentHTML('beforeend', window.name);",
            "eval(location.hash.slice(1));",
            "el.srcdoc = document.referrer;",
        ]
        findings = xh.dom_indications("http://t/x", scripts)
        sinks = {f["evidence"]["sink"] for f in findings}
        self.assertTrue({"innerHTML", "jQuery html()", "document.write",
                         "insertAdjacentHTML", "eval", "srcdoc"} <= sinks)
        self.assertTrue(any(f["evidence"]["confidence"] == "high"
                            for f in findings))
        self.assertTrue(any("origin" in f["evidence"]["sink"]
                            for f in findings))

    def test_safe_and_sanitizer_downgrade(self):
        self.assertEqual(xh.dom_indications(
            "http://t/s", ["el.textContent = location.hash;"]), [])
        f = xh.dom_indications(
            "http://t/s",
            ["el.innerHTML = DOMPurify.sanitize(location.hash);"])
        self.assertTrue(f and f[0]["evidence"]["sanitizer_present"])
        self.assertEqual(f[0]["evidence"]["confidence"], "medium")

    def test_framework_patterns(self):
        f = xh.dom_indications("http://t/x", [],
                               "<div v-html='userHtml'></div>"
                               "<div dangerouslySetInnerHTML={x}></div>")
        sinks = {x["evidence"]["sink"] for x in f}
        self.assertIn("Vue v-html", sinks)
        self.assertIn("React dangerouslySetInnerHTML", sinks)


def http_req(url, method="GET", body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method,
                               headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class TestGuiAdvanced(LabMixin, unittest.TestCase):
    TOKEN = "adv-token"

    @classmethod
    def setUpClass(cls):
        cls.start_lab()
        xh.BLIND_HITS.clear()
        cls.blind = xh.create_blind_server(0, "127.0.0.1", "admintest")
        cls.blind_base = f"http://127.0.0.1:{cls.blind.server_address[1]}"
        threading.Thread(target=cls.blind.serve_forever, daemon=True).start()
        gui.JOBS.clear()
        cls.server = gui.create_server(0, token=cls.TOKEN)
        cls.gui_base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.auth = {"X-HEMKEL-Token": cls.TOKEN,
                    "Content-Type": "application/json"}

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.lab.shutdown()
        cls.blind.shutdown()

    def run_gui_scan(self, payload):
        code, body = http_req(self.gui_base + "/api/scan", "POST",
                              payload, self.auth)
        self.assertEqual(code, 202, body)
        job = json.loads(body)["job"]
        for _ in range(150):
            code, body = http_req(f"{self.gui_base}/api/status?job={job}",
                                  headers=self.auth)
            status = json.loads(body)
            if status["state"] != "running":
                return job, status, body
            time.sleep(0.2)
        self.fail("scan GUI tidak selesai")

    def test_gui_login_json_waf_scan_no_secret_leak(self):
        job, status, raw = self.run_gui_scan({
            "urls": [self.base + "/api/search", self.base + "/dashboard",
                     self.base + "/waf?q=hi"],
            "depth": 1, "max_pages": 20, "max_requests": 2000, "delay": 0,
            "waf_bypass": True, "polyglot": True,
            "json_body": '{"q":"test","user":{"name":"x"}}',
            "json_method": "POST",
            "login_url": self.base + "/login", "login_username": "admin",
            "login_password": "labpass",
            "blind_url": self.blind_base,
            "blind_admin_url": self.blind_base,
            "blind_admin_token": "admintest", "blind_wait": 0})
        self.assertEqual(status["state"], "done", status)
        params = {f["param"] for f in status["findings"]}
        self.assertIn("user.name", params)          # JSON nested
        self.assertTrue(any("dashboard-search" in f["url"]
                            for f in status["findings"]))  # login session
        self.assertTrue(any("ontoggle" in f["payload"]
                            for f in status["findings"]))  # WAF bypass
        self.assertNotIn("labpass", raw)
        self.assertNotIn("admintest", raw)

    def test_gui_blind_and_header_scan(self):
        job, status, raw = self.run_gui_scan({
            "urls": [self.base + "/"], "depth": 0, "max_pages": 5,
            "max_requests": 2000, "delay": 0, "waf_bypass": True,
            "header_xss": True, "blind_url": self.blind_base,
            "blind_admin_url": self.blind_base,
            "blind_admin_token": "admintest"})
        self.assertEqual(status["state"], "done", status)
        self.assertTrue(any(f["verdict"] == "BLIND-SENT"
                            for f in status["findings"]))
        self.assertTrue(any(f["type"] == "blind-header"
                            for f in status["findings"]))
        # cek callback manual via GUI API (belum ada hit -> upgraded 0)
        code, body = http_req(self.gui_base + "/api/blind-check", "POST",
                              {"job": job,
                               "blind_admin_url": self.blind_base,
                               "blind_admin_token": "admintest"}, self.auth)
        self.assertEqual(code, 200, body)
        self.assertIn("upgraded", json.loads(body))

    def test_gui_preview_proxy(self):
        code, body = http_req(self.gui_base + "/api/preview", "POST",
                              {"url": self.base + "/waf?q=hello"}, self.auth)
        self.assertEqual(code, 200, body)
        data = json.loads(body)
        self.assertIn("<base href=", data["html"])
        self.assertIn("Hasil WAF", data["html"])
        code, _ = http_req(self.gui_base + "/api/preview", "POST",
                           {"url": self.base + "/"})
        self.assertEqual(code, 401)
        code, _ = http_req(self.gui_base + "/api/preview", "POST",
                           {"url": "file:///etc/passwd"}, self.auth)
        self.assertEqual(code, 400)

    def test_gui_preview_ticket_and_frame_check(self):
        # frame-check: lab biasa boleh di-frame, /frame-block tidak
        code, body = http_req(self.gui_base + "/api/frame-check", "POST",
                              {"url": self.base + "/"}, self.auth)
        self.assertEqual(code, 200, body)
        self.assertTrue(json.loads(body)["frameable"])
        code, body = http_req(self.gui_base + "/api/frame-check", "POST",
                              {"url": self.base + "/frame-block"}, self.auth)
        self.assertEqual(code, 200, body)
        data = json.loads(body)
        self.assertFalse(data["frameable"])
        self.assertIn("X-Frame-Options", data["reason"])
        # tiket preview: dokumen terpisah CSP longgar, sekali pakai,
        # tanpa token GUI di URL
        code, body = http_req(self.gui_base + "/api/preview-ticket", "POST",
                              {"url": self.base + "/frame-block"}, self.auth)
        self.assertEqual(code, 200, body)
        ticket = json.loads(body)["ticket"]
        req = urllib.request.Request(
            f"{self.gui_base}/preview?ticket={ticket}")
        with urllib.request.urlopen(req, timeout=10) as resp:
            html = resp.read().decode()
            csp = resp.headers.get("Content-Security-Policy") or ""
        self.assertIn("Frame diblokir", html)
        self.assertIn("<base href=", html)
        self.assertIn("default-src *", csp)  # CSS/JS target bisa termuat
        self.assertNotIn(self.TOKEN, html)
        # tiket yang sama tidak bisa dipakai lagi
        code, _ = http_req(f"{self.gui_base}/preview?ticket={ticket}")
        self.assertEqual(code, 401)
        code, _ = http_req(f"{self.gui_base}/preview?ticket=ngawur")
        self.assertEqual(code, 401)

    def test_gui_post_data_capture_scan(self):
        # jalur Electron: POST form tertangkap -> scan ulang sebagai POST
        job, status, raw = self.run_gui_scan({
            "urls": [self.base + "/comment-post"], "depth": 0,
            "max_pages": 5, "max_requests": 500, "delay": 0,
            "post_data": "name=halo"})
        self.assertEqual(status["state"], "done", status)
        self.assertTrue(any(f["param"] == "name" and f["method"] == "POST"
                            for f in status["findings"]))
        code, body = http_req(self.gui_base + "/api/scan", "POST",
                              {"urls": [self.base + "/login"],
                               "post_data": "username=a&password=rahasia"},
                              self.auth)
        self.assertEqual(code, 400, body)

    def test_gui_page_has_advanced_settings(self):
        code, body = http_req(f"{self.gui_base}/?token={self.TOKEN}")
        self.assertEqual(code, 200)
        for marker in ("setWaf", "setPolyglot", "setCustom", "setJson",
                       "setLoginUrl", "setBlindUrl", "setHeaderXss",
                       "previewMode", "blindCheckBtn", "deviceSel"):
            self.assertIn(marker, body)
        self.assertNotIn("innerHTML", body)


if __name__ == "__main__":
    unittest.main()
