#!/usr/bin/env python3
"""Tes HEMKEL XSS Hunter vs lab lokal. Jalankan: python3 -m unittest discover -s tests -v"""
import argparse
import importlib.util
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import xss_hunter as xh  # noqa: E402

spec = importlib.util.spec_from_file_location("lab", ROOT / "lab" / "vulnerable_lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class TestClassify(unittest.TestCase):
    def ctx(self, body):
        return xh.classify_context(body, body.index("TOKEN"))[0]

    def test_contexts(self):
        self.assertEqual(self.ctx("<p>TOKEN</p>"), "html_text")
        self.assertEqual(self.ctx('<!-- TOKEN -->'), "comment")
        self.assertEqual(self.ctx("<script>var a='TOKEN';</script>"), "script_single")
        self.assertEqual(self.ctx('<script>var a="TOKEN";</script>'), "script_double")
        self.assertEqual(self.ctx("<script>var a=`TOKEN`;</script>"), "script_template")
        self.assertEqual(self.ctx("<script>var a=TOKEN;</script>"), "script_code")
        self.assertEqual(self.ctx("<textarea>TOKEN</textarea>"), "textarea")
        self.assertEqual(self.ctx('<input value="TOKEN">'), "attr_double")
        self.assertEqual(self.ctx("<input value='TOKEN'>"), "attr_single")
        self.assertEqual(self.ctx("<input value=TOKEN>"), "attr_unquoted")

    def test_payload_requires_breakout_chars(self):
        # konteks html tapi < > ter-encode -> tidak ada payload (bukan finding)
        self.assertEqual(xh.build_payloads("html_text", None, set("abc"), "hx1"), [])
        # attr double tanpa quote lolos, tapi href -> javascript: URI saja
        p = xh.build_payloads("attr_double", "href", set(":"), "hx1")
        self.assertTrue(p and p[0][0].startswith("javascript:") and p[0][1])


class TestAgainstLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), lab.Lab)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        args = argparse.Namespace(param=None, data=None, depth=2, max_pages=50,
                                  no_crawl=False)
        client = xh.Client({f"127.0.0.1:{cls.port}"}, {"User-Agent": "test"},
                           timeout=5, delay=0, max_requests=500, insecure=False)
        cls.scanner = xh.Scanner(client, args)
        cls.scanner.run([f"http://127.0.0.1:{cls.port}/"])
        cls.confirmed = [f for f in cls.scanner.findings
                         if f["verdict"] == "REFLECTION-CONFIRMED"]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_all_vulnerable_contexts_found(self):
        contexts = {f["context"] for f in self.confirmed}
        for expected in ("html_text", "attr_double[value]", "attr_double[href]",
                         "script_single", "comment", "textarea"):
            self.assertIn(expected, contexts)

    def test_post_stored_detected(self):
        post = [f for f in self.confirmed if f["method"] == "POST"]
        self.assertEqual(len(post), 1)
        self.assertEqual(post[0]["type"], "stored")

    def test_safe_controls_not_findings(self):
        urls = " ".join(f["url"] for f in self.confirmed)
        self.assertNotIn("/safe", urls)
        self.assertNotIn("/attr-safe", urls)

    def test_dom_indication_and_logout_skipped(self):
        self.assertTrue(any(f["verdict"] == "DOM-INDICATION"
                            for f in self.scanner.findings))
        self.assertTrue(any("logout" in u
                            for u in self.scanner.skipped_dangerous))

    def test_scope_blocks_external(self):
        client = xh.Client({"127.0.0.1:1"}, {}, 1, 0, 10, False)
        resp = client.request("GET", "https://example.com/?q=x")
        self.assertEqual(resp.status, 0)
        self.assertIn("out-of-scope", resp.error)
        self.assertEqual(client.requests_made, 0)  # tidak ada request keluar


if __name__ == "__main__":
    unittest.main()
