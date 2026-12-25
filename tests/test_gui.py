#!/usr/bin/env python3
"""Tes GUI: auth token, anti DNS-rebinding/CSRF, scan lab via API, laporan.
Jalankan: python3 -m unittest discover -s tests -v"""
import importlib.util
import json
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

spec = importlib.util.spec_from_file_location("lab", ROOT / "lab" / "vulnerable_lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

TOKEN = "test-token-123"


def req(url, method="GET", body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method,
                               headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


class TestGui(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = ThreadingHTTPServer(("127.0.0.1", 0), lab.Lab)
        cls.lab_port = cls.lab.server_address[1]
        threading.Thread(target=cls.lab.serve_forever, daemon=True).start()
        gui.JOBS.clear()
        cls.server = gui.create_server(0, token=TOKEN)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.auth = {"X-HEMKEL-Token": TOKEN, "Content-Type": "application/json"}

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.lab.shutdown()

    def test_page_requires_token_and_has_csp(self):
        code, _, _ = req(self.base + "/")
        self.assertEqual(code, 401)
        code, headers, body = req(f"{self.base}/?token={TOKEN}")
        self.assertEqual(code, 200)
        self.assertIn("HEMKEL XSS Hunter", body)
        self.assertIn("default-src 'none'", headers.get("Content-Security-Policy", ""))
        # data temuan tidak boleh dirender via innerHTML (GUI anti-XSS dari target)
        self.assertNotIn("innerHTML", body)

    def test_dns_rebinding_host_blocked(self):
        code, _, _ = req(f"{self.base}/?token={TOKEN}",
                         headers={"Host": "evil.example.com"})
        self.assertEqual(code, 403)

    def test_csrf_origin_blocked(self):
        code, _, _ = req(self.base + "/api/scan", "POST",
                         {"urls": ["http://127.0.0.1/"]},
                         {**self.auth, "Origin": "https://evil.example.com"})
        self.assertEqual(code, 403)

    def test_scan_lab_end_to_end_and_report(self):
        code, _, body = req(self.base + "/api/scan", "POST",
                            {"urls": [f"http://127.0.0.1:{self.lab_port}/"],
                             "depth": 2, "max_pages": 20, "delay": 0},
                            self.auth)
        self.assertEqual(code, 202, body)
        job = json.loads(body)["job"]
        status = None
        for _ in range(100):
            code, _, body = req(f"{self.base}/api/status?job={job}",
                                headers=self.auth)
            status = json.loads(body)
            if status["state"] != "running":
                break
            time.sleep(0.2)
        self.assertEqual(status["state"], "done", status)
        confirmed = [f for f in status["findings"]
                     if f["verdict"] == "REFLECTION-CONFIRMED"]
        self.assertGreaterEqual(len(confirmed), 7)
        self.assertTrue(any(f["verdict"] == "DOM-INDICATION"
                            for f in status["findings"]))
        self.assertTrue(status["has_report"])
        code, headers, body = req(
            f"{self.base}/api/report?job={job}&format=md", headers=self.auth)
        self.assertEqual(code, 200)
        self.assertIn("REFLECTION-CONFIRMED", body)
        self.assertIn("attachment", headers.get("Content-Disposition", ""))

    def test_bad_url_rejected(self):
        code, _, _ = req(self.base + "/api/scan", "POST",
                         {"urls": ["file:///etc/passwd"]}, self.auth)
        self.assertEqual(code, 400)


if __name__ == "__main__":
    unittest.main()
