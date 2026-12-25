#!/usr/bin/env python3
"""Tes auto-update: tanda tangan Ed25519, manifest, apply, rollback,
penolakan tamper/traversal, endpoint GUI update."""
import base64
import functools
import hashlib
import http.server
import io
import json
import secrets
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import gui  # noqa: E402
import make_release  # noqa: E402
import updater  # noqa: E402


def write_tool(root: Path, version: str, marker: str):
    root.mkdir(parents=True, exist_ok=True)
    (root / "xss_hunter.py").write_text(
        f'VERSION = "{version}"\n# {marker}\n', encoding="utf-8")
    (root / "gui.py").write_text(f"# gui {marker}\n", encoding="utf-8")
    (root / "README.md").write_text(f"# {marker}\n", encoding="utf-8")


class TestEd25519(unittest.TestCase):
    def test_rfc8032_vector(self):
        sk = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e0652249015"
            "55fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertEqual(updater.ed25519_publickey(sk), pk)
        self.assertEqual(updater.ed25519_sign(b"", sk), sig)
        self.assertTrue(updater.ed25519_verify(sig, b"", pk))
        self.assertFalse(updater.ed25519_verify(sig, b"tamper", pk))


class TestAutoUpdate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.tool = base / "tool"
        self.release_src = base / "release-src"
        self.dist = base / "dist"
        write_tool(self.tool, "2.0.0", "lama")
        write_tool(self.release_src, "2.1.0", "baru")
        self.seed = secrets.token_bytes(32)
        self._old_pk = updater.PUBLIC_KEY_B64
        updater.PUBLIC_KEY_B64 = base64.b64encode(
            updater.ed25519_publickey(self.seed)).decode()
        handler = functools.partial(http.server.SimpleHTTPRequestHandler,
                                    directory=str(self.dist))
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.zip_url = f"http://127.0.0.1:{self.port}/hemkel-xss.zip"
        self.update_url = f"http://127.0.0.1:{self.port}/update.json"
        make_release.make_release(self.release_src, self.zip_url,
                                  "rilis tes", self.seed, self.dist)
        updater.save_config({"update_url": self.update_url,
                             "auto_check": True, "auto_apply": False},
                            root=self.tool)

    def tearDown(self):
        updater.PUBLIC_KEY_B64 = self._old_pk
        self.server.shutdown()
        self.tmp.cleanup()

    def test_check_apply_rollback(self):
        info = updater.check_update(root=self.tool)
        self.assertTrue(info["update_available"])
        self.assertEqual((info["current"], info["latest"]), ("2.0.0", "2.1.0"))
        result = updater.apply_update(root=self.tool)
        self.assertTrue(result["updated"])
        self.assertEqual(updater.current_version(self.tool), "2.1.0")
        self.assertIn("baru", (self.tool / "gui.py").read_text())
        # config user tidak tertimpa update
        self.assertEqual(updater.load_config(self.tool)["update_url"],
                         self.update_url)
        # sudah terbaru: apply lagi no-op
        self.assertFalse(updater.apply_update(root=self.tool)["updated"])
        rolled = updater.rollback(root=self.tool)
        self.assertTrue(rolled["rolled_back"])
        self.assertEqual(updater.current_version(self.tool), "2.0.0")
        self.assertIn("lama", (self.tool / "gui.py").read_text())

    def test_tampered_manifest_rejected(self):
        manifest = json.loads((self.dist / "update.json").read_text())
        manifest["version"] = "9.9.9"  # ubah tanpa tanda tangan baru
        (self.dist / "update.json").write_text(json.dumps(manifest))
        with self.assertRaises(ValueError):
            updater.check_update(root=self.tool)

    def test_tampered_zip_rejected(self):
        with open(self.dist / "hemkel-xss.zip", "ab") as f:
            f.write(b"tamper")
        with self.assertRaises(ValueError):
            updater.apply_update(root=self.tool)
        self.assertEqual(updater.current_version(self.tool), "2.0.0")

    def test_traversal_and_foreign_files_ignored(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("hemkel-xss/xss_hunter.py", 'VERSION = "2.1.0"\n')
            zf.writestr("hemkel-xss/gui.py", "# gui baru\n")
            zf.writestr("../evil.py", "jahat")
            zf.writestr("hemkel-xss/evil.exe", "jahat")
            zf.writestr("hemkel-xss/update_config.json", '{"update_url":"x"}')
        blob = buf.getvalue()
        (self.dist / "hemkel-xss.zip").write_bytes(blob)
        manifest = {"version": "2.1.0", "zip_url": self.zip_url,
                    "sha256": hashlib.sha256(blob).hexdigest(), "notes": ""}
        manifest["signature"] = base64.b64encode(updater.ed25519_sign(
            updater.manifest_message(manifest), self.seed)).decode()
        (self.dist / "update.json").write_text(json.dumps(manifest))
        result = updater.apply_update(root=self.tool)
        self.assertTrue(result["updated"])
        self.assertFalse((self.tool.parent / "evil.py").exists())
        self.assertFalse((self.tool / "evil.exe").exists())
        self.assertEqual(updater.load_config(self.tool)["update_url"],
                         self.update_url)

    def test_http_non_localhost_rejected(self):
        with self.assertRaises(ValueError):
            updater.check_update(root=self.tool,
                                 update_url="http://example.com/update.json")


class TestGuiUpdateEndpoints(unittest.TestCase):
    TOKEN = "update-token"

    @classmethod
    def setUpClass(cls):
        gui.JOBS.clear()
        cls.server = gui.create_server(0, token=cls.TOKEN)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.auth = {"X-HEMKEL-Token": cls.TOKEN,
                    "Content-Type": "application/json"}
        cls._config_path = ROOT / "update_config.json"
        cls._old_config = (cls._config_path.read_bytes()
                           if cls._config_path.exists() else None)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        if cls._old_config is None:
            cls._config_path.unlink(missing_ok=True)
        else:
            cls._config_path.write_bytes(cls._old_config)

    def req(self, path, method="GET", body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data,
                                   method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_config_roundtrip_and_check_unconfigured(self):
        code, cfg = self.req("/api/update-config", "POST",
                             {"update_url": "", "auto_check": True,
                              "auto_apply": False}, self.auth)
        self.assertEqual(code, 200)
        self.assertEqual(cfg["current"], updater.current_version())
        code, info = self.req("/api/update-check", "POST", {}, self.auth)
        self.assertEqual(code, 200)
        self.assertFalse(info["configured"])
        code, _ = self.req("/api/update-config", "POST",
                           {"update_url": "http://example.com/u.json"},
                           self.auth)
        self.assertEqual(code, 400)  # http non-localhost ditolak
        # halaman GUI memuat UI update
        with urllib.request.urlopen(
                f"{self.base}/?token={self.TOKEN}", timeout=10) as resp:
            html = resp.read().decode()
        for marker in ("setUpdateUrl", "setAutoCheck", "setAutoApply",
                       "updateApplyBtn"):
            self.assertIn(marker, html)


if __name__ == "__main__":
    unittest.main()
