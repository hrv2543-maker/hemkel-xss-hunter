#!/usr/bin/env python3
"""
Buat rilis auto-update: dist/hemkel-xss.zip + dist/update.json bertanda
tangan Ed25519. Upload keduanya ke hosting pilihanmu (mis. GitHub Releases),
lalu set URL update.json di Settings GUI / HEMKEL_XSS_UPDATE_URL.

Contoh GitHub Releases:
  python3 make_release.py \
    --zip-url https://github.com/USER/REPO/releases/latest/download/hemkel-xss.zip \
    --notes "perbaikan preview"
  # upload dist/hemkel-xss.zip + dist/update.json sebagai asset release
  # URL update untuk tool:
  # https://github.com/USER/REPO/releases/latest/download/update.json

Private key dibaca dari env HEMKEL_XSS_SIGNING_KEY (path file hex 32 byte)
atau --key. JANGAN commit/upload private key ke mana pun.
Pasangan kunci baru: python3 make_release.py --keygen
(lalu ganti PUBLIC_KEY_B64 di updater.py dengan yang tercetak dan
distribusikan ulang tool-nya sekali secara manual).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import zipfile
from pathlib import Path

import updater

ROOT = Path(__file__).resolve().parent
INCLUDE_ROOT = ["xss_hunter.py", "gui.py", "updater.py", "make_release.py",
                "README.md"]
INCLUDE_DIRS = ["lab", "tests", "sample-report", "electron"]


def build_zip(root: Path, out_zip: Path) -> list[str]:
    names = []
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in INCLUDE_ROOT:
            path = root / name
            if path.exists():
                zf.write(path, f"hemkel-xss/{name}")
                names.append(name)
        for dirname in INCLUDE_DIRS:
            for path in sorted((root / dirname).rglob("*")):
                if path.is_file() and "__pycache__" not in path.parts:
                    rel = path.relative_to(root).as_posix()
                    zf.write(path, f"hemkel-xss/{rel}")
                    names.append(rel)
    return names


def make_release(root: Path, zip_url: str, notes: str, seed: bytes,
                 out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    out_zip = out_dir / "hemkel-xss.zip"
    files = build_zip(root, out_zip)
    digest = hashlib.sha256(out_zip.read_bytes()).hexdigest()
    manifest = {"version": updater.current_version(root),
                "zip_url": zip_url, "sha256": digest, "notes": notes}
    signature = updater.ed25519_sign(updater.manifest_message(manifest), seed)
    manifest["signature"] = base64.b64encode(signature).decode()
    updater.verify_manifest(
        manifest,
        base64.b64encode(updater.ed25519_publickey(seed)).decode())
    (out_dir / "update.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {"manifest": manifest, "files": files,
            "zip": str(out_zip), "update_json": str(out_dir / "update.json")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Buat rilis bertanda tangan")
    ap.add_argument("--zip-url", help="URL publik final hemkel-xss.zip")
    ap.add_argument("--notes", default="")
    ap.add_argument("--key", default=os.environ.get("HEMKEL_XSS_SIGNING_KEY"),
                    help="path file private key hex (atau env "
                         "HEMKEL_XSS_SIGNING_KEY)")
    ap.add_argument("--out", default="dist")
    ap.add_argument("--keygen", action="store_true",
                    help="buat pasangan kunci baru (private key dicetak "
                         "sekali — simpan aman, jangan dibagikan)")
    args = ap.parse_args(argv)

    if args.keygen:
        seed = secrets.token_bytes(32)
        print("PRIVATE KEY (simpan aman, jangan commit/upload):")
        print(seed.hex())
        print("PUBLIC_KEY_B64 untuk updater.py:")
        print(base64.b64encode(updater.ed25519_publickey(seed)).decode())
        return 0
    if not args.zip_url:
        ap.error("--zip-url wajib (URL publik tempat zip akan di-hosting)")
    if not args.key:
        ap.error("--key / env HEMKEL_XSS_SIGNING_KEY wajib")
    seed = bytes.fromhex(Path(args.key).read_text(encoding="utf-8").strip())
    if len(seed) != 32:
        ap.error("private key harus 32 byte hex")
    embedded = base64.b64decode(updater.PUBLIC_KEY_B64)
    if updater.ed25519_publickey(seed) != embedded:
        print("[!] PERINGATAN: private key ini TIDAK cocok dengan "
              "PUBLIC_KEY_B64 di updater.py — tool yang sudah terdistribusi "
              "akan menolak rilis ini.", file=sys.stderr)
    result = make_release(ROOT, args.zip_url, args.notes, seed, Path(args.out))
    print(f"[*] rilis v{result['manifest']['version']}: {result['zip']} "
          f"({len(result['files'])} file)")
    print(f"[*] manifest: {result['update_json']}")
    print(f"[*] sha256: {result['manifest']['sha256']}")
    print("[*] upload keduanya ke hosting, set URL update.json di tool.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
