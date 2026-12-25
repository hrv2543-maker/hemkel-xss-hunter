#!/usr/bin/env python3
"""
Auto-update HEMKEL XSS Hunter — aman secara desain:

- Manifest update.json + zip di-hosting di tempat pilihanmu (mis. GitHub
  Releases). Tool hanya mengecek URL yang kamu set sendiri
  (update_config.json / env HEMKEL_XSS_UPDATE_URL / Settings GUI).
- Setiap rilis wajib bertanda tangan Ed25519. Public key tertanam di file
  ini; private key TIDAK ada di paket tool. Manifest/zip yang diubah
  pihak lain (server kompromi, MITM) ditolak.
- SHA-256 zip diverifikasi, isi zip dibatasi allowlist file tool
  (anti path-traversal / file asing), file lama di-backup dan bisa
  di-rollback.
- HTTPS wajib (http hanya untuk localhost saat pengujian).
- Tidak ada update diam-diam: cek otomatis boleh, pasang hanya bila
  kamu klik / aktifkan auto-apply sendiri di Settings.

Buat rilis: python3 make_release.py --zip-url <url publik zip>
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import shutil
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

# Public key penandatangan rilis (Ed25519). Private key-nya dipegang
# pembuat rilis di luar paket ini.
PUBLIC_KEY_B64 = "7s1Wkbmq0ScUWgbL0eyh2XirbU/BxrPZXksLZtUlfns="

ROOT = Path(__file__).resolve().parent
CONFIG_NAME = "update_config.json"
ALLOWED_ROOT_FILES = {"xss_hunter.py", "gui.py", "updater.py",
                      "make_release.py", "README.md"}
ALLOWED_DIRS = {"lab", "tests", "sample-report", "electron"}
ALLOWED_EXT = {".py", ".md", ".json", ".txt"}
MAX_MANIFEST = 65_536
MAX_ZIP = 20_000_000


# ------------------------------------------------------------ Ed25519 murni
# Implementasi gaya referensi RFC 8032 (terverifikasi terhadap test vector
# resmi). Hanya untuk verifikasi tanda tangan manifest update.
_b, _q = 256, 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493


def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _inv(x: int) -> int:
    return pow(x, _q - 2, _q)


_d = -121665 * _inv(121666) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = 4 * _inv(5) % _q
_B = [_xrecover(_By) % _q, _By]


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + _d * x1 * x2 * y1 * y2) % _q
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - _d * x1 * x2 * y1 * y2) % _q
    return [x3, y3]


def _scalarmult(P, e: int):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encodepoint(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def _hint(m: bytes) -> int:
    h = _H(m)
    return sum(2 ** i * _bit(h, i) for i in range(2 * _b))


def _decodepoint(s: bytes):
    y = sum(2 ** i * _bit(s, i) for i in range(_b - 1))
    x = _xrecover(y)
    if x & 1 != _bit(s, _b - 1):
        x = _q - x
    if (-x * x + y * y - 1 - _d * x * x * y * y) % _q != 0:
        raise ValueError("titik tidak di kurva")
    return [x, y]


def ed25519_publickey(seed: bytes) -> bytes:
    h = _H(seed)
    a = 2 ** (_b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, _b - 2))
    return _encodepoint(_scalarmult(_B, a))


def ed25519_sign(message: bytes, seed: bytes) -> bytes:
    """Hanya dipakai make_release.py di mesin pembuat rilis."""
    pk = ed25519_publickey(seed)
    h = _H(seed)
    a = 2 ** (_b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, _b - 2))
    r = _hint(h[_b // 8:_b // 4] + message)
    R = _scalarmult(_B, r)
    S = (r + _hint(_encodepoint(R) + pk + message) * a) % _l
    return _encodepoint(R) + S.to_bytes(32, "little")


def ed25519_verify(signature: bytes, message: bytes, public_key: bytes) -> bool:
    try:
        if len(signature) != 64 or len(public_key) != 32:
            return False
        R = _decodepoint(signature[:32])
        A = _decodepoint(public_key)
        S = int.from_bytes(signature[32:], "little")
        if S >= _l:
            return False
        h = _hint(signature[:32] + public_key + message)
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False


# ------------------------------------------------------------------ config
def current_version(root: Path = ROOT) -> str:
    try:
        text = (root / "xss_hunter.py").read_text(encoding="utf-8")
        m = re.search(r'^VERSION\s*=\s*"([^"]+)"', text, re.M)
        return m.group(1) if m else "0.0.0"
    except OSError:
        return "0.0.0"


def version_tuple(v: str) -> tuple:
    parts = []
    for piece in re.split(r"[.\-+]", str(v).strip().lstrip("v")):
        parts.append(int(piece) if piece.isdigit() else 0)
    return tuple(parts) or (0,)


DEFAULT_UPDATE_URL = ("https://github.com/hrv2543-maker/hemkel-xss-hunter/"
                      "releases/latest/download/update.json")


def load_config(root: Path = ROOT) -> dict:
    cfg = {"update_url": DEFAULT_UPDATE_URL, "auto_check": True,
           "auto_apply": False}
    try:
        data = json.loads((root / CONFIG_NAME).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            cfg.update({k: data[k] for k in cfg if k in data})
    except (OSError, json.JSONDecodeError):
        pass
    env_url = os.environ.get("HEMKEL_XSS_UPDATE_URL")
    if env_url:
        cfg["update_url"] = env_url
    return cfg


def save_config(cfg: dict, root: Path = ROOT) -> dict:
    clean = {"update_url": str(cfg.get("update_url") or "")[:2048],
             "auto_check": bool(cfg.get("auto_check", True)),
             "auto_apply": bool(cfg.get("auto_apply", False))}
    (root / CONFIG_NAME).write_text(
        json.dumps(clean, indent=2) + "\n", encoding="utf-8")
    return clean


def _url_ok(url: str) -> bool:
    p = urllib.parse.urlparse(url)
    if p.scheme == "https" and p.netloc:
        return True
    return p.scheme == "http" and p.hostname in ("127.0.0.1", "localhost", "::1")


def _fetch(url: str, cap: int) -> bytes:
    if not _url_ok(url):
        raise ValueError("URL update harus https (http hanya localhost)")
    req = urllib.request.Request(
        url, headers={"User-Agent": "HEMKEL-XSS-Hunter-Updater"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = resp.read(cap + 1)
    if len(data) > cap:
        raise ValueError("respons update terlalu besar")
    return data


def manifest_message(manifest: dict) -> bytes:
    return (f"hemkel-xss\n{manifest['version']}\n{manifest['sha256']}\n"
            f"{manifest['zip_url']}").encode()


def verify_manifest(manifest: dict,
                    public_key_b64: str | None = None) -> None:
    if public_key_b64 is None:
        public_key_b64 = PUBLIC_KEY_B64
    for key in ("version", "zip_url", "sha256", "signature"):
        if not isinstance(manifest.get(key), str) or not manifest[key]:
            raise ValueError(f"manifest tidak lengkap: {key}")
    if not _url_ok(manifest["zip_url"]):
        raise ValueError("zip_url harus https (http hanya localhost)")
    if not re.fullmatch(r"[0-9a-f]{64}", manifest["sha256"]):
        raise ValueError("sha256 manifest tidak valid")
    try:
        signature = base64.b64decode(manifest["signature"], validate=True)
        public_key = base64.b64decode(public_key_b64, validate=True)
    except Exception as e:
        raise ValueError(f"signature/public key tidak valid: {e}")
    if not ed25519_verify(signature, manifest_message(manifest), public_key):
        raise ValueError("tanda tangan rilis TIDAK valid — update ditolak")


def check_update(root: Path = ROOT, update_url: str | None = None) -> dict:
    cfg = load_config(root)
    url = (update_url or cfg["update_url"] or "").strip()
    current = current_version(root)
    if not url:
        return {"configured": False, "current": current,
                "update_available": False,
                "message": "URL update belum diset (Settings GUI / "
                           "HEMKEL_XSS_UPDATE_URL / --update-url)"}
    manifest = json.loads(_fetch(url, MAX_MANIFEST).decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("manifest bukan objek JSON")
    verify_manifest(manifest)
    available = version_tuple(manifest["version"]) > version_tuple(current)
    return {"configured": True, "current": current,
            "latest": manifest["version"], "update_available": available,
            "notes": str(manifest.get("notes") or "")[:2000],
            "zip_url": manifest["zip_url"],
            "message": (f"update tersedia: v{current} -> v{manifest['version']}"
                        if available else f"sudah versi terbaru (v{current})"),
            "_manifest": manifest}


def _allowed_member(name: str) -> str | None:
    """Normalisasi nama anggota zip -> path relatif aman, atau None."""
    name = name.replace("\\", "/")
    if name.startswith("hemkel-xss/"):
        name = name[len("hemkel-xss/"):]
    if not name or name.endswith("/"):
        return None
    parts = name.split("/")
    if any(p in ("", ".", "..") for p in parts) or name.startswith("/"):
        return None
    if Path(name).suffix.lower() not in ALLOWED_EXT:
        return None
    if len(parts) == 1 and name in ALLOWED_ROOT_FILES:
        return name
    if len(parts) >= 2 and parts[0] in ALLOWED_DIRS:
        return name
    return None


def apply_update(root: Path = ROOT, update_url: str | None = None,
                 manifest: dict | None = None) -> dict:
    if manifest is None:
        info = check_update(root, update_url)
        if not info["configured"]:
            raise ValueError(info["message"])
        if not info["update_available"]:
            return {"updated": False, "current": info["current"],
                    "message": info["message"]}
        manifest = info["_manifest"]
    verify_manifest(manifest)
    current = current_version(root)
    if version_tuple(manifest["version"]) <= version_tuple(current):
        return {"updated": False, "current": current,
                "message": f"sudah versi terbaru (v{current})"}
    blob = _fetch(manifest["zip_url"], MAX_ZIP)
    digest = hashlib.sha256(blob).hexdigest()
    if digest != manifest["sha256"]:
        raise ValueError("SHA-256 zip tidak cocok dengan manifest — ditolak")
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile:
        raise ValueError("file update bukan zip valid")
    members: dict[str, bytes] = {}
    for info in zf.infolist():
        rel = _allowed_member(info.filename)
        if rel is None:
            continue  # file asing/traversal diabaikan, tidak pernah ditulis
        if info.file_size > 5_000_000:
            raise ValueError(f"anggota zip terlalu besar: {info.filename}")
        members[rel] = zf.read(info)
    if "xss_hunter.py" not in members or "gui.py" not in members:
        raise ValueError("zip update tidak berisi file inti tool — ditolak")
    new_version = None
    m = re.search(rb'^VERSION\s*=\s*"([^"]+)"', members["xss_hunter.py"], re.M)
    if m:
        new_version = m.group(1).decode()
    if new_version != manifest["version"]:
        raise ValueError("versi di dalam zip tidak cocok manifest — ditolak")

    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup_dir = root / ".update-backup" / f"{current}-{stamp}"
    written = []
    for rel, data in sorted(members.items()):
        dest = root / rel
        if dest.exists():
            backup = backup_dir / rel
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dest, backup)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".update-tmp")
        tmp.write_bytes(data)
        os.replace(tmp, dest)
        written.append(rel)
    (backup_dir / "BACKUP.json").parent.mkdir(parents=True, exist_ok=True)
    (backup_dir / "BACKUP.json").write_text(json.dumps(
        {"from_version": current, "to_version": manifest["version"],
         "files": written, "time": stamp}, indent=2), encoding="utf-8")
    return {"updated": True, "from": current, "to": manifest["version"],
            "files": written, "backup": str(backup_dir),
            "message": f"update v{current} -> v{manifest['version']} terpasang "
                       f"({len(written)} file). Restart GUI/CLI untuk memakai "
                       "versi baru. Rollback: python3 xss_hunter.py --rollback"}


def rollback(root: Path = ROOT) -> dict:
    base = root / ".update-backup"
    backups = sorted([p for p in base.glob("*") if p.is_dir()],
                     key=lambda p: p.name) if base.exists() else []
    if not backups:
        return {"rolled_back": False, "message": "tidak ada backup update"}
    latest = backups[-1]
    restored = []
    for path in sorted(latest.rglob("*")):
        if not path.is_file() or path.name == "BACKUP.json":
            continue
        rel = path.relative_to(latest).as_posix()
        if _allowed_member(rel) is None:
            continue
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)
        restored.append(rel)
    return {"rolled_back": True, "backup": str(latest), "files": restored,
            "current": current_version(root),
            "message": f"rollback dari {latest.name} selesai "
                       f"({len(restored)} file), versi sekarang "
                       f"v{current_version(root)}. Restart GUI/CLI."}
