#!/usr/bin/env python3
"""
HEMKEL XSS Hunter — GUI lokal ala XSSTRON.

Browser-like window (toolbar, address bar, tab Findings/Mass/Settings/Log,
viewport preview) + auto-scan di background saat navigasi, temuan muncul
live dengan tombol PoC. Backend = engine xss_hunter.py yang sama.

Keamanan GUI lokal (pelajaran dari pentest scanner sebelumnya):
- bind 127.0.0.1 saja, token acak per-run wajib untuk semua API,
- Host header allowlist (anti DNS-rebinding), Origin check di POST (anti CSRF),
- CSP ketat, tanpa resource eksternal, data temuan dirender via textContent
  (tool XSS tidak boleh kena XSS dari targetnya sendiri),
- cookie test account hanya di memori proses, tidak masuk laporan/status.

Jalankan: python3 gui.py        (browser terbuka otomatis)
Hanya untuk target dalam scope izin ujimu.
"""
from __future__ import annotations

import argparse
import hmac
import json
import re
import secrets
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import updater
import xss_hunter as xh

TOKEN = ""
JOBS: dict[str, dict] = {}
LOCK = threading.Lock()
PREVIEW_TICKETS: dict[str, dict] = {}  # tiket sekali pakai dokumen preview
MAX_BODY = 262_144


# --------------------------------------------------------------------- jobs
def _clamp(v, lo, hi, default):
    try:
        return max(lo, min(hi, type(default)(v)))
    except (TypeError, ValueError):
        return default


def start_job(payload: dict) -> tuple[int, dict]:
    urls = payload.get("urls") or []
    if not isinstance(urls, list) or not (1 <= len(urls) <= 50):
        return 400, {"error": "urls harus list 1..50"}
    clean = []
    for u in urls:
        if not isinstance(u, str) or len(u) > 4096:
            return 400, {"error": "url tidak valid"}
        u = u.strip()
        if "://" not in u:
            host = u.split("/")[0].split(":")[0]
            u = ("http://" if host in ("localhost", "127.0.0.1", "[::1]")
                 else "https://") + u
        p = urllib.parse.urlparse(u)
        if p.scheme not in ("http", "https") or not p.netloc:
            return 400, {"error": f"url tidak valid: {u[:80]}"}
        clean.append(u)
    cookie = payload.get("cookie") or ""
    if not isinstance(cookie, str) or len(cookie) > 8192 or "\r" in cookie or "\n" in cookie:
        return 400, {"error": "cookie tidak valid"}
    extra_scope = payload.get("scope") or []
    if not isinstance(extra_scope, list) or len(extra_scope) > 20 or \
            any(not isinstance(s, str) or "\r" in s or "\n" in s or "/" in s
                for s in extra_scope):
        return 400, {"error": "scope tidak valid"}

    def opt_str(name, cap=2048):
        v = payload.get(name) or ""
        if not isinstance(v, str) or len(v) > cap or "\r" in v or "\n" in v:
            return None
        return v.strip()

    def opt_url(name):
        v = opt_str(name)
        if v is None:
            return None
        if not v:
            return ""
        if " " in v:
            return None
        p = urllib.parse.urlparse(v if "://" in v else "https://" + v)
        if p.scheme not in ("http", "https") or not p.netloc:
            return None
        return v if "://" in v else "https://" + v

    login_url = opt_url("login_url")
    blind_url = opt_url("blind_url")
    blind_admin_url = opt_url("blind_admin_url")
    login_username = opt_str("login_username", 512)
    login_password = payload.get("login_password") or ""
    if not isinstance(login_password, str) or len(login_password) > 512 \
            or "\r" in login_password or "\n" in login_password:
        login_password = None
    blind_admin_token = opt_str("blind_admin_token", 512)
    login_success = opt_str("login_success_text", 200)
    if None in (login_url, blind_url, blind_admin_url, login_username,
                login_password, blind_admin_token, login_success):
        return 400, {"error": "field login/blind tidak valid"}
    if login_url and not login_username:
        return 400, {"error": "login URL diisi tapi username kosong"}
    custom = payload.get("custom_payloads") or []
    if not isinstance(custom, list) or len(custom) > 20 or \
            any(not isinstance(c, str) or len(c) > 2000 for c in custom):
        return 400, {"error": "custom payload tidak valid (maks 20 x 2000 char)"}
    json_template = None
    json_raw = payload.get("json_body") or ""
    if json_raw:
        if not isinstance(json_raw, str) or len(json_raw) > 16_384:
            return 400, {"error": "JSON body terlalu besar"}
        try:
            json_template = json.loads(json_raw)
        except json.JSONDecodeError as e:
            return 400, {"error": f"JSON body tidak valid: {e}"}
    json_method = payload.get("json_method") or "POST"
    if json_method not in ("POST", "PUT", "PATCH"):
        return 400, {"error": "json_method tidak valid"}
    header_names = payload.get("header_names") or []
    if not isinstance(header_names, list) or len(header_names) > 12 or \
            any(not isinstance(h, str) or
                not re.fullmatch(r"[A-Za-z0-9-]{1,64}", h) for h in header_names):
        return 400, {"error": "nama header tidak valid"}
    post_data = payload.get("post_data") or ""
    if not isinstance(post_data, str) or len(post_data) > 8192 \
            or "\r" in post_data or "\n" in post_data:
        return 400, {"error": "post_data tidak valid"}
    # jangan pernah scan ulang body yang mengandung field sensitif
    if re.search(r"(^|&)[^=&]*(password|passwd|pwd|otp|csrf|xsrf|token|secret)"
                 r"[^=&]*=", post_data, re.I):
        return 400, {"error": "post_data mengandung field sensitif — ditolak"}

    with LOCK:
        if any(j["state"] == "running" for j in JOBS.values()):
            return 409, {"error": "scan lain masih jalan — Stop dulu"}
        job_id = secrets.token_hex(6)
        job = {"id": job_id, "state": "running", "targets": clean,
               "scanner": None, "client": None, "cancel": threading.Event(),
               "browser": "tidak diminta", "error": None, "report_dir": None}
        JOBS[job_id] = job

    def run():
        try:
            scope = {urllib.parse.urlparse(u).netloc.lower() for u in clean}
            scope |= {s.lower() for s in extra_scope}
            if login_url:
                scope.add(urllib.parse.urlparse(login_url).netloc.lower())
            headers = {"User-Agent": f"HEMKEL-XSS-Hunter/{xh.VERSION} (authorized testing)"}
            if cookie and not login_url:
                headers["Cookie"] = cookie
            client = xh.Client(
                scope, headers, timeout=10,
                delay=_clamp(payload.get("delay"), 0.0, 5.0, 0.1),
                max_requests=_clamp(payload.get("max_requests"), 10, 5000, 300),
                insecure=bool(payload.get("insecure")),
                cancel_event=job["cancel"])
            args = argparse.Namespace(
                param=None, data=post_data or None,
                depth=_clamp(payload.get("depth"), 0, 5, 1),
                max_pages=_clamp(payload.get("max_pages"), 1, 200, 20),
                no_crawl=bool(payload.get("no_crawl")),
                deep=payload.get("deep", True) is not False,
                waf_bypass=bool(payload.get("waf_bypass")),
                polyglot=bool(payload.get("polyglot")),
                custom_payloads=[c for c in custom if c.strip()],
                json_template=json_template, json_method=json_method,
                login_url=login_url or None,
                login_username=login_username if login_url else None,
                login_password=login_password,
                login_success_text=login_success,
                login_user_field="", login_pass_field="",
                blind_url=blind_url or None,
                blind_admin_url=blind_admin_url or None,
                blind_admin_token=blind_admin_token,
                blind_wait=_clamp(payload.get("blind_wait"), 0.0, 120.0, 0.0),
                header_xss=bool(payload.get("header_xss")),
                header_names=(xh.HEADER_XSS_DEFAULT + header_names
                              if payload.get("header_xss") else []))
            scanner = xh.Scanner(client, args)
            job["client"], job["scanner"] = client, scanner
            scanner.run(clean)
            if payload.get("browser") and not job["cancel"].is_set():
                job["browser"] = xh.browser_verify(scanner.findings)
            out = Path(tempfile.mkdtemp(prefix="hemkel-xss-"))
            xh.write_reports(out, {
                "tool": f"hemkel-xss-hunter/{xh.VERSION}", "targets": clean,
                "scope": sorted(scope), "requests": client.requests_made,
                "pages": len(scanner.pages), "params_tested": len(scanner.targets),
                "browser": job["browser"], "login": scanner.login_status,
                "api_endpoints_discovered": scanner.api_endpoints,
                "skipped_dangerous_paths": scanner.skipped_dangerous},
                scanner.findings, scanner.observations)
            job["report_dir"] = str(out)
            job["state"] = "cancelled" if job["cancel"].is_set() else "done"
        except Exception as e:  # jangan sampai thread mati diam-diam
            job["state"] = "error"
            job["error"] = f"{type(e).__name__}: {e}"
        finally:
            for secret_key in ("cookie", "login_password", "blind_admin_token"):
                payload.pop(secret_key, None)

    threading.Thread(target=run, daemon=True).start()
    print(f"[*] scan mulai: {', '.join(clean)}")
    return 202, {"job": job_id}


def job_status(job: dict) -> dict:
    scanner, client = job["scanner"], job["client"]
    findings = [xh.public(f) for f in list(scanner.findings)] if scanner else []
    return {
        "id": job["id"], "state": job["state"], "targets": job["targets"],
        "error": job["error"], "browser": job["browser"],
        "pages": len(scanner.pages) if scanner else 0,
        "params_done": scanner.params_done if scanner else 0,
        "params_total": len(scanner.targets) if scanner else 0,
        "requests": client.requests_made if client else 0,
        "findings": findings,
        "observations": list(scanner.observations) if scanner else [],
        "has_report": bool(job["report_dir"]),
        "login": scanner.login_status if scanner else "tidak diminta",
        "api_endpoints": scanner.api_endpoints if scanner else [],
    }


def fetch_preview(url: str, cookie: str = "") -> tuple[int, dict]:
    """Preview proxy: backend fetch halaman target lalu GUI menampilkannya
    via iframe srcdoc ber-sandbox (origin opaque, tidak bisa menyentuh GUI).
    Menembus X-Frame-Options/CSP frame-ancestors yang memblokir iframe biasa.
    Hanya GET, hanya HTML, cap 2MB. Cookie test account diteruskan ke target
    saja bila user mengisinya, tidak disimpan."""
    if not isinstance(url, str) or len(url) > 4096 or " " in url:
        return 400, {"error": "url preview tidak valid"}
    if "://" not in url:
        host = url.split("/")[0].split(":")[0]
        url = ("http://" if host in ("localhost", "127.0.0.1", "[::1]")
               else "https://") + url
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.netloc:
        return 400, {"error": "url preview harus http/https"}
    if cookie and (len(cookie) > 8192 or "\r" in cookie or "\n" in cookie):
        return 400, {"error": "cookie tidak valid"}
    headers = {"User-Agent": f"HEMKEL-XSS-Hunter/{xh.VERSION} (preview)"}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            final_url, status = resp.geturl(), resp.status
            ctype = resp.headers.get_content_type()
            raw = resp.read(2_000_000)
            charset = resp.headers.get_content_charset()
    except urllib.error.HTTPError as e:
        final_url, status = e.geturl() or url, e.code
        ctype = e.headers.get_content_type() if e.headers else ""
        raw = e.read(2_000_000) if e.fp else b""
        charset = None
    except Exception as e:
        return 502, {"error": f"preview gagal: {type(e).__name__}: {e}"}
    if ctype not in ("text/html", "application/xhtml+xml", "text/plain"):
        return 415, {"error": f"preview hanya HTML, target memberi {ctype}"}
    body = xh.decode(raw, charset)
    # buang meta CSP/refresh agar preview tidak mengarahkan/memblokir dirinya,
    # suntik <base> agar resource relatif resolve ke origin target
    body = re.sub(r"<meta[^>]+http-equiv\s*=\s*['\"]?(content-security-policy|refresh)"
                  r"['\"]?[^>]*>", "", body, flags=re.I)
    base_tag = f'<base href="{final_url}">'
    if re.search(r"<head[^>]*>", body, re.I):
        body = re.sub(r"(<head[^>]*>)", r"\1" + base_tag, body, count=1, flags=re.I)
    else:
        body = base_tag + body
    return 200, {"html": body, "final_url": final_url, "status": status}


def frame_check(url: str, cookie: str = "") -> tuple[int, dict]:
    """Apakah target mengizinkan di-frame dari origin GUI?
    Cek X-Frame-Options + CSP frame-ancestors dari header respons.
    Bila boleh -> preview langsung (render normal seperti browser);
    bila diblokir -> preview proxy via tiket."""
    if not isinstance(url, str) or len(url) > 4096 or " " in url:
        return 400, {"error": "url tidak valid"}
    if "://" not in url:
        host = url.split("/")[0].split(":")[0]
        url = ("http://" if host in ("localhost", "127.0.0.1", "[::1]")
               else "https://") + url
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.netloc:
        return 400, {"error": "url harus http/https"}
    if cookie and (len(cookie) > 8192 or "\r" in cookie or "\n" in cookie):
        return 400, {"error": "cookie tidak valid"}
    headers = {"User-Agent": f"HEMKEL-XSS-Hunter/{xh.VERSION} (preview)"}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            final_url, status = resp.geturl(), resp.status
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            resp.read(65_536)
    except urllib.error.HTTPError as e:
        final_url, status = e.geturl() or url, e.code
        hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
    except Exception as e:
        return 502, {"error": f"frame-check gagal: {type(e).__name__}: {e}"}
    xfo = (hdrs.get("x-frame-options") or "").strip().lower()
    if xfo in ("deny", "sameorigin"):
        return 200, {"frameable": False, "final_url": final_url,
                     "status": status, "reason": f"X-Frame-Options: {xfo}"}
    csp = hdrs.get("content-security-policy") or ""
    m = re.search(r"frame-ancestors\s+([^;]+)", csp, re.I)
    if m:
        sources = m.group(1).strip().lower().split()
        allowed = any(s == "*" or s in ("http:", "https:")
                      or "127.0.0.1" in s or "localhost" in s
                      for s in sources)
        if not allowed:
            return 200, {"frameable": False, "final_url": final_url,
                         "status": status,
                         "reason": "CSP frame-ancestors " + m.group(1).strip()}
    return 200, {"frameable": True, "final_url": final_url,
                 "status": status, "reason": "framing diizinkan"}


# CSP dokumen preview proxy: longgar agar CSS/JS/font/gambar target termuat
# seperti browser normal. Keamanan bukan dari CSP ini, tapi dari sandbox
# iframe TANPA allow-same-origin (origin opaque, tidak bisa menyentuh GUI)
# + tiket sekali pakai (token GUI tidak pernah masuk URL preview).
PREVIEW_CSP = ("default-src * data: blob: 'unsafe-inline' 'unsafe-eval'; "
               "img-src * data: blob:; media-src * data: blob:; "
               "font-src * data:; connect-src *; frame-src *; "
               "worker-src blob:; form-action *; base-uri *; "
               "frame-ancestors 'self'")


def create_preview_ticket(url: str, cookie: str = "") -> tuple[int, dict]:
    if not isinstance(url, str) or len(url) > 4096 or " " in url or not url:
        return 400, {"error": "url preview tidak valid"}
    if cookie and (len(cookie) > 8192 or "\r" in cookie or "\n" in cookie):
        return 400, {"error": "cookie tidak valid"}
    ticket = secrets.token_hex(16)
    with LOCK:
        now = time.time()
        for old in [k for k, v in PREVIEW_TICKETS.items()
                    if v["expires"] < now]:
            PREVIEW_TICKETS.pop(old, None)
        PREVIEW_TICKETS[ticket] = {"url": url, "cookie": cookie,
                                   "expires": now + 60}
    return 200, {"ticket": ticket}


# ------------------------------------------------------------------- server
class Handler(BaseHTTPRequestHandler):
    server_version = "HEMKEL-XSS-GUI"

    def log_message(self, *a):
        pass

    # -- guards ----------------------------------------------------------
    def _host_ok(self) -> bool:
        port = self.server.server_address[1]
        return (self.headers.get("Host", "").lower()
                in (f"127.0.0.1:{port}", f"localhost:{port}"))

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        port = self.server.server_address[1]
        return origin in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def _auth_ok(self, query: dict) -> bool:
        given = self.headers.get("X-HEMKEL-Token") or (query.get("token") or [""])[0]
        return bool(TOKEN) and hmac.compare_digest(given, TOKEN)

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None,
              csp: str | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", csp or (
                         "default-src 'none'; script-src 'unsafe-inline'; "
                         "style-src 'unsafe-inline'; frame-src http: https:; "
                         "connect-src 'self'; img-src data:; base-uri 'none'; "
                         "form-action 'none'; frame-ancestors 'none'"))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: dict):
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _guard(self, query: dict) -> bool:
        if not self._host_ok():
            self._json(403, {"error": "host tidak diizinkan"})
            return False
        if not self._auth_ok(query):
            self._json(401, {"error": "token salah / hilang"})
            return False
        return True

    # -- routes ----------------------------------------------------------
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/":
            if not self._guard(query):
                return
            page = PAGE.replace("__TOKEN__", TOKEN)
            self._send(200, page.encode(), "text/html; charset=utf-8")
        elif parsed.path == "/preview":
            # dokumen preview proxy: otorisasi = tiket sekali pakai,
            # BUKAN token GUI (script target tidak bisa mencuri token GUI
            # dari URL-nya sendiri). Host tetap harus lokal.
            if not self._host_ok():
                return self._json(403, {"error": "host tidak diizinkan"})
            ticket = (query.get("ticket") or [""])[0]
            with LOCK:
                entry = PREVIEW_TICKETS.pop(ticket, None)
            if not entry or entry["expires"] < time.time():
                return self._send(
                    401, b"<html><body>Preview ticket kedaluwarsa/sudah "
                         b"dipakai. Reload preview dari GUI.</body></html>",
                    "text/html; charset=utf-8", csp=PREVIEW_CSP)
            code, obj = fetch_preview(entry["url"], entry["cookie"])
            if code != 200:
                import html as _html
                return self._send(
                    502, ("<html><body>Preview gagal: "
                          + _html.escape(obj.get("error", "?"))
                          + "</body></html>").encode(),
                    "text/html; charset=utf-8", csp=PREVIEW_CSP)
            self._send(200, obj["html"].encode(),
                       "text/html; charset=utf-8", csp=PREVIEW_CSP)
        elif parsed.path == "/api/update-config":
            if not self._guard(query):
                return
            cfg = updater.load_config()
            cfg["current"] = updater.current_version()
            self._json(200, cfg)
        elif parsed.path == "/api/status":
            if not self._guard(query):
                return
            job = JOBS.get((query.get("job") or [""])[0])
            if not job:
                return self._json(404, {"error": "job tidak ditemukan"})
            self._json(200, job_status(job))
        elif parsed.path == "/api/report":
            if not self._guard(query):
                return
            job = JOBS.get((query.get("job") or [""])[0])
            fmt = (query.get("format") or ["md"])[0]
            names = {"md": "report.md", "json": "report.json", "html": "report.html"}
            if not job or not job["report_dir"] or fmt not in names:
                return self._json(404, {"error": "laporan belum ada"})
            data = (Path(job["report_dir"]) / names[fmt]).read_bytes()
            ctype = {"md": "text/markdown", "json": "application/json",
                     "html": "text/html"}[fmt]
            self._send(200, data, ctype + "; charset=utf-8",
                       {"Content-Disposition": f'attachment; filename="{names[fmt]}"'})
        else:
            self._json(404, {"error": "tidak ditemukan"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        if not self._guard(query):
            return
        if not self._origin_ok():
            return self._json(403, {"error": "origin tidak diizinkan"})
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._json(413, {"error": "body terlalu besar"})
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._json(400, {"error": "JSON tidak valid"})
        if parsed.path == "/api/scan":
            code, obj = start_job(payload)
            self._json(code, obj)
        elif parsed.path == "/api/stop":
            stopped = False
            for job in JOBS.values():
                if job["state"] == "running":
                    job["cancel"].set()
                    stopped = True
            self._json(200, {"stopped": stopped})
        elif parsed.path == "/api/preview":
            code, obj = fetch_preview(payload.get("url") or "",
                                      payload.get("cookie") or "")
            self._json(code, obj)
        elif parsed.path == "/api/preview-ticket":
            code, obj = create_preview_ticket(payload.get("url") or "",
                                              payload.get("cookie") or "")
            self._json(code, obj)
        elif parsed.path == "/api/frame-check":
            code, obj = frame_check(payload.get("url") or "",
                                    payload.get("cookie") or "")
            self._json(code, obj)
        elif parsed.path == "/api/update-config":
            url = payload.get("update_url") or ""
            if not isinstance(url, str) or len(url) > 2048 or " " in url \
                    or (url and not updater._url_ok(url)):
                return self._json(400, {"error": "URL update harus https "
                                                 "(http hanya localhost)"})
            cfg = updater.save_config({
                "update_url": url,
                "auto_check": bool(payload.get("auto_check", True)),
                "auto_apply": bool(payload.get("auto_apply", False))})
            cfg["current"] = updater.current_version()
            self._json(200, cfg)
        elif parsed.path == "/api/update-check":
            try:
                info = updater.check_update()
                info.pop("_manifest", None)
                self._json(200, info)
            except Exception as e:
                self._json(502, {"error": f"cek update gagal: {e}"})
        elif parsed.path == "/api/update-apply":
            with LOCK:
                running = any(j["state"] == "running" for j in JOBS.values())
            if running:
                return self._json(409, {"error": "scan masih jalan — "
                                                 "Stop/selesaikan dulu"})
            try:
                self._json(200, updater.apply_update())
            except Exception as e:
                self._json(502, {"error": f"update gagal: {e}"})
        elif parsed.path == "/api/blind-check":
            job = JOBS.get(payload.get("job") or "")
            admin_url = payload.get("blind_admin_url") or ""
            admin_token = payload.get("blind_admin_token") or ""
            if not job or not job["scanner"]:
                return self._json(404, {"error": "job tidak ditemukan"})
            if not isinstance(admin_url, str) or \
                    urllib.parse.urlparse(admin_url).scheme not in ("http", "https"):
                return self._json(400, {"error": "blind admin URL tidak valid"})
            if not isinstance(admin_token, str) or len(admin_token) > 512:
                return self._json(400, {"error": "blind admin token tidak valid"})
            upgraded = xh.check_blind_hits(job["scanner"].findings,
                                           admin_url, admin_token)
            status = job_status(job)
            status["upgraded"] = upgraded
            self._json(200, status)
        else:
            self._json(404, {"error": "tidak ditemukan"})


def create_server(port: int = 0, token: str | None = None) -> ThreadingHTTPServer:
    global TOKEN
    TOKEN = token or secrets.token_hex(16)
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="HEMKEL XSS Hunter GUI (lokal)")
    ap.add_argument("--port", type=int, default=0, help="0 = port acak bebas")
    ap.add_argument("--no-open", action="store_true", help="jangan buka browser otomatis")
    args = ap.parse_args(argv)
    server = create_server(args.port)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/?token={TOKEN}"
    print(f"[*] HEMKEL XSS Hunter GUI: {url}", flush=True)
    print("[*] Token di URL itu kunci akses GUI — jangan dibagikan. Ctrl+C berhenti.",
          flush=True)
    if not args.no_open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] berhenti")
    return 0


PAGE = r"""<!doctype html>
<html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HEMKEL XSS Hunter</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2128;--line:#30363d;--txt:#e6edf3;
--mut:#8b949e;--acc:#2ea043;--red:#f85149;--org:#d29922;--amb:#e3b341;--blue:#58a6ff}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,Roboto,sans-serif;
background:var(--bg);color:var(--txt);height:100vh;display:flex;flex-direction:column}
button{background:var(--panel2);color:var(--txt);border:1px solid var(--line);
border-radius:6px;padding:.35rem .6rem;cursor:pointer;font-size:.85rem}
button:hover:not(:disabled){border-color:var(--mut)}button:disabled{opacity:.45;cursor:default}
button.primary{background:var(--acc);border-color:var(--acc);color:#fff;font-weight:600}
button.danger{background:#6e1b1b;border-color:#8b2c2c}
input,textarea,select{background:#0a0d12;color:var(--txt);border:1px solid var(--line);
border-radius:6px;padding:.4rem .55rem;font-size:.9rem}
#tabs{display:flex;gap:.25rem;padding:.45rem .6rem 0;background:#010409;align-items:end}
.tab{border-radius:8px 8px 0 0;border-bottom:none;padding:.45rem .9rem;background:var(--panel);
color:var(--mut)} .tab.on{background:var(--panel2);color:var(--txt)}
.tab .badge{background:var(--red);color:#fff;border-radius:9px;padding:0 .4rem;
font-size:.72rem;margin-left:.35rem;display:none}
#brand{margin-left:auto;color:var(--mut);font-size:.8rem;padding-bottom:.45rem}
#brand b{color:var(--acc)}
#toolbar{display:flex;gap:.4rem;align-items:center;padding:.5rem .6rem;
background:var(--panel2);border-bottom:1px solid var(--line);flex-wrap:wrap}
#addr{flex:1;min-width:220px;border-radius:16px;padding:.45rem .9rem}
label.chk{display:flex;gap:.3rem;align-items:center;font-size:.82rem;color:var(--mut)}
#main{flex:1;display:flex;min-height:0}
#viewport{flex:1;display:flex;flex-direction:column;min-width:0;background:#fff}
#previewBar{display:flex;gap:.4rem;align-items:center;padding:.35rem .6rem;
background:var(--panel);border-bottom:1px solid var(--line);flex-wrap:wrap;
font-size:.8rem;color:var(--mut)}
#previewBar select{padding:.2rem .4rem;font-size:.82rem}
#frameWrap{flex:1;overflow:auto;background:#444;display:flex;justify-content:center}
#frame{flex:1;border:0;width:100%;background:#fff;min-height:100%}
.panel h3{font-size:.85rem;color:var(--blue);margin:1rem 0 .5rem;
border-bottom:1px solid var(--line);padding-bottom:.3rem}
.panel h3:first-child{margin-top:0}
textarea.small{min-height:74px}
#frameNote{background:var(--panel);color:var(--mut);font-size:.75rem;padding:.3rem .6rem}
#side{width:440px;max-width:92vw;border-left:1px solid var(--line);background:var(--panel);
display:flex;flex-direction:column;min-height:0}
.panel{flex:1;overflow:auto;padding:.7rem;display:none}
.panel.on{display:block}
.card{border:1px solid var(--line);border-left:4px solid var(--org);border-radius:8px;
padding:.6rem .7rem;margin-bottom:.6rem;background:var(--panel2)}
.card.exec{border-left-color:var(--red)} .card.dom{border-left-color:var(--amb)}
.verdict{font-weight:700;font-size:.78rem;letter-spacing:.03em}
.verdict.exec{color:var(--red)} .verdict.refl{color:var(--org)} .verdict.dom{color:var(--amb)}
.meta{color:var(--mut);font-size:.8rem;margin:.2rem 0;word-break:break-all}
code.payload{display:block;background:#0a0d12;border:1px solid var(--line);border-radius:6px;
padding:.4rem .5rem;font-size:.78rem;color:#7ee787;word-break:break-all;margin:.35rem 0}
.row{display:flex;gap:.4rem;flex-wrap:wrap;margin-top:.4rem}
.empty{color:var(--mut);font-size:.88rem;line-height:1.55}
.field{margin-bottom:.7rem}.field label{display:block;font-size:.8rem;color:var(--mut);
margin-bottom:.25rem}.field input,.field textarea{width:100%}
textarea{min-height:150px;font-family:ui-monospace,Consolas,monospace;font-size:.82rem}
#statusbar{display:flex;gap:1rem;flex-wrap:wrap;padding:.4rem .7rem;background:#010409;
border-top:1px solid var(--line);font-size:.8rem;color:var(--mut)}
#statusbar b{color:var(--txt)} .spin{color:var(--blue)}
.obs{font-size:.8rem;color:var(--mut);border-bottom:1px solid var(--line);
padding:.45rem 0;word-break:break-all}
@media(max-width:900px){#main{flex-direction:column}#viewport{min-height:42vh}
#side{width:100%;border-left:0;border-top:1px solid var(--line)}}
</style></head><body>
<div id="tabs">
  <button class="tab on" data-tab="findings">🎯 Findings<span class="badge" id="badge">0</span></button>
  <button class="tab" data-tab="mass">📋 Mass Scan</button>
  <button class="tab" data-tab="settings">⚙️ Settings</button>
  <button class="tab" data-tab="log">📝 Log</button>
  <div id="brand"><b>HEMKEL</b> XSS Hunter — GUI lokal ala XSSTRON</div>
</div>
<div id="toolbar">
  <button id="backBtn" title="Back">←</button>
  <button id="fwdBtn" title="Forward">→</button>
  <button id="reloadBtn" title="Reload">⟳</button>
  <input id="addr" placeholder="URL target dalam scope izinmu, mis. http://127.0.0.1:8765/ atau https://target.example/search?q=test" spellcheck="false">
  <button id="goBtn" class="primary">Go</button>
  <label class="chk"><input type="checkbox" id="autoScan" checked> auto-scan saat browse</label>
  <button id="scanBtn">Scan</button>
  <button id="stopBtn" class="danger" disabled>Stop</button>
</div>
<div id="main">
  <div id="viewport">
    <div id="previewBar">
      <span>Preview:</span>
      <select id="previewMode" title="Mode preview">
        <option value="auto" selected>Otomatis (langsung bila bisa, proxy bila diblokir)</option>
        <option value="direct">Langsung (iframe browser normal)</option>
        <option value="proxy">Proxy (tembus X-Frame-Options)</option>
      </select>
      <select id="deviceSel" title="Lebar device">
        <option value="">Full width</option>
        <option value="390">Mobile 390px</option>
        <option value="768">Tablet 768px</option>
        <option value="1024">Desktop 1024px</option>
      </select>
      <select id="zoomSel" title="Zoom">
        <option value="0.5">50%</option>
        <option value="0.75">75%</option>
        <option value="1" selected>100%</option>
        <option value="1.25">125%</option>
      </select>
      <button id="openTabBtn">↗ Buka di tab baru</button>
      <span id="previewState"></span>
    </div>
    <div id="frameWrap">
    <iframe id="frame" title="preview target"
      sandbox="allow-scripts allow-forms allow-popups allow-modals"></iframe>
    </div>
    <div id="frameNote">Preview Otomatis: bila target mengizinkan framing,
    halaman dimuat langsung seperti browser normal (CSS/JS/cookie jalan).
    Bila diblokir X-Frame-Options/CSP, backend mengambil HTML-nya dan
    menyajikannya sebagai dokumen preview ber-sandbox — CSS/JS eksternal
    tetap dimuat, tapi origin-nya opaque sehingga tidak bisa menyentuh GUI.
    Hanya scan target dalam scope izinmu.</div>
  </div>
  <div id="side">
    <div class="panel on" id="panel-findings">
      <div class="row" style="margin:0 0 .6rem">
        <button id="dlMd" disabled>⬇ report.md</button>
        <button id="dlJson" disabled>⬇ report.json</button>
        <button id="dlHtml" disabled>⬇ report.html</button>
        <button id="blindCheckBtn">📡 Cek callback blind</button>
        <button id="clearBtn">Bersihkan</button>
      </div>
      <div id="findingsList"><p class="empty">Belum ada temuan. Masukkan URL
      lalu Go — halaman dimuat di kiri, scanner bekerja di background dan
      temuan muncul di sini secara live, lengkap dengan payload + tombol PoC.
      <br><br>Coba dulu lab lokal: <code>python3 lab/vulnerable_lab.py 8765</code>
      lalu buka <code>http://127.0.0.1:8765/</code> di address bar.</p></div>
    </div>
    <div class="panel" id="panel-mass">
      <div class="field"><label>Satu URL per baris (maks 50). Semua host di
      daftar jadi scope scan ini.</label>
      <textarea id="massText" placeholder="https://a.example/search?q=1&#10;https://b.example/?s=2"></textarea></div>
      <button id="massBtn" class="primary">Scan semua</button>
      <p class="empty">Hasil agregat muncul di tab Findings.</p>
    </div>
    <div class="panel" id="panel-settings">
      <h3>Auto-update</h3>
      <div class="field"><label>URL update.json (hosting rilis pilihanmu,
        mis. GitHub Releases; kosong = update nonaktif). Rilis wajib
        bertanda tangan Ed25519 + SHA-256 cocok, selain itu ditolak.</label>
        <input id="setUpdateUrl"
          placeholder="https://github.com/hrv2543-maker/hemkel-xss-hunter/releases/latest/download/update.json"></div>
      <label class="chk"><input type="checkbox" id="setAutoCheck" checked>
        cek update otomatis saat GUI dibuka</label><br>
      <label class="chk"><input type="checkbox" id="setAutoApply">
        pasang otomatis bila ada versi baru (tetap wajib lolos verifikasi
        tanda tangan; restart GUI setelahnya)</label>
      <div class="row">
        <button id="updateSaveBtn">Simpan URL update</button>
        <button id="updateCheckBtn">Cek update</button>
        <button id="updateApplyBtn" class="primary" disabled>Update sekarang</button>
      </div>
      <p class="empty" id="updateState">Versi terpasang: …</p>

      <h3>Scan agresif</h3>
      <label class="chk"><input type="checkbox" id="setWaf" checked>
        bypass WAF/filter agresif (varian tag/event/case/separator,
        confirm/backtick, entity, double-encoding) bila payload standar gagal</label><br>
      <label class="chk"><input type="checkbox" id="setPolyglot" checked>
        payload polyglot multi-konteks</label><br>
      <label class="chk"><input type="checkbox" id="setHeaderXss">
        XSS via header (User-Agent, Referer, X-Forwarded-For/Host,
        X-Original-URL, Accept-Language) — reflected + blind</label>
      <div class="field"><label>Payload custom (satu per baris, maks 20,
        placeholder {TOKEN})</label>
        <textarea id="setCustom" class="small"
          placeholder="&lt;details open ontoggle=confirm(`{TOKEN}`)&gt;"></textarea></div>

      <h3>JSON body API</h3>
      <div class="field"><label>Template JSON (semua leaf string/angka diuji
        sebagai parameter; kosongkan bila tidak pakai)</label>
        <textarea id="setJson" class="small"
          placeholder='{"q":"test","user":{"name":"x"},"items":[{"id":1}]}'></textarea></div>
      <div class="field"><label>Method JSON</label>
        <select id="setJsonMethod"><option>POST</option><option>PUT</option>
        <option>PATCH</option></select></div>

      <h3>Login otomatis (akun test sendiri)</h3>
      <div class="field"><label>URL halaman login (kosong = tanpa login;
        form + CSRF token diambil otomatis, captcha/MFA tidak di-bypass)</label>
        <input id="setLoginUrl" placeholder="https://target.example/login"></div>
      <div class="field"><label>Username</label>
        <input id="setLoginUser" autocomplete="off"></div>
      <div class="field"><label>Password (hanya di memori, dikosongkan
        setelah scan mulai, tidak masuk laporan)</label>
        <input id="setLoginPass" type="password" autocomplete="off"></div>
      <div class="field"><label>Teks penanda login sukses (opsional)</label>
        <input id="setLoginSuccess" placeholder="dashboard / welcome / logout"></div>

      <h3>Blind XSS</h3>
      <div class="field"><label>Callback URL — base callback server bawaan
        (jalankan: <code>python3 xss_hunter.py blind-server</code>) atau
        template berisi {TOKEN}. Payload hanya beacon token/domain/title,
        tidak mencuri cookie.</label>
        <input id="setBlindUrl" placeholder="http://127.0.0.1:8890  atau  https://cb.example/c/{TOKEN}.js"></div>
      <div class="field"><label>Blind admin URL (untuk cek hit otomatis)</label>
        <input id="setBlindAdmin" placeholder="http://127.0.0.1:8890"></div>
      <div class="field"><label>Blind admin token</label>
        <input id="setBlindToken" type="password" autocomplete="off"></div>
      <div class="field"><label>Tunggu callback sebelum cek (detik, 0-120)</label>
        <input id="setBlindWait" type="number" value="0" min="0" max="120"></div>

      <h3>Umum</h3>
      <div class="field"><label>Kedalaman crawl (0 = halaman itu saja)</label>
        <input id="setDepth" type="number" value="1" min="0" max="5"></div>
      <div class="field"><label>Maks halaman di-crawl</label>
        <input id="setPages" type="number" value="20" min="1" max="200"></div>
      <div class="field"><label>Budget request total</label>
        <input id="setReq" type="number" value="600" min="10" max="5000"></div>
      <div class="field"><label>Jeda antar request (detik)</label>
        <input id="setDelay" type="number" value="0.1" min="0" max="5" step="0.05"></div>
      <div class="field"><label>Host scope tambahan (pisah koma)</label>
        <input id="setScope" placeholder="api.target.example, cdn.target.example"></div>
      <div class="field"><label>Cookie test account (opsional bila tanpa login
        otomatis; hanya di memori, tidak masuk laporan)</label>
        <input id="setCookie" type="password" autocomplete="off"
               placeholder="session=..."></div>
      <label class="chk"><input type="checkbox" id="setNoCrawl">
        jangan crawl (uji parameter URL/form halaman awal saja)</label><br>
      <label class="chk"><input type="checkbox" id="setBrowser">
        verifikasi eksekusi di headless Chromium (butuh Playwright)</label><br>
      <label class="chk"><input type="checkbox" id="setInsecure">
        abaikan verifikasi TLS (lab self-signed)</label>
      <p class="empty">Verdict: <b>EXECUTION/BLIND-CONFIRMED</b> = eksekusi
      terbukti (browser/callback). <b>REFLECTION-CONFIRMED</b> = payload
      verbatim/varian di konteks executable. <b>BLIND-SENT</b> = payload
      blind terkirim, menunggu callback. <b>DOM-INDICATION</b> =
      source×sink statis dengan confidence, wajib bukti manual.</p>
    </div>
    <div class="panel" id="panel-log"><div id="obsList">
      <p class="empty">Observasi non-finding (refleksi ter-encode, probe
      terfilter, halaman gagal) muncul di sini.</p></div></div>
  </div>
</div>
<div id="statusbar"><span id="stState">siap</span><span id="stCounts"></span>
<span id="stBrowser"></span></div>
<script>
"use strict";
const TOKEN = "__TOKEN__";
const $ = id => document.getElementById(id);
let jobId = null, pollTimer = null, lastCount = -1, lastObs = -1;
let hist = [], histIdx = -1, currentUrl = "";

async function api(path, opts) {
  opts = opts || {};
  opts.headers = Object.assign({"X-HEMKEL-Token": TOKEN,
    "Content-Type": "application/json"}, opts.headers || {});
  const r = await fetch(path, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}
function setStatus(msg, spin) {
  const el = $("stState"); el.textContent = msg;
  el.className = spin ? "spin" : "";
}
function normalizeUrl(s) {
  s = s.trim(); if (!s) return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    const host = s.split("/")[0].split(":")[0];
    s = (["localhost", "127.0.0.1", "[::1]"].includes(host)
         ? "http://" : "https://") + s;
  }
  return s;
}
function settings() {
  return {depth: +$("setDepth").value, max_pages: +$("setPages").value,
    max_requests: +$("setReq").value, delay: +$("setDelay").value,
    no_crawl: $("setNoCrawl").checked, browser: $("setBrowser").checked,
    insecure: $("setInsecure").checked,
    scope: $("setScope").value.split(",").map(s => s.trim()).filter(Boolean),
    cookie: $("setCookie").value,
    waf_bypass: $("setWaf").checked, polyglot: $("setPolyglot").checked,
    header_xss: $("setHeaderXss").checked,
    custom_payloads: $("setCustom").value.split("\n")
      .map(s => s.trim()).filter(Boolean),
    json_body: $("setJson").value.trim(),
    json_method: $("setJsonMethod").value,
    login_url: $("setLoginUrl").value.trim(),
    login_username: $("setLoginUser").value.trim(),
    login_password: $("setLoginPass").value,
    login_success_text: $("setLoginSuccess").value.trim(),
    blind_url: $("setBlindUrl").value.trim(),
    blind_admin_url: $("setBlindAdmin").value.trim(),
    blind_admin_token: $("setBlindToken").value,
    blind_wait: +$("setBlindWait").value};
}
async function startScan(urls) {
  try {
    setStatus("memulai scan…", true);
    const body = Object.assign({urls: urls}, settings());
    const r = await api("/api/scan", {method: "POST", body: JSON.stringify(body)});
    $("setLoginPass").value = "";  // password tidak ditahan di UI
    jobId = r.job; lastCount = -1; lastObs = -1;
    $("stopBtn").disabled = false;
    ["dlMd", "dlJson", "dlHtml"].forEach(id => $(id).disabled = true);
    poll();
  } catch (e) { setStatus("gagal: " + e.message); }
}
async function poll() {
  if (!jobId) return;
  try {
    const s = await api("/api/status?job=" + encodeURIComponent(jobId));
    const conf = s.findings.filter(f =>
      ["REFLECTION-CONFIRMED", "EXECUTION-CONFIRMED", "BLIND-CONFIRMED",
       "BLIND-RENDER-CONFIRMED"].includes(f.verdict)).length;
    const blind = s.findings.filter(f => f.verdict === "BLIND-SENT").length;
    const dom = s.findings.filter(f => f.verdict === "DOM-INDICATION").length;
    setStatus(s.state === "running" ? "scanning " + s.targets.join(", ")
      : s.state + (s.error ? ": " + s.error : ""), s.state === "running");
    $("stCounts").textContent = "halaman " + s.pages + " · parameter " +
      s.params_done + "/" + s.params_total + " · request " + s.requests +
      " · confirmed " + conf + " · blind-sent " + blind + " · DOM " + dom;
    $("stBrowser").textContent = "browser: " + s.browser +
      (s.login && s.login !== "tidak diminta" ? " · login: " + s.login : "");
    const badge = $("badge");
    badge.textContent = s.findings.length;
    badge.style.display = s.findings.length ? "inline-block" : "none";
    if (s.findings.length !== lastCount || s.state !== "running") {
      lastCount = s.findings.length; renderFindings(s.findings);
    }
    if (s.observations.length !== lastObs) {
      lastObs = s.observations.length; renderObs(s.observations);
    }
    if (s.state === "running") {
      pollTimer = setTimeout(poll, 700);
    } else {
      $("stopBtn").disabled = true;
      if (s.has_report)
        ["dlMd", "dlJson", "dlHtml"].forEach(id => $(id).disabled = false);
      if (s.state === "done" && !s.findings.length)
        setStatus("selesai — NO CONFIRMED FINDINGS pada permukaan yang diuji");
    }
  } catch (e) { setStatus("poll gagal: " + e.message); }
}
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}
async function copyText(t, btn) {
  try { await navigator.clipboard.writeText(t); }
  catch (e) {
    const ta = document.createElement("textarea");
    ta.value = t; document.body.appendChild(ta); ta.select();
    document.execCommand("copy"); ta.remove();
  }
  const old = btn.textContent; btn.textContent = "tersalin ✓";
  setTimeout(() => btn.textContent = old, 1200);
}
function renderFindings(findings) {
  const box = $("findingsList"); box.replaceChildren();
  if (!findings.length) {
    box.appendChild(el("p", "empty",
      "Belum ada temuan pada scan ini. Cek tab Log untuk observasi " +
      "(refleksi ter-encode / terfilter bukan finding)."));
    return;
  }
  findings.forEach(f => {
    const kind = ["EXECUTION-CONFIRMED", "BLIND-CONFIRMED"].includes(f.verdict)
      ? "exec"
      : ["DOM-INDICATION", "BLIND-SENT"].includes(f.verdict) ? "dom" : "refl";
    const card = el("div", "card " + kind);
    card.appendChild(el("div", "verdict " + kind,
      f.verdict + " · " + f.type + " XSS"));
    card.appendChild(el("div", "meta",
      f.method + " param=" + (f.param || "-") + " konteks=" + f.context +
      (f.interaction_required ? " · butuh interaksi user" : " · auto-exec")));
    card.appendChild(el("div", "meta", f.url));
    card.appendChild(el("code", "payload", f.payload));
    card.appendChild(el("div", "meta", f.severity_candidate +
      " · eksekusi browser: " + f.browser_execution));
    const row = el("div", "row");
    if (f.method === "GET" && f.type !== "dom") {
      const b = el("button", "primary", "▶ Buka PoC");
      b.onclick = () => window.open(f.url, "_blank", "noopener");
      row.appendChild(b);
      const pv = el("button", "", "👁 Preview PoC");
      pv.onclick = () => navigate(f.url, true, false);
      row.appendChild(pv);
    }
    const cp = el("button", "", "Salin payload");
    cp.onclick = () => copyText(f.payload, cp); row.appendChild(cp);
    const cr = el("button", "", "Salin reproduksi");
    cr.onclick = () => copyText(f.reproduction, cr); row.appendChild(cr);
    card.appendChild(row);
    box.appendChild(card);
  });
}
function renderObs(obs) {
  const box = $("obsList"); box.replaceChildren();
  if (!obs.length) {
    box.appendChild(el("p", "empty", "Tidak ada observasi."));
    return;
  }
  obs.forEach(o => box.appendChild(el("div", "obs",
    [o.url, o.param, o.context, o.note].filter(Boolean).join(" · "))));
}
function setFrameSandbox(url, proxy) {
  const frame = $("frame");
  let sameOrigin = false;
  try { sameOrigin = new URL(url).origin === location.origin; } catch (e) {}
  // Langsung + origin target sendiri: allow-same-origin agar cookie/storage/
  // module JS situs jalan normal; situs beda origin tetap tidak bisa
  // menyentuh GUI. Proxy / target se-origin GUI: TANPA allow-same-origin
  // (origin opaque) agar halaman target tidak bisa membaca token GUI.
  frame.setAttribute("sandbox", (!proxy && !sameOrigin)
    ? "allow-scripts allow-same-origin allow-forms allow-popups allow-modals allow-downloads"
    : "allow-scripts allow-forms allow-popups allow-modals");
}
async function loadPreview(url) {
  const frame = $("frame"), mode = $("previewMode").value;
  const direct = (u, note) => {
    setFrameSandbox(u, false);
    frame.removeAttribute("srcdoc"); frame.src = u;
    $("previewState").textContent = note;
  };
  const proxy = async (note) => {
    $("previewState").textContent = "memuat preview proxy…";
    const r = await api("/api/preview-ticket", {method: "POST",
      body: JSON.stringify({url: url, cookie: $("setCookie").value})});
    setFrameSandbox(url, true);
    frame.removeAttribute("srcdoc");
    // dokumen preview terpisah dgn CSP longgar + tiket sekali pakai;
    // BUKAN srcdoc (srcdoc mewarisi CSP ketat GUI -> CSS/JS target mati,
    // tampilan jadi jadul tanpa styling)
    frame.src = "/preview?ticket=" + encodeURIComponent(r.ticket);
    $("previewState").textContent = note;
  };
  try {
    if (mode === "direct") return direct(url, "mode langsung");
    if (mode === "proxy") return await proxy("mode proxy (sandbox)");
    $("previewState").textContent = "mengecek izin framing…";
    const c = await api("/api/frame-check", {method: "POST",
      body: JSON.stringify({url: url, cookie: $("setCookie").value})});
    if (c.frameable) return direct(c.final_url, "langsung · " + c.reason);
    return await proxy("proxy · framing diblokir: " + c.reason);
  } catch (e) {
    direct(url, "preview check gagal (" + e.message + "), fallback langsung");
  }
}
function navigate(url, push, scan) {
  currentUrl = url; $("addr").value = url; loadPreview(url);
  if (push) { hist = hist.slice(0, histIdx + 1); hist.push(url); histIdx++; }
  $("backBtn").disabled = histIdx <= 0;
  $("fwdBtn").disabled = histIdx >= hist.length - 1;
  if (scan && $("autoScan").checked) startScan([url]);
}
$("goBtn").onclick = () => {
  const u = normalizeUrl($("addr").value);
  if (u) navigate(u, true, true);
};
$("addr").addEventListener("keydown", e => { if (e.key === "Enter") $("goBtn").click(); });
$("scanBtn").onclick = () => {
  const u = normalizeUrl($("addr").value || currentUrl);
  if (u) { currentUrl = u; startScan([u]); }
  else setStatus("isi URL dulu");
};
$("stopBtn").onclick = async () => {
  try { await api("/api/stop", {method: "POST", body: "{}"});
        setStatus("menghentikan…", true); }
  catch (e) { setStatus("stop gagal: " + e.message); }
};
$("backBtn").onclick = () => { if (histIdx > 0) { histIdx--; navigate(hist[histIdx], false, false); } };
$("fwdBtn").onclick = () => { if (histIdx < hist.length - 1) { histIdx++; navigate(hist[histIdx], false, false); } };
$("reloadBtn").onclick = () => { if (currentUrl) loadPreview(currentUrl); };
$("previewMode").onchange = () => { if (currentUrl) loadPreview(currentUrl); };
$("openTabBtn").onclick = () => {
  if (currentUrl) window.open(currentUrl, "_blank", "noopener");
};
function applyFrameSize() {
  const frame = $("frame"), w = $("deviceSel").value;
  frame.style.width = w ? w + "px" : "100%";
  frame.style.flex = w ? "none" : "1";
  frame.style.zoom = $("zoomSel").value;
}
$("deviceSel").onchange = applyFrameSize;
$("zoomSel").onchange = applyFrameSize;
$("blindCheckBtn").onclick = async () => {
  if (!jobId) { setStatus("belum ada scan untuk dicek callback-nya"); return; }
  const admin = $("setBlindAdmin").value.trim() || $("setBlindUrl").value.trim();
  if (!admin) { setStatus("isi Blind admin URL / Callback URL di Settings"); return; }
  try {
    setStatus("mengecek callback blind…", true);
    const s = await api("/api/blind-check", {method: "POST",
      body: JSON.stringify({job: jobId, blind_admin_url: admin,
        blind_admin_token: $("setBlindToken").value})});
    lastCount = s.findings.length;
    renderFindings(s.findings);
    setStatus(s.upgraded
      ? "blind terkonfirmasi: " + s.upgraded + " finding naik verdict"
      : "belum ada hit callback untuk token scan ini");
  } catch (e) { setStatus("cek callback gagal: " + e.message); }
};
$("massBtn").onclick = () => {
  const urls = $("massText").value.split("\n").map(s => s.trim()).filter(Boolean);
  if (!urls.length) { setStatus("isi daftar URL dulu"); return; }
  switchTab("findings"); startScan(urls);
};
$("clearBtn").onclick = () => {
  lastCount = -1; renderFindings([]); renderObs([]);
  $("badge").style.display = "none"; setStatus("siap");
};
function download(fmt) {
  fetch("/api/report?job=" + encodeURIComponent(jobId) + "&format=" + fmt,
        {headers: {"X-HEMKEL-Token": TOKEN}})
    .then(r => r.blob()).then(b => {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(b); a.download = "report." + fmt; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    }).catch(e => setStatus("download gagal: " + e.message));
}
$("dlMd").onclick = () => download("md");
$("dlJson").onclick = () => download("json");
$("dlHtml").onclick = () => download("html");
function switchTab(name) {
  document.querySelectorAll(".tab").forEach(t =>
    t.classList.toggle("on", t.dataset.tab === name));
  document.querySelectorAll(".panel").forEach(p =>
    p.classList.toggle("on", p.id === "panel-" + name));
}
document.querySelectorAll(".tab").forEach(t =>
  t.onclick = () => switchTab(t.dataset.tab));
$("backBtn").disabled = $("fwdBtn").disabled = true;

// ------------------------------------------------------------- auto-update
function updateNote(msg) { $("updateState").textContent = msg; }
async function saveUpdateConfig() {
  const cfg = await api("/api/update-config", {method: "POST",
    body: JSON.stringify({update_url: $("setUpdateUrl").value.trim(),
      auto_check: $("setAutoCheck").checked,
      auto_apply: $("setAutoApply").checked})});
  updateNote("Versi terpasang: v" + cfg.current +
    (cfg.update_url ? " · URL update tersimpan" : " · update nonaktif"));
  return cfg;
}
async function applyUpdate() {
  updateNote("mengunduh + memverifikasi tanda tangan rilis…");
  const r = await api("/api/update-apply", {method: "POST", body: "{}"});
  updateNote(r.message);
  setStatus(r.message);
  $("updateApplyBtn").disabled = true;
}
async function checkUpdate(autoApply) {
  try {
    const info = await api("/api/update-check", {method: "POST", body: "{}"});
    updateNote(info.message + (info.notes ? " — " + info.notes : ""));
    $("updateApplyBtn").disabled = !info.update_available;
    if (info.update_available) {
      setStatus("⬆ " + info.message + " (Settings → Update sekarang)");
      if (autoApply) await applyUpdate();
    }
  } catch (e) { updateNote("cek update gagal: " + e.message); }
}
$("updateSaveBtn").onclick = async () => {
  try { await saveUpdateConfig(); await checkUpdate(false); }
  catch (e) { updateNote("simpan gagal: " + e.message); }
};
$("updateCheckBtn").onclick = async () => {
  try { await saveUpdateConfig(); await checkUpdate(false); }
  catch (e) { updateNote("cek update gagal: " + e.message); }
};
$("updateApplyBtn").onclick = async () => {
  try { await applyUpdate(); }
  catch (e) { updateNote("update gagal: " + e.message); }
};
(async () => {
  try {
    const cfg = await api("/api/update-config");
    $("setUpdateUrl").value = cfg.update_url || "";
    $("setAutoCheck").checked = !!cfg.auto_check;
    $("setAutoApply").checked = !!cfg.auto_apply;
    updateNote("Versi terpasang: v" + cfg.current +
      (cfg.update_url ? "" : " · URL update belum diset"));
    if (cfg.auto_check && cfg.update_url) await checkUpdate(cfg.auto_apply);
  } catch (e) { updateNote("status update tidak terbaca: " + e.message); }
})();
</script></body></html>
"""


if __name__ == "__main__":
    raise SystemExit(main())
