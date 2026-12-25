#!/usr/bin/env python3
"""Lab XSS lokal (sengaja rentan + kontrol aman) untuk menguji xss_hunter.py.
Jalankan: python3 lab/vulnerable_lab.py [port]   lalu scan http://127.0.0.1:8765/
Kredensial lab login: admin / labpass. JANGAN deploy ke internet."""
import html
import json
import re
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

COMMENTS: list[str] = []      # stored XSS demo (in-memory)
BLIND_STORE: list[str] = []   # blind XSS: dirender di /admin-blind (simulasi admin)
WAF_WORDS = re.compile(r"(script|onerror|onload|alert)", re.I)


class Lab(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body: str, ctype="text/html; charset=utf-8", code=200,
              extra: dict | None = None):
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _log_blind_header(self):
        # simulasi log viewer: Referer berisi payload blind ikut tersimpan
        referer = self.headers.get("Referer") or ""
        if "/c/bx" in referer or "<script" in referer:
            BLIND_STORE.append(referer)

    def do_GET(self):
        self._log_blind_header()
        p = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(p.query, keep_blank_values=True))
        v = q.get("q", q.get("name", q.get("x", q.get("u", ""))))
        if p.path == "/":
            self._send(f"""<html><body><h1>XSS Lab</h1>
            <a href="/search?q=hello">search (rentan)</a>
            <a href="/safe?q=hello">safe (kontrol)</a>
            <a href="/attr?name=hello">attr (rentan)</a>
            <a href="/attr-safe?name=hello">attr-safe (kontrol)</a>
            <a href="/script?x=hello">script (rentan)</a>
            <a href="/comment?x=hello">comment (rentan)</a>
            <a href="/textarea?x=hello">textarea (rentan)</a>
            <a href="/link?u=https://example.com">link href (rentan)</a>
            <a href="/waf?q=hello">waf (filter keyword)</a>
            <a href="/double?q=hello">double-decode</a>
            <a href="/header-echo">header echo (rentan)</a>
            <a href="/dom">dom (indikasi)</a>
            <a href="/dom2">dom postMessage</a>
            <a href="/dom3">dom jquery</a>
            <a href="/dom-safe">dom safe (kontrol)</a>
            <a href="/orphan">input yatim DOM (rentan)</a>
            <a href="/frame-host">iframe host gaya xss-game (rentan di frame)</a>
            <a href="/hidden-param">hidden parameter (rentan bila ?debug=)</a>
            <a href="/postmsg">postMessage DOM (rentan)</a>
            <a href="/storage-page">localStorage DOM (rentan)</a>
            <a href="/cookie-page">cookie reflected (rentan)</a>
            <a href="/deep-attrs">data-*/script mining (rentan)</a>
            <a href="/login">login</a>
            <a href="/admin-blind">admin blind (simulasi)</a>
            <a href="/logout">logout (harus di-skip crawler)</a>
            <form method="POST" action="/comment-post">
              <input type="text" name="name"><input type="submit">
            </form>
            <form method="POST" action="/blind-comment">
              <input type="text" name="name"><input type="submit" value="kirim blind">
            </form>
            <form method="GET" action="/search">
              <input type="search" name="q"><input type="submit">
            </form>
            <script>fetch('/api/search', {{method:'POST'}});</script>
            <div id="stored">{''.join(COMMENTS)}</div>
            </body></html>""")
        elif p.path == "/search":
            self._send(f"<html><body>Hasil untuk: {v}</body></html>")
        elif p.path == "/safe":
            self._send(f"<html><body>Hasil untuk: {html.escape(v)}</body></html>")
        elif p.path == "/title-echo":
            # gaya search engine: query dipantulkan ke <title> sebagai teks
            # ter-escape — marker title TIDAK boleh menganggap ini eksekusi
            self._send(f"<html><head><title>{html.escape(v)} - Lab Search"
                       f"</title></head><body><input value=\""
                       f"{html.escape(v, quote=True)}\">"
                       f"<p>0 hasil</p></body></html>")
        elif p.path == "/frame-host":
            # gaya xss-game level1: halaman utama bersih, target rentan
            # hidup di iframe berparameter
            self._send("<html><body><h1>Level</h1>"
                       "<iframe src=\"/search?q=hello\"></iframe>"
                       "</body></html>")
        elif p.path == "/hidden-param":
            hv = q.get("debug", q.get("search", ""))
            self._send(f"<html><body><p>halaman biasa</p>"
                       f"<div>{hv}</div></body></html>")
        elif p.path == "/postmsg":
            self._send("<html><body><div id=out></div><script>"
                       "addEventListener('message',e=>{"
                       "document.getElementById('out').innerHTML="
                       "typeof e.data==='string'?e.data:(e.data.q||'');});"
                       "</script></body></html>")
        elif p.path == "/storage-page":
            self._send("<html><body><div id=out></div><script>"
                       "document.getElementById('out').innerHTML="
                       "localStorage.getItem('name')||'';"
                       "</script></body></html>")
        elif p.path == "/cookie-page":
            raw = self.headers.get("Cookie") or ""
            lang = ""
            for part in raw.split(";"):
                if part.strip().startswith("lang="):
                    lang = urllib.parse.unquote(part.strip()[5:])
            self._send(f"<html><body>Bahasa: {lang}</body></html>")
        elif p.path == "/deep-attrs":
            self._send("<html><body>"
                       "<div data-url=\"/search?q=hello\"></div>"
                       "<script>const d=new URLSearchParams(location.search)"
                       ".get('debug');fetch('/search?q=fromscript');"
                       "document.body.innerHTML+=d||'';</script>"
                       "</body></html>")
        elif p.path == "/title-normalize":
            # gaya Kagi Maps: query dinormalisasi (quote/plus dibuang)
            # lalu dipantulkan ke <title> + search box sebagai teks.
            # Marker token terpecah akan tersambung lagi di sini;
            # marker char-code tidak boleh terkonfirmasi.
            norm = re.sub(r"['\"+]", "", v)
            self._send(f"<html><head><title>Search: {html.escape(norm)}"
                       f" - Lab Maps</title></head><body>"
                       f"<input value=\"{html.escape(norm, quote=True)}\">"
                       f"</body></html>")
        elif p.path == "/attr":
            self._send(f'<html><body><input value="{v}"></body></html>')
        elif p.path == "/attr-safe":
            self._send(f'<html><body><input value="{html.escape(v, quote=True)}"></body></html>')
        elif p.path == "/script":
            self._send(f"<html><body><script>var a='{v}';</script></body></html>")
        elif p.path == "/comment":
            self._send(f"<html><body><!-- {v} --><p>halo</p></body></html>")
        elif p.path == "/textarea":
            self._send(f"<html><body><textarea>{v}</textarea></body></html>")
        elif p.path == "/link":
            self._send(f'<html><body><a href="{v}">klik</a></body></html>')
        elif p.path == "/waf":
            if WAF_WORDS.search(v):
                self._send("<html><body>403 blocked by WAF</body></html>", code=403)
            else:
                self._send(f"<html><body>Hasil WAF: {v}</body></html>")
        elif p.path == "/double":
            # sink double-decode: hanya nilai yang masih ter-encode yang
            # di-decode lagi lalu dirender raw; nilai raw di-escape
            if "%3C" in v.upper():
                self._send(f"<html><body>{urllib.parse.unquote(v)}</body></html>")
            else:
                self._send(f"<html><body>{html.escape(v)}</body></html>")
        elif p.path == "/header-echo":
            ua = self.headers.get("User-Agent") or ""
            ref = self.headers.get("Referer") or ""
            self._send(f"<html><body>UA: {ua}<br>Referer: {ref}</body></html>")
        elif p.path == "/dom":
            self._send("""<html><body><div id="out"></div><script>
            var data = decodeURIComponent(location.hash.slice(1));
            document.getElementById('out').innerHTML = data;
            </script></body></html>""")
        elif p.path == "/dom2":
            self._send("""<html><body><div id="out"></div><script>
            window.addEventListener('message', function(event) {
              document.getElementById('out').innerHTML = event.data;
            });
            var saved = localStorage.getItem('profile');
            document.write(saved);
            </script></body></html>""")
        elif p.path == "/dom3":
            self._send("""<html><body><div id="out"></div><script>
            var q = new URLSearchParams(location.search).get('q');
            $('#out').html(q);
            var n = window.name;
            document.getElementById('out').insertAdjacentHTML('beforeend', n);
            </script></body></html>""")
        elif p.path == "/dom-safe":
            self._send("""<html><body><div id="out"></div><script>
            document.getElementById('out').textContent = location.hash.slice(1);
            </script></body></html>""")
        elif p.path == "/orphan":
            # input tanpa form + contenteditable: handler JS menulis value
            # ke innerHTML (DOM XSS dari input field, gaya SPA)
            self._send("""<html><body><h1>Orphan input</h1>
            <input type="search" id="q_orphan" name="q_orphan"
                   placeholder="ketik lalu Enter">
            <div id="note" contenteditable="true">catatan</div>
            <div id="out"></div><script>
            var inp = document.getElementById('q_orphan');
            function render(){ document.getElementById('out').innerHTML = inp.value; }
            inp.addEventListener('input', render);
            inp.addEventListener('change', render);
            inp.addEventListener('keydown', function(e){ if(e.key==='Enter') render(); });
            </script></body></html>""")
        elif p.path == "/login":
            self._send("""<html><body><h1>Login lab</h1>
            <form method="POST" action="/login">
              <input type="hidden" name="csrf_token" value="lab-csrf-123">
              <input type="text" name="username">
              <input type="password" name="password">
              <input type="submit" value="Login">
            </form></body></html>""")
        elif p.path == "/dashboard":
            if "session=lab-session" not in (self.headers.get("Cookie") or ""):
                self._send("", code=302, extra={"Location": "/login"})
            else:
                self._send(f"""<html><body><h1>Dashboard</h1>
                <p>welcome admin</p><a href="/logout">logout</a>
                <form method="GET" action="/dashboard-search">
                  <input type="search" name="q"><input type="submit">
                </form><p>q={q.get('q','')}</p></body></html>""")
        elif p.path == "/dashboard-search":
            if "session=lab-session" not in (self.headers.get("Cookie") or ""):
                self._send("", code=302, extra={"Location": "/login"})
            else:
                self._send(f"<html><body>Dashboard hasil: {v}</body></html>")
        elif p.path == "/admin-blind":
            # simulasi panel admin/log viewer yang merender data tersimpan raw
            self._send("<html><body><h1>Admin log</h1>"
                       + "".join(f"<div>{item}</div>" for item in BLIND_STORE)
                       + "</body></html>")
        elif p.path == "/frame-block":
            self._send("<html><head><style>h1{color:blue}</style></head>"
                       "<body><h1>Frame diblokir</h1></body></html>",
                       extra={"X-Frame-Options": "DENY",
                              "Content-Security-Policy":
                                  "frame-ancestors 'self'"})
        elif p.path == "/api/search":
            self._send(json.dumps({"hint": "POST JSON {q, user:{name}}"}),
                       "application/json")
        elif p.path == "/__reset":
            COMMENTS.clear()
            BLIND_STORE.clear()
            self._send("reset ok", "text/plain")
        elif p.path == "/logout":
            self._send("<html><body>logged out (crawler tidak boleh ke sini)</body></html>")
        else:
            self._send("<html><body>404</body></html>", code=404)

    def do_POST(self):
        self._log_blind_header()
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode(errors="replace")
        if self.path in ("/api/search", "/api/safe"):
            try:
                data = json.loads(raw or "{}")
            except json.JSONDecodeError:
                return self._send(json.dumps({"error": "bad json"}),
                                  "application/json", code=400)
            qv = str(data.get("q", ""))
            name = str((data.get("user") or {}).get("name", ""))
            if self.path == "/api/safe":
                qv, name = html.escape(qv), html.escape(name)
            return self._send(json.dumps(
                {"result": f"<div>{qv}</div>", "name": name}),
                "application/json")
        data = dict(urllib.parse.parse_qsl(raw, keep_blank_values=True))
        if self.path == "/comment-post":
            name = data.get("name", "")
            COMMENTS.append(f"<p>{name}</p>")
            self._send(f"<html><body>Terima kasih, {name}</body></html>")
        elif self.path == "/blind-comment":
            # tersimpan, TIDAK direfleksikan ke pengirim (blind)
            BLIND_STORE.append(data.get("name", ""))
            self._send("<html><body>Komentar diterima, menunggu moderasi admin."
                       "</body></html>")
        elif self.path == "/login":
            if (data.get("csrf_token") == "lab-csrf-123"
                    and data.get("username") == "admin"
                    and data.get("password") == "labpass"):
                self._send("", code=302, extra={
                    "Location": "/dashboard",
                    "Set-Cookie": "session=lab-session; Path=/; HttpOnly"})
            else:
                self._send("<html><body>Login gagal"
                           '<form method="POST" action="/login">'
                           '<input type="text" name="username">'
                           '<input type="password" name="password">'
                           "</form></body></html>")
        else:
            self._send("<html><body>404</body></html>", code=404)

    do_PUT = do_POST
    do_PATCH = do_POST


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    print(f"XSS lab di http://127.0.0.1:{port}/ (login admin/labpass, Ctrl+C berhenti)")
    ThreadingHTTPServer(("127.0.0.1", port), Lab).serve_forever()
