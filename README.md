# HEMKEL XSS Hunter v2.4.5

Scanner XSS context-aware + GUI ala [XSSTRON](https://github.com/RenwaX23/XSSTRON),
dibangun ulang tanpa Electron usang. Python **stdlib-only**: jalan di
Windows / Linux / macOS tanpa `pip install` (Playwright hanya untuk mode
verifikasi browser opsional).

> Hanya untuk target dalam scope izin ujimu (program bug bounty / lab sendiri).
> Payload benign `alert/confirm(token)`; blind callback hanya mencatat
> token/domain/title — **tidak mencuri cookie/data**.

## Fitur

- **Reflected/stored XSS** GET, POST form, **JSON body API** (semua leaf
  nested/list diuji, method POST/PUT/PATCH), dan **via header**
  (User-Agent, Referer, X-Forwarded-For/Host, X-Original-URL,
  Accept-Language, + header custom).
- **Probe konteks** sebelum payload: HTML text, atribut quoted/unquoted,
  href, JS string/code/template/comment, HTML comment, textarea/title/style,
  JSON value. Karakter breakout yang ter-encode = bukan finding.
- **Bypass WAF/filter agresif** (`--waf-bypass`): varian tag/event
  (details/ontoggle, select/input autofocus, svg animate, video/audio,
  mXSS math/style, iframe srcdoc), case/slash/tab separator,
  confirm/backtick, entity parens, javascript: URI obfuscation,
  data: URI, JS comment/concat/unicode-escape/Function constructor,
  dan **double-encoding** untuk sink yang decode dua kali.
- **Polyglot** multi-konteks (`--polyglot`) dan **payload custom**
  (`--payload` / `--payload-file` / textarea GUI, placeholder `{TOKEN}`).
  Polyglot/custom wajib terefleksi verbatim agar jadi finding (anti
  false-positive dari refleksi ter-escape).
- **Blind XSS** (`--blind-url`): payload script-callback + img beacon per
  parameter/header yang belum terkonfirmasi, **callback server bawaan**
  (`blind-server`), cek hit otomatis (`--blind-admin-url` + `--blind-wait`)
  atau manual dari GUI. Script hit = eksekusi JS terbukti
  (`BLIND-CONFIRMED`), img hit saja = render terbukti
  (`BLIND-RENDER-CONFIRMED`), belum ada hit = `BLIND-SENT` (bukan finding).
- **Login otomatis** akun test sendiri (`--login-url` + kredensial via env):
  form + CSRF hidden field diambil otomatis, sesi cookie dipakai crawl/scan.
  Captcha/MFA **tidak** di-bypass — dilaporkan terblokir, pakai cookie env.
  Form login tidak diinjeksi (anti lockout), field CSRF dilewati.
- **DOM diperkuat**: 14 source (location.*, document.URL/referrer/cookie,
  window.name, postMessage event.data, local/sessionStorage,
  URLSearchParams, history.state) × 23 sink (innerHTML/outerHTML,
  document.write, insertAdjacentHTML, eval, Function, setTimeout string,
  srcdoc, jQuery html/append/$(), createContextualFragment, DOMParser,
  setAttribute href/src/on*, location assignment/assign, window.open,
  React dangerouslySetInnerHTML, Vue v-html, Svelte {@html},
  Angular [innerHTML]/bypassSecurityTrust) dengan **confidence**
  high (source/tainted-var langsung masuk sink) / medium / low,
  deteksi sanitizer (DOMPurify dll) yang menurunkan confidence,
  postMessage tanpa origin check, dan discovery endpoint API dari JS
  (fetch/axios/ajax/XHR) sebagai kandidat `--json`.
- **GUI lokal ala XSSTRON** (`gui.py`): address bar, back/forward/reload,
  auto-scan saat browse, tab Findings/Mass/Settings/Log, temuan live +
  tombol Buka/Preview PoC, Stop, download laporan, cek callback blind.
  **Preview otomatis**: backend cek `X-Frame-Options`/CSP `frame-ancestors`;
  bila framing diizinkan halaman dimuat langsung seperti browser normal
  (CSS/JS/cookie/storage jalan), bila diblokir backend fetch HTML dan
  menyajikannya sebagai dokumen preview terpisah ber-CSP longgar +
  sandbox origin-opaque + tiket sekali pakai (token GUI tidak masuk URL
  preview) sehingga CSS/JS eksternal tetap termuat. Plus mode
  langsung/proxy manual, lebar device (mobile/tablet/desktop), dan zoom.
- Laporan `report.md` / `report.json` / `report.html` (payload di-escape),
  evidence teknik/encoding/snippet, reproduksi URL PoC / curl form/JSON/header.
  Kredensial, cookie, dan token admin tidak pernah masuk laporan/status.

## Verdict

| Verdict | Arti |
|---|---|
| `EXECUTION-CONFIRMED` | Alert benar-benar muncul di headless Chromium |
| `BLIND-CONFIRMED` | Callback hit dari eksekusi JS (script/fetch) |
| `BLIND-RENDER-CONFIRMED` | Callback hit img saja (render HTML terbukti) |
| `REFLECTION-CONFIRMED` | Payload verbatim/varian utuh di konteks executable |
| `BLIND-SENT` | Payload blind terkirim, **menunggu callback — bukan finding** |
| `DOM-INDICATION` | Source×sink statis + confidence; buktikan manual |
| Observasi | Ter-encode/terfilter/endpoint 404 — bukan finding |

## GUI full browser (Electron, ala XSSTRON)

Browser Chromium sungguhan — bukan iframe/preview: tab, omnibox +
pencarian, back/forward/reload, bookmark, history, find-in-page, zoom,
DevTools, User-Agent switcher, proxy (Burp/mitmproxy), sesi cookie/storage
normal terpisah dari Chrome utama.

**Flow ala XSSTRON**: buka web lewat GUI → GUI otomatis mendeteksi semua
permukaan injeksi di halaman aktif (parameter query, DOM `location.hash`,
form + input field, input tanpa form/SPA, contenteditable, link
berparameter, indikasi sink DOM — terlihat di tab **Surface**) → payload
marker di-inject satu per satu di webview tersembunyi sesi yang sama →
eksekusi JS terkonfirmasi dari perubahan `document.title` → **XSS alert
langsung di-trigger otomatis di window PoC**, tanpa bukti manual.
Toggle toolbar: `auto-scan` (engine Python: crawl, WAF bypass, blind,
header, JSON), `⚡ auto-inject`, `💥 auto-trigger PoC` (maks 6 window per
halaman, 1 per permukaan). Form login/password dan action
logout/delete tidak pernah di-inject; POST form yang kamu submit saat
browsing juga tertangkap dan di-scan (field sensitif dibuang).
Temuan live di sidebar Findings/Surface/Mass/Settings/History/Log,
notifikasi desktop saat finding terkonfirmasi. Backend scanner Python
dijalankan otomatis oleh Electron.

```bash
cd electron
npm install   # sekali saja, unduh Electron
npm start
```

Syarat: Node.js + Python 3.10+ di PATH (atau env `HEMKEL_PYTHON`).
Di Windows pakai `py`/`python` otomatis terdeteksi.

## GUI web lokal (tanpa Electron)

```bash
python3 lab/vulnerable_lab.py 8765   # terminal 1 (login lab: admin/labpass)
python3 xss_hunter.py blind-server   # terminal 2 (opsional, untuk blind)
python3 gui.py                       # terminal 3, browser terbuka otomatis
```

Di GUI buka `http://127.0.0.1:8765/`, aktifkan di Settings sesuai kebutuhan:
bypass WAF + polyglot (default on), header XSS, payload custom, template
JSON, login otomatis, blind callback `http://127.0.0.1:8890` + admin URL
sama + token dari terminal blind-server.

Keamanan GUI: bind `127.0.0.1` saja, token acak per-run wajib di semua API,
Host allowlist anti DNS-rebinding, Origin check anti CSRF, CSP ketat, data
temuan dirender via `textContent`. URL ber-token di terminal = kunci akses,
jangan dibagikan. Preview proxy hanya GET HTML maks 2MB; cookie preview
hanya diteruskan ke target bila kamu mengisinya.

## CLI

```bash
# dasar + agresif
python3 xss_hunter.py https://target.example/ --waf-bypass --polyglot --header-xss

# payload custom
python3 xss_hunter.py "https://target.example/search?q=x" \
  --payload '<details open ontoggle=confirm(`{TOKEN}`)>' \
  --payload-file payloads.txt

# JSON API (template diterapkan ke semua URL target — arahkan ke endpoint API)
python3 xss_hunter.py https://target.example/api/search \
  --json '{"q":"test","user":{"name":"x"}}' --json-method POST

# login otomatis (kredensial via env, bukan argumen)
HEMKEL_XSS_USER=akun-test HEMKEL_XSS_PASS='...' \
python3 xss_hunter.py https://target.example/dashboard \
  --login-url https://target.example/login --login-success-text dashboard

# blind XSS: jalankan callback, lalu scan dengan callback + cek hit
python3 xss_hunter.py blind-server --port 8890
HEMKEL_BLIND_ADMIN_TOKEN='<token dari blind-server>' \
python3 xss_hunter.py https://target.example/ --header-xss \
  --blind-url http://127.0.0.1:8890 \
  --blind-admin-url http://127.0.0.1:8890 --blind-wait 30
```

Untuk target internet, callback harus bisa dijangkau browser admin/korban:
jalankan blind-server di belakang domain/tunnel HTTPS milikmu dan pakai URL
publik itu di `--blind-url` (template `{TOKEN}` juga didukung untuk layanan
callback lain, mis. `https://cb.example/c/{TOKEN}.js`). Admin token `/hits`
jangan dibagikan; blind-server default bind `127.0.0.1`.

Opsi lain: `--scope`, `--depth`, `--max-pages`, `--max-requests` (budget;
mode agresif butuh budget lebih besar), `--delay`, `--header`, `--data`,
`--param`, `--no-crawl`, `--cookie-env`, `--browser`, `--insecure`.
Exit code `1` bila ada finding terkonfirmasi (BLIND-SENT saja = `0`).

## Auto-update

Tool tidak menelepon server siapa pun secara bawaan. Auto-update aktif
setelah kamu menunjuk URL `update.json` di hosting pilihanmu (paling mudah
GitHub Releases):

1. Buat rilis bertanda tangan (di mesin pembuat rilis, private key tidak
   pernah masuk paket tool):
   ```bash
   HEMKEL_XSS_SIGNING_KEY=/path/private.key python3 make_release.py \
     --zip-url https://github.com/USER/REPO/releases/latest/download/hemkel-xss.zip \
     --notes "catatan rilis"
   ```
2. Upload `dist/hemkel-xss.zip` + `dist/update.json` sebagai asset release.
3. Di tool: GUI Settings → Auto-update → isi
   `https://github.com/USER/REPO/releases/latest/download/update.json`,
   atau CLI:
   ```bash
   python3 xss_hunter.py --update-url https://.../update.json
   python3 xss_hunter.py --check-update    # exit 2 bila ada versi baru
   python3 xss_hunter.py --self-update
   python3 xss_hunter.py --rollback        # kembali ke backup sebelum update
   ```

GUI mengecek otomatis saat dibuka (bisa dimatikan) dan menampilkan
notifikasi + tombol **Update sekarang**; auto-apply hanya bila kamu
mengaktifkannya sendiri. Setiap update wajib lolos verifikasi tanda tangan
Ed25519 (public key tertanam di `updater.py`) + SHA-256 zip + allowlist
file — manifest/zip yang diubah pihak lain ditolak, file lama di-backup
ke `.update-backup/`, konfigurasi update-mu tidak tertimpa. Setelah update
terpasang, restart GUI/CLI. HTTPS wajib (http hanya localhost untuk tes).

## Batasan jujur

- Mode `--browser` belum teruji end-to-end di VM pembuat (download Chromium
  gagal); jalur fallback teruji. Uji pertama lawan lab lokal. Tanpa browser,
  CSP ketat bisa memblokir payload yang terefleksi.
- Blind hanya terkonfirmasi bila callback benar-benar kena hit; payload
  blind juga dikirim ke parameter yang refleksinya ter-encode (render admin
  bisa beda encoding) — `BLIND-SENT` di endpoint aman itu noise yang
  disengaja, bukan klaim finding.
- Login otomatis: form HTML standar saja. SSO/OAuth, captcha, MFA, dan
  login JSON API belum didukung (pakai cookie env).
- Preview proxy bukan browser penuh: interaksi lanjutan, POST navigation,
  dan resource yang butuh sesi login scanner tidak ikut; mode langsung
  tetap tersedia. Bukan Electron.
- DOM masih analisis statis (taint sederhana satu script), bukan eksekusi
  SPA; confidence bukan bukti. Stored XSS dicek di halaman form/action +
  jalur blind, bukan seluruh aplikasi.
- Multipart/file upload dan header injection ke backend lain belum diuji.
  Klasifikasi konteks aproksimasi state-machine, bukan parser browser penuh.

## Tes

```bash
python3 -m unittest discover -s tests -v   # 40 tes Python
node tests/test_electron_utils.js          # util GUI Electron
cd electron && npm run check               # sintaks main/preload/renderer
```

Lab (`lab/vulnerable_lab.py`, login `admin/labpass`) menyediakan permukaan
rentan HTML/atribut/href/JS/comment/textarea/POST stored, WAF keyword,
double-decode, JSON API, login+dashboard, header echo, blind comment +
admin log, DOM postMessage/jQuery/storage, plus kontrol aman
(`/safe`, `/attr-safe`, `/api/safe`, `/dom-safe`) yang harus **tidak**
jadi finding terkonfirmasi — termasuk di mode agresif penuh.


## Deep crawl + deep auto-inject (v2.4.0)

Membuka satu halaman saja cukup — permukaan di dalam halaman ikut diburu
tanpa paste URL manual (kasus xss-game level1: target hidup di iframe
`/level1/frame?query=1`):

- **Iframe/frame**: src berparameter di-inject langsung; dokumen
  same-origin direkursi (form/input di dalam frame ikut diuji),
  cross-origin tetap diuji sebagai URL.
- **URL dalam**: `data-*`, meta refresh/og, formaction, embed/object,
  img/script/link berparameter, dan URL hasil mining script inline
  (fetch/XHR/endpoint) masuk antrian crawl + inject.
- **Hidden parameter**: nama parameter yang dibaca JS
  (`searchParams.get('x')`, `getParameter('x')`, kunci JSON tertanam)
  plus wordlist parameter umum (q/query/search/debug/redirect/lang/…)
  ditambahkan sebagai parameter baru dan di-inject; backend memprobe
  canary dulu dan mendedupe sink alias.
- **Field hidden** non-sensitif (redirect/ref/lang/id) diuji; CSRF/token
  tetap dilewati. Input yatim hidden juga.
- **Segmen path, postMessage** (string + object ke halaman dan iframe),
  **localStorage/sessionStorage keys** dan **cookie** non-sensitif:
  payload ditanam lalu reload, dibersihkan setelah job selesai.
- **Backend crawl**: iframe/data-*/script-mining masuk antrian,
  `robots.txt` + `sitemap.xml` dibaca untuk permukaan tersembunyi.
  Matikan dengan `--no-deep` (CLI) bila target sensitif request.

Batas per halaman GUI: maks 120 job deep inject; backend: maks 160
target hidden-parameter per scan, tetap tunduk budget request.

## Akurasi popup + payload agresif (v2.4.1)

- Marker auto-inject dibangun via `String.fromCharCode(...)`: payload
  hanya berisi angka kode karakter, tanpa token/potongannya. Aplikasi
  yang menormalisasi query (quote/plus dibuang) lalu memantulkannya ke
  title/search history sebagai teks (kasus Kagi Maps) tidak bisa lagi
  merekonstruksi token — false positive kelas itu mati. Regresi lab:
  `/title-normalize` = 0 exec, 0 popup.
- Window PoC dibuat tersembunyi dan hanya ditampilkan saat dialog
  alert `HEMKEL-XSS` benar-benar muncul di window itu sendiri (satu
  eksekusi, alert masih terbuka untuk user). Dialog tidak muncul
  dalam 9 detik = window ditutup tanpa pernah terlihat.
- Payload unik agresif baru: `base64-eval`, `base64-img`,
  `details-ontoggle`, `autofocus-input`, `svg-animate`,
  `video-onerror`, `math-mxss`, `iframe-srcdoc`, `data-uri-object`.
  Plan inject diperluas: hash 7 payload, query 7, form 5,
  frame/deep-URL/mined-hidden dapat varian base64,
  orphan/postMessage/storage/cookie dapat varian tambahan,
  cap 160 job/halaman di 3 webview paralel.
- Teruji Electron: `/title-normalize` 0 exec 0 popup; `/frame-host`
  3 EXECUTION-CONFIRMED (termasuk payload base64-eval) + 1 window PoC
  terverifikasi dialog.

## Mass / Findings / Bersihkan (v2.4.2)

- Mass scan maks **50 URL** (satu per baris, duplikat dibuang, baris
  berlebih dipotong dengan catatan Log). Budget request/halaman
  diskalakan mengikuti jumlah URL (`min(5000, N×150)` request,
  `min(200, N×6)` halaman) agar URL terakhir tetap teruji.
- Klik manual Mass/Scan tidak lagi ditelan dedupe auto-scan dan
  mengambil prioritas antrian depan; bila scan lain berjalan, status
  menampilkan antrian secara eksplisit.
- **Bersihkan** kini permanen untuk job aktif: poll status tidak
  menghidupkan lagi kartu/badge yang dibersihkan; findings scan
  berikutnya tampil normal.
- Status auto-inject tidak tertimpa poll backend scan; status akhir
  berbunyi "scan selesai · confirmed X · blind-sent Y · DOM Z".
- Teruji Electron: mass tepat 50 URL selesai (50 halaman, 113
  request, 2 REFLECTION-CONFIRMED sink unik), Bersihkan tetap kosong
  setelah 3 detik, auto-crawl/auto-scan/auto-inject di `/frame-host`
  menghasilkan 7 EXECUTION-CONFIRMED + 2 window PoC terverifikasi,
  backend auto-scan selesai confirmed 1.

## Settings sederhana (v2.4.3)

Menu Settings hanya menampilkan dua hal: **Payload custom** (satu per
baris, placeholder `{TOKEN}`, maks 20, langsung dipakai scan
berikutnya) dan **Blind XSS** (callback URL, admin URL, admin token,
tunggu callback). Semua kontrol lain berjalan dengan default agresif
di belakang layar: bypass WAF + polyglot aktif, deep crawl aktif,
auto-update cek + pasang otomatis saat GUI dibuka (restart GUI untuk
memakai versi baru). Teruji Electron: panel Settings hanya berisi
custom payload + blind XSS; scan lab dengan custom payload + blind
callback menghasilkan 1 REFLECTION-CONFIRMED + 24 BLIND-SENT.
