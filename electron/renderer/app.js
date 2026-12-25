// Renderer GUI browser HEMKEL: tab + webview Chromium sungguhan,
// auto-scan navigasi & POST tertangkap, sidebar temuan/settings/history/log.
// Semua data temuan dirender via textContent (GUI tidak kena XSS target).
"use strict";

const $ = (id) => document.getElementById(id);
const U = window.HemkelUtils;
const PARTITION = "persist:hemkel-xss";

let backend = { baseUrl: "", token: "", error: "" };
let tabs = [];
let activeTabId = null;
let tabSeq = 0;
let jobId = null;
let pollTimer = null;
let lastFindingCount = -1;
let scanQueue = [];
let scanning = false;
const scannedRecently = new Map(); // url+post -> timestamp (anti scan dobel)
// auto-inject (deteksi parameter/DOM/input lalu inject payload marker)
let backendFindings = [];
let injectFindings = [];
let injectQueue = [];
let injecting = false;
let testWebview = null;
let lastInventory = null;
const injectedRecently = new Map(); // url tanpa hash -> timestamp

const history = loadJson("hemkel-history", []);
const bookmarks = loadJson("hemkel-bookmarks", []);

function loadJson(key, fallback) {
  try { return JSON.parse(localStorage.getItem(key)) || fallback; }
  catch (e) { return fallback; }
}
function saveJson(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); } catch (e) {}
}
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}
function setStatus(msg, spin) {
  const s = $("stState");
  s.textContent = msg;
  s.className = spin ? "spin" : "";
}
function logObs(text) {
  const box = $("obsList");
  if (box.querySelector(".empty")) box.replaceChildren();
  box.prepend(el("div", "obs", new Date().toLocaleTimeString() + " · " + text));
}

// ---------------------------------------------------------------- backend
async function api(path, opts) {
  if (!backend.baseUrl) throw new Error(backend.error || "backend scanner belum siap");
  opts = opts || {};
  opts.headers = Object.assign(
    { "X-HEMKEL-Token": backend.token, "Content-Type": "application/json" },
    opts.headers || {});
  const r = await fetch(backend.baseUrl + path, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

function scannerSettings() {
  return {
    depth: +$("setDepth").value, max_pages: +$("setPages").value,
    max_requests: +$("setReq").value, delay: +$("setDelay").value,
    no_crawl: $("setNoCrawl").checked, browser: $("setBrowser").checked,
    insecure: $("setInsecure").checked,
    scope: $("setScope").value.split(",").map((s) => s.trim()).filter(Boolean),
    cookie: $("setCookie").value,
    waf_bypass: $("setWaf").checked, polyglot: $("setPolyglot").checked,
    header_xss: $("setHeaderXss").checked,
    custom_payloads: $("setCustom").value.split("\n")
      .map((s) => s.trim()).filter(Boolean),
    json_body: $("setJson").value.trim(),
    json_method: $("setJsonMethod").value,
    login_url: $("setLoginUrl").value.trim(),
    login_username: $("setLoginUser").value.trim(),
    login_password: $("setLoginPass").value,
    login_success_text: $("setLoginSuccess").value.trim(),
    blind_url: $("setBlindUrl").value.trim(),
    blind_admin_url: $("setBlindAdmin").value.trim(),
    blind_admin_token: $("setBlindToken").value,
    blind_wait: +$("setBlindWait").value,
  };
}

async function startScan(urls, postData) {
  const key = urls.join("|") + "||" + (postData || "");
  const now = Date.now();
  if (now - (scannedRecently.get(key) || 0) < 15000) return;
  scannedRecently.set(key, now);
  scanQueue.push({ urls, postData });
  pumpScanQueue();
}

async function pumpScanQueue() {
  if (scanning || !scanQueue.length) return;
  scanning = true;
  const { urls, postData } = scanQueue.shift();
  try {
    setStatus("scanning " + urls.join(", "), true);
    const body = Object.assign({ urls }, scannerSettings());
    if (postData) body.post_data = postData;
    const r = await api("/api/scan", { method: "POST", body: JSON.stringify(body) });
    $("setLoginPass").value = "";
    jobId = r.job;
    lastFindingCount = -1;
    $("stopScanBtn").disabled = false;
    ["dlMd", "dlJson", "dlHtml"].forEach((id) => { $(id).disabled = true; });
    await pollUntilDone();
  } catch (e) {
    setStatus("scan gagal: " + e.message);
    logObs("scan gagal: " + e.message);
  } finally {
    scanning = false;
    $("stopScanBtn").disabled = true;
    pumpScanQueue();
  }
}

function pollUntilDone() {
  return new Promise((resolve) => {
    const tick = async () => {
      if (!jobId) return resolve();
      try {
        const s = await api("/api/status?job=" + encodeURIComponent(jobId));
        renderStatus(s);
        if (s.findings.length !== lastFindingCount || s.state !== "running") {
          const grew = s.findings.length > Math.max(lastFindingCount, 0);
          lastFindingCount = s.findings.length;
          backendFindings = s.findings;
          renderAllFindings();
          if (grew && s.state === "running") {
            const conf = s.findings.filter((f) =>
              f.verdict.includes("CONFIRMED")).length;
            if (conf) notify("HEMKEL XSS Hunter",
              conf + " finding terkonfirmasi — cek panel Findings");
          }
        }
        renderObs(s.observations);
        if (s.state === "running") {
          pollTimer = setTimeout(tick, 700);
        } else {
          if (s.has_report) {
            ["dlMd", "dlJson", "dlHtml"].forEach((id) => { $(id).disabled = false; });
          }
          if (s.state === "done" && !s.findings.length) {
            setStatus("selesai — NO CONFIRMED FINDINGS pada permukaan yang diuji");
          }
          resolve();
        }
      } catch (e) {
        setStatus("poll gagal: " + e.message);
        resolve();
      }
    };
    tick();
  });
}

function renderStatus(s) {
  const conf = s.findings.filter((f) =>
    ["REFLECTION-CONFIRMED", "EXECUTION-CONFIRMED", "BLIND-CONFIRMED",
     "BLIND-RENDER-CONFIRMED"].includes(f.verdict)).length;
  const blind = s.findings.filter((f) => f.verdict === "BLIND-SENT").length;
  const dom = s.findings.filter((f) => f.verdict === "DOM-INDICATION").length;
  setStatus(s.state === "running"
    ? "scanning " + s.targets.join(", ")
    : s.state + (s.error ? ": " + s.error : ""), s.state === "running");
  $("stCounts").textContent =
    `halaman ${s.pages} · parameter ${s.params_done}/${s.params_total} · ` +
    `request ${s.requests} · confirmed ${conf} · blind-sent ${blind} · DOM ${dom}` +
    (s.login && s.login !== "tidak diminta" ? " · login: " + s.login : "");
  const badge = $("badge");
  const total = s.findings.length + injectFindings.length;
  badge.textContent = total;
  badge.hidden = !total;
}

function notify(title, body) {
  try {
    if (window.Notification && Notification.permission === "granted") {
      new Notification(title, { body });
    } else if (window.Notification && Notification.permission === "default") {
      Notification.requestPermission();
    }
  } catch (e) {}
}

async function copyText(t, btn) {
  try { await navigator.clipboard.writeText(t); }
  catch (e) {
    const ta = document.createElement("textarea");
    ta.value = t; document.body.appendChild(ta); ta.select();
    document.execCommand("copy"); ta.remove();
  }
  const old = btn.textContent;
  btn.textContent = "tersalin ✓";
  setTimeout(() => { btn.textContent = old; }, 1200);
}

function renderFindings(findings) {
  const box = $("findingsList");
  box.replaceChildren();
  if (!findings.length) {
    box.appendChild(el("p", "empty",
      "Belum ada temuan pada scan ini. Cek tab Log untuk observasi."));
    return;
  }
  for (const f of findings) {
    const kind = U.verdictKind(f.verdict);
    const card = el("div", "card " + kind);
    card.appendChild(el("div", "verdict " + kind,
      f.verdict + " · " + f.type + " XSS"));
    card.appendChild(el("div", "meta",
      f.method + " param=" + (f.param || "-") + " konteks=" + f.context +
      (f.interaction_required ? " · butuh interaksi" : " · auto-exec")));
    card.appendChild(el("div", "meta", f.url));
    card.appendChild(el("code", "payload", f.payload));
    card.appendChild(el("div", "meta",
      f.severity_candidate + " · eksekusi: " + f.browser_execution));
    const row = el("div", "row");
    const pocUrl = f.poc_url ||
      (f.method === "GET" && f.type !== "dom" ? f.url : "");
    if (pocUrl) {
      const poc = el("button", "primary", "▶ PoC window");
      poc.onclick = () => window.hemkel.openPoc(pocUrl);
      row.appendChild(poc);
      const tab = el("button", "", "Buka di tab");
      tab.onclick = () => newTab(pocUrl, true);
      row.appendChild(tab);
    }
    const cp = el("button", "", "Salin payload");
    cp.onclick = () => copyText(f.payload, cp);
    row.appendChild(cp);
    const cr = el("button", "", "Salin reproduksi");
    cr.onclick = () => copyText(f.reproduction, cr);
    row.appendChild(cr);
    card.appendChild(row);
    box.appendChild(card);
  }
}

function renderObs(obs) {
  const box = $("obsList");
  box.replaceChildren();
  if (!obs.length) {
    box.appendChild(el("p", "empty", "Tidak ada observasi."));
    return;
  }
  for (const o of obs) {
    box.appendChild(el("div", "obs",
      [o.url, o.param, o.context, o.note].filter(Boolean).join(" · ")));
  }
}

// ------------------------------------------------------------ auto-inject
// Flow ala XSSTRON: buka web di GUI -> GUI mendeteksi semua permukaan
// (parameter query, DOM hash, form, input field, input yatim,
// contenteditable, link berparameter) -> inject payload marker satu per
// satu di webview tersembunyi sesi yang sama -> eksekusi JS terkonfirmasi
// dari perubahan document.title -> XSS alert langsung di-trigger otomatis
// di window PoC. Bukan bukti manual.
const INVENTORY_SCRIPT = `(() => {
  const skip = new Set(['password','file','submit','button','checkbox',
    'radio','image','reset','hidden']);
  const forms = [...document.forms].map((f, index) => ({
    index, action: f.action || location.href,
    method: (f.method || 'GET').toUpperCase(),
    hasPassword: !!f.querySelector('input[type=password]'),
    fields: [...f.querySelectorAll('input,textarea,select')]
      .map(el => ({ name: el.name || '', id: el.id || '',
        type: (el.type || el.tagName).toLowerCase() }))
      .filter(x => x.name)
  }));
  const orphanInputs = [...document.querySelectorAll(
      'input,textarea,select,[contenteditable]')]
    .filter(el => !el.closest('form'))
    .map(el => ({ name: el.name || '', id: el.id || '',
      type: el.isContentEditable ? 'contenteditable'
        : (el.type || el.tagName).toLowerCase() }))
    .filter(x => (x.name || x.id) && !skip.has(x.type));
  const linksWithParams = [...document.querySelectorAll('a[href]')]
    .map(a => { try { const u = new URL(a.href);
      return { href: u.href, params: [...u.searchParams.keys()] }; }
      catch (e) { return null; } })
    .filter(x => x && x.params.length &&
      (x.href.startsWith('http://') || x.href.startsWith('https://')))
    .slice(0, 60);
  const html = document.documentElement.innerHTML.slice(0, 300000);
  const sinks = ['innerHTML','outerHTML','document.write',
    'insertAdjacentHTML','eval(','dangerouslySetInnerHTML','v-html',
    'bypassSecurityTrust','DOMPurify','textContent']
    .filter(s => html.includes(s));
  return {
    url: location.href, title: document.title,
    queryParams: [...new URLSearchParams(location.search).keys()],
    hash: location.hash, forms, orphanInputs, linksWithParams, sinks,
    inputCount: document.querySelectorAll('input,textarea,select').length
  };
})()`;

function renderAllFindings() {
  renderFindings([...injectFindings, ...backendFindings]);
  const badge = $("badge");
  const total = injectFindings.length + backendFindings.length;
  badge.textContent = total;
  badge.hidden = !total;
}

function renderSurface(inv, jobCount) {
  const box = $("surfaceList");
  box.replaceChildren();
  const add = (title, lines) => {
    box.appendChild(el("h3", "", title));
    if (!lines.length) {
      box.appendChild(el("p", "empty", "— tidak ada"));
      return;
    }
    for (const line of lines) box.appendChild(el("div", "obs", line));
  };
  box.appendChild(el("div", "obs",
    "Halaman: " + inv.url + " · total input field: " + inv.inputCount +
    " · job auto-inject direncanakan: " + jobCount));
  add("Parameter query", inv.queryParams.map((p) => "?" + p));
  add("DOM hash", ["location.hash" + (inv.hash ? " = " + inv.hash : " (kosong, tetap diuji)")]);
  add("Form + input field", inv.forms.flatMap((f) =>
    f.fields.map((x) => f.method + " " + f.action + " · " + x.name +
      " (" + x.type + ")" + (f.hasPassword ? " · form login, dilewati" : ""))));
  add("Input tanpa form / contenteditable",
    inv.orphanInputs.map((x) => (x.name || x.id) + " (" + x.type + ")"));
  add("Link berparameter", inv.linksWithParams.slice(0, 20)
    .map((l) => l.href));
  add("Indikasi sink DOM di halaman", inv.sinks);
}

async function detectSurface(tab) {
  const inv = await tab.webview.executeJavaScript(INVENTORY_SCRIPT, true);
  lastInventory = inv;
  return inv;
}

let autoTriggerCount = 0;
const triggeredSurfaces = new Set(); // 1 window PoC per permukaan
function triggerScriptFor(job) {
  const payload = JSON.stringify(job.alertPayload);
  if (job.kind === "form") {
    return `(() => { const f = document.forms[${job.formIndex}];
      if (!f) return; const el = f.elements[${JSON.stringify(job.fieldName)}];
      if (!el) return; el.focus(); el.value = ${payload};
      el.dispatchEvent(new Event('input', {bubbles:true}));
      el.dispatchEvent(new Event('change', {bubbles:true}));
      if (f.requestSubmit) f.requestSubmit(); else f.submit(); })()`;
  }
  if (job.kind === "orphan") {
    return `(() => { const el = ${job.inputId
        ? `document.getElementById(${JSON.stringify(job.inputId)})`
        : `document.querySelector('[name=${JSON.stringify(job.inputName)}]')`};
      if (!el) return; el.focus();
      if (el.isContentEditable) el.textContent = ${payload};
      else el.value = ${payload};
      el.dispatchEvent(new Event('input', {bubbles:true}));
      el.dispatchEvent(new Event('change', {bubbles:true}));
      el.dispatchEvent(new KeyboardEvent('keydown',
        {key:'Enter', bubbles:true})); })()`;
  }
  return "";
}

function addInjectFinding(job, token) {
  const key = job.label + "|" + job.payloadName;
  if (injectFindings.some((f) => f._key === key)) return;
  const finding = {
    _key: key,
    verdict: "EXECUTION-CONFIRMED", type: job.type, method: job.method,
    param: job.param, context: job.label + " · payload " + job.payloadName,
    url: job.pocUrl || job.url, poc_url: job.pocUrl || "",
    payload: job.alertPayload, interaction_required: false,
    severity_candidate: "High candidate — eksekusi JS terkonfirmasi " +
      "otomatis di Chromium (marker title " + token + ")",
    browser_execution: "confirmed_auto_inject",
    reproduction: "Auto-inject GUI: " + job.label + "\nPayload marker: " +
      job.payload + "\nPayload alert: " + job.alertPayload +
      (job.pocUrl ? "\nPoC URL: " + job.pocUrl
                  : "\nIsi field " + job.param + " di " + job.url +
                    " dengan payload alert lalu submit/Enter."),
  };
  injectFindings.unshift(finding);
  renderAllFindings();
  notify("💥 XSS terpicu otomatis", job.label);
  logObs("EXECUTION-CONFIRMED auto-inject: " + job.label);
  // 💥 auto-trigger diantrekan dan di-flush setelah antrian inject halaman
  // ini selesai: trigger form stored menyimpan payload alert di target,
  // dan alert tersimpan itu akan memblokir webview tes job berikutnya
  // bila window PoC dibuka di tengah antrian.
  const surfaceKey = job.kind + "|" + job.param + "|" +
    job.url.split(/[?#]/)[0];
  if ($("autoTrigger").checked && autoTriggerCount < 6 &&
      !triggeredSurfaces.has(surfaceKey)) {
    triggeredSurfaces.add(surfaceKey);
    autoTriggerCount++;
    pendingTriggers.push(job);
    setStatus("💥 XSS terkonfirmasi: " + job.label +
      " — window PoC dibuka otomatis setelah antrian inject selesai");
  } else {
    setStatus("💥 XSS terkonfirmasi: " + job.label +
      " (auto-trigger mati/batas popup, pakai tombol PoC)");
  }
}

let pendingTriggers = [];

// Gate akurasi popup: window PoC HANYA dibuka setelah payload alert
// dibuktikan memicu dialog JS sungguhan. Verifikasi jalan di webview
// tersembunyi sesi yang sama; main process mendengarkan
// Page.javascriptDialogOpening dan melaporkan dialognya. Syarat lolos:
// dialog muncul DAN pesannya mengandung marker HEMKEL-XSS. Marker title
// saja tidak cukup untuk membuka popup, dan dialog lain (cookie banner
// dsb.) tidak dihitung.
const dialogWaiters = new Map();
if (window.hemkel && window.hemkel.onPocDialog) {
  window.hemkel.onPocDialog((d) => {
    const waiter = dialogWaiters.get(d.webContentsId);
    if (waiter && String(d.message || "").includes("HEMKEL-XSS")) {
      waiter(d);
    }
  });
}

function verifyAlertTrigger(job) {
  return new Promise((resolve) => {
    const wv = document.createElement("webview");
    wv.setAttribute("partition", PARTITION);
    // src awal wajib: tanpa navigasi pertama guest tidak attach dan
    // did-attach tidak pernah fire (deadlock sampai timeout)
    wv.setAttribute("src", "about:blank");
    wv.style.cssText =
      "position:absolute;left:-10000px;top:0;width:1100px;height:760px;";
    let settled = false;
    let wcId = null;
    const finish = (ok, reason) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (wcId !== null) dialogWaiters.delete(wcId);
      try { wv.remove(); } catch (e) {}
      resolve({ ok, reason: reason || "" });
    };
    const timer = setTimeout(() => finish(false, "timeout 8s tanpa dialog"), 8000);
    wv.addEventListener("did-attach", async () => {
      try {
        wcId = wv.getWebContentsId();
        dialogWaiters.set(wcId, () => finish(true, "dialog terverifikasi"));
        const watching = await window.hemkel.watchDialogs(wcId);
        if (!watching) return finish(false, "watch-dialogs gagal");
        if (job.pocUrl) {
          wv.loadURL(job.pocUrl).catch(() => {});
        } else {
          // abaikan did-finish-load about:blank awal; script trigger
          // hanya jalan di halaman target sebenarnya
          const onLoad = () => {
            let current = "";
            try { current = wv.getURL(); } catch (e) {}
            if (!current || current === "about:blank") return;
            wv.removeEventListener("did-finish-load", onLoad);
            wv.executeJavaScript(triggerScriptFor(job), true)
              .catch(() => {});
          };
          wv.addEventListener("did-finish-load", onLoad);
          wv.loadURL(job.url).catch(() => {});
        }
      } catch (e) { finish(false, "error: " + e.message); }
    }, { once: true });
    $("browserArea").appendChild(wv);
  });
}

async function flushPendingTriggers() {
  const jobs = pendingTriggers;
  pendingTriggers = [];
  if (!jobs.length) return;
  setStatus("memverifikasi alert PoC (" + jobs.length +
    " kandidat) — window PoC hanya dibuka bila dialog benar-benar muncul…");
  let opened = 0;
  for (const job of jobs) {
    // satu retry untuk kegagalan transien (guest/debugger), syarat
    // dialog sungguhan tidak dilonggarkan
    let result = await verifyAlertTrigger(job);
    if (!result.ok) {
      await new Promise((r) => setTimeout(r, 600));
      result = await verifyAlertTrigger(job);
    }
    const verified = result.ok;
    if (verified) {
      opened++;
      if (job.pocUrl) window.hemkel.openPoc(job.pocUrl);
      else window.hemkel.openPoc(job.url, triggerScriptFor(job));
      logObs("PoC alert TERVERIFIKASI dialog: " + job.label);
    } else {
      logObs("PoC alert TIDAK terpicu saat verifikasi (" + result.reason +
        "), window tidak dibuka: " + job.label);
    }
  }
  setStatus(opened
    ? "💥 " + opened + " XSS terverifikasi alert-nya, window PoC dibuka" +
      (opened < jobs.length
        ? " (" + (jobs.length - opened) + " kandidat tidak terpicu, " +
          "popup ditahan)" : "")
    : "marker terkonfirmasi tapi alert PoC tidak terpicu — " +
      "window PoC tidak dibuka");
}

function ensureTestWebview() {
  if (testWebview) return testWebview;
  testWebview = document.createElement("webview");
  testWebview.setAttribute("partition", PARTITION);
  testWebview.style.cssText =
    "position:absolute;left:-10000px;top:0;width:1100px;height:760px;";
  $("browserArea").appendChild(testWebview);
  return testWebview;
}

function runInjectJob(job, token) {
  return new Promise((resolve) => {
    const wv = ensureTestWebview();
    let settled = false;
    let acted = job.kind !== "form" && job.kind !== "orphan";
    const startedAt = Date.now();
    const finish = (hit) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      // job timeout penuh biasanya dialog alert tersimpan memblokir guest:
      // buang webview tes agar job berikutnya mulai dari guest bersih
      if (!hit && Date.now() - startedAt > 6500 && testWebview === wv) {
        try { wv.remove(); } catch (e) {}
        testWebview = null;
      }
      wv.removeEventListener("page-title-updated", onTitle);
      wv.removeEventListener("did-finish-load", onLoad);
      wv.removeEventListener("did-stop-loading", onLoad);
      wv.removeEventListener("did-navigate-in-page", onLoad);
      wv.removeEventListener("did-fail-load", onFail);
      resolve(hit);
    };
    const onTitle = (e) => {
      if (e.title && e.title.includes(token)) finish(true);
    };
    let loadSeen = false;
    const onLoad = async () => {
      if (loadSeen) return;
      loadSeen = true;
      if (!acted) {
        acted = true;
        try {
          await wv.executeJavaScript(triggerScriptFor(
            { ...job, alertPayload: job.payload }), true);
        } catch (e) { /* halaman berubah saat submit: wajar */ }
        setTimeout(() => finish(false), 2200);
      } else {
        setTimeout(() => finish(false), 1200);
      }
    };
    const onFail = (e) => { if (e.isMainFrame && e.errorCode !== -3) {
      setTimeout(() => finish(false), 800); } };
    const timer = setTimeout(() => finish(false), 7000);
    wv.addEventListener("page-title-updated", onTitle);
    wv.addEventListener("did-finish-load", onLoad);
    // hash-only navigation tidak memicu did-finish-load; dua sinyal ini
    // mencegah job hash menunggu timeout penuh
    wv.addEventListener("did-stop-loading", onLoad);
    wv.addEventListener("did-navigate-in-page", onLoad);
    wv.addEventListener("did-fail-load", onFail);
    try {
      // URL sama dengan job sebelumnya (form/input berulang): reload paksa
      // agar event load tetap datang
      if (wv.getURL && wv.getURL() === job.url) wv.reload();
      else wv.src = job.url;
    } catch (e) {
      try { wv.src = job.url; } catch (e2) { finish(false); }
    }
  });
}

async function pumpInjectQueue() {
  if (injecting) return;
  injecting = true;
  $("stopScanBtn").disabled = false;
  let done = 0;
  const total = injectQueue.length;
  while (injectQueue.length) {
    const { job, token } = injectQueue.shift();
    done++;
    setStatus("⚡ auto-inject " + done + "/" + total + ": " + job.label, true);
    const hit = await runInjectJob(job, token);
    if (hit) addInjectFinding(job, token);
  }
  injecting = false;
  if (!scanning) $("stopScanBtn").disabled = true;
  const hadTriggers = pendingTriggers.length > 0;
  flushPendingTriggers();
  if (!hadTriggers) {
    setStatus(injectFindings.length
      ? "auto-inject selesai — " + injectFindings.length +
        " eksekusi XSS terkonfirmasi"
      : "auto-inject selesai — tidak ada eksekusi terkonfirmasi di permukaan ini");
  }
}

async function autoInjectTab(tab, force) {
  if (!tab || !U.isScannableUrl(tab.url)) return;
  const key = tab.url.split("#")[0];
  if (!force && Date.now() - (injectedRecently.get(key) || 0) < 60000) return;
  injectedRecently.set(key, Date.now());
  let inv;
  try {
    inv = await detectSurface(tab);
  } catch (e) {
    logObs("deteksi permukaan gagal: " + e.message);
    return;
  }
  const token = "HEMKELXSS" +
    Math.random().toString(36).slice(2, 10).toUpperCase();
  const jobs = U.planInjectJobs(inv, token);
  renderSurface(inv, jobs.length);
  logObs("permukaan " + inv.url + ": " + inv.queryParams.length +
    " param query, " + inv.forms.length + " form, " +
    inv.orphanInputs.length + " input yatim, " +
    inv.linksWithParams.length + " link berparam -> " +
    jobs.length + " job inject");
  if (!$("autoInject").checked && !force) return;
  autoTriggerCount = 0;
  triggeredSurfaces.clear();
  // token unik PER JOB: token sama untuk semua job membuat title tidak
  // berubah pada eksekusi berikutnya (event hilang) dan payload marker
  // tersimpan dari job sebelumnya bisa mengatribusi hit ke job yang salah
  injectQueue.push(...jobs.map((job, i) => {
    const jobToken = token + "J" + i;
    return { job: U.retokenizeJob(job, jobToken), token: jobToken };
  }));
  pumpInjectQueue();
}

// ------------------------------------------------------------------- tabs
function activeTab() {
  return tabs.find((t) => t.id === activeTabId) || null;
}

function newTab(url, activate) {
  const id = ++tabSeq;
  const webview = document.createElement("webview");
  webview.setAttribute("partition", PARTITION);
  webview.setAttribute("allowpopups", "");
  webview.dataset.tabId = String(id);
  const tab = { id, title: "Tab baru", url: "", webview, loading: false,
                zoom: 1 };
  tabs.push(tab);
  $("webviews").appendChild(webview);
  wireWebview(tab);
  if (url) navigateTab(tab, url);
  if (activate !== false) activateTab(id);
  renderTabs();
  return tab;
}

function closeTab(id) {
  const idx = tabs.findIndex((t) => t.id === id);
  if (idx === -1) return;
  const [tab] = tabs.splice(idx, 1);
  tab.webview.remove();
  if (!tabs.length) {
    newTab("", true);
    return;
  }
  if (activeTabId === id) {
    activateTab(tabs[Math.min(idx, tabs.length - 1)].id);
  }
  renderTabs();
}

function activateTab(id) {
  activeTabId = id;
  for (const t of tabs) {
    t.webview.classList.toggle("on", t.id === id);
  }
  const tab = activeTab();
  if (tab) {
    $("omnibox").value = tab.url || "";
    updateChrome(tab);
  }
  renderTabs();
}

function renderTabs() {
  const box = $("tabs");
  box.replaceChildren();
  for (const tab of tabs) {
    const node = el("div", "tab" + (tab.id === activeTabId ? " on" : ""));
    node.appendChild(el("span", tab.loading ? "spin" : "",
      tab.loading ? "⟳" : "🌐"));
    node.appendChild(el("span", "tTitle", tab.title || tab.url || "Tab baru"));
    const close = el("button", "tClose", "✕");
    close.title = "Tutup tab";
    close.onclick = (e) => { e.stopPropagation(); closeTab(tab.id); };
    node.appendChild(close);
    node.title = tab.url || "Tab baru";
    node.onclick = () => activateTab(tab.id);
    node.onauxclick = (e) => { if (e.button === 1) closeTab(tab.id); };
    box.appendChild(node);
  }
}

function navigateTab(tab, url) {
  tab.url = url;
  tab.title = U.hostOf(url) || url;
  $("loadError").hidden = true;
  const ua = $("setUa").value;
  try {
    if (ua && tab.webview.setUserAgent) tab.webview.setUserAgent(ua);
  } catch (e) {}
  tab.webview.src = url;
  if (tab.id === activeTabId) {
    $("omnibox").value = url;
    updateChrome(tab);
  }
  renderTabs();
}

function updateChrome(tab) {
  const url = tab.url || "";
  $("startPage").hidden = !!url;
  $("schemeIcon").textContent = url.startsWith("https://") ? "🔒"
    : url.startsWith("http://") ? "⚠️" : "⌂";
  $("schemeIcon").title = url.startsWith("https://") ? "HTTPS"
    : url.startsWith("http://") ? "HTTP (tidak terenkripsi)" : "";
  $("stUrl").textContent = url;
  $("stZoom").textContent = Math.round((tab.zoom || 1) * 100) + "%";
  $("bookmarkBtn").textContent =
    bookmarks.some((b) => b.url === url) ? "★" : "☆";
  try {
    $("backBtn").disabled = !(tab.webview.canGoBack && tab.webview.canGoBack());
    $("fwdBtn").disabled =
      !(tab.webview.canGoForward && tab.webview.canGoForward());
  } catch (e) {}
  $("reloadBtn").hidden = tab.loading;
  $("stopLoadBtn").hidden = !tab.loading;
}

function pushHistory(url, title) {
  if (!U.isScannableUrl(url)) return;
  const existing = history.findIndex((h) => h.url === url);
  if (existing !== -1) history.splice(existing, 1);
  history.unshift({ url, title: title || url, time: Date.now() });
  history.length = Math.min(history.length, 300);
  saveJson("hemkel-history", history);
  renderHistory();
}

function renderHistory() {
  const box = $("historyList");
  box.replaceChildren();
  if (!history.length) {
    box.appendChild(el("p", "empty", "History kosong."));
    return;
  }
  for (const h of history.slice(0, 100)) {
    const b = el("button", "histItem", (h.title || h.url) + " — " + h.url);
    b.title = h.url;
    b.onclick = () => { const t = activeTab(); if (t) navigateTab(t, h.url); };
    box.appendChild(b);
  }
}

function renderBookmarks() {
  const bar = $("bookmarksBar");
  bar.replaceChildren();
  bar.hidden = !bookmarks.length;
  for (const b of bookmarks) {
    const btn = el("button", "", "★ " + (b.title || U.hostOf(b.url)));
    btn.title = b.url;
    btn.onclick = () => { const t = activeTab(); if (t) navigateTab(t, b.url); };
    btn.oncontextmenu = (e) => {
      e.preventDefault();
      const i = bookmarks.findIndex((x) => x.url === b.url);
      if (i !== -1) bookmarks.splice(i, 1);
      saveJson("hemkel-bookmarks", bookmarks);
      renderBookmarks();
      const t = activeTab();
      if (t) updateChrome(t);
    };
    bar.appendChild(btn);
  }
}

function wireWebview(tab) {
  const wv = tab.webview;
  const onNavigate = (e) => {
    if (!e.isMainFrame && e.isMainFrame !== undefined) return;
    tab.url = e.url || tab.url;
    if (tab.id === activeTabId) {
      $("omnibox").value = tab.url;
      updateChrome(tab);
    }
    renderTabs();
    if (U.isScannableUrl(tab.url)) {
      pushHistory(tab.url, tab.title);
      if ($("autoScan").checked) startScan([tab.url]);
    }
  };
  wv.addEventListener("did-navigate", onNavigate);
  wv.addEventListener("did-navigate-in-page", (e) => {
    if (e.isMainFrame) {
      tab.url = e.url;
      if (tab.id === activeTabId) {
        $("omnibox").value = tab.url;
        updateChrome(tab);
      }
      // SPA route berubah: deteksi + inject ulang permukaan baru
      clearTimeout(tab._injectTimer);
      tab._injectTimer = setTimeout(() => autoInjectTab(tab), 900);
    }
  });
  wv.addEventListener("page-title-updated", (e) => {
    tab.title = e.title || tab.title;
    renderTabs();
    pushHistory(tab.url, tab.title);
  });
  wv.addEventListener("did-start-loading", () => {
    tab.loading = true;
    if (tab.id === activeTabId) updateChrome(tab);
    renderTabs();
  });
  wv.addEventListener("did-stop-loading", () => {
    tab.loading = false;
    if (tab.id === activeTabId) updateChrome(tab);
    renderTabs();
    // flow XSSTRON: halaman selesai dimuat -> deteksi semua permukaan
    // -> auto-inject -> auto-trigger PoC bila eksekusi terkonfirmasi
    if ($("autoInject").checked) autoInjectTab(tab);
    else if (tab.id === activeTabId && U.isScannableUrl(tab.url)) {
      detectSurface(tab)
        .then((inv) => renderSurface(inv,
          U.planInjectJobs(inv, "TOKEN").length))
        .catch(() => {});
    }
  });
  wv.addEventListener("did-fail-load", (e) => {
    if (e.errorCode === -3 || !e.isMainFrame) return; // aborted
    const box = $("loadError");
    box.hidden = false;
    box.textContent = "Gagal memuat " + (e.validatedURL || tab.url) +
      " — " + (e.errorDescription || ("kode " + e.errorCode)) +
      ". Cek koneksi/proxy, atau buka di browser sistem.";
  });
  wv.addEventListener("new-window", (e) => {
    e.preventDefault();
    if (U.isScannableUrl(e.url)) newTab(e.url, true);
  });
  wv.addEventListener("found-in-page", (e) => {
    const r = e.result || {};
    $("findCount").textContent = r.matches
      ? (r.activeMatchOrdinal || 0) + "/" + r.matches : "tidak ada";
  });
  wv.addEventListener("zoom-changed", (e) => {
    tab.zoom = e.newZoomFactor || tab.zoom;
    if (tab.id === activeTabId) updateChrome(tab);
  });
}

// ----------------------------------------------------------------- events
function goFromOmnibox() {
  const url = U.normalizeOmnibox($("omnibox").value, $("setEngine").value);
  const tab = activeTab();
  if (!url || !tab) {
    setStatus("URL tidak valid / skema tidak diizinkan dari omnibox");
    return;
  }
  navigateTab(tab, url);
}

$("omnibox").addEventListener("keydown", (e) => {
  if (e.key === "Enter") goFromOmnibox();
});
$("backBtn").onclick = () => { const t = activeTab(); if (t) t.webview.goBack(); };
$("fwdBtn").onclick = () => { const t = activeTab(); if (t) t.webview.goForward(); };
$("reloadBtn").onclick = () => { const t = activeTab(); if (t && t.url) t.webview.reload(); };
$("stopLoadBtn").onclick = () => { const t = activeTab(); if (t) t.webview.stop(); };
$("homeBtn").onclick = () => {
  const t = activeTab();
  if (t) { t.url = ""; t.title = "Tab baru"; t.webview.src = "about:blank";
           $("omnibox").value = ""; updateChrome(t); renderTabs(); }
};
$("newTabBtn").onclick = () => newTab("", true);
$("bookmarkBtn").onclick = () => {
  const t = activeTab();
  if (!t || !U.isScannableUrl(t.url)) return;
  const i = bookmarks.findIndex((b) => b.url === t.url);
  if (i !== -1) bookmarks.splice(i, 1);
  else bookmarks.push({ url: t.url, title: t.title || t.url });
  saveJson("hemkel-bookmarks", bookmarks);
  renderBookmarks();
  updateChrome(t);
};
$("scanBtn").onclick = () => {
  const t = activeTab();
  if (t && U.isScannableUrl(t.url)) {
    scannedRecently.delete(t.url + "||");
    startScan([t.url]);
  } else setStatus("buka halaman http/https dulu untuk di-scan");
};
$("stopScanBtn").onclick = async () => {
  scanQueue = [];
  injectQueue = [];
  try { await api("/api/stop", { method: "POST", body: "{}" }); } catch (e) {}
  setStatus("menghentikan scan…", true);
};
$("findingsToggle").onclick = () => $("sidebar").classList.toggle("hidden");
$("menuBtn").onclick = () => {
  $("sidebar").classList.remove("hidden");
  switchSide("settings");
};
$("devtoolsBtn").onclick = () => {
  const t = activeTab();
  if (t && t.webview.openDevTools) t.webview.openDevTools();
};
document.querySelectorAll("[data-quick]").forEach((b) => {
  b.onclick = () => { const t = activeTab(); if (t) navigateTab(t, b.dataset.quick); };
});
$("quickSettings").onclick = () => $("menuBtn").click();

function switchSide(name) {
  document.querySelectorAll(".sideTab").forEach((t) =>
    t.classList.toggle("on", t.dataset.side === name));
  document.querySelectorAll(".sidePanel").forEach((p) =>
    p.classList.toggle("on", p.id === "side-" + name));
}
document.querySelectorAll(".sideTab").forEach((t) => {
  t.onclick = () => switchSide(t.dataset.side);
});

$("massBtn").onclick = () => {
  const urls = $("massText").value.split("\n").map((s) => s.trim())
    .filter(Boolean)
    .map((s) => U.normalizeOmnibox(s, $("setEngine").value))
    .filter((u) => U.isScannableUrl(u))
    .slice(0, 50);
  if (!urls.length) return setStatus("isi URL mass scan dulu");
  switchSide("findings");
  startScan(urls);
};
$("clearFindingsBtn").onclick = () => {
  lastFindingCount = 0;
  backendFindings = [];
  injectFindings = [];
  renderAllFindings();
};
$("surfaceRefreshBtn").onclick = async () => {
  const t = activeTab();
  if (!t || !U.isScannableUrl(t.url)) return setStatus("buka halaman dulu");
  const inv = await detectSurface(t);
  renderSurface(inv, U.planInjectJobs(inv, "TOKEN").length);
  setStatus("permukaan terdeteksi: " + inv.queryParams.length +
    " param, " + inv.forms.length + " form, " +
    inv.orphanInputs.length + " input yatim");
};
$("injectNowBtn").onclick = () => {
  const t = activeTab();
  if (t) { switchSide("findings"); autoInjectTab(t, true); }
};
$("clearHistoryBtn").onclick = () => {
  history.length = 0;
  saveJson("hemkel-history", history);
  renderHistory();
};
$("blindCheckBtn").onclick = async () => {
  if (!jobId) return setStatus("belum ada scan untuk dicek callback-nya");
  const admin = $("setBlindAdmin").value.trim() || $("setBlindUrl").value.trim();
  if (!admin) return setStatus("isi Blind admin URL di Settings");
  try {
    const s = await api("/api/blind-check", { method: "POST",
      body: JSON.stringify({ job: jobId, blind_admin_url: admin,
        blind_admin_token: $("setBlindToken").value }) });
    lastFindingCount = s.findings.length;
    backendFindings = s.findings;
    renderAllFindings();
    setStatus(s.upgraded
      ? "blind terkonfirmasi: " + s.upgraded + " finding naik verdict"
      : "belum ada hit callback untuk token scan ini");
  } catch (e) { setStatus("cek callback gagal: " + e.message); }
};

function download(fmt) {
  if (!jobId) return;
  fetch(backend.baseUrl + "/api/report?format=" + fmt + "&job=" +
        encodeURIComponent(jobId),
        { headers: { "X-HEMKEL-Token": backend.token } })
    .then((r) => r.blob())
    .then((b) => {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(b);
      a.download = "report." + fmt;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    })
    .catch((e) => setStatus("download gagal: " + e.message));
}
$("dlMd").onclick = () => download("md");
$("dlJson").onclick = () => download("json");
$("dlHtml").onclick = () => download("html");

// browser settings
$("proxyApplyBtn").onclick = async () => {
  try {
    await window.hemkel.setProxy($("setProxy").value.trim());
    setStatus($("setProxy").value.trim()
      ? "proxy diterapkan: " + $("setProxy").value.trim()
      : "proxy dimatikan (koneksi langsung)");
    const t = activeTab();
    if (t && t.url) t.webview.reload();
  } catch (e) { setStatus("proxy gagal: " + e.message); }
};
$("clearSessionBtn").onclick = async () => {
  await window.hemkel.clearSession();
  setStatus("cookie + cache sesi HEMKEL dihapus");
  const t = activeTab();
  if (t && t.url) t.webview.reload();
};
$("restartBackendBtn").onclick = async () => {
  setStatus("restart backend scanner…", true);
  backend = await window.hemkel.restartBackend();
  showBackendState();
  setStatus(backend.baseUrl ? "backend scanner siap" : "backend gagal: " + backend.error);
};
$("setUa").onchange = () => {
  const t = activeTab();
  if (t && t.url) navigateTab(t, t.url);
};

// find in page
function findInPage(forward) {
  const t = activeTab();
  const q = $("findInput").value;
  if (!t || !q) return;
  t.webview.findInPage(q, { forward: forward !== false, findNext: true });
}
$("findInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") findInPage(!e.shiftKey);
  if (e.key === "Escape") $("findBar").hidden = true;
});
$("findNext").onclick = () => findInPage(true);
$("findPrev").onclick = () => findInPage(false);
$("findClose").onclick = () => {
  $("findBar").hidden = true;
  const t = activeTab();
  if (t && t.webview.stopFindInPage) t.webview.stopFindInPage("clearSelection");
};

// keyboard shortcuts
document.addEventListener("keydown", (e) => {
  const mod = e.ctrlKey || e.metaKey;
  const t = activeTab();
  if (mod && e.key.toLowerCase() === "t") { e.preventDefault(); newTab("", true); }
  else if (mod && e.key.toLowerCase() === "w") {
    e.preventDefault(); if (t) closeTab(t.id);
  } else if (mod && e.key.toLowerCase() === "l") {
    e.preventDefault(); $("omnibox").focus(); $("omnibox").select();
  } else if (mod && e.key.toLowerCase() === "r") {
    e.preventDefault(); if (t && t.url) t.webview.reload();
  } else if (mod && e.key.toLowerCase() === "f") {
    e.preventDefault(); $("findBar").hidden = false; $("findInput").focus();
  } else if (mod && (e.key === "=" || e.key === "+")) {
    e.preventDefault();
    if (t) { t.zoom = Math.min(3, (t.zoom || 1) + 0.1);
             t.webview.setZoomFactor(t.zoom); updateChrome(t); }
  } else if (mod && e.key === "-") {
    e.preventDefault();
    if (t) { t.zoom = Math.max(0.25, (t.zoom || 1) - 0.1);
             t.webview.setZoomFactor(t.zoom); updateChrome(t); }
  } else if (mod && e.key === "0") {
    e.preventDefault();
    if (t) { t.zoom = 1; t.webview.setZoomFactor(1); updateChrome(t); }
  } else if (e.altKey && e.key === "ArrowLeft") {
    e.preventDefault(); if (t) t.webview.goBack();
  } else if (e.altKey && e.key === "ArrowRight") {
    e.preventDefault(); if (t) t.webview.goForward();
  }
});

// POST tertangkap dari main process
window.hemkel.onCapturedPost(({ url, body }) => {
  if (!$("autoScan").checked || !$("setCapturePost").checked) return;
  if (!U.isScannableUrl(url)) return;
  const clean = U.sanitizePostBody(body);
  if (!clean) {
    logObs("POST ke " + url + " dilewati (field sensitif/kosong)");
    return;
  }
  logObs("POST tertangkap: " + url + " (" +
    [...new URLSearchParams(clean).keys()].join(", ") + ") — scan…");
  startScan([url], clean);
});

// ------------------------------------------------------------------ update
function updateNote(msg) { $("updateState").textContent = msg; }
async function saveUpdateConfig() {
  const cfg = await api("/api/update-config", { method: "POST",
    body: JSON.stringify({ update_url: $("setUpdateUrl").value.trim(),
      auto_check: $("setAutoCheck").checked,
      auto_apply: $("setAutoApply").checked }) });
  updateNote("Versi terpasang: v" + cfg.current +
    (cfg.update_url ? " · URL update tersimpan" : " · update nonaktif"));
  return cfg;
}
async function applyUpdate() {
  updateNote("mengunduh + memverifikasi tanda tangan rilis…");
  const r = await api("/api/update-apply", { method: "POST", body: "{}" });
  updateNote(r.message);
  setStatus(r.message);
  $("updateApplyBtn").disabled = true;
  if (r.updated) notify("HEMKEL XSS Hunter", r.message);
}
async function checkUpdate(autoApply) {
  try {
    const info = await api("/api/update-check", { method: "POST", body: "{}" });
    updateNote(info.message + (info.notes ? " — " + info.notes : ""));
    $("updateApplyBtn").disabled = !info.update_available;
    if (info.update_available) {
      setStatus("⬆ " + info.message + " (Settings → Update sekarang)");
      notify("Update HEMKEL tersedia", info.message);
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

function showBackendState() {
  $("backendState").textContent = backend.baseUrl
    ? "Backend scanner siap di " + backend.baseUrl
    : "Backend scanner tidak jalan: " + (backend.error || "tidak diketahui") +
      " — browsing tetap bisa, scanning nonaktif.";
}

// -------------------------------------------------------------------- init
(async () => {
  renderHistory();
  renderBookmarks();
  newTab("", true);
  backend = await window.hemkel.backendInfo();
  showBackendState();
  if (!backend.baseUrl) {
    setStatus("backend scanner tidak jalan — lihat Settings → Restart backend");
    return;
  }
  try {
    const cfg = await api("/api/update-config");
    $("setUpdateUrl").value = cfg.update_url || "";
    $("setAutoCheck").checked = !!cfg.auto_check;
    $("setAutoApply").checked = !!cfg.auto_apply;
    updateNote("Versi terpasang: v" + cfg.current +
      (cfg.update_url ? "" : " · URL update belum diset"));
    if (cfg.auto_check && cfg.update_url) await checkUpdate(cfg.auto_apply);
  } catch (e) {
    updateNote("status update tidak terbaca: " + e.message);
  }
})();
