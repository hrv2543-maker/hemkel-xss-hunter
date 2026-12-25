// Tes util GUI Electron: node tests/test_electron_utils.js
"use strict";
const assert = require("assert");
const U = require("../electron/lib/utils.js");

// omnibox
assert.strictEqual(U.normalizeOmnibox("example.com/search?q=1"),
  "https://example.com/search?q=1");
assert.strictEqual(U.normalizeOmnibox("localhost:8765/"),
  "http://localhost:8765/");
assert.strictEqual(U.normalizeOmnibox("127.0.0.1:8765"),
  "http://127.0.0.1:8765");
assert.strictEqual(U.normalizeOmnibox("https://kagi.com/"),
  "https://kagi.com/");
assert.strictEqual(U.normalizeOmnibox("xss payload polyglot"),
  "https://duckduckgo.com/?q=xss%20payload%20polyglot");
assert.strictEqual(U.normalizeOmnibox("javascript:alert(1)"), "");
assert.strictEqual(U.normalizeOmnibox("data:text/html,<script>"), "");
assert.strictEqual(U.normalizeOmnibox("file:///etc/passwd"), "");
assert.strictEqual(U.normalizeOmnibox(""), "");

// scannable
assert.strictEqual(U.isScannableUrl("https://a.example/"), true);
assert.strictEqual(U.isScannableUrl("about:blank"), false);
assert.strictEqual(U.isScannableUrl("javascript:alert(1)"), false);

// POST capture sanitizer: field sensitif => buang total
assert.strictEqual(U.sanitizePostBody("q=hello&page=1"), "q=hello&page=1");
assert.strictEqual(U.sanitizePostBody("username=a&password=rahasia"), null);
assert.strictEqual(U.sanitizePostBody("q=x&csrf_token=abc"), null);
assert.strictEqual(U.sanitizePostBody("otp=123456"), null);
assert.strictEqual(U.sanitizePostBody(""), null);
assert.strictEqual(U.sanitizePostBody("q=" + "a".repeat(9000)), null);

assert.strictEqual(U.hostOf("https://a.example:8443/x"), "a.example:8443");
assert.strictEqual(U.verdictKind("BLIND-CONFIRMED"), "exec");
assert.strictEqual(U.verdictKind("DOM-INDICATION"), "dom");
assert.strictEqual(U.verdictKind("REFLECTION-CONFIRMED"), "refl");

// auto-inject: payload marker + perencanaan job dari inventory DOM
const payloads = U.markerPayloads("HEMKELXSSABC123");
// regresi false positive Kagi/Kagi Maps: query dipantulkan ke <title>/
// search history sebagai teks, bahkan dinormalisasi (quote/plus dibuang
// sehingga potongan token tersambung). Payload marker karena itu hanya
// berisi kode karakter: tidak mengandung token, potongannya, maupun
// substring "HEMKEL" sama sekali.
for (const p of payloads) {
  assert.ok(!p.payload.includes("HEMKEL"),
    "payload " + p.name + " mengandung substring token: " + p.payload);
  const normalized = p.payload.replace(/['"+]/g, "");
  assert.ok(!normalized.includes("HEMKELXSSABC123"),
    "payload " + p.name + " ternormalisasi merekonstruksi token");
}
// simulasi title hasil pantulan teks payload != token; hasil eksekusi = token
const reflectedTitle = payloads[0].payload.replace(/['"+]/g, "") + " - Maps";
assert.ok(!reflectedTitle.includes("HEMKELXSSABC123"));
const setExpr = payloads[0].payload.match(/document\.title=(.+?)"/)[1];
assert.strictEqual(eval(setExpr), "HEMKELXSSABC123");
assert.ok(payloads[0].alertPayload.includes("alert('HEMKEL-XSS')"));
assert.strictEqual(
  U.buildInjectUrl("https://a.example/p?q=1#x", { kind: "hash" }, "<svg>"),
  "https://a.example/p?q=1#%3Csvg%3E");
assert.ok(U.buildInjectUrl("https://a.example/p?q=1",
  { kind: "query", param: "q" }, "<svg>").includes("q=%3Csvg%3E"));

const jobs = U.planInjectJobs({
  url: "http://127.0.0.1:8765/search?q=hello",
  queryParams: ["q"],
  forms: [
    { index: 0, action: "http://127.0.0.1:8765/comment-post",
      method: "POST", hasPassword: false,
      fields: [{ name: "name", type: "text" },
               { name: "csrf_token", type: "hidden" }] },
    { index: 1, action: "http://127.0.0.1:8765/login", method: "POST",
      hasPassword: true,
      fields: [{ name: "username", type: "text" },
               { name: "password", type: "password" }] },
    { index: 2, action: "http://127.0.0.1:8765/logout", method: "POST",
      hasPassword: false, fields: [{ name: "x", type: "text" }] },
  ],
  orphanInputs: [
    { name: "q_orphan", id: "q_orphan", type: "search" },
    { name: "note", id: "note", type: "contenteditable" },
    { name: "api_key", id: "", type: "text" },
  ],
  linksWithParams: [
    { href: "http://127.0.0.1:8765/attr?name=hello", params: ["name"] },
    { href: "http://127.0.0.1:8765/attr?name=lagi", params: ["name"] },
  ],
}, "HEMKELXSSABC123");
const kinds = {};
for (const j of jobs) kinds[j.kind] = (kinds[j.kind] || 0) + 1;
assert.strictEqual(kinds.hash, 7, JSON.stringify(kinds));
assert.strictEqual(kinds.query, 7);
assert.strictEqual(kinds.form, 5); // hanya field name, login+logout skip
assert.strictEqual(kinds.orphan, 6); // 2 input x 3 payload, api_key skip
assert.strictEqual(kinds.link, 2); // dedupe link sama, html+base64
assert.ok(jobs.every((j) => !j.payload.includes("alert(")),
  "payload marker tidak boleh alert (memblokir)");
assert.ok(jobs.filter((j) => j.pocUrl)
  .every((j) => decodeURIComponent(j.pocUrl).includes("alert(") ||
    decodeURIComponent(j.pocUrl).includes("atob(")));

// retokenize per job: payload+URL dibangun ulang dengan token baru terpecah
for (const job of jobs) {
  const re = U.retokenizeJob(job, "HEMKELXSSZZZ999J7");
  assert.ok(!re.payload.includes("HEMKELXSSZZZ999J7"),
    "retokenized payload mengandung token utuh");
  const expr = re.payload.match(/document\.title=(String\.fromCharCode\([\d,]+\))/);
  if (expr) assert.strictEqual(eval(expr[1]), "HEMKELXSSZZZ999J7",
    "eksekusi payload retokenized harus menghasilkan token job");
  if (job.kind === "query" || job.kind === "link" || job.kind === "hash") {
    assert.ok(!decodeURIComponent(re.url).includes("HEMKELXSSABC123"),
      "URL retokenized masih mengandung token lama");
  }
}

console.log("electron utils: semua assert PASS");

// --- deep crawl v2.4: iframe, deepUrls, hidden param, path, postMessage,
// storage, cookie, field hidden ---
const deepInv = {
  url: "https://target.test/level1", queryParams: [], hash: "",
  forms: [{ index: 0, action: "https://target.test/go", method: "GET",
    hasPassword: false,
    fields: [{ name: "redirect", type: "hidden" },
             { name: "csrf_token", type: "hidden" }] }],
  orphanInputs: [], linksWithParams: [],
  frames: [{ src: "https://target.test/level1/frame?query=1",
    queryParams: ["query"],
    forms: [{ index: 0, action: "https://target.test/level1/frame",
      method: "GET", hasPassword: false,
      fields: [{ name: "query", type: "text" }] }],
    orphanInputs: [{ name: "fq", id: "fq", type: "text" }] }],
  deepUrls: [{ href: "https://target.test/search?q=hello",
    params: ["q"], source: "data-url" }],
  minedParams: ["debug"], storageKeys: ["name"], cookieNames: ["lang"],
};
const deepJobs = U.planInjectJobs(deepInv, "HEMKELXSSABC123");
const deepKinds = new Set(deepJobs.map((j) => j.kind));
for (const k of ["hash", "form", "frame", "deepurl", "hidden", "path",
                 "postmessage", "storage", "cookie"]) {
  assert.ok(deepKinds.has(k), "deep job kind hilang: " + k);
}
const frameJob = deepJobs.find((j) => j.kind === "frame");
assert.ok(decodeURIComponent(frameJob.url).includes("/level1/frame?query="),
  "iframe param harus di-inject tanpa paste URL manual");
assert.ok(deepJobs.some((j) => j.kind === "form" && j.param === "redirect"),
  "field hidden non-sensitif harus diuji");
assert.ok(!deepJobs.some((j) => j.param === "csrf_token"),
  "field csrf hidden tetap dilewati");
assert.ok(deepJobs.some((j) => j.kind === "hidden" && j.param === "debug"),
  "hidden param hasil mining harus diuji");
assert.ok(deepJobs.filter((j) => j.kind === "hidden").length >= 20,
  "wordlist hidden parameter harus jalan");
assert.ok(deepJobs.length <= 160, "cap deep jobs");
// retokenize semua kind deep: payload tidak mengandung token utuh,
// URL query/path dibangun ulang dengan token job
for (const job of deepJobs) {
  const re = U.retokenizeJob(job, "HEMKELXSSZZZ999J7");
  assert.ok(!re.payload.includes("HEMKELXSSZZZ999J7"));
  if (["frame", "deepurl", "hidden", "path"].includes(job.kind)) {
    assert.ok(!decodeURIComponent(re.url).includes("HEMKELXSSABC123"),
      job.kind + " URL masih token lama: " + re.url);
  }
}
console.log("deep crawl jobs:", deepJobs.length,
  [...deepKinds].join(","));

// payload agresif base64/unik: decode harus menghasilkan set/alert persis
const b64 = U.markerPayloads("HEMKELXSSABC123")
  .find((x) => x.name === "base64-eval");
assert.ok(b64, "payload base64-eval hilang");
const b64Body = b64.payload.match(/atob\('([A-Za-z0-9+/=]+)'\)/)[1];
assert.ok(Buffer.from(b64Body, "base64").toString()
  .startsWith("document.title=String.fromCharCode("));
const b64Alert = b64.alertPayload.match(/atob\('([A-Za-z0-9+/=]+)'\)/)[1];
assert.strictEqual(Buffer.from(b64Alert, "base64").toString(),
  "alert('HEMKEL-XSS')");
for (const name of ["details-ontoggle", "autofocus-input", "svg-animate",
    "video-onerror", "math-mxss", "iframe-srcdoc", "data-uri-object",
    "base64-img"]) {
  assert.ok(U.markerPayloads("HEMKELXSSABC123")
    .some((x) => x.name === name), "payload unik hilang: " + name);
}
console.log("aggressive payloads: base64 + unik PASS");
