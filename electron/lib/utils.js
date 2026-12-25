// Util murni GUI Electron HEMKEL — dipakai renderer + dites via node.
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.HemkelUtils = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const SEARCH_ENGINES = {
    duckduckgo: "https://duckduckgo.com/?q=",
    google: "https://www.google.com/search?q=",
    bing: "https://www.bing.com/search?q=",
  };

  function isLocalHost(host) {
    return ["localhost", "127.0.0.1", "[::1]", "::1"].includes(
      String(host || "").toLowerCase());
  }

  // Input omnibox -> URL. "example.com/x" -> https, "localhost:8765" -> http,
  // teks bebas -> pencarian. Skema berbahaya (javascript:, data:, file:)
  // tidak pernah diteruskan sebagai navigasi dari omnibox.
  function normalizeOmnibox(input, engine) {
    const s = String(input || "").trim();
    if (!s) return "";
    if (/^(javascript|data|vbscript|file|about|chrome|devtools):/i.test(s)) {
      return "";
    }
    if (/^https?:\/\//i.test(s)) return s;
    const looksLikeHost =
      /^[^\s]+\.[a-z]{2,}(:\d+)?([/?#].*)?$/i.test(s) ||
      /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?([/?#].*)?$/i.test(s) ||
      /^\d{1,3}(\.\d{1,3}){3}(:\d+)?([/?#].*)?$/.test(s);
    if (looksLikeHost && !s.includes(" ")) {
      const host = s.split("/")[0].split(":")[0];
      return (isLocalHost(host) ? "http://" : "https://") + s;
    }
    const base = SEARCH_ENGINES[engine] || SEARCH_ENGINES.duckduckgo;
    return base + encodeURIComponent(s);
  }

  function isScannableUrl(url) {
    try {
      const u = new URL(url);
      return u.protocol === "http:" || u.protocol === "https:";
    } catch (e) {
      return false;
    }
  }

  // Body POST urlencoded hasil tangkapan browser: kembalikan string aman
  // untuk di-scan ulang, atau null bila mengandung field sensitif.
  const SENSITIVE_FIELD =
    /(password|passwd|pwd|otp|mfa|2fa|csrf|xsrf|authenticity|api[_-]?key|secret|(^|[_-])token([_-]|$)|(^|[_-])pass([_-]|$))/i;
  function sanitizePostBody(body) {
    if (!body || typeof body !== "string" || body.length > 8192) return null;
    if (/[\r\n]/.test(body)) return null;
    let params;
    try {
      params = new URLSearchParams(body);
    } catch (e) {
      return null;
    }
    const kept = [];
    for (const [name, value] of params.entries()) {
      if (SENSITIVE_FIELD.test(name)) return null; // ada password/token: skip total
      kept.push([name, value]);
    }
    if (!kept.length) return null;
    return new URLSearchParams(kept).toString();
  }

  function hostOf(url) {
    try {
      return new URL(url).host;
    } catch (e) {
      return "";
    }
  }

  function verdictKind(verdict) {
    if (["EXECUTION-CONFIRMED", "BLIND-CONFIRMED"].includes(verdict)) return "exec";
    if (["DOM-INDICATION", "BLIND-SENT"].includes(verdict)) return "dom";
    return "refl";
  }

  return { normalizeOmnibox, isScannableUrl, sanitizePostBody, hostOf,
           verdictKind, SEARCH_ENGINES };
});
