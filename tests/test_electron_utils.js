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

console.log("electron utils: semua assert PASS");
