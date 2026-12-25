// HEMKEL XSS Hunter — full GUI browser ala XSSTRON (Electron).
// Jendela browser sungguhan (Chromium webview, sesi/cookie/storage normal,
// tanpa masalah iframe/CSP preview) + sidebar temuan live dari engine
// Python yang sama (gui.py dijalankan sebagai backend lokal ber-token).
// Keamanan: renderer tanpa nodeIntegration, preload sempit, guest webview
// sandboxed tanpa Node, PoC dibuka di window sandboxed sesi yang sama.
"use strict";

const { app, BrowserWindow, ipcMain, session, shell, dialog, Menu,
        webContents } = require("electron");
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

const TOOL_ROOT = path.resolve(__dirname, "..");
const PARTITION = "persist:hemkel-xss";
// UA Chrome bersih tanpa token Electron: Google menolak login dari
// webview ber-UA Electron ("browser or app may not be secure")
const CLEAN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
app.userAgentFallback = CLEAN_UA;
let mainWindow = null;
let backend = null; // {proc, baseUrl, token}
let backendError = "";

function pythonCandidates() {
  const fromEnv = process.env.HEMKEL_PYTHON;
  const list = fromEnv ? [fromEnv] : [];
  if (process.platform === "win32") list.push("py", "python", "python3");
  else list.push("python3", "python");
  return list;
}

function startBackend() {
  return new Promise((resolve) => {
    const guiPy = path.join(TOOL_ROOT, "gui.py");
    if (!fs.existsSync(guiPy)) {
      backendError = "gui.py tidak ditemukan di " + TOOL_ROOT;
      return resolve(null);
    }
    const candidates = pythonCandidates();
    let index = 0;
    const tryNext = () => {
      if (index >= candidates.length) {
        backendError =
          "Python tidak ditemukan. Install Python 3.10+ atau set env " +
          "HEMKEL_PYTHON ke path python.exe, lalu restart GUI.";
        return resolve(null);
      }
      const cmd = candidates[index++];
      const args = cmd === "py"
        ? ["-3", guiPy, "--port", "0", "--no-open"]
        : [guiPy, "--port", "0", "--no-open"];
      let proc;
      try {
        proc = spawn(cmd, args, { cwd: TOOL_ROOT, windowsHide: true });
      } catch (e) {
        return tryNext();
      }
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) { settled = true; try { proc.kill(); } catch (e) {} tryNext(); }
      }, 12000);
      let buffer = "";
      proc.stdout.on("data", (chunk) => {
        buffer += chunk.toString();
        const m = buffer.match(/http:\/\/127\.0\.0\.1:(\d+)\/\?token=([a-f0-9]+)/);
        if (m && !settled) {
          settled = true;
          clearTimeout(timer);
          backend = { proc, baseUrl: `http://127.0.0.1:${m[1]}`,
                      token: m[2] };
          resolve(backend);
        }
      });
      proc.stderr.on("data", (chunk) => {
        buffer += chunk.toString();
      });
      proc.on("error", () => {
        if (!settled) { settled = true; clearTimeout(timer); tryNext(); }
      });
      proc.on("exit", (code) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          backendError = `backend Python keluar (kode ${code}): ` +
            buffer.slice(-400);
          tryNext();
        }
      });
    };
    tryNext();
  });
}

function stopBackend() {
  if (backend && backend.proc && !backend.proc.killed) {
    try { backend.proc.kill(); } catch (e) {}
  }
  backend = null;
}

// Tangkap POST form (urlencoded) dari guest untuk auto-scan POST seperti
// XSSTRON. Body diteruskan ke renderer; renderer yang menyaring field
// sensitif (password/token => dibuang) sebelum scan. Tidak dicatat ke disk.
function installPostCapture() {
  const ses = session.fromPartition(PARTITION);
  ses.webRequest.onBeforeRequest(
    { urls: ["http://*/*", "https://*/*"] },
    (details, callback) => {
      try {
        if (details.method === "POST" && details.uploadData &&
            mainWindow && !mainWindow.isDestroyed()) {
          const parts = [];
          for (const part of details.uploadData) {
            if (part.bytes) parts.push(Buffer.from(part.bytes).toString("utf8"));
          }
          const body = parts.join("");
          const looksUrlencoded =
            /^[^=&\s]+=[^&]*(&[^=&\s]+=[^&]*)*$/.test(body);
          if (body && body.length <= 8192 && looksUrlencoded) {
            mainWindow.webContents.send("captured-post",
              { url: details.url, body });
          }
        }
      } catch (e) { /* capture tidak boleh mengganggu browsing */ }
      callback({});
    });
}

function createMainWindow() {
  mainWindow = new BrowserWindow({
    width: 1440, height: 900, minWidth: 980, minHeight: 620,
    backgroundColor: "#0d1117",
    title: "HEMKEL XSS Hunter",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webviewTag: true,
    },
  });
  Menu.setApplicationMenu(null);
  mainWindow.loadFile(path.join(__dirname, "renderer", "index.html"));
  mainWindow.on("closed", () => { mainWindow = null; });
  // link target=_blank dari UI sendiri -> browser sistem, bukan window Node
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//i.test(url)) shell.openExternal(url);
    return { action: "deny" };
  });
}

function openPocWindow(url, script, requireVerified) {
  if (!/^https?:\/\//i.test(String(url || ""))) {
    return Promise.resolve({ verified: false, reason: "URL tidak valid" });
  }
  return new Promise((resolve) => {
    const win = new BrowserWindow({
      width: 1100, height: 760,
      title: "PoC — " + url,
      autoHideMenuBar: true,
      show: !requireVerified,
      webPreferences: {
        partition: PARTITION,
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
      },
    });
    let settled = false;
    const finish = (result, closeWindow) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (closeWindow && !win.isDestroyed()) win.close();
      resolve(result);
    };
    const timer = requireVerified
      ? setTimeout(() => finish(
          { verified: false,
            reason: "dialog alert tidak muncul dalam 9 detik" }, true),
          9000)
      : null;
    if (requireVerified) {
      try {
        if (!win.webContents.debugger.isAttached()) {
          win.webContents.debugger.attach("1.3");
        }
      } catch (e) {
        return finish({ verified: false,
          reason: "debugger gagal: " + e.message }, true);
      }
      win.webContents.debugger.on("message", (_e, method, params) => {
        if (method !== "Page.javascriptDialogOpening" || settled) return;
        const message = String((params && params.message) || "");
        if (message.includes("HEMKEL-XSS")) {
          // dialog sungguhan di window ini: tampilkan window dengan
          // alert masih terbuka untuk user, jangan di-accept otomatis
          if (!win.isDestroyed()) { win.show(); win.focus(); }
          finish({ verified: true, reason: "dialog terverifikasi" }, false);
        } else {
          win.webContents.debugger.sendCommand(
            "Page.handleJavaScriptDialog", { accept: true })
            .catch(() => {});
        }
      });
      win.webContents.debugger.sendCommand("Page.enable").catch(() => {});
    }
    win.on("closed", () => finish(
      { verified: false, reason: "window PoC ditutup sebelum dialog" },
      false));
    win.loadURL(url);
    // auto-trigger ala XSSTRON: untuk finding form/input, isi payload
    // alert dan submit/dispatch event otomatis begitu halaman selesai
    if (typeof script === "string" && script.length > 0 &&
        script.length <= 4000) {
      win.webContents.once("did-finish-load", () => {
        win.webContents.executeJavaScript(script, true).catch(() => {});
      });
    }
    if (!requireVerified) {
      finish({ verified: false, reason: "manual, tanpa gate" }, false);
    }
  });
}

ipcMain.handle("backend-info", () => ({
  baseUrl: backend ? backend.baseUrl : "",
  token: backend ? backend.token : "",
  error: backendError,
  toolRoot: TOOL_ROOT,
  appVersion: app.getVersion(),
}));
ipcMain.handle("open-poc", (_e, url, script, requireVerified) =>
  openPocWindow(url, script, !!requireVerified));

// Verifikasi alert sungguhan sebelum window PoC dibuka: pasang debugger
// protocol pada guest verifikasi tersembunyi, dengarkan
// Page.javascriptDialogOpening, terima dialognya otomatis, dan laporkan
// ke renderer. Window PoC hanya dibuka renderer bila dialog berisi
// marker HEMKEL-XSS benar-benar muncul — bukan berdasarkan asumsi.
const dialogWatched = new Set();
ipcMain.handle("watch-dialogs", (event, webContentsId) => {
  const wc = webContents.fromId(Number(webContentsId));
  if (!wc || wc.isDestroyed()) return false;
  try {
    if (!wc.debugger.isAttached()) wc.debugger.attach("1.3");
  } catch (e) { return false; }
  wc.debugger.sendCommand("Page.enable").catch(() => {});
  if (!dialogWatched.has(wc.id)) {
    dialogWatched.add(wc.id);
    wc.once("destroyed", () => dialogWatched.delete(wc.id));
    wc.debugger.on("message", (_e, method, params) => {
      if (method !== "Page.javascriptDialogOpening") return;
      if (!event.sender.isDestroyed()) {
        event.sender.send("poc-dialog", {
          webContentsId: wc.id,
          type: String((params && params.type) || ""),
          message: String((params && params.message) || ""),
        });
      }
      wc.debugger.sendCommand("Page.handleJavaScriptDialog",
        { accept: true }).catch(() => {});
    });
  }
  return true;
});
ipcMain.handle("open-external", (_e, url) => {
  if (/^https?:\/\//i.test(String(url || ""))) shell.openExternal(url);
  return true;
});
ipcMain.handle("clear-session", async () => {
  const ses = session.fromPartition(PARTITION);
  await ses.clearCache();
  await ses.clearStorageData({
    storages: ["cookies", "localstorage", "sessionstorage",
               "indexdb", "serviceworkers", "cachestorage"],
  });
  return true;
});
ipcMain.handle("set-proxy", async (_e, proxyRules) => {
  const ses = session.fromPartition(PARTITION);
  const rules = String(proxyRules || "").trim();
  if (rules && !/^[a-z0-9.\-_:;,= /]+$/i.test(rules)) {
    throw new Error("format proxy tidak valid");
  }
  await ses.setProxy(rules ? { proxyRules: rules } : { mode: "direct" });
  return true;
});
ipcMain.handle("restart-backend", async () => {
  stopBackend();
  backendError = "";
  await startBackend();
  return { baseUrl: backend ? backend.baseUrl : "",
           token: backend ? backend.token : "", error: backendError };
});

app.whenReady().then(async () => {
  try {
    const ses = session.fromPartition(PARTITION);
    // proxy lama yang tersimpan di partisi (mis. Burp 127.0.0.1:8080
    // yang sedang mati) membuat semua halaman ERR_CONNECTION_TIMED_OUT;
    // Settings kini sederhana tanpa kontrol proxy, jadi selalu direct
    await ses.setProxy({ mode: "direct" });
    ses.setUserAgent(CLEAN_UA);
  } catch (e) { /* sesi tetap jalan dengan default */ }
  installPostCapture();
  await startBackend();
  createMainWindow();
  if (backendError) {
    dialog.showMessageBox(mainWindow, {
      type: "warning",
      title: "Backend scanner tidak jalan",
      message: "Browser GUI tetap bisa dipakai, tapi scanning nonaktif.",
      detail: backendError,
    }).catch(() => {});
  }
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createMainWindow();
  });
});

app.on("window-all-closed", () => {
  stopBackend();
  if (process.platform !== "darwin") app.quit();
});
app.on("before-quit", stopBackend);
