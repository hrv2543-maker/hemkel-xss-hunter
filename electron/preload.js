// Jembatan sempit renderer <-> main. Renderer tidak dapat akses Node,
// hanya fungsi-fungsi ini.
"use strict";
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("hemkel", {
  backendInfo: () => ipcRenderer.invoke("backend-info"),
  restartBackend: () => ipcRenderer.invoke("restart-backend"),
  openPoc: (url, script, requireVerified) =>
    ipcRenderer.invoke("open-poc", url, script, !!requireVerified),
  openExternal: (url) => ipcRenderer.invoke("open-external", url),
  clearSession: () => ipcRenderer.invoke("clear-session"),
  setProxy: (rules) => ipcRenderer.invoke("set-proxy", rules),
  onCapturedPost: (handler) => {
    ipcRenderer.on("captured-post", (_event, data) => handler(data));
  },
  watchDialogs: (webContentsId) =>
    ipcRenderer.invoke("watch-dialogs", webContentsId),
  onPocDialog: (handler) => {
    ipcRenderer.on("poc-dialog", (_event, data) => handler(data));
  },
});
