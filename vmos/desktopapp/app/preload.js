'use strict';
/* Only the app's own start page (a file inside the app) gets any way to talk to the app. A page from the server gets nothing: this does not even define it there. */
const { contextBridge, ipcRenderer } = require('electron');
if (location.protocol === 'file:') {
  contextBridge.exposeInMainWorld('yado', {
    state: () => ipcRenderer.invoke('yado:state'),
    choose: (kind) => ipcRenderer.invoke('yado:choose', String(kind)),
    retry: () => ipcRenderer.invoke('yado:retry'),
    quit: () => ipcRenderer.invoke('yado:quit'),
    onState: (cb) => { ipcRenderer.on('yado:state', (_e, s) => cb(s)); },
  });
}
