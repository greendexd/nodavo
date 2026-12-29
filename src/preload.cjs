const { contextBridge, ipcRenderer } = require('electron')
contextBridge.exposeInMainWorld('nodavo', {
  state: () => ipcRenderer.invoke('state'),
  action: (name, arg) => ipcRenderer.invoke('action', name, arg),
  subscribe: (fn) => ipcRenderer.on('snapshot', (_, s) => fn(s)),
  notice: (fn) => ipcRenderer.on('notice', (_, s) => fn(s)),
})
