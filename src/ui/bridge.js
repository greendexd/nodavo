// The webview is a control surface only. No captured input or pairing keys cross this boundary.
if (window.__TAURI__) {
  const { core, event } = window.__TAURI__
  const ready = []
  window.nodavo = {
    subscribe: (fn) => ready.push(event.listen('snapshot', (e) => fn(e.payload))),
    notice: (fn) => ready.push(event.listen('notice', (e) => fn(e.payload))),
    state: async () => {
      await Promise.all(ready)
      return core.invoke('snapshot')
    },
    action: (name, arg) => core.invoke('action', { name, arg: arg ?? null }),
  }
}
