// Run two independent copies of the main process. Only the native OS and Electron
// window surfaces are substitutes. Use real loopback TLS, never the LAN.
const test = require('node:test')
const assert = require('node:assert/strict')
const vm = require('node:vm'),
  fs = require('node:fs'),
  path = require('node:path'),
  { EventEmitter, once } = require('node:events')
const { createRequire } = require('node:module')
const { setTimeout: delay } = require('node:timers/promises')
const main = path.resolve(__dirname, '../src/main.cjs')
const local = createRequire(main)
const source = fs.readFileSync(main, 'utf8')
const base = local('./core/link.cjs')
const nodes = []
async function wait(fn, label) {
  for (let i = 0; i < 400; i++) {
    if (fn()) return
    await delay(12)
  }
  console.log(
    'FAIL',
    label,
    nodes.map((s) => ({
      mode: s.state().mode,
      ready: s.driver.ready(),
      armed: s.state().armed,
      cap: s.state().cap,
      remote: s.state().layout.length,
    }))
  )
  throw Error('Timeout ' + label)
}
async function desktop(mac) {
  let profile,
    ready = false,
    seq = 0,
    data = '',
    wire
  const noop = () => {}
  const ee = (props) => Object.assign(new EventEmitter(), props)
  const displays = [
    {
      bounds: { x: 0, y: 0, width: mac ? 1440 : 1920, height: mac ? 900 : 1080 },
      id: mac ? 1 : 2,
      label: 'Monitor',
      scaleFactor: mac ? 2 : 1.5,
    },
  ]
  if (!mac)
    displays.push({
      bounds: { x: 1920, y: 0, width: 1080, height: 1920 },
      id: 3,
      label: 'Portrait',
      scaleFactor: 1,
    })
  const screen = ee({
    getAllDisplays: () => displays,
    getPrimaryDisplay: () => displays[0],
    dipToScreenRect: (_, b) => b,
  })
  const events = [],
    posts = [],
    warps = []
  const driver = {
    ready: () => (ready ? 1 : 0),
    stop: () => {
      ready = false
    },
    start: () => {
      setTimeout(() => (ready = true), 15)
    },
    sensitive: () => false,
    sequence: () => seq,
    poll(fn) {
      while (events.length) fn(...events.shift())
      return ready
    },
    post(...e) {
      posts.push(e)
      return 1
    },
    warp(...e) {
      warps.push(e)
    },
    mode: () => 1,
  }
  const app = ee({
    setPath: (k, p) => (profile = p),
    getPath: () => profile,
    setName: noop,
    getVersion: () => '',
    requestSingleInstanceLock: () => true,
    whenReady: () => Promise.resolve(),
    quit: () => {
      throw Error('quit')
    },
  })
  const ipc = {}
  const api = {
    app,
    session: { defaultSession: { setPermissionRequestHandler: noop } },
    screen,
    nativeTheme: {},
    systemPreferences: { isTrustedAccessibilityClient: () => true },
    clipboard: {
      availableFormats: () => ['text/plain'],
      readText: () => data,
      write: (v) => {
        data = v.text
        seq++
      },
    },
    powerMonitor: ee(),
    ipcMain: { handle: (k, v) => (ipc[k] = v) },
    BrowserWindow: class extends EventEmitter {
      constructor() {
        super()
        this.webContents = ee({ setWindowOpenHandler: noop, send: noop, mainFrame: {} })
        api.wc = this.webContents
      }
      show() {}
      hide() {}
      focus() {}
      loadFile() {}
      isDestroyed() {
        return false
      }
      isMinimized() {
        return false
      }
    },
  }
  const load = (name) => {
    if (name === 'electron') return api
    if (name === './driver.cjs') return () => driver
    if (name === './core/link.cjs')
      return {
        ...base,
        Link: class extends base.Link {
          constructor(...p) {
            super(...p, true)
            wire = this
          }
        },
      }
    return local(name)
  }
  const context = {
    require: load,
    process: { platform: mac ? 'darwin' : 'win32', argv: ['--smoke'] },
    __dirname: path.dirname(main),
    console,
    Buffer,
    setInterval,
    clearInterval,
    setTimeout,
    clearTimeout,
  }
  vm.runInNewContext(source, context, { filename: main })
  await wait(() => ipc.state, 'startup')
  const evt = { sender: api.wc, senderFrame: api.wc.mainFrame }
  const self = {
    driver,
    posts,
    warps,
    events,
    wire,
    screen,
    displays,
    power: api.powerMonitor,
    state: () => ipc.state(evt),
    act: (name, arg) => ipc.action(evt, name, arg),
    copy: (v) => {
      data = v
      seq++
    },
    read: () => data,
    close: () => {
      app.emit('before-quit')
      fs.rmSync(profile, { recursive: true, force: true })
    },
  }
  nodes.push(self)
  return self
}
async function run() {
  const a = await desktop(true),
    b = await desktop(false)
  a.wire.listen(0, '127.0.0.1')
  await once(a.wire.server, 'listening')
  const connect = () => b.wire.connect('127.0.0.1', a.wire.server.address().port)
  connect()
  await wait(() => a.state().pending && b.state().pending, 'pair')
  const code = a.state().pending.code
  assert.equal(code, b.state().pending.code)
  await a.act('approve', code)
  await b.act('approve', code)
  const armed = () => a.state().armed && b.state().armed
  await wait(armed, 'arm')
  const ids = (s) => Array.from(s.state().layout, (i) => i.id).join(',')
  assert.equal(ids(a), ids(b))
  console.log('Connected, displays', ids(a))
  a.events.push([1, 1439, 400, 6, 0])
  await wait(() => a.state().mode === 'source' && b.state().mode === 'target', 'enter')
  a.events.push([5, 55, 1, 0, 0], [5, 8, 1, 0, 0], [5, 8, 0, 0, 0], [5, 55, 0, 0, 0], [2, 1930, 0, 0, 0])
  await wait(() => b.posts.length >= 6, 'events')
  assert.deepEqual(b.posts[1], [5, 29, 1])
  a.events.push([2, -100, 0, 0, 0], [2, -1910, 0, 0, 0])
  await wait(() => a.state().mode === 'idle' && b.state().mode === 'idle', 'return')
  assert.equal(a.warps.length, 1)
  b.copy('привіт'.repeat(15000))
  await wait(() => a.read() === b.read(), 'clipboard')
  console.log('Focus, input, return and clipboard passed')
  await delay(165) // Past the intentional 120 ms return guard.
  b.events.push([1, 0, 520, -6, 0])
  await wait(() => b.state().mode === 'source', 'reverse')
  b.wire.drop()
  await wait(() => a.state().mode === 'idle' && !a.state().connected, 'disconnect')
  connect()
  await wait(armed, 'fast reconnect')
  console.log('Reconnect passed')
  b.displays.pop()
  b.screen.emit('display-removed')
  await wait(() => armed() && a.state().layout.length === 2, 'hotplug')
  assert.equal(ids(a), ids(b))
  console.log('Hotplug passed')
  a.power.emit('lock-screen')
  a.power.emit('suspend')
  a.power.emit('resume')
  assert(a.state().locked)
  assert.equal(a.state().history.length, 0)
  console.log('Lock passed')
}
test(
  'two desktops share input, clipboard and hot-plug state across an immediate reconnect',
  { timeout: 20000 },
  async (t) => {
    t.after(() => nodes.forEach((n) => n.close()))
    await run()
  }
)
