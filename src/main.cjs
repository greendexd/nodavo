const {
  app,
  BrowserWindow,
  ipcMain,
  screen,
  safeStorage,
  systemPreferences,
  powerMonitor,
  nativeImage,
  nativeTheme,
  clipboard,
  Menu,
  Tray,
  dialog,
  shell,
  session,
} = require('electron')
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const { Bonjour } = require('bonjour-service')
const { Link, identity, privateIP, PORT } = require('./core/link.cjs')
const { Input } = require('./core/input.cjs')
const { Clipboard, electronClipboard } = require('./core/clipboard.cjs')
const { Files } = require('./core/files.cjs')
const { describe, unpack, signature } = require('./core/displays.cjs')
const geo = require('./core/layout.js')
const platform = process.platform === 'darwin' ? 'mac' : 'win'
const ui = path.join(__dirname, 'ui')
const testing = process.argv.includes('--smoke')
if (testing) app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'nodavo-')))
app.setName('Nodavo')
let win,
  tray,
  link,
  bonjour,
  browser,
  driver,
  input,
  clips,
  files,
  settings,
  local,
  remote = [],
  layout = [],
  pending,
  connected = null,
  cap = {},
  sync = '',
  hook = false,
  announcedInput = false,
  locked = false,
  quitting = false,
  onlineSince = 0,
  stored = true,
  cache = [],
  lastIdentify = 0,
  error = '',
  timers = [],
  inputTimer,
  monitorWindows = [],
  networkReady = false
const label = os
  .hostname()
  .replace(/\.local$/i, '')
  .slice(0, 64)
const stateFile = () => path.join(app.getPath('userData'), 'devices.bin')
const file = () => path.join(app.getPath('userData'), 'preferences.json')
const addresses = () => [
  ...new Set(
    Object.values(os.networkInterfaces())
      .flat()
      .map((i) => i.address)
      .filter(privateIP)
  ),
]
const permission = () => platform === 'win' || systemPreferences.isTrustedAccessibilityClient(false)
const available = () => !!(link?.online && !settings.paused && !locked)
const inputReady = () => available() && !!driver.ready() && settings.control
function persist() {
  const { identity, peer, ...prefs } = settings
  const write = (name, bytes) => {
    fs.writeFileSync(name + '.tmp', bytes, { mode: 0o600 })
    fs.renameSync(name + '.tmp', name)
  }
  try {
    write(file(), JSON.stringify(prefs))
  } catch {
    notify('save')
  }
  if (!settings.peer || testing) return
  try {
    if (!safeStorage.isEncryptionAvailable()) throw Error()
    write(stateFile(), safeStorage.encryptString(JSON.stringify({ identity, peer })))
    stored = true
  } catch {
    stored = false
    notify('storage')
  }
}
async function load() {
  let prefs = {},
    keys = {}
  try {
    prefs = JSON.parse(fs.readFileSync(file(), 'utf8'))
  } catch {}
  if (fs.existsSync(stateFile()))
    try {
      keys = JSON.parse(safeStorage.decryptString(fs.readFileSync(stateFile())))
    } catch {
      stored = false
    }
  settings = {
    control: true,
    clipboard: true,
    shortcuts: true,
    speed: 1,
    paused: false,
    theme: 'system',
    positions: [],
    ...prefs,
    peer: keys.peer || null,
    identity: keys.identity || (await identity()),
  }
}
function peers() {
  const found = new Map()
  for (const s of browser?.services || []) {
    const ip = [s.referer?.address, ...(s.addresses || [])].find(privateIP)
    const id = s.txt?.id
    if (
      !ip ||
      s.port !== PORT ||
      typeof id !== 'string' ||
      !/^[A-F0-9]{16}$/.test(id) ||
      s.txt.os !== (platform === 'mac' ? 'win' : 'mac')
    )
      continue
    found.set(id, {
      id,
      ip,
      os: s.txt.os,
      label: String(s.txt.label || s.host)
        .replace(/[\p{C}]/gu, '')
        .slice(0, 64),
    })
  }
  return [...found.values()].slice(0, 32)
}
const short = (pin) => pin?.replaceAll(':', '').slice(0, 16)
function state() {
  const { control, clipboard, shortcuts, speed, paused } = settings
  return {
    platform,
    label,
    control,
    clipboard,
    shortcuts,
    speed,
    paused,
    locked,
    stored,
    version: app.getVersion(),
    permission: permission(),
    armed: input.armed,
    mode: input.mode,
    connected,
    peer: settings.peer?.info,
    pending,
    waiting: !!pending && link.approved,
    connecting: !!link.dial,
    networkReady,
    error,
    nearby: peers(),
    addresses: addresses(),
    layout,
    files: files.snapshot(),
    history: cache,
    clipActive: clips.enabled,
    auto: app.isPackaged && app.getLoginItemSettings().openAtLogin,
    theme: settings.theme,
    installed: app.isPackaged,
    cap,
  }
}
function notify(key) {
  if (win && !win.isDestroyed()) win.webContents.send('notice', key)
}
function update() {
  if (!win || win.isDestroyed() || quitting) return
  win.webContents.send('snapshot', state())
  const title = settings.paused
    ? 'Пауза'
    : input.mode === 'source'
      ? 'Управляете другим компьютером'
      : input.mode === 'target'
        ? 'Удалённое управление'
        : connected
          ? 'Подключено'
          : 'Ожидание'
  tray?.setToolTip('Nodavo · ' + title)
}
function show() {
  if (win?.isMinimized()) win.restore()
  win?.show()
  win?.focus()
}
function send(m) {
  return link.send(m)
}
function snapshotDisplays() {
  return { t: 'displays', list: local.map(({ native, ...s }) => s) }
}
function arm() {
  const next = !!(inputReady() && cap.input && remote.length && sync === signature(layout))
  if (!next && input.armed) input.reset()
  input.armed = next
  clips.enable(!!(available() && settings.clipboard && cap.clip))
  update()
}
function advertise() {
  announcedInput = !!inputReady()
  send({ t: 'cap', input: announcedInput, clip: !!settings.clipboard })
  arm()
}
function hooks() {
  const wanted = !!(available() && permission() && settings.control)
  if (hook === wanted) return
  hook = wanted
  if (wanted) {
    driver.start()
    onlineSince = Date.now()
  } else {
    input.reset()
    driver.stop()
  }
  advertise()
}
function rebuild(saved = settings.positions, emit = false) {
  input.reset()
  sync = ''
  layout = geo.arrange([...local, ...remote], saved)
  input.screens = layout
  if (remote.length) {
    if (emit) {
      settings.positions = geo.positions(layout)
      persist()
      send({ t: 'layout', list: settings.positions })
    }
    send({ t: 'sync', hash: signature(layout) })
  }
  arm()
}
function displaysChanged() {
  local = describe(screen, platform)
  if (link.online) send(snapshotDisplays())
  rebuild(settings.positions, platform === 'mac' && remote.length > 0)
}
function receive(m) {
  if (!available()) return
  switch (m.t) {
    case 'cap':
      cap = { input: m.input === true, clip: m.clip === true }
      arm()
      break
    case 'displays': {
      const list = unpack(connected.os, m.list)
      if (!list) return link.drop()
      remote = list
      rebuild(settings.positions, platform === 'mac')
      break
    }
    case 'layout': {
      if (!remote.length || !Array.isArray(m.list) || m.list.length > 32) return
      const next = geo.restore([...local, ...remote], m.list)
      if (!next) return
      settings.positions = geo.positions(next)
      persist()
      rebuild()
      break
    }
    case 'sync':
      if (typeof m.hash !== 'string' || m.hash.length !== 24) return
      if (sync !== m.hash) {
        sync = m.hash
        if (sync === signature(layout)) send({ t: 'sync', hash: sync })
        arm()
      }
      break
    case 'identify':
      if (Date.now() - lastIdentify >= 2200) {
        lastIdentify = Date.now()
        identify()
      }
      break
    case 'clip':
      clips.receive(m)
      break
    case 'offer':
    case 'accept':
    case 'part':
    case 'finish':
    case 'done':
    case 'cancel':
      files.receive(m)
      break
    default:
      input.receive(m)
  }
}
function reconnect() {
  if (!settings.peer || link.busy || link.paused) return
  const found = peers().find((p) => p.id === short(settings.peer.pin))
  link.connect(found?.ip || settings.peer.ip)
}
function setupNetwork() {
  link.on('pair', (p) => {
    pending = p
    error = ''
    show()
    update()
  })
  link.on('online', (info, pin, ip) => {
    connected = info
    settings.peer = { info, pin, ip }
    pending = null
    error = ''
    persist()
    send(snapshotDisplays())
    hooks()
    advertise()
  })
  link.on('offline', () => {
    connected = pending = null
    remote = []
    cap = {}
    sync = ''
    input.reset(false)
    hooks()
    clips.enable(false)
    files.close()
    rebuild()
  })
  link.on('message', receive)
  link.on('problem', (kind) => {
    error = kind
    update()
  })
  link.paused = !!settings.paused
  if (testing) return
  link.server.on('listening', () => {
    networkReady = true
    update()
  })
  link.listen()
  const onError = () => {
    error = 'discover'
    update()
  }
  try {
    bonjour = new Bonjour({}, onError)
    const service = bonjour.publish({
      type: 'nodavo',
      name: 'Nodavo-' + short(link.id),
      port: PORT,
      txt: { id: short(link.id), os: platform, label },
      disableIPv6: true,
    })
    service.on('error', onError)
    browser = bonjour.find({ type: 'nodavo' }, () => {
      update()
      reconnect()
    })
    browser.on('down', update)
  } catch {
    onError()
  }
  reconnect()
  timers.push(setInterval(reconnect, platform === 'mac' ? 3200 : 4700))
}
function pause(paused) {
  settings.paused = paused
  link.paused = paused || locked
  if (link.paused) link.drop()
  else reconnect()
  persist()
  update()
}
const blockers = new Set()
function lockDevice(reason, value) {
  if (value) blockers.add(reason)
  else blockers.delete(reason)
  if (locked === blockers.size > 0) return
  locked = blockers.size > 0
  link.paused = locked || settings.paused
  if (locked) {
    link.drop()
    clips.clear()
    win.hide()
  } else {
    displaysChanged()
    reconnect()
  }
  update()
}
async function identify() {
  for (const w of monitorWindows) if (!w.isDestroyed()) w.close()
  monitorWindows = []
  layout.forEach((s, i) => {
    if (s.os !== platform) return
    const d = screen.getAllDisplays().find((d) => s.id === platform + ':' + d.id)
    if (!d) return
    const { x, y, width, height } = d.bounds
    const overlay = new BrowserWindow({
      width: 148,
      height: 110,
      x: Math.round(x + width / 2 - 74),
      y: Math.round(y + height / 2 - 55),
      frame: false,
      alwaysOnTop: true,
      skipTaskbar: true,
      focusable: false,
      show: false,
      backgroundColor: '#1a1c20',
      webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false },
    })
    overlay.setIgnoreMouseEvents(true)
    monitorWindows.push(overlay)
    overlay
      .loadFile(path.join(ui, 'number.html'), { hash: String(i + 1) })
      .then(() => {
        if (!overlay.isDestroyed()) overlay.showInactive()
        setTimeout(() => {
          if (!overlay.isDestroyed()) overlay.close()
        }, 2000)
      })
      .catch(() => {})
  })
}
async function action(name, arg) {
  switch (name) {
    case 'theme':
      if (['system', 'dark', 'light'].includes(arg)) {
        settings.theme = arg
        nativeTheme.themeSource = arg
        persist()
      }
      break
    case 'pause':
      pause(!settings.paused)
      break
    case 'connect':
      if (!link.busy && privateIP(arg) && !addresses().includes(arg)) {
        error = ''
        link.connect(arg)
      } else notify('address')
      break
    case 'refresh':
      browser?.update()
      reconnect()
      break
    case 'approve':
      if (pending && pending.code === arg) link.approve()
      break
    case 'reject':
      link.drop()
      break
    case 'forget':
      if (
        (
          await dialog.showMessageBox(win, {
            type: 'question',
            message: 'Удалить пару и очистить историю буфера?',
            buttons: ['Отмена', 'Удалить'],
            cancelId: 0,
            defaultId: 0,
          })
        ).response !== 1
      )
        break
      fs.rmSync(stateFile(), { force: true })
      settings.peer = null
      settings.positions = []
      link.pin = null
      link.drop()
      clips.clear()
      persist()
      break
    case 'access':
      if (platform === 'mac' && !permission()) {
        systemPreferences.isTrustedAccessibilityClient(true)
        await shell.openExternal(
          'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility'
        )
      }
      hooks()
      break
    case 'control':
    case 'clipboard':
    case 'shortcuts':
      if (name !== 'clipboard') input.reset()
      settings[name] = !!arg
      input.shortcuts = settings.shortcuts
      if (name === 'clipboard' && !arg) clips.clear()
      hooks()
      advertise()
      persist()
      break
    case 'speed':
      if (Number.isFinite(arg)) {
        input.speed = settings.speed = geo.limit(arg, 0.4, 2.5)
        persist()
      }
      break
    case 'auto':
      if (app.isPackaged) app.setLoginItemSettings({ openAtLogin: !!arg })
      break
    case 'layout':
      if (remote.length && geo.restore(layout, arg)) rebuild(arg, true)
      break
    case 'reset':
      if (remote.length) rebuild([], true)
      break
    case 'identify':
      identify()
      if (available()) send({ t: 'identify' })
      break
    case 'release':
      input.reset()
      break
    case 'restore':
      clips.restore(arg)
      break
    case 'clear':
      clips.clear()
      break
    case 'copiedFile': {
      if (!available() || files.out || !settings.clipboard) break
      const source = driver.copiedFile()
      if (!source) return notify('noFile')
      const peer = link.socket
      const result = await dialog.showMessageBox(win, {
        type: 'question',
        message: 'Отправить файл на ' + connected.label + '?',
        detail: source,
        buttons: ['Отмена', 'Отправить'],
        cancelId: 0,
        defaultId: 0,
      })
      if (result.response === 1 && available() && peer === link.socket && settings.clipboard)
        files.offer(source)
      break
    }
    case 'offer': {
      if (!available() || files.out) break
      const original = link.socket
      const opened = await dialog.showOpenDialog(win, { properties: ['openFile'] })
      if (available() && link.socket === original && !opened.canceled) files.offer(opened.filePaths[0])
      break
    }
    case 'accept': {
      if (!available() || files.in?.id !== arg) break
      const dst = await dialog.showSaveDialog(win, {
        defaultPath: path.join(app.getPath('downloads'), files.in.name),
      })
      if (!dst.canceled && available()) files.accept(arg, dst.filePath)
      break
    }
    case 'cancel':
      if (['in', 'out'].includes(arg)) files.cancel(arg)
      break
  }
  update()
}
function windowUI() {
  win = new BrowserWindow({
    width: 1050,
    height: 744,
    minWidth: 820,
    minHeight: 620,
    show: false,
    title: 'Nodavo',
    backgroundColor: nativeTheme.shouldUseDarkColors ? '#161719' : '#fafafa',
    autoHideMenuBar: true,
    ...(platform === 'mac'
      ? { titleBarStyle: 'hiddenInset', trafficLightPosition: { x: 19, y: 19 } }
      : {}),
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
    },
  })
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  win.webContents.on('will-navigate', (e) => e.preventDefault())
  win.webContents.on('render-process-gone', () => {
    if (!quitting) {
      pause(true)
      win.reload()
    }
  })
  win.on('close', (e) => {
    if (!quitting && !testing) {
      e.preventDefault()
      win.hide()
    }
  })
  win.once('ready-to-show', show)
  win.loadFile(path.join(ui, 'index.html'))
  if (testing) return
  const icon = nativeImage
    .createFromPath(path.join(ui, platform === 'mac' ? 'TrayTemplate.png' : 'app.png'))
    .resize({ width: 18, height: 18 })
  if (platform === 'mac') icon.setTemplateImage(true)
  tray = new Tray(icon)
  tray.on('click', show)
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: 'Открыть Nodavo', click: show },
      { label: 'Вернуть управление', click: () => input.reset() },
      { label: 'Пауза / продолжить', click: () => pause(!settings.paused) },
      { type: 'separator' },
      { label: 'Выйти', click: () => app.quit() },
    ])
  )
}
async function start() {
  await load()
  nativeTheme.themeSource = settings.theme
  session.defaultSession.setPermissionRequestHandler((_wc, _p, cb) => cb(false))
  driver = require('./driver.cjs')(platform)
  link = new Link(settings.identity, { label, os: platform }, settings.peer?.pin)
  input = new Input(platform, driver, send, update)
  input.speed = settings.speed
  input.shortcuts = settings.shortcuts
  clips = new Clipboard(electronClipboard(clipboard, nativeImage, driver), send, () => {
    cache = clips.list()
    update()
  })
  files = new Files(send, update, (key) => {
    if (key === 'offer') show()
    notify(key)
  })
  local = describe(screen, platform)
  rebuild()
  ipcMain.handle('state', (e) => (e.sender === win.webContents ? state() : null))
  ipcMain.handle('action', async (e, name, arg) => {
    if (e.sender !== win.webContents || e.senderFrame !== win.webContents.mainFrame) return
    try {
      await action(name, arg)
    } catch {
      notify('operation')
    }
  })
  windowUI()
  setupNetwork()
  for (const event of ['display-added', 'display-removed', 'display-metrics-changed'])
    screen.on(event, displaysChanged)
  for (const [enter, leave] of [
    ['lock-screen', 'unlock-screen'],
    ['suspend', 'resume'],
  ]) {
    powerMonitor.on(enter, () => lockDevice(enter, true))
    powerMonitor.on(leave, () => lockDevice(enter, false))
  }
  let access = permission()
  timers.push(
    setInterval(() => {
      hooks()
      if (!!inputReady() !== announcedInput || access !== permission()) {
        access = permission()
        advertise()
      }
      if (hook && !driver.ready() && Date.now() - onlineSince > 4000) {
        driver.stop()
        driver.start()
        onlineSince = Date.now()
      }
    }, 1000)
  )
  timers.push(
    setInterval(() => {
      try {
        clips.tick()
      } catch {
        notify('clipError')
      }
    }, 350)
  )
  function poll() {
    if (hook) input.tick()
    if (available() && link.socket.writableLength < 65536) {
      if (clips.out) clips.pump()
      else files.pump()
    }
    inputTimer = setTimeout(poll, hook || clips.out || files.out ? 4 : 80)
  }
  poll()
}
app.on('before-quit', () => {
  quitting = true
  clearTimeout(inputTimer)
  timers.forEach(clearInterval)
  link?.close()
  driver?.stop()
  files?.close()
  browser?.stop()
  bonjour?.destroy()
})
app.on('activate', () => {
  if (win) show()
})
if (!app.requestSingleInstanceLock()) app.quit()
else {
  app.on('second-instance', () => {
    if (win) show()
  })
  app
    .whenReady()
    .then(start)
    .catch((e) => {
      console.error('Nodavo failed to start', e.code || e.name)
      app.quit()
    })
}
