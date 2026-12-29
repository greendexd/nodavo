const { chromium, _electron } = require('playwright')
const assert = require('node:assert/strict')
const path = require('node:path'),
  fs = require('node:fs')
const geo = require('../src/core/layout.js')
const { pathToFileURL } = require('node:url')
const sample = (os, n, w, h, pw, ph) => ({
  os,
  id: os + ':' + n,
  label: os === 'mac' ? 'Built-in Retina Display' : 'Dell UltraSharp ' + n,
  w,
  h,
  pw,
  ph,
  ox: n === 3 ? 1920 : 0,
  oy: 0,
  primary: n !== 3,
})
const screen = [
  sample('mac', 1, 1512, 982, 3024, 1964),
  sample('win', 2, 1920, 1080, 2560, 1440),
  sample('win', 3, 1080, 1920, 1080, 1920),
]
const state = {
  platform: 'mac',
  label: 'MacBook Pro',
  permission: true,
  installed: true,
  control: true,
  clipboard: true,
  shortcuts: true,
  speed: 1,
  layout: geo.arrange(screen),
  connected: { os: 'win', label: 'Studio PC' },
  peer: { os: 'win', label: 'Studio PC' },
  armed: true,
  files: [],
  nearby: [],
  history: [],
  addresses: ['192.168.1.20'],
  cap: { input: true },
  stored: true,
  version: '0.1.0-alpha.1',
}
async function run() {
  fs.mkdirSync('build', { recursive: true })
  const errors = []
  const browser = await chromium.launch()
  try {
    const page = await browser.newPage({ viewport: { width: 1050, height: 744 } })
    page.on('pageerror', (e) => errors.push(e.message))
    page.on('console', (message) => {
      if (message.type() === 'error') errors.push(message.text())
    })
    await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' })
    await page.addInitScript((s) => {
      window.nodavo = {
        state: async () => s,
        action: (name, value) => {
          window.last = [name, value]
          return Promise.resolve()
        },
        subscribe: (fn) => (window.paint = fn),
        notice: () => {},
      }
    }, state)
    await page.goto(pathToFileURL(path.resolve('src/ui/index.html')).href)
    await page.waitForSelector('.display', { timeout: 3000 })
    await page.evaluate(() => document.fonts.ready)
    await page.screenshot({ path: 'build/screens.png' })
    await page.click('[data-arg="dark"]')
    await page.mouse.move(300, 20)
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark')
    await page.screenshot({ path: 'build/dark.png' })
    await page.click('[data-act="compact"]')
    await page.screenshot({ path: 'build/compact.png' })
    assert((await page.locator('aside').boundingBox()).width < 80)
    await page.click('[data-act="compact"]')
    await page.click('[data-act="find"]')
    await page.fill('#command', 'Dell UltraSharp 3')
    await page.keyboard.press('Enter')
    assert.equal(await page.locator('.display.selected').getAttribute('data-id'), 'win:3')
    await page.click('[data-act="groups"]')
    assert.equal(await page.locator('.node').count(), 0)
    await page.click('[data-act="groups"]')
    await page.click('[data-arg="mac:1"]')
    await page.click('[data-arg="files"]')
    await page.screenshot({ path: 'build/files.png' })
    await page.click('#utilities [data-arg="settings"]')
    await page.screenshot({ path: 'build/settings.png' })
    await page.click('[data-arg="screens"]')
    await page.click('[data-arg="light"]')
    await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' })
    const background = () => page.locator('main').evaluate((el) => getComputedStyle(el).backgroundColor)
    const light = await background()
    await page.click('[data-arg="system"]')
    assert.notEqual(await background(), light)
    await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' })
    assert.equal(await background(), light)
    const first = page.locator('.display').first()
    const b = await first.boundingBox()
    await page.mouse.move(b.x + 5, b.y + 5)
    await page.mouse.down()
    await page.mouse.move(b.x + 410, b.y + 160, { steps: 10 })
    await page.mouse.up()
    const [what, list] = await page.evaluate(() => window.last)
    assert.equal(what, 'layout')
    assert(geo.restore(state.layout, list))
    assert.notDeepEqual(list, geo.positions(state.layout))
    await page.click('[data-arg="settings"]')
    await page.click('[data-arg="clipboard"]')
    assert.deepEqual(await page.evaluate(() => window.last), ['clipboard', false])
    await page.click('[data-arg="clips"]')
    await page.evaluate(
      (s) =>
        window.paint({
          ...s,
          history: [{ id: '1', preview: '<b>hello</b>', size: 100, at: Date.now() }],
        }),
      state
    )
    assert.equal(await page.locator('.clip strong').textContent(), '<b>hello</b>')
    await page.click('[data-arg="screens"]')
    await page.setViewportSize({ width: 820, height: 620 })
    await page.evaluate(
      (s) =>
        window.paint({
          ...s,
          layout: s.layout.slice(0, 1),
          permission: false,
          peer: null,
          connected: null,
          armed: false,
        }),
      state
    )
    await page.screenshot({ path: 'build/start.png' })
    await page.evaluate(
      (s) =>
        window.paint({
          ...s,
          platform: 'win',
          label: 'Studio PC',
          peer: { os: 'mac', label: 'MacBook Pro' },
          connected: { os: 'mac', label: 'MacBook Pro' },
        }),
      state
    )
    await page.screenshot({ path: 'build/windows.png' })
    await page.evaluate(
      (s) =>
        window.paint({
          ...s,
          layout: s.layout.slice(0, 1),
          permission: false,
          peer: null,
          connected: null,
          armed: false,
        }),
      state
    )
    await page.click('main [data-act="manual"]')
    await page.fill('#ip', '192.168.0.5')
    await page.keyboard.press('Enter')
    assert.deepEqual(await page.evaluate(() => window.last), ['connect', '192.168.0.5'])
    await page.evaluate(
      (s) => window.paint({ ...s, pending: { code: '12345678', label: 'Studio PC', os: 'win' } }),
      state
    )
    await page.screenshot({ path: 'build/pair.png' })
    await page.click('[data-act="approve"]')
    assert.deepEqual(await page.evaluate(() => window.last), ['approve', '12345678'])
    assert.deepEqual(errors, [])
  } finally {
    await browser.close()
  }
  if (process.argv.includes('--native')) {
    const executablePath = process.env.NODAVO_TEST_EXECUTABLE
    const app = await _electron.launch({
      executablePath,
      args: executablePath ? ['--smoke'] : ['.', '--smoke'],
      timeout: 30000,
    })
    try {
      const win = await app.firstWindow({ timeout: 8000 })
      win.on('pageerror', (e) => errors.push(e.message))
      await win.waitForSelector('.display', { timeout: 5000 })
      await win.screenshot({ path: 'build/native.png' })
      assert.equal(await win.evaluate(() => typeof require), 'undefined')
      assert.equal(
        await win.evaluate(() => window.nodavo.state().then((s) => s.layout.length > 0)),
        true
      )
      await win.click('[data-arg="dark"]')
      await win.waitForFunction(() => window.nodavo.state().then((s) => s.theme === 'dark'))
      await win.reload()
      await win.waitForSelector('.themes [data-arg="dark"][aria-pressed="true"]')
      await win.click('[data-arg="settings"]')
      await win.click('[data-arg="clipboard"]')
      await win.waitForSelector('[data-arg="clipboard"][aria-checked="false"]', { timeout: 5000 })
      assert.equal(await win.evaluate(() => window.nodavo.state().then((s) => s.clipboard)), false)
      assert.deepEqual(errors, [])
    } finally {
      await app.close()
    }
  }
  console.log('UI checks passed')
}
run().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
