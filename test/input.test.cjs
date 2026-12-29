const test = require('node:test')
const assert = require('node:assert/strict')
const geo = require('../src/core/layout.js')
const { Input, nativePoint, worldPoint } = require('../src/core/input.cjs')
const { pairs, translate } = require('../src/core/keys.cjs')
const { signature, unpack } = require('../src/core/displays.cjs')
const display = (os, id, x, y, w, h, f) => ({
  id: os + ':' + id,
  os,
  ox: x,
  oy: y,
  w,
  h,
  primary: id === 1,
  native: {
    x: Math.round(x * f),
    y: Math.round(y * f),
    width: Math.round(w * f),
    height: Math.round(h * f),
  },
})
const mac = display('mac', 1, 0, 0, 1440, 900, 1)
const pc = display('win', 1, 0, 0, 1920, 1080, 1.5)
const portrait = display('win', 2, 1920, 0, 1080, 1920, 1)
const screens = geo.arrange([mac, pc, portrait])
function simulation() {
  const wire = []
  function side(os) {
    const posted = [],
      warps = [],
      modes = []
    const driver = {
      post: (...e) => {
        posted.push(e)
        return 1
      },
      warp: (...v) => warps.push(v),
      poll: () => true,
      mode: (n) => {
        modes.push(n)
        return 1
      },
    }
    const a = new Input(os, driver, (m) => {
      wire.push([os, m])
      return true
    })
    return Object.assign(a, { posted, warps, modes, screens, armed: true })
  }
  const a = side('mac'),
    b = side('win')
  const flush = () => {
    let n = 0
    while (wire.length) {
      assert(++n < 20)
      const [os, m] = wire.shift()
      ;(os === 'mac' ? b : a).receive(m)
    }
  }
  return { a, b, wire, flush }
}
test('world geometry is independent of enumeration order', () => {
  assert(geo.valid(screens))
  assert.equal(signature(screens), signature(geo.arrange([portrait, pc, mac])))
  assert.deepEqual(
    screens.map((a) => a.x),
    [0, 1440, 3360]
  )
  assert(!geo.restore(screens, [{ id: 'mac:1', x: Infinity, y: 30 }]))
  assert.equal(
    unpack('mac', [{ ...mac, os: 'mac', native: { x: 1 }, pw: 2880, ph: 1800, label: 'Mac' }])[0].native,
    undefined
  )
  assert.equal(unpack('win', [mac]), null)
})
test('negative origins, partial seams, blocked corners and DPI', () => {
  const a = { ...mac, x: -1440, y: -350 },
    b = { ...pc, x: 0, y: 0 },
    list = [a, b]
  assert(geo.valid(list))
  assert.equal(geo.move(list, geo.at(a, -1, -1), 2, 0).id, a.id)
  assert.equal(geo.move(list, geo.at(a, -1, 1), 2, 0).id, b.id)
  assert.equal(geo.move(list, geo.at(b, 0, 550), -20, 0).id, b.id)
  assert.equal(geo.move(list, geo.at(b, 0, 549), -20, 0).id, a.id)
  for (let x = 0; x < 2880; x += 3) {
    const point = worldPoint(b, x, 200)
    assert.deepEqual(nativePoint(b, point), [x, 200])
  }
})
test('every moved screen remains attached without overlaps', () => {
  for (const a of screens)
    for (let i = 0; i < 300; i++) {
      const rest = screens.filter((b) => b !== a)
      const next = geo.snap(a, rest, i * 31 - 2000, i * 13 - 1800)
      assert(geo.valid([...rest, next]))
    }
})
test('handoff waits for acknowledgement, forwards to two Windows screens, then returns', () => {
  const { a, b, flush } = simulation()
  a.event(1, 1439, 450, 4, 0)
  assert.equal(a.mode, 'pending')
  assert.deepEqual(a.modes, [])
  flush()
  assert.deepEqual(a.modes, [1])
  assert.deepEqual(b.modes, [2])
  assert.equal(b.posted[0][2], 675)
  a.event(2, 1930, 0)
  flush()
  assert.equal(a.pos.id, portrait.id)
  a.event(2, -60, 0)
  flush()
  assert.equal(a.pos.id, pc.id)
  a.event(5, 55, 1)
  a.event(5, 8, 1)
  a.event(5, 8, 0)
  a.event(5, 55, 0)
  flush()
  assert.deepEqual(b.posted.slice(-4), [
    [5, 29, 1],
    [5, 46, 1],
    [5, 46, 0],
    [5, 29, 0],
  ])
  a.event(2, -1920, 0)
  flush()
  assert.equal(a.mode, 'idle')
  assert.equal(b.mode, 'idle')
  assert.equal(a.warps.length, 1)
  assert.equal(a.warps[0][1], 450)
})
test('reverse handoff, drag interlock, local interrupt and late frames', () => {
  const { a, b, flush } = simulation()
  b.event(1, 0, 300, -8, 0)
  flush()
  assert.equal(b.mode, 'source')
  assert.equal(a.mode, 'target')
  const token = a.token
  b.event(3, 0, 1)
  b.event(2, 30, 0)
  flush()
  assert.equal(b.mode, 'source')
  b.event(3, 0, 0)
  flush()
  a.event(6)
  flush()
  assert.equal(b.mode, 'idle')
  const n = a.posted.length
  a.receive({ t: 'event', token, k: 5, a: 20, b: 1 })
  assert.equal(a.posted.length, n)
})
test('timeout, denied input, stale acknowledgement and simultaneous handoff', () => {
  const { a, b, flush } = simulation()
  a.event(1, 1439, 30, 4, 0)
  a.deadline = 0
  a.tick()
  flush()
  assert.equal(b.mode, 'idle')
  assert(!a.modes.includes(1))
  a.until = 0
  b.armed = false
  a.event(1, 1439, 30, 4, 0)
  flush()
  assert.equal(a.mode, 'idle')
  b.armed = true
  a.until = b.until = 0
  a.event(1, 1439, 30, 4, 0)
  b.event(1, 0, 30, -2, 0)
  flush()
  assert.equal(a.mode, 'source')
  assert.equal(b.mode, 'target')
  b.receive({ t: 'event', token: b.token, k: 3, a: -1, b: 1 })
  flush()
  assert.equal(a.mode, 'idle')
  assert.equal(b.mode, 'idle')
})
test('all mapped keys round-trip with and without shortcut adaptation', () => {
  for (const [a, b] of pairs) {
    assert.equal(translate('mac', a, false), b)
    assert.equal(translate('win', b, false), a)
    assert.equal(translate('win', translate('mac', a, true), true), a)
  }
  assert.equal(translate('mac', 400, false), undefined)
})
