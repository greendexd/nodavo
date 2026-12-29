const geo = require('./layout.js')
const { translate } = require('./keys.cjs')
const { randomUUID } = require('node:crypto')
const SAMPLE = 1,
  MOVE = 2,
  BUTTON = 3,
  WHEEL = 4,
  KEY = 5,
  CANCEL = 6
const bound = (n, min, max) => Number.isInteger(n) && n >= min && n <= max
const validPoint = (s, m) =>
  s &&
  Number.isFinite(m.x) &&
  Number.isFinite(m.y) &&
  m.x >= s.x &&
  m.y >= s.y &&
  m.x < s.x + s.w &&
  m.y < s.y + s.h
function nativePoint(s, p) {
  const n = s.native
  return [
    geo.limit(Math.round(((p.x - s.x) * n.width) / s.w), 0, n.width - 1) + n.x,
    geo.limit(Math.round(((p.y - s.y) * n.height) / s.h), 0, n.height - 1) + n.y,
  ]
}
function worldPoint(s, x, y) {
  const n = s.native
  return geo.at(s, s.x + ((x - n.x) * s.w) / n.width, s.y + ((y - n.y) * s.h) / n.height)
}
class Input {
  constructor(os, driver, send, changed = () => {}) {
    Object.assign(this, {
      os,
      driver,
      send,
      changed,
      screens: [],
      mode: 'idle',
      until: 0,
      speed: 1,
      shortcuts: true,
      armed: false,
    })
    this.held = new Set()
  }
  local(id) {
    return this.screens.find((s) => s.id === id && s.os === this.os)
  }
  remote(id) {
    return this.screens.find((s) => s.id === id && s.os !== this.os)
  }
  setMode(mode) {
    this.mode = mode
    this.changed(mode)
  }
  reset(tell = true, returnTo = null) {
    const previous = this.mode,
      token = this.token
    this.last = null
    this.until = Date.now() + 120
    if (previous === 'idle') return
    this.driver.mode(0)
    this.token = null
    this.held.clear()
    this.setMode('idle')
    if (!returnTo && previous === 'source') returnTo = this.anchor
    if (returnTo) {
      const s = this.local(returnTo.id)
      if (s)
        this.driver.warp(
          ...nativePoint(
            s,
            geo.at(
              s,
              geo.limit(returnTo.x, s.x + 3, s.x + s.w - 4),
              geo.limit(returnTo.y, s.y + 3, s.y + s.h - 4)
            )
          )
        )
    }
    if (tell && token) this.send({ t: 'release', token })
  }
  tick() {
    if (this.mode === 'pending' && Date.now() > this.deadline) this.reset()
    const result = this.driver.poll((...v) => this.event(...v))
    if (!result) this.reset()
  }
  event(k, a, b, c, d) {
    if (k === CANCEL) return this.reset()
    if (!this.armed) return
    if (k === SAMPLE && this.mode === 'idle') {
      if (Date.now() >= this.until) this.sample(a, b, c, d)
      return
    }
    if (this.mode !== 'source') return
    if (k === MOVE) {
      const step = geo.move(
        this.screens,
        this.pos,
        (a * this.speed) / this.factor,
        (b * this.speed) / this.factor
      )
      if (!step) return this.reset()
      if (this.local(step.id)) {
        // Never strand a down key or an in-progress drag on another desktop.
        if (this.held.size) {
          this.pos = geo.at(this.remote(this.pos.id), this.pos.x + a, this.pos.y + b)
        } else return this.reset(true, step)
      } else this.pos = step
      this.send({ t: 'point', token: this.token, ...this.pos })
    } else if (k === KEY || k === BUTTON || k === WHEEL) {
      if (k === KEY && translate(this.os, a, this.shortcuts) === undefined) return
      if (k === BUTTON && a > 4) return
      if (k !== WHEEL) {
        const id = k + '/' + a
        if (b) this.held.add(id)
        else this.held.delete(id)
      }
      this.send({ t: 'event', token: this.token, k, a, b })
    }
  }
  sample(x, y, dx, dy) {
    const s = this.screens.find(
      (o) =>
        o.os === this.os &&
        x >= o.native.x &&
        x < o.native.x + o.native.width &&
        y >= o.native.y &&
        y < o.native.y + o.native.height
    )
    const last = this.last
    this.last = s ? worldPoint(s, x, y) : null
    let base = s,
      pos = this.last
    if (last && last.id !== s?.id) {
      base = this.local(last.id)
      pos = last
    }
    if (!base || !pos || (!dx && !dy)) return
    const f = base.native.width / base.w
    const vx = dx / f,
      vy = dy / f
    if (base === s) {
      const horizontal = (vx < 0 && x <= s.native.x) || (vx > 0 && x >= s.native.x + s.native.width - 1)
      const vertical = (vy < 0 && y <= s.native.y) || (vy > 0 && y >= s.native.y + s.native.height - 1)
      if (!horizontal && !vertical) return
      dx = horizontal ? Math.sign(vx) * 2 : 0
      dy = vertical ? Math.sign(vy) * 2 : 0
    } else {
      dx = vx
      dy = vy
    }
    const step = geo.move(this.screens, pos, dx, dy)
    if (!step || step.id === base.id) return
    if (this.local(step.id)) {
      if (step.id !== s?.id) {
        this.driver.warp(...nativePoint(this.local(step.id), step))
        this.last = null
      }
      return
    }
    this.anchor = pos
    this.factor = f
    this.pos = step
    this.token = randomUUID()
    this.deadline = Date.now() + 450
    this.setMode('pending')
    if (!this.send({ t: 'enter', token: this.token, ...step })) this.reset(false)
  }
  point(m) {
    const s = this.local(m.id)
    return validPoint(s, m) && this.driver.post(MOVE, ...nativePoint(s, m))
  }
  receive(m) {
    if (typeof m.token !== 'string' || m.token.length !== 36) return
    if (m.t === 'enter') {
      // Deterministic tie break if the two physical mice hit an edge together.
      if (this.mode === 'pending' && this.os === 'win') this.reset()
      if (
        !this.armed ||
        this.mode !== 'idle' ||
        !validPoint(this.local(m.id), m) ||
        !this.driver.mode(2)
      ) {
        this.send({ t: 'release', token: m.token })
        return
      }
      this.token = m.token
      this.setMode('target')
      if (!this.point(m)) return this.reset()
      this.send({ t: 'ack', token: this.token })
    } else if (m.token === this.token) {
      if (m.t === 'release') return this.reset(false)
      if (m.t === 'ack' && this.mode === 'pending') {
        if (!this.armed || Date.now() > this.deadline || !this.driver.mode(1)) return this.reset()
        this.setMode('source')
      } else if (this.mode === 'target') {
        if (m.t === 'point' && this.point(m)) return
        if (m.t === 'event') {
          let { k, a, b } = m
          if (k === KEY && bound(a, 0, 511) && bound(b, 0, 1)) {
            a = translate(this.os === 'mac' ? 'win' : 'mac', a, this.shortcuts)
            if (a === undefined) return
          } else if (k === BUTTON && bound(a, 0, 4) && bound(b, 0, 1)) {
            // Native button numbering is identical on both platforms.
          } else if (k !== WHEEL || !bound(a, -32768, 32768) || !bound(b, -32768, 32768))
            return this.reset()
          if (this.driver.post(k, a, b)) return
        }
        this.reset()
      }
    }
  }
}
module.exports = { Input, nativePoint, worldPoint }
