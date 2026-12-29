// Transfer one user-selected file per direction. Never use a remote path.
// A file is only published after its exact length and digest match.
const fs = require('node:fs'),
  path = require('node:path')
const { randomUUID, createHash } = require('node:crypto')
const { CHUNK } = require('./clipboard.cjs')
const MAX = 2 ** 31 - 1
function safeName(name) {
  const clean = String(name)
    .normalize('NFC')
    .replace(/[<>:"/\\|?*\p{C}]/gu, '_')
    .trim()
    .replace(/^\.+|[. ]+$/g, '')
    .slice(0, 160)
  return !clean || /^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(clean) ? 'Nodavo-file' : clean
}
class Files {
  constructor(send, changed, notice) {
    Object.assign(this, { send, changed, notice })
  }
  snapshot() {
    return ['out', 'in'].flatMap((dir) => {
      const f = this[dir]
      return f ? [{ dir, id: f.id, name: f.name, size: f.size, pos: f.pos, accepted: f.accepted }] : []
    })
  }
  offer(file) {
    if (this.out) return
    const stat = fs.lstatSync(file)
    if (!stat.isFile() || stat.size > MAX) return this.notice('size')
    const id = randomUUID(),
      size = stat.size,
      name = safeName(path.basename(file))
    this.out = { id, name, size, pos: 0, file, accepted: false }
    this.send({ t: 'offer', id, name, size })
    this.changed()
  }
  accept(id, destination) {
    const f = this.in
    if (!f || f.id !== id || f.accepted) return
    try {
      if (fs.existsSync(destination)) throw Error()
      const tmp = path.join(path.dirname(destination), '.nodavo-' + randomUUID() + '.part')
      f.fd = fs.openSync(tmp, 'wx', 0o600)
      Object.assign(f, { tmp, destination, accepted: true, hash: createHash('sha256') })
      this.send({ t: 'accept', id })
      this.changed()
    } catch {
      this.notice('save')
      this.cancel('in')
    }
  }
  cancel(dir, tell = true) {
    const f = this[dir]
    if (!f) return
    this[dir] = null
    if (f.fd != null)
      try {
        fs.closeSync(f.fd)
      } catch {}
    if (f.tmp)
      try {
        fs.unlinkSync(f.tmp)
      } catch {}
    if (tell) this.send({ t: 'cancel', id: f.id })
    this.changed()
  }
  close() {
    this.cancel('in', false)
    this.cancel('out', false)
  }
  pump() {
    const f = this.out
    if (!f?.accepted || f.sent) return
    try {
      if (f.pos === f.size) {
        f.sent = true
        this.send({ t: 'finish', id: f.id, digest: f.hash.digest('hex') })
        return
      }
      const buf = Buffer.alloc(Math.min(f.size - f.pos, CHUNK))
      const n = fs.readSync(f.fd, buf)
      if (n !== buf.length) throw Error()
      f.hash.update(buf)
      this.send({ t: 'part', id: f.id, offset: f.pos, data: buf.toString('base64') })
      f.pos += n
      this.progress(f)
    } catch {
      this.notice('file')
      this.cancel('out')
    }
  }
  progress(f) {
    if (!f.time || Date.now() - f.time > 250) {
      f.time = Date.now()
      this.changed()
    }
  }
  receive(m) {
    if (typeof m.id !== 'string' || m.id.length !== 36) return
    if (m.t === 'offer') {
      if (
        this.in ||
        typeof m.name !== 'string' ||
        m.name.length > 200 ||
        !Number.isInteger(m.size) ||
        m.size < 0 ||
        m.size > MAX
      ) {
        this.send({ t: 'cancel', id: m.id })
        return
      }
      this.in = { id: m.id, name: safeName(m.name), size: m.size, pos: 0, accepted: false }
      this.changed()
      this.notice('offer')
      return
    }
    if (m.id === this.out?.id) {
      if (m.t === 'cancel' || m.t === 'done') {
        if (m.t === 'done' && this.out.sent) this.notice('sent')
        this.cancel('out', false)
      } else if (m.t === 'accept' && !this.out.accepted) {
        try {
          const f = this.out
          f.fd = fs.openSync(f.file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0))
          const st = fs.fstatSync(f.fd)
          if (!st.isFile() || st.size !== f.size) throw Error()
          f.accepted = true
          f.hash = createHash('sha256')
          this.changed()
        } catch {
          this.notice('file')
          this.cancel('out')
        }
      }
      return
    }
    const f = this.in
    if (!f || m.id !== f.id) return
    if (m.t === 'cancel') return this.cancel('in', false)
    if (!f.accepted) return
    try {
      if (m.t === 'part') {
        if (typeof m.data !== 'string' || m.data.length > CHUNK * 1.4 || m.offset !== f.pos)
          throw Error()
        const buf = Buffer.from(m.data, 'base64')
        if (
          !buf.length ||
          buf.length > CHUNK ||
          f.pos + buf.length > f.size ||
          fs.writeSync(f.fd, buf) !== buf.length
        )
          throw Error()
        f.pos += buf.length
        f.hash.update(buf)
        this.progress(f)
      } else if (m.t === 'finish') {
        if (f.pos !== f.size || f.hash.digest('hex') !== m.digest) throw Error()
        fs.fsyncSync(f.fd)
        fs.closeSync(f.fd)
        f.fd = null
        fs.linkSync(f.tmp, f.destination)
        this.send({ t: 'done', id: f.id })
        this.cancel('in', false)
        this.notice('saved')
      }
    } catch {
      this.notice('save')
      this.cancel('in')
    }
  }
}
module.exports = { Files, safeName }
