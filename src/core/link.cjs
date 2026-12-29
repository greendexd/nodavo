const tls = require('node:tls')
const { X509Certificate, constants } = require('node:crypto')
const { EventEmitter } = require('node:events')
const { isIPv4 } = require('node:net')
const { generate } = require('selfsigned')

const PORT = 48419
const MAX_FRAME = 96 * 1024
const privateIP = (host) =>
  isIPv4(host) && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(host)
async function identity() {
  const pair = await generate([{ name: 'commonName', value: 'Nodavo' }], {
    algorithm: 'sha256',
    keyType: 'ec',
    curve: 'P-256',
    notAfterDate: new Date(Date.now() + 315360000000),
    extensions: [
      { name: 'basicConstraints', cA: false },
      { name: 'keyUsage', digitalSignature: true },
    ],
  })
  return { key: pair.private, cert: pair.cert }
}
function fingerprint(cert) {
  return new X509Certificate(cert).fingerprint256
}
// The OS CA store cannot authenticate user-created identities. Each endpoint must
// present a certificate, then pass an exact pin check or two explicit SAS approvals.
class Link extends EventEmitter {
  constructor(credentials, local, pin = null, allowLoopback = false) {
    super()
    this.local = local
    this.online = false
    this.pin = pin
    this.id = fingerprint(credentials.cert)
    this.allowed = (host) => privateIP(host) || (allowLoopback && host === '127.0.0.1')
    this.options = {
      ...credentials,
      minVersion: 'TLSv1.3',
      rejectUnauthorized: false,
      ALPNProtocols: ['nodavo/1'],
      secureOptions: constants.SSL_OP_NO_TICKET,
    }
    this.server = tls.createServer(
      { ...this.options, requestCert: true, handshakeTimeout: 3500 },
      (socket) => this.accept(socket)
    )
    this.server.maxConnections = 6
    this.server.on('error', () => this.emit('problem', 'listen'))
    this.server.on('connection', (s) => {
      if (!this.allowed(s.remoteAddress)) s.destroy()
    })
  }
  listen(port = PORT, host = '0.0.0.0') {
    this.server.listen(port, host)
  }
  connect(host, port = PORT) {
    if (this.busy || !this.allowed(host) || this.paused) return false
    const s = (this.dial = tls.connect({ ...this.options, host, port }, () => {
      if (this.dial !== s) return s.destroy()
      this.dial = null
      this.accept(s)
    }))
    s.setTimeout(4000, () => {
      if (this.dial === s) s.destroy()
    })
    s.on('error', () => {})
    s.on('close', () => {
      if (this.dial === s) {
        this.dial = null
        this.emit('problem', 'connect')
      }
    })
    return true
  }
  get busy() {
    return !!(this.socket || this.dial)
  }
  accept(s) {
    s.on('error', () => {})
    const peer = s.getPeerCertificate()?.fingerprint256
    if (
      this.paused ||
      !peer ||
      this.id === peer ||
      this.socket ||
      s.alpnProtocol !== 'nodavo/1' ||
      (this.pin && this.pin !== peer)
    )
      return s.destroy()
    if (this.dial) {
      if (this.id < peer) return s.destroy()
      this.dial.destroy()
      this.dial = null
    }
    s.setTimeout(0)
    s.setNoDelay(true)
    this.socket = s
    this.peer = peer
    this.approved = peer === this.pin
    this.theirs = false
    this.online = false
    this.last = Date.now()
    this.start = this.last
    this.info = null
    this.buffer = Buffer.alloc(0)
    s.on('data', (chunk) => {
      if (s === this.socket)
        try {
          this.read(chunk)
        } catch {
          this.drop()
        }
    })
    s.on('close', () => {
      if (s === this.socket) this.drop()
    })
    this.timer = setInterval(() => {
      const age = Date.now() - this.last
      if (age > (this.online ? 1600 : 5000) || (!this.online && Date.now() - this.start > 90000))
        return this.drop()
      this.write({ t: 'ping' })
    }, 350)
    this.write({ t: 'hello', v: 1, os: this.local.os, label: this.local.label })
  }
  read(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk])
    while (this.socket && this.buffer.length >= 4) {
      const size = this.buffer.readUInt32BE()
      if (size > MAX_FRAME || size < 2) return this.drop()
      if (this.buffer.length < 4 + size) return
      const data = JSON.parse(this.buffer.toString('utf8', 4, 4 + size))
      this.buffer = this.buffer.subarray(4 + size)
      this.route(data)
    }
  }
  route(m) {
    this.last = Date.now()
    if (m.t === 'ping') return
    if (!this.info) {
      if (
        m.t !== 'hello' ||
        m.v !== 1 ||
        m.os !== (this.local.os === 'mac' ? 'win' : 'mac') ||
        typeof m.label !== 'string' ||
        m.label.length > 64
      )
        return this.drop()
      this.info = { os: m.os, label: m.label.replace(/[\p{C}]/gu, '').trim() || m.os }
      if (this.approved) this.write({ t: 'yes' })
      else {
        const bytes = this.socket.exportKeyingMaterial(8, 'EXPORTER-nodavo-pair-v1', Buffer.alloc(0))
        this.emit('pair', {
          ...this.info,
          code: String(bytes.readBigUInt64BE() % 100000000n).padStart(8, '0'),
        })
      }
    } else if (!this.online && m.t === 'yes') {
      this.theirs = true
      this.activate()
    } else if (this.online) this.emit('message', m)
    else this.drop()
  }
  approve() {
    if (!this.info || this.approved) return
    this.approved = true
    this.write({ t: 'yes' })
    this.activate()
  }
  activate() {
    if (!this.socket || !this.approved || !this.theirs || this.online) return
    this.pin = this.peer
    this.online = true
    this.emit('online', this.info, this.pin, this.socket.remoteAddress)
  }
  write(m) {
    if (!this.socket || this.socket.destroyed) return false
    const data = Buffer.from(JSON.stringify(m))
    if (data.length > MAX_FRAME || this.socket.writableLength > 512 * 1024) {
      this.drop()
      return false
    }
    const head = Buffer.alloc(4)
    head.writeUInt32BE(data.length)
    this.socket.write(Buffer.concat([head, data]))
    return true
  }
  send(m) {
    return this.online && this.write(m)
  }
  drop() {
    clearInterval(this.timer)
    const had = this.busy
    this.dial?.destroy()
    this.socket?.destroy()
    this.dial = this.socket = this.info = null
    this.online = false
    this.approved = false
    this.buffer = null
    if (had) this.emit('offline')
  }
  close() {
    this.paused = true
    this.drop()
    this.server.close()
  }
}
module.exports = { Link, identity, fingerprint, privateIP, PORT, MAX_FRAME }
