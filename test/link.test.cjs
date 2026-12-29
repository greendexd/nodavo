const test = require('node:test')
const assert = require('node:assert/strict')
const { once } = require('node:events')
const { Link, identity, privateIP } = require('../src/core/link.cjs')
async function fixture(t) {
  const [a, b] = await Promise.all([identity(), identity()])
  const mac = new Link(a, { os: 'mac', label: 'A' }, null, true),
    win = new Link(b, { os: 'win', label: 'B' }, null, true)
  t.after(() => {
    mac.close()
    win.close()
  })
  mac.listen(0, '127.0.0.1')
  await once(mac.server, 'listening')
  const connect = () => win.connect('127.0.0.1', mac.server.address().port)
  return { mac, win, connect }
}
test(
  'TLS 1.3 requires two approvals, pins the identity and reconnects',
  { timeout: 6000 },
  async (t) => {
    const { mac, win, connect } = await fixture(t)
    const pair = Promise.all([once(mac, 'pair'), once(win, 'pair')])
    connect()
    const [[a], [b]] = await pair
    assert.match(a.code, /^\d{8}$/)
    assert.equal(a.code, b.code)
    assert.equal(mac.socket.getProtocol(), 'TLSv1.3')
    const online = () => Promise.all([once(mac, 'online'), once(win, 'online')])
    let active = online()
    mac.approve()
    assert.equal(win.send({ t: 'test' }), false)
    win.approve()
    await active
    assert.equal(mac.pin, win.id)
    const got = once(win, 'message')
    mac.send({ t: 'test' })
    assert.equal((await got)[0].t, 'test')
    const closed = once(mac, 'offline')
    win.drop()
    await closed
    active = online()
    connect()
    await active
    assert.equal(win.pin, mac.id)
    const broken = once(mac, 'offline')
    win.socket.write(Buffer.from([255, 0, 0, 0]))
    await broken
    assert.equal(mac.online, false)
  }
)
test('non-LAN addresses rejected', () => {
  for (const s of ['127.0.0.1', '0.0.0.0', '8.8.8.8', '10.example', '172.32.1.1', '::1'])
    assert.equal(privateIP(s), false)
  for (const s of ['10.1.1.1', '192.168.1.1', '172.31.1.1']) assert.equal(privateIP(s), true)
})
test('wrong pin cannot authorize a new device', { timeout: 4500 }, async (t) => {
  const { mac, win, connect } = await fixture(t)
  mac.pin = 'not the trusted peer'
  const ended = once(win, 'offline')
  connect()
  await ended
  assert.equal(mac.online, false)
  assert.equal(win.online, false)
})
