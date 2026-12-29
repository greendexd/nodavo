const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const { Clipboard, packet, CHUNK, LIMIT } = require('../src/core/clipboard.cjs')
const { Files, safeName } = require('../src/core/files.cjs')
function clipboard() {
  let n = 1,
    data = { text: 'preexisting' },
    formats = ['text/plain']
  const messages = []
  const io = {
    sequence: () => n,
    formats: () => formats,
    read: () => data,
    write: (v) => {
      data = v
      n++
    },
    thumb: () => '',
  }
  const clip = new Clipboard(
    io,
    (m) => messages.push(m),
    () => {}
  )
  return {
    clip,
    messages,
    read: io.read,
    copy: (v, fmt) => {
      formats = fmt || ['text/plain']
      io.write(v)
      clip.tick()
    },
  }
}
test('copies only new clipboard entries, preserves rich data and does not echo', () => {
  const a = clipboard(),
    b = clipboard()
  a.clip.enable(true)
  b.clip.enable(true)
  a.clip.tick()
  assert.equal(a.clip.history.length, 0)
  const rich = { text: 'Привіт! 👋'.repeat(10000), html: '<i>Test</i>', rtf: '{\\rtf1 test}' }
  a.copy(rich)
  while (a.clip.out) a.clip.pump()
  assert(a.messages.length > 2)
  a.messages.forEach((m) => b.clip.receive(m))
  b.clip.tick()
  b.clip.pump()
  assert.deepEqual(b.read(), rich)
  assert.equal(b.messages.length, 0)
  assert.equal(b.clip.history.length, 1)
  assert(b.clip.list()[0].remote)
  b.copy({ text: 'private' }, ['org.nspasteboard.ConcealedType'])
  assert.equal(b.clip.history.length, 1)
  b.clip.clear()
  assert.deepEqual(b.clip.list(), [])
})
test('bounded history, malformed image, oversize, out-of-order, restore and disable', () => {
  const { clip, copy, read } = clipboard()
  clip.enable(true)
  for (let i = 0; i < 36; i++) copy({ text: String(i) })
  assert.equal(clip.list().length, 30)
  clip.restore(clip.list()[3].id)
  assert.equal(read().text, '32')
  assert.equal(packet({ png: 'a'.repeat(40) }), null)
  assert.equal(packet({ text: 'a'.repeat(LIMIT) }), null)
  clip.receive({ id: 'a'.repeat(36), offset: 30, size: 50, data: 'YQ==' })
  assert.equal(read().text, '32')
  clip.enable(false)
  copy({ text: 'offline' })
  assert.equal(clip.out, null)
})
function transfer(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nodavo-test-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const src = path.join(dir, 'src'),
    dst = path.join(dir, 'dst')
  const notes = []
  const a = new Files(
    (m) => b.receive(m),
    () => {},
    (key) => notes.push(key)
  )
  const b = new Files(
    (m) => a.receive(m),
    () => {},
    (key) => notes.push(key)
  )
  fs.writeFileSync(src, Buffer.alloc(2 * CHUNK + 1, 16))
  a.offer(src)
  return { dir, src, dst, a, b, notes }
}
test('files wait for local approval and only publish once verified', (t) => {
  const { src, dst, a, b, notes } = transfer(t)
  a.pump()
  assert(!fs.existsSync(dst))
  b.accept(b.in.id, dst)
  a.pump()
  assert(!fs.existsSync(dst))
  for (let i = 0; i < 5; i++) a.pump()
  assert.deepEqual(fs.readFileSync(src), fs.readFileSync(dst))
  assert(notes.includes('saved'))
  assert(notes.includes('sent'))
})
test('cancel, corruption and conflicting destinations clean up temporary files', (t) => {
  const { dir, dst, a, b } = transfer(t)
  b.accept(b.in.id, dst)
  a.pump()
  b.receive({ t: 'finish', id: b.in.id, digest: 'wrong' })
  assert.deepEqual(fs.readdirSync(dir), ['src'])
  assert(!a.out && !b.in)
  a.offer(path.join(dir, 'src'))
  b.accept(b.in.id, dst)
  fs.writeFileSync(dst, 'already exists')
  for (let i = 0; i < 6; i++) a.pump()
  assert.equal(fs.readFileSync(dst, 'utf8'), 'already exists')
  assert(!fs.readdirSync(dir).some((s) => s.endsWith('.part')))
  assert(!safeName('../../path\\file').includes('/'))
  assert.equal(safeName('NUL.exe'), 'Nodavo-file')
})
