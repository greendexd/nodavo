const path = require('node:path')
const koffi = require('koffi')
function driver(os) {
  const lib = koffi.load(path.join(__dirname, '../build/input.' + (os === 'mac' ? 'dylib' : 'dll')))
  const file = lib.func('int nd_clip_file(void *buffer, int size)')
  const poll = lib.func('int nd_poll(void *buffer)')
  const buffer = Buffer.alloc(1024 * 20)
  const data = new Int32Array(buffer.buffer, buffer.byteOffset, buffer.length / 4)
  return {
    start: lib.func('void nd_start(void)'),
    stop: lib.func('void nd_stop(void)'),
    mode: lib.func('int nd_mode(int mode)'),
    ready: lib.func('int nd_ready(void)'),
    warp: lib.func('void nd_warp(int x, int y)'),
    post: lib.func('int nd_post(int type, int a, int b)'),
    sensitive: lib.func('int nd_clip_private(void)'),
    copiedFile() {
      const bytes = Buffer.alloc(131072)
      return file(bytes, bytes.length) ? bytes.toString('utf8', 0, bytes.indexOf(0)) : null
    },
    sequence: lib.func('int nd_clip_seq(void)'),
    poll(fn) {
      const n = poll(buffer)
      for (let i = 0; i < n * 5; i += 5) fn(data[i], data[i + 1], data[i + 2], data[i + 3], data[i + 4])
      if (n > 0) buffer.fill(0, 0, n * 20)
      return n >= 0
    },
  }
}
module.exports = driver
