// Generate all desktop sizes from the editable vector. Run on macOS for the ICNS set.
const fs = require('node:fs')
const sharp = require('sharp')
const { execFileSync } = require('node:child_process')
const source = fs.readFileSync('src/ui/mark.svg', 'utf8')
const dest = 'src-tauri/icons'
const raster = (dim, svg = source) => sharp(Buffer.from(svg)).resize(dim).ensureAlpha().png()

async function generate() {
  fs.mkdirSync(dest, { recursive: true })
  await raster(256).toFile(`${dest}/icon.png`)
  // macOS applies the current menu-bar color to this alpha mask.
  const template = source
    .replace(/<path fill="url\(#graphite\)"[^>]+\/>/, '')
    .replace('0 0 100 100', '9 9 82 82')
    .replace(/fill="(#fff|url\(#lime\))"/g, 'fill="black"')
  await raster(36, template).toFile(`${dest}/tray.png`)

  const sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
  const layers = await Promise.all(sizes.map((dim) => raster(dim).toBuffer()))
  const directory = Buffer.alloc(6 + 16 * layers.length)
  directory.writeUInt16LE(1, 2)
  directory.writeUInt16LE(layers.length, 4)
  let offset = directory.length
  for (const [i, png] of layers.entries()) {
    const pos = 6 + 16 * i
    directory[pos] = directory[pos + 1] = sizes[i] % 256
    directory.writeUInt16LE(1, pos + 4)
    directory.writeUInt16LE(32, pos + 6)
    directory.writeUInt32LE(png.length, pos + 8)
    directory.writeUInt32LE(offset, pos + 12)
    offset += png.length
  }
  fs.writeFileSync(`${dest}/app.ico`, Buffer.concat([directory, ...layers]))
  if (process.platform !== 'darwin') return
  const iconset = 'build/app.iconset'
  fs.mkdirSync(iconset, { recursive: true })
  for (const n of [16, 32, 128, 256, 512]) {
    for (const scale of [1, 2]) {
      const dim = n * scale,
        border = Math.round(dim * 0.08)
      await raster(dim - 2 * border)
        .extend({ top: border, bottom: border, left: border, right: border, background: '#0000' })
        .toFile(`${iconset}/icon_${n}x${n}${scale === 2 ? '@2x' : ''}.png`)
    }
  }
  execFileSync('iconutil', ['-c', 'icns', iconset, '-o', `${dest}/app.icns`])
}
generate().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
