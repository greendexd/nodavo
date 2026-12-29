const fs = require('node:fs'),
  sharp = require('sharp'),
  icons = require('lucide')
const names =
  'Monitor MonitorSmartphone MonitorCog PanelsTopLeft Laptop ClipboardList Clipboard Copy Files Settings2 Settings SlidersHorizontal Search ShieldCheck MousePointer2 ScanLine MonitorCheck Plus Minus Maximize RotateCcw Check ArrowUpRight ArrowRight RefreshCw ChevronRight ChevronDown ChevronLeft Pause Play Lock KeyRound Wifi WifiOff Trash2 Power Keyboard Command Mouse Image Link2 Unlink2 RefreshCcw File FileText Send Download Upload X CircleHelp ExternalLink AppWindow CircleCheck CheckCheck Clock3 RectangleEllipsis Ellipsis ClipboardCheck FolderOpen Eye EyeOff TriangleAlert Loader Pin Hand MousePointerClick Radio'.split(
    ' '
  )
const data = Object.fromEntries(
  names.map((name) => [
    name,
    icons[name]
      .map(
        ([tag, attrs]) =>
          '<' +
          tag +
          ' ' +
          Object.entries(attrs)
            .map(([k, v]) => k + '="' + v + '"')
            .join(' ') +
          '/>'
      )
      .join(''),
  ])
)
fs.writeFileSync(
  'src/ui/icons.js',
  '// Lucide icons, ISC. See THIRD_PARTY.md\nwindow.glyphs=' + JSON.stringify(data) + '\n'
)
const mark =
  '<path d="M24 70V35c0-6 7-9 11-5l30 37M76 30v35c0 6-7 9-11 5L35 33" fill="none" stroke="currentColor" stroke-width="12" stroke-linejoin="round" stroke-linecap="round"/>'
const svg = (tray) =>
  '<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="' +
  (tray ? '12 12 76 76' : '0 0 100 100') +
  '" color="' +
  (tray ? '#000' : '#fff') +
  '">' +
  (tray
    ? ''
    : '<defs><linearGradient id="g" x2=".9" y2="1"><stop stop-color="#8a94ff"/><stop offset=".5" stop-color="#5457dc"/><stop offset="1" stop-color="#3235af"/></linearGradient></defs><rect x="3" y="3" width="94" height="94" fill="url(#g)" rx="24"/>') +
  mark +
  '</svg>'
async function generate() {
  fs.mkdirSync('build', { recursive: true })
  fs.writeFileSync('src/ui/mark.svg', svg(false))
  await sharp(Buffer.from(svg(true)))
    .resize(44)
    .png()
    .toFile('src/ui/TrayTemplate.png')
  await sharp(Buffer.from(svg(false)))
    .resize(256)
    .png()
    .toFile('src/ui/app.png')
  const ico = fs.readFileSync('src/ui/app.png')
  const h = Buffer.from('00000100010000000000010020000000000016000000', 'hex')
  h.writeUInt32LE(ico.length, 14)
  fs.writeFileSync('build/app.ico', Buffer.concat([h, ico]))
  if (process.platform === 'darwin') {
    fs.mkdirSync('build/app.iconset', { recursive: true })
    for (const n of [16, 32, 128, 256, 512])
      for (const scale of [1, 2]) {
        const dim = n * scale,
          border = Math.round(dim * 0.055)
        await sharp(Buffer.from(svg(false)))
          .resize(dim - border * 2)
          .extend({ top: border, bottom: border, left: border, right: border, background: '#0000' })
          .png()
          .toFile('build/app.iconset/icon_' + n + 'x' + n + (scale === 2 ? '@2x' : '') + '.png')
      }
    require('node:child_process').execFileSync('iconutil', ['-c', 'icns', 'build/app.iconset'])
  }
}
generate()

// Embed the upstream Phosphor files so Chromium can load CSS masks under file://.
const shapes = {}
fs.mkdirSync('src/ui/assets', { recursive: true })
for (const [weight, list] of Object.entries({
  regular:
    'magnifying-glass sidebar-simple caret-double-right caret-down plus sun moon circle-half monitor gear-six question keyboard laptop desktop file-arrow-up',
  duotone: 'devices clipboard-text folder-open pause-circle play-circle gear-six',
  fill: 'apple-logo windows-logo devices clipboard-text folder-open gear-six',
})) {
  for (const name of list.split(' ')) {
    const file = name + (weight === 'regular' ? '' : '-' + weight) + '.svg'
    shapes[file.slice(0, -4)] =
      'data:image/svg+xml;base64,' +
      fs
        .readFileSync('node_modules/@phosphor-icons/core/assets/' + weight + '/' + file)
        .toString('base64')
  }
}
for (const alphabet of ['cyrillic', 'latin']) {
  fs.copyFileSync(
    'node_modules/@fontsource-variable/inter/files/inter-' + alphabet + '-wght-normal.woff2',
    'src/ui/assets/inter-' + alphabet + '.woff2'
  )
}

fs.appendFileSync(
  'src/ui/icons.js',
  '// Phosphor Icons, MIT. See THIRD_PARTY.md\nwindow.shapes=' + JSON.stringify(shapes) + '\n'
)
