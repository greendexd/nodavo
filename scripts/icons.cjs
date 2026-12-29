const fs = require('node:fs'),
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
