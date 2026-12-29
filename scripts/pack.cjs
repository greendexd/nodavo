const fs = require('node:fs'),
  path = require('node:path')
const { execFileSync } = require('node:child_process')
const build = require('./native.cjs')
const info = require('../package.json')
const platform = process.argv[2] || process.platform
const arch = process.argv[3] || (platform === 'win32' ? 'x64' : process.arch)
const mac = platform === 'darwin'
const run = (bin, args, options = {}) => execFileSync(bin, args, { stdio: 'inherit', ...options })
async function pack() {
  if (
    !['darwin', 'win32'].includes(platform) ||
    !['arm64', 'x64'].includes(arch) ||
    (!mac && arch !== 'x64')
  )
    throw Error('Invalid target')
  build(platform, arch)
  run(process.execPath, ['scripts/icons.cjs'])
  const dir = path.resolve('build', 'stage-' + platform + '-' + arch)
  const out = path.resolve('dist')
  fs.rmSync(dir, { force: true, recursive: true })
  fs.mkdirSync(path.join(dir, 'build'), { recursive: true })
  const binary = mac ? 'input.dylib' : 'input.dll'
  for (const entry of [
    'src',
    'package.json',
    'package-lock.json',
    'LICENSE',
    'THIRD_PARTY.md',
    'build/' + binary,
  ])
    fs.cpSync(entry, path.join(dir, entry), { recursive: true })
  const args = [
    'ci',
    '--omit=dev',
    '--ignore-scripts',
    '--no-fund',
    '--no-audit',
    '--os=' + platform,
    '--cpu=' + arch,
  ]
  if (process.env.npm_execpath) run(process.execPath, [process.env.npm_execpath, ...args], { cwd: dir })
  else run('npm', args, { cwd: dir, shell: process.platform === 'win32' })
  if (!fs.existsSync(path.join(dir, 'node_modules/@koromix/koffi-' + platform + '-' + arch)))
    throw Error('Missing native runtime')
  const { packager } = await import('@electron/packager')
  const [bundle] = await packager({
    dir,
    out,
    platform,
    arch,
    name: 'Nodavo',
    appBundleId: 'app.nodavo.desktop',
    appVersion: info.version,
    electronVersion: info.devDependencies.electron,
    overwrite: true,
    prune: false,
    asar: false,
    icon: path.resolve('build/app.' + (mac ? 'icns' : 'ico')),
    osxSign: false,
    extendInfo: {
      NSLocalNetworkUsageDescription:
        'Nodavo ищет второй компьютер и соединяется с ним в локальной сети.',
      NSBonjourServices: ['_nodavo._tcp'],
      NSHighResolutionCapable: true,
    },
  })
  if (mac) {
    const app = path.join(bundle, 'Nodavo.app')
    run('codesign', ['--force', '--deep', '--sign', '-', app])
    run('codesign', ['--verify', '--deep', '--strict', app])
    const stage = path.resolve('build', 'image-' + arch)
    fs.rmSync(stage, { force: true, recursive: true })
    fs.mkdirSync(stage, { recursive: true })
    run('ditto', [app, path.join(stage, 'Nodavo.app')])
    fs.symlinkSync('/Applications', path.join(stage, 'Applications'))
    const target = path.join(out, 'Nodavo-macOS-' + arch + '.dmg')
    run('hdiutil', [
      'create',
      '-quiet',
      '-ov',
      '-volname',
      'Nodavo',
      '-format',
      'UDZO',
      '-srcfolder',
      stage,
      target,
    ])
    run('hdiutil', ['verify', '-quiet', target])
    fs.rmSync(stage, { force: true, recursive: true })
    console.log(target)
  } else {
    const flag = process.platform === 'win32' ? '/' : '-'
    const source = path.resolve(bundle)
    fs.accessSync(path.join(source, 'Nodavo.exe'))
    run('makensis', [
      flag + 'V2',
      flag + 'DAPP_FILES=' + path.join(source, '*'),
      flag + 'DAPP_ICON=' + path.resolve('build/app.ico'),
      flag + 'DOUTPUT_EXE=' + path.join(out, 'Nodavo-Windows-x64-Setup.exe'),
      path.resolve('scripts/setup.nsi'),
    ])
  }
}
pack().catch((err) => {
  console.error(err)
  process.exitCode = 1
})
