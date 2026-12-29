const { execFileSync: run } = require('node:child_process')
const fs = require('node:fs')
function build(platform = process.platform, arch = process.arch) {
  fs.mkdirSync('build', { recursive: true })
  const opts = { stdio: 'inherit' }
  if (platform === 'darwin') {
    run(
      'clang',
      [
        '-fobjc-arc',
        '-O2',
        '-Wall',
        '-Werror',
        '-arch',
        arch === 'x64' ? 'x86_64' : 'arm64',
        '-mmacosx-version-min=13.0',
        '-dynamiclib',
        'native/mac.m',
        '-framework',
        'Cocoa',
        '-framework',
        'Carbon',
        '-framework',
        'ApplicationServices',
        '-o',
        'build/input.dylib',
      ],
      opts
    )
  } else if (platform === 'win32') {
    if (process.platform === 'win32' && !process.env.ZIG)
      run(
        'cl',
        [
          '/std:c11',
          '/O2',
          '/LD',
          'native/windows.c',
          '/Fobuild/input.obj',
          '/Febuild/input.dll',
          'user32.lib',
          'shell32.lib',
        ],
        opts
      )
    else
      run(
        process.env.ZIG || 'zig',
        [
          'cc',
          '-target',
          'x86_64-windows-gnu',
          '-O2',
          '-shared',
          'native/windows.c',
          '-o',
          'build/input.dll',
          '-luser32',
          '-lshell32',
        ],
        opts
      )
  } else throw Error('Nodavo supports macOS and Windows')
}
if (require.main === module) build(process.argv[2], process.argv[3])
module.exports = build
