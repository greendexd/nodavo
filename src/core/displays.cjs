const geo = require('./layout.js')
const { createHash } = require('node:crypto')
function describe(screen, os) {
  const primary = screen.getPrimaryDisplay().id
  return screen
    .getAllDisplays()
    .slice(0, 16)
    .map((d, index) => {
      const { x, y, width: w, height: h } = d.bounds
      const native = os === 'mac' ? d.bounds : screen.dipToScreenRect(null, d.bounds)
      return {
        id: os + ':' + d.id,
        os,
        w,
        h,
        ox: x,
        oy: y,
        primary: d.id === primary,
        label: String(d.label || 'Display ' + (index + 1)).slice(0, 80),
        pw: Math.round(w * d.scaleFactor),
        ph: Math.round(h * d.scaleFactor),
        native,
      }
    })
}
function unpack(os, list) {
  if (
    !Array.isArray(list) ||
    !list.length ||
    list.length > 16 ||
    new Set(list.map((s) => s?.id)).size !== list.length
  )
    return null
  const items = []
  for (const s of list) {
    if (
      typeof s?.id !== 'string' ||
      !new RegExp('^' + os + ':-?[0-9]{1,18}$').test(s.id) ||
      typeof s.label !== 'string' ||
      s.label.length > 80 ||
      ![s.w, s.h, s.pw, s.ph].every((n) => Number.isInteger(n) && n >= 64 && n <= 65536) ||
      ![s.ox, s.oy].every((n) => Number.isInteger(n) && Math.abs(n) <= 1000000)
    )
      return null
    const { id, w, h, ox, oy, pw, ph } = s
    items.push({
      id,
      os,
      w,
      h,
      ox,
      oy,
      pw,
      ph,
      label: s.label.replace(/[\p{C}]/gu, ''),
      primary: s.primary === true,
    })
  }
  return items
}
function signature(list) {
  const ids = list.map((s) => [s.id, s.x, s.y, s.w, s.h]).sort((a, b) => a[0].localeCompare(b[0]))
  return createHash('sha256').update(JSON.stringify(ids)).digest('hex').slice(0, 24)
}
module.exports = { describe, unpack, signature }
