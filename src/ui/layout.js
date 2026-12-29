// Alignment previews for drag and drop. Rust revalidates every change.
;(function (root) {
  const end = (s, axis) => s[axis] + (axis === 'x' ? s.w : s.h)
  const limit = (n, min, max) => Math.max(min, Math.min(max, n))
  const overlap = (a, b, k) => Math.min(end(a, k), end(b, k)) - Math.max(a[k], b[k])
  const collides = (a, b) => overlap(a, b, 'x') > 0 && overlap(a, b, 'y') > 0
  const touches = (a, b) =>
    ['x', 'y'].some((k) => overlap(a, b, k) === 0 && overlap(a, b, k === 'x' ? 'y' : 'x') >= 16)
  function valid(items) {
    if (!items.length || items.length > 32 || new Set(items.map((s) => s.id)).size !== items.length)
      return false
    if (
      items.some(
        (s, i) =>
          ![s.x, s.y, s.w, s.h].every((v) => Number.isInteger(v) && Math.abs(v) <= 1000000) ||
          s.w < 64 ||
          s.h < 64 ||
          items.slice(i + 1).some((t) => collides(s, t))
      )
    )
      return false
    const set = new Set([items[0]])
    for (const a of set) for (const b of items) if (touches(a, b)) set.add(b)
    return set.size === items.length
  }
  function snap(s, others, x, y, requireConnected = true) {
    let best = null,
      score = Infinity
    for (const a of others)
      for (const k of ['x', 'y']) {
        const j = k === 'x' ? 'y' : 'x',
          size = k === 'x' ? s.w : s.h,
          cross = k === 'x' ? s.h : s.w
        let along = limit(Math.round(j === 'x' ? x : y), a[j] - cross + 16, end(a, j) - 16)
        const align = [a[j], end(a, j) - cross, Math.round((a[j] + end(a, j) - cross) / 2)]
        along = align.find((p) => Math.abs(p - along) < 32) ?? along
        for (const p of [a[k] - size, end(a, k)])
          for (const q of [along, ...align]) {
            const c = { ...s, [k]: p, [j]: q }
            const d = (c.x - x) ** 2 + (c.y - y) ** 2
            if (d >= score || others.some((b) => collides(c, b))) continue
            if (requireConnected && !valid([...others, c])) continue
            best = c
            score = d
          }
      }
    return best || s
  }
  const positions = (list) => list.map(({ id, x, y }) => ({ id, x, y }))
  function restore(screens, saved) {
    if (Array.isArray(saved) && saved.length === screens.length) {
      const result = saved.map((p) => {
        const s = screens.find((t) => t.id === p?.id)
        return { ...s, x: p?.x, y: p?.y }
      })
      if (valid(result)) return result
    }
    return null
  }
  function arrange(screens, saved) {
    const prior = restore(screens, saved)
    if (prior) return prior
    const out = []
    for (const os of ['mac', 'win']) {
      const group = screens
        .filter((s) => s.os === os)
        .sort((a, b) => Number(b.primary) - Number(a.primary) || a.id.localeCompare(b.id))
      const placed = []
      for (const s of group) {
        const p = { ...s, x: s.ox || 0, y: s.oy || 0 }
        placed.push(placed.length ? snap(p, placed, p.x, p.y, false) : p)
      }
      if (!placed.length) continue
      const left = Math.min(...placed.map((s) => s.x)),
        first = placed.find((s) => s.x === left)
      const right = out.length ? Math.max(...out.map((s) => end(s, 'x'))) : 0
      const top = out.find((s) => end(s, 'x') === right)?.y || 0
      for (const s of placed) out.push({ ...s, x: s.x + right - left, y: s.y + top - first.y })
    }
    return out
  }
  const api = { valid, arrange, restore, positions, snap, limit }
  if (typeof module !== 'undefined') module.exports = api
  else root.Geometry = api
})(globalThis)
