const $ = (selector) => document.querySelector(selector)
const api = window.nodavo,
  geo = window.Geometry
const esc = (v) =>
  String(v ?? '').replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]
  )
const glyph = (name, n = 18) =>
  `<svg width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${window.glyphs[name]}</svg>`
const button = (act, icon, label = '', cls = '', hint = '', arg = '') =>
  `<button class="${cls}" data-act="${act}" data-arg="${esc(arg)}" ${hint ? 'aria-label="' + esc(hint) + '" title="' + esc(hint) + '"' : ''}>${icon ? glyph(icon, 17) : ''}${esc(label)}</button>`
const send = (name, arg) => api.action(name, arg)
const osName = (s) => (s === 'mac' ? 'macOS' : 'Windows')
const bytes = (n) =>
  n < 1024 ? n + ' Б' : n < 1048576 ? Math.ceil(n / 1024) + ' КБ' : (n / 1048576).toFixed(1) + ' МБ'
let s,
  tab = 'screens',
  zoom = 1,
  drag,
  selected,
  filter = '',
  manual = false,
  timer,
  previous = '',
  viewScale
const tabs = {
  screens: ['Monitor', 'Экраны'],
  clips: ['ClipboardList', 'Буфер обмена'],
  files: ['Files', 'Файлы'],
  settings: ['SlidersHorizontal', 'Настройки'],
}
const messages = {
  updateBusy: 'Завершите управление, подключение и передачу файлов',
  noFile: 'Скопируйте один файл в Finder или Проводнике',
  size: 'Выберите один файл до 2 ГБ',
  save: 'Не удалось сохранить. Выберите новое имя на локальном диске',
  file: 'Файл недоступен или изменён',
  saved: 'Файл сохранён',
  offer: 'Вам предлагают файл',
  sent: 'Файл доставлен',
  storage: 'Связка ключей недоступна. Сопряжение действует до выхода',
  address: 'Введите локальный IPv4 второго компьютера',
  operation: 'Операция не выполнена',
  clipError: 'Не удалось обновить буфер обмена',
  copied: 'Скопировано',
  connect: 'Нет ответа. Проверьте адрес и брандмауэр',
  listen: 'Не удалось открыть порт 48419',
  discover: 'Поиск недоступен. Подключитесь по IP',
}
function toast(key) {
  $('#toast').textContent = messages[key] || key
  $('#toast').className = 'show'
  clearTimeout(timer)
  timer = setTimeout(() => ($('#toast').className = ''), 3400)
}
function row(icon, title, detail, after = '', cls = '') {
  return `<div class="row ${cls}"><span class="symbol">${glyph(icon, 20)}</span><div class="text"><strong>${esc(title)}</strong><small>${esc(detail)}</small></div>${after}</div>`
}
function toggle(name, label) {
  return `<button class="switch" role="switch" aria-label="${label}" aria-checked="${!!s[name]}" data-act="toggle" data-arg="${name}"><i></i></button>`
}
const ph = (name) =>
  `<i aria-hidden="true" class="ph" style="mask-image:url(${window.shapes[name]})"></i>`
const panelIcons = {
  screens: 'devices',
  clips: 'clipboard-text',
  files: 'folder-open',
  settings: 'gear-six',
}
const modes = {
  light: ['sun', 'Светлая'],
  dark: ['moon', 'Тёмная'],
  system: ['circle-half', 'Системная'],
}
const sidebarState = { folded: localStorage.getItem('groups') === 'hidden', hidden: new Set() }
function sideButton(act, arg, icon, name, tail = '', cls = '') {
  return `<button class="navitem ${cls}" data-act="${act}" data-arg="${esc(arg)}" aria-label="${esc(name)}" title="${esc(name)}">${icon}<span>${esc(name)}</span>${tail}</button>`
}
function themeButtons() {
  return `<div class="themes" role="group" aria-label="Оформление">${Object.entries(modes)
    .map(
      ([key, [icon, label]]) =>
        `<button data-act="theme" data-arg="${key}" title="${label} тема" aria-label="${label} тема" aria-pressed="${key === root.dataset.theme}">${ph(icon)}<span>${label}</span></button>`
    )
    .join('')}</div>`
}
function deviceGroup(os, local) {
  const items = s.layout.filter((i) => i.os === os)
  const name = local ? s.label : s.connected?.label || s.peer?.label
  if (!name) return ''
  const folded = sidebarState.hidden.has(os)
  const icon = `<span class="os-mark ${os}">${ph(os === 'mac' ? 'apple-logo-fill' : 'windows-logo-fill')}</span>`
  const children = items
    .map((d) => {
      const num = s.layout.indexOf(d) + 1
      return sideButton(
        'monitor',
        d.id,
        ph('monitor'),
        d.label
          ?.replace(/^(Built-in Retina Display|Встроенный дисплей Retina)$/i, 'Retina')
          .replace(/^Встроенный дисплей$/i, 'Встроенный') || 'Экран ' + num,
        `<small>${num}</small>`,
        'monitor-item ' + (selected === d.id && tab === 'screens' ? 'current' : '')
      )
    })
    .join('')
  return `<div class="node ${folded ? 'closed' : ''}">${sideButton(
    items.length ? 'node' : 'refresh',
    os,
    icon,
    name,
    items.length ? ph('caret-down') : '<small>Офлайн</small>',
    'machine'
  )}
    ${!folded && items.length ? '<div class="children">' + children + '</div>' : ''}</div>`
}
function navigation() {
  const compact = root.classList.contains('compact')
  const nav = (id) => {
    const icon = panelIcons[id] + (id === tab ? '-fill' : '-duotone')
    const n =
      id === 'clips'
        ? s.history.length
        : id === 'files'
          ? s.files.length
          : id === 'screens'
            ? s.layout.length
            : 0
    return sideButton(
      'tab',
      id,
      ph(icon),
      tabs[id][1],
      n ? `<small>${n}</small>` : '',
      tab === id ? 'active' : ''
    )
  }
  const search = 'Поиск  ' + (s.platform === 'mac' ? '⌘' : 'Ctrl + ') + 'K'
  const fold = compact ? 'Развернуть меню' : 'Свернуть меню'
  $('#brand-actions').innerHTML =
    `<button data-act="find" aria-label="Поиск" title="${search}">${ph('magnifying-glass')}</button>
    <button data-act="compact" aria-label="${fold}" title="${fold}">${ph(compact ? 'caret-double-right' : 'sidebar-simple')}</button>`
  $('#nav').innerHTML = ['screens', 'clips', 'files'].map(nav).join('')
  document.querySelector('#nav .active')?.setAttribute('aria-current', 'page')
  const folded = sidebarState.folded && !compact
  const os = s.platform
  const attach =
    !s.connected && !s.peer && !s.paused
      ? sideButton('manual', '', ph('plus'), 'Подключить', '', 'attach')
      : ''
  $('#computers').innerHTML =
    `<button data-act="groups" aria-expanded="${!folded}" class="group-label">Компьютеры ${ph('caret-down')}</button>
   ${folded ? '' : deviceGroup(os, true) + deviceGroup(os === 'mac' ? 'win' : 'mac', false) + attach}`
  const keys = ['Ctrl', s.platform === 'mac' ? '⌥' : 'Alt', 'Esc']
  $('#utilities').innerHTML =
    sideButton(
      'release',
      '',
      ph('keyboard'),
      'Вернуть управление',
      `<div class="keys">${keys.map((k) => '<kbd>' + k + '</kbd>').join('')}</div>`,
      'emergency'
    ) +
    sideButton(
      'pause',
      '',
      ph(s.paused ? 'play-circle-duotone' : 'pause-circle-duotone'),
      s.paused ? 'Продолжить' : 'Приостановить'
    ) +
    nav('settings')
  $('#appearance').innerHTML = themeButtons()
}
function selectMonitor(id) {
  selected = id
  tab = 'screens'
  render(s, true)
  $('main').scrollTop = 0
  const el = $('.display.selected')
  if (!matchMedia('(prefers-reduced-motion: reduce)').matches)
    el?.animate([{ scale: '1' }, { scale: '1.045' }, { scale: '1' }], { duration: 280 })
}
function searchItems(value = '') {
  const q = value.toLocaleLowerCase().trim()
  const list = Object.keys(tabs).map((id) => ['tab', id, panelIcons[id] + '-duotone', tabs[id][1]])
  for (const m of s.layout)
    list.push(['monitor', m.id, 'monitor', m.label + ' · ' + (s.layout.indexOf(m) + 1)])
  list.push(
    ['identify', '', 'devices-duotone', 'Определить экраны'],
    ['pause', '', 'pause-circle-duotone', s.paused ? 'Продолжить' : 'Приостановить']
  )
  if (s.connected) list.push(['offer', '', 'file-arrow-up', 'Отправить файл'])
  for (const [name, [icon, title]] of Object.entries(modes))
    list.push(['theme', name, icon, title + ' тема'])
  $('#matches').innerHTML =
    list
      .filter((item) => item[3].toLocaleLowerCase().includes(q))
      .map(([act, arg, icon, name]) => sideButton(act, arg, ph(icon), name))
      .join('') || '<p>Ничего не найдено</p>'
}
function searchMenu() {
  const dlg = $('#searchmenu')
  if ($('#modal').open || dlg.open) return
  dlg.innerHTML = `<div class="quick">${ph('magnifying-glass')}<input id="command" placeholder="Найти экран или действие" aria-label="Поиск" autofocus><kbd>Esc</kbd></div><div id="matches"></div>`
  searchItems()
  dlg.showModal()
  $('#command').oninput = (e) => searchItems(e.target.value)
  dlg.onkeydown = (e) => {
    if (e.key === 'Enter' && e.target.id === 'command') {
      e.preventDefault()
      $('#matches button')?.click()
    }
    if (!['ArrowDown', 'ArrowUp'].includes(e.key)) return
    e.preventDefault()
    const options = [$('#command'), ...document.querySelectorAll('#matches button')]
    const idx = options.indexOf(document.activeElement)
    options[(idx + (e.key === 'ArrowDown' ? 1 : -1) + options.length) % options.length].focus()
  }
}
function filesView() {
  const disabled = s.files.some((f) => f.dir === 'out')
  return `<p class="intro">Передавайте файлы между компьютерами в локальной сети.</p>
  <div class="rows">${
    s.connected
      ? row(
          'Send',
          'Отправить на ' + s.connected.label,
          'Один файл размером до 2 ГБ.',
          disabled ? '' : button('offer', 'Upload', 'Выбрать файл', 'primary')
        ) +
        (s.clipboard
          ? row(
              'Clipboard',
              'Файл из буфера',
              'Скопируйте файл в Finder или Проводнике.',
              disabled ? '' : button('copiedFile', 'Clipboard', 'Из буфера', 'light')
            )
          : '')
      : row(
          'Link2',
          'Подключите второй компьютер',
          'Для передачи нужна активная пара.',
          button('tab', 'Monitor', 'К экранам', 'light', '', 'screens')
        )
  }</div>
  <p class="foot">Получатель сам выбирает, куда сохранить файл. Существующие файлы сохранятся без изменений.</p>`
}
function toolbar() {
  root.dataset.platform = s.platform
  if (s.theme) appearance(s.theme)
  navigation()
  $('#title').textContent = tabs[tab][1]
  const status = s.paused
    ? 'На паузе'
    : s.mode === 'source'
      ? 'Управляете ' + s.connected?.label
      : s.mode === 'target'
        ? 'Управляет ' + s.connected?.label
        : s.armed
          ? 'Подключено'
          : s.connected
            ? 'Есть связь'
            : s.connecting
              ? 'Подключение…'
              : s.peer
                ? 'Переподключение…'
                : 'Поиск устройств'
  $('#status').innerHTML =
    `<span class="dot ${s.paused ? 'off' : s.connected ? 'on' : ''}"></span>${esc(status)}`
}
function devices() {
  const device = (os, name, local) =>
    row(
      os === 'mac' ? 'Laptop' : 'Monitor',
      name || osName(os),
      [
        osName(os),
        local ? 'Этот компьютер' : 'Подключён',
        s.layout
          .filter((a) => a.os === os)
          .map((a) => a.pw + ' × ' + a.ph)
          .join(' · '),
      ].join('   ·   '),
      local ? '' : button('offer', 'Send', 'Файл', 'light', 'Отправить файл')
    )
  let list = device(s.platform, s.label, true)
  if (s.connected) list += device(s.connected.os, s.connected.label, false)
  else if (s.peer)
    list += row(
      'WifiOff',
      s.peer.label,
      'Ждём второй компьютер',
      button('refresh', 'RefreshCw', 'Повторить', 'light')
    )
  else if (!s.paused) {
    if (s.nearby.length)
      list += s.nearby
        .map((p) =>
          row(
            p.os === 'mac' ? 'Laptop' : 'Monitor',
            p.label,
            osName(p.os) + '  ·  ' + p.ip,
            button('connect', 'Link2', 'Связать', 'primary', '', p.ip)
          )
        )
        .join('')
    else
      list += row(
        'Radio',
        'Добавьте второй компьютер',
        'Откройте Nodavo на втором устройстве в той же сети.',
        button('manual', 'Plus', 'Подключить', 'primary'),
        'find'
      )
  }
  const needed = s.control && s.platform === 'mac' && !s.permission
  const note = s.paused
    ? row(
        'Pause',
        'Обмен приостановлен',
        'Устройства снова соединятся после снятия паузы.',
        button('pause', 'Play', 'Продолжить', 'primary')
      )
    : needed
      ? row(
          'KeyRound',
          'Разрешите управление Mac',
          'Включите Nodavo в разделе «Универсальный доступ».',
          button('access', 'ExternalLink', 'Открыть', 'light')
        )
      : s.connected && !s.armed
        ? row(
            'Mouse',
            'Управление пока выключено',
            !s.control
              ? 'Включите управление в настройках.'
              : s.cap.input === false
                ? 'Проверьте разрешения на втором компьютере.'
                : 'Проверяем доступ и согласуем экраны.',
            button('tab', 'Settings', 'Настройки', 'light', '', 'settings')
          )
        : ''
  return `<div class="sectiontitle">Компьютеры ${s.connected || s.paused ? '' : button('manual', null, 'По IP', 'textbtn')}</div><div class="rows">${list}</div>${note ? '<div class="note">' + note + '</div>' : ''}${s.error && !s.connected ? '<p class="warn">' + esc(messages[s.error]) + '</p>' : ''}`
}
function transfers() {
  return s.files
    .map((f) =>
      row(
        'File',
        f.name,
        bytes(f.size) +
          ' · ' +
          (f.accepted
            ? Math.floor((f.pos * 100) / Math.max(f.size, 1)) + '%'
            : f.dir === 'out'
              ? 'Ожидание подтверждения'
              : 'Входящий файл'),
        (!f.accepted && f.dir === 'in'
          ? button('accept', 'Download', 'Сохранить', 'primary', '', f.id)
          : '') + button('cancel', 'X', '', 'light', 'Отменить', f.dir),
        'transfer'
      )
    )
    .join('')
}
function screens() {
  return `<p class="intro">${s.connected ? 'Перетащите экраны так, как они стоят на столе. Изменения сохраняются сразу.' : 'Подключите второй компьютер, чтобы расположить его экраны рядом с вашими.'}</p>
  <div id="canvas"><div id="surface"></div><div class="tools">
  ${button('identify', 'ScanLine', 'Определить', 'light', 'Показать номера на экранах')}
  ${s.connected ? button('reset', 'RotateCcw', '', 'light', 'Сбросить расположение') : ''}
  <span class="spacer"></span><div class="zoom">${button('minus', 'Minus', '', '', 'Уменьшить')}${button('fit', 'Maximize', '', '', 'Вписать')}${button('plus', 'Plus', '', '', 'Увеличить')}</div></div>
  <div id="caption"></div></div>
  ${devices()}`
}
function map() {
  const box = $('#surface')
  if (!box || !s || drag) return
  const list = s.layout
  if (!list.length) return
  const x = Math.min(...list.map((i) => i.x)),
    y = Math.min(...list.map((i) => i.y))
  const width = Math.max(...list.map((i) => i.x + i.w)) - x,
    height = Math.max(...list.map((i) => i.y + i.h)) - y
  const ratio = Math.min((box.clientWidth - 68) / width, (box.clientHeight - 24) / height) * zoom
  viewScale = ratio
  const dx = (box.clientWidth - width * ratio) / 2,
    dy = (box.clientHeight - height * ratio) / 2
  selected =
    list.find((i) => i.id === selected)?.id ||
    list.find((i) => i.os === s.platform && i.primary)?.id ||
    list[0].id
  box.innerHTML = list
    .map((i, n) => {
      const w = i.w * ratio,
        h = i.h * ratio,
        small = w < 134 || h < 84
      const name = i.os === s.platform ? s.label : s.connected?.label
      return `<button class="display ${i.os} ${selected === i.id ? 'selected' : ''} ${small ? 'small' : ''}" data-id="${esc(i.id)}" aria-label="Экран ${n + 1}, ${esc(i.label)}, ${i.pw} × ${i.ph}" style="width:${Math.max(w - 5, 10)}px;height:${Math.max(10, h - 5)}px;left:${(i.x - x) * ratio + dx + 2.5}px;top:${(i.y - y) * ratio + dy + 2.5}px">
    <div class="wall"></div><b style="font-size:${Math.max(12, Math.min(52, h * 0.34, w * 0.3))}px">${n + 1}</b>
    ${small ? '' : `<span>${glyph(i.os === 'mac' ? 'Laptop' : 'Monitor', 14)}${esc(name || osName(i.os))}</span>`}</button>`
    })
    .join('')
  for (const item of document.querySelectorAll('.monitor-item'))
    item.classList.toggle('current', item.dataset.arg === selected)
  const a = list.find((i) => i.id === selected)
  $('#caption').textContent = [
    a.label,
    osName(a.os),
    a.pw + ' × ' + a.ph,
    Math.round((a.pw / a.w) * 100) + '%',
  ].join('   ·   ')
}
function updateRow() {
  const ready = s.updatePhase === 'ready'
  const detail = {
    idle: 'Проверить наличие новой версии на GitHub.',
    checking: 'Проверяем наличие обновлений…',
    downloading: 'Скачиваем и проверяем подпись…',
    latest: 'Установлена последняя версия.',
    ready: s.installSafe
      ? 'Версия ' + s.newVersion + ' готова к установке.'
      : 'Завершите управление, подключение и передачу файлов.',
    installing: 'Устанавливаем обновление…',
    failed: 'Не удалось обновить Nodavo. Повторите попытку позже.',
  }
  let action = ''
  if (ready && s.installSafe)
    action = button('installUpdate', 'RefreshCw', 'Обновить и перезапустить', 'primary')
  if (['idle', 'latest', 'failed'].includes(s.updatePhase))
    action = button(
      'checkUpdate',
      'RefreshCw',
      s.updatePhase === 'failed' ? 'Повторить' : 'Проверить',
      'light'
    )
  return row(
    ready ? 'ShieldCheck' : 'AppWindow',
    'Nodavo ' + s.version,
    detail[s.updatePhase],
    action,
    'update-row'
  )
}
function settings() {
  const setting = (n, i, t, d) => row(i, t, d, toggle(n, t))
  return `<p class="intro">Настройки действуют на этом компьютере.</p>
    <div class="sectiontitle">Управление</div><div class="rows">
    ${setting('control', 'Mouse', 'Мышь и клавиатура', 'Передавать управление при переходе через границу.')}
    ${setting('shortcuts', 'Command', 'Адаптировать сочетания', 'Менять местами ⌘ и Ctrl при переходе между системами.')}
    ${row('MousePointer2', 'Скорость указателя', 'При управлении вторым компьютером.', `<input type="range" aria-label="Скорость" min="0.4" max="2.5" step=".1" value="${s.speed}"><output>${s.speed.toFixed(1)}×</output>`)}
    </div><div class="sectiontitle">Обмен и запуск</div><div class="rows">
    ${setting('clipboard', 'Clipboard', 'Общий буфер', 'Передавать новые копии и хранить историю до блокировки.')}
    ${s.installed ? setting('auto', 'Power', 'Запуск при входе', 'Открывать Nodavo вместе с системой.') : ''}
    ${s.peer ? row('ShieldCheck', s.peer.label, 'Подтверждённое устройство', button('forget', 'Unlink2', 'Забыть', 'danger')) : ''}
    ${row('Wifi', 'Локальный адрес', s.addresses.join('   ·   ') || 'Нет локального IPv4', button('refresh', 'RefreshCw', '', 'light', 'Обновить'))}
    </div>
    ${
      s.canUpdate
        ? `<div class="sectiontitle">Обновления</div><div class="rows">
    ${row('Download', 'Автообновление', 'Скачивать с GitHub и устанавливать при выходе из Nodavo.', toggle('updatesAuto', 'Автообновление'), 'update-row')}
    ${updateRow()}</div>`
        : ''
    }
    <p class="foot">${s.canUpdate ? '' : 'Nodavo ' + esc(s.version) + ' · '}${!s.stored ? 'Связка ключей недоступна' : s.peer ? 'Пара хранится локально' : 'Устройства не связаны'}</p>`
}
function history() {
  const items = s.history.filter((h) => h.preview.toLowerCase().includes(filter.toLowerCase()))
  const empty = !s.clipboard
    ? 'Включите общий буфер в настройках.'
    : filter
      ? 'Ничего не найдено'
      : !s.connected
        ? 'Подключите второй компьютер, чтобы обмениваться копиями.'
        : 'Скопируйте текст или изображение на любом из компьютеров.'
  return items.length
    ? items
        .map(
          (h) =>
            `<div class="row clip">${h.thumb ? '<img alt="" src="' + esc(h.thumb) + '">' : '<span class="symbol">' + glyph('FileText', 20) + '</span>'}<div class="text"><strong>${esc(h.preview || { image: 'Изображение', html: 'HTML', rtf: 'RTF' }[h.kind])}</strong><small>${esc(h.remote ? s.peer?.label : 'Этот компьютер')}  ·  ${new Date(h.at).toLocaleTimeString('ru', { hour: '2-digit', minute: '2-digit' })}  ·  ${bytes(h.size)}</small></div>${button('restore', 'Copy', '', 'light', 'Скопировать', h.id)}</div>`
        )
        .join('')
    : `<div class="empty">${glyph('Clipboard', 34)}<h2>Здесь пока пусто</h2><p>${empty}</p></div>`
}
function clipsView() {
  return `<p class="intro">Последние 30 копий хранятся в памяти до блокировки или выхода.</p>
    <div class="search">${glyph('Search')}<input id="query" placeholder="Поиск по истории" value="${esc(filter)}">${button('clear', 'Trash2', 'Очистить', 'light')}</div>
    <div class="rows" id="entries">${history()}</div>
    <div class="row info">${glyph('Lock', 16)}${s.clipActive ? 'Обмен включён' : 'Обмен неактивен'} · Пароли тоже могут попасть в историю. ${button('tab', null, 'Настройки', 'textbtn', '', 'settings')}</div>
    ${s.connected ? button('offer', 'Send', 'Отправить файл', 'primary') + ' ' + (s.clipboard ? button('copiedFile', 'Clipboard', 'Файл из буфера', 'light') : '') : ''}`
}
function modal() {
  const el = $('#modal')
  if (s.pending) {
    $('#searchmenu').close()
    const p = s.pending
    manual = false
    el.innerHTML = `<div class="seal">${glyph('ShieldCheck', 27)}</div><h2>Сверьте код</h2>
      <p>На устройстве <b>${esc(p.label)}</b> (${osName(p.os)}) должны отображаться те же восемь цифр.</p>
      <div class="code">${esc(p.code.slice(0, 4))} ${esc(p.code.slice(4))}</div>
      <p>Оба компьютера смогут управлять друг другом и обмениваться содержимым буфера, включая пароли. Отключить доступ можно в настройках.</p>
      <div class="actions">${button('reject', null, 'Отмена', 'light')}${s.waiting ? '<small>Ждём второй компьютер…</small>' : button('approve', 'Check', 'Код совпадает', 'primary', '', p.code)}</div>`
  } else if (manual) {
    if (!el.querySelector('#ip'))
      el.innerHTML = `<h2>Подключить компьютер</h2>
      <p>Откройте Nodavo на втором компьютере. В настройках найдите его локальный адрес и введите здесь.</p>
      <small>Ваш адрес · ${esc(s.addresses.join(', ') || 'недоступен')}</small>
      <input id="ip" aria-label="IPv4" placeholder="192.168.1.12" maxlength="15" autofocus>
      <div class="actions">${button('close', null, 'Отмена', 'light')}${button('dial', 'ArrowRight', 'Подключить', 'primary')}</div>`
  } else {
    el.close()
    el.innerHTML = ''
    return
  }
  if (!el.open) el.showModal()
}
function render(state, force = false) {
  s = state
  if (drag) return
  const signature = JSON.stringify([state, tab])
  if (!force && previous === signature) return
  previous = signature
  toolbar()
  const focus = document.activeElement?.id,
    caret = focus === 'query' ? $('#query').selectionStart : 0
  $('#content').innerHTML =
    transfers() + { screens, clips: clipsView, files: filesView, settings }[tab]()
  if (focus === 'query' && $('#query')) {
    $('#query').focus()
    $('#query').setSelectionRange(caret, caret)
  }
  map()
  modal()
  if (window.__TAURI__ && !window.ndRendered && $('.display')) {
    window.ndRendered = true
    requestAnimationFrame(() => send('rendered', document.querySelectorAll('.display').length))
  }
}
new ResizeObserver(() => map()).observe($('main'))
$('#searchmenu').addEventListener('click', (e) => {
  if (e.target === $('#searchmenu')) $('#searchmenu').close()
})
$('#modal').oncancel = (e) => {
  e.preventDefault()
  if (s.pending) send('reject')
  else {
    manual = false
    modal()
  }
}
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-act]')
  if (!b) return
  const { act, arg } = b.dataset
  if (b.closest('#matches')) $('#searchmenu').close()
  switch (act) {
    case 'find':
      searchMenu()
      break
    case 'release':
      send('release')
      toast('Аварийный возврат · Ctrl + ' + (s.platform === 'mac' ? 'Option' : 'Alt') + ' + Esc')
      break
    case 'compact': {
      const value = root.classList.toggle('compact')
      localStorage.setItem('sidebar', value ? 'compact' : 'expanded')
      navigation()
      break
    }
    case 'theme': {
      appearance(arg)
      s = { ...s, theme: arg }
      navigation()
      send('theme', arg)
      break
    }
    case 'groups':
      sidebarState.folded = !sidebarState.folded
      localStorage.setItem('groups', sidebarState.folded ? 'hidden' : 'visible')
      navigation()
      break
    case 'node':
      if (root.classList.contains('compact'))
        return selectMonitor(s.layout.find((i) => i.os === arg)?.id)
      if (sidebarState.hidden.has(arg)) sidebarState.hidden.delete(arg)
      else sidebarState.hidden.add(arg)
      navigation()
      break
    case 'monitor':
      selectMonitor(arg)
      break

    case 'tab':
      tab = arg
      render(s, true)
      $('main').scrollTop = 0
      break
    case 'manual':
      manual = true
      modal()
      break
    case 'close':
      manual = false
      modal()
      break
    case 'dial': {
      const ip = $('#ip').value.trim()
      manual = false
      modal()
      send('connect', ip)
      break
    }
    case 'toggle':
      send(arg, !s[arg])
      break
    case 'plus':
    case 'minus':
    case 'fit':
      zoom = act === 'fit' ? 1 : geo.limit(zoom + (act === 'plus' ? 0.12 : -0.12), 0.5, 1.2)
      map()
      break
    default:
      send(act, arg)
  }
})
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.code === 'KeyK') {
    e.preventDefault()
    searchMenu()
    return
  }
  if (e.target.id === 'ip' && e.key === 'Enter') $('[data-act="dial"]').click()
  if (e.key === 'Escape' && drag) {
    drag = null
    render(s, true)
  }
  if (e.target.matches('.display') && ['Enter', ' '].includes(e.key)) {
    selected = e.target.dataset.id
    map()
  }
})
document.addEventListener('input', (e) => {
  if (e.target.id === 'query') {
    filter = e.target.value
    $('#entries').innerHTML = history()
  }
  if (e.target.type === 'range') $('output').textContent = Number(e.target.value).toFixed(1) + '×'
})
document.addEventListener('change', (e) => {
  if (e.target.type === 'range') send('speed', Number(e.target.value))
})
document.addEventListener('pointerdown', (e) => {
  const el = e.target.closest('.display')
  if (!el || e.button !== 0) return
  const item = s.layout.find((i) => i.id === el.dataset.id)
  selected = item.id
  if (!s.connected) {
    map()
    return
  }
  drag = { el, item, x: e.clientX, y: e.clientY, scale: viewScale, layout: s.layout }
  el.setPointerCapture(e.pointerId)
  el.classList.add('moving')
})
document.addEventListener('pointermove', (e) => {
  if (!drag) return
  const { el, item, x, y, scale, layout } = drag,
    dx = e.clientX - x,
    dy = e.clientY - y
  if (Math.hypot(dx, dy) < 3) return
  const target = geo.snap(
    item,
    layout.filter((i) => i !== item),
    item.x + dx / scale,
    item.y + dy / scale
  )
  drag.target = target
  el.style.transform = `translate(${dx}px,${dy}px)`
  let ghost = $('.ghost')
  if (!ghost) {
    ghost = document.createElement('div')
    ghost.className = 'ghost'
    $('#surface').appendChild(ghost)
  }
  Object.assign(ghost.style, {
    left: el.offsetLeft + (target.x - item.x) * scale + 'px',
    top: el.offsetTop + (target.y - item.y) * scale + 'px',
    width: el.offsetWidth + 'px',
    height: el.offsetHeight + 'px',
  })
})
document.addEventListener('pointerup', () => {
  if (!drag) return
  const { item, target, layout } = drag
  drag = null
  if (target && s.connected) {
    const list = layout.map((i) => (i === item ? target : i))
    if (geo.valid(list)) send('layout', geo.positions(list))
  }
  render(s, true)
})
window.addEventListener('pointercancel', () => {
  drag = null
  render(s, true)
})
window.addEventListener('resize', map)
api.subscribe(render)
api.notice(toast)
api.state().then((v) => {
  if (v) render(v)
})
