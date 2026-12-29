// Restore window chrome before the first paint, including while the IPC snapshot loads.
const root = document.documentElement
function appearance(value) {
  const theme = ['dark', 'light'].includes(value) ? value : 'system'
  root.dataset.theme = theme
  root.style.colorScheme = theme === 'system' ? 'light dark' : theme
  if (localStorage.getItem('theme') !== theme) localStorage.setItem('theme', theme)
}
appearance(localStorage.getItem('theme'))
root.classList.toggle('compact', localStorage.getItem('sidebar') === 'compact')
