'use strict'
const $ = (s) => document.querySelector(s),
  $$ = (s) => [...document.querySelectorAll(s)]
const work = $('#workspace'),
  modal = $('#modal'),
  processing = $('#busy'),
  savedViews = new WeakMap()
const icons = {
  menu: 'M3 5h18v14H3zM10 5v14',
  saved: 'M6 4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v17l-6-4-6 4z',
  keys: 'M2 5h20v14H2zM6 9h.1m3.9 0h.1m3.9 0h.1m3.9 0h.1M6 12h.1m3.9 0h.1m3.9 0h.1m3.9 0h.1M8 15h8',
  settings: 'M3 7h4m4 0h10M3 17h10m4 0h4M7 5h4v4H7zM13 15h4v4h-4z',
  folder: 'M3 19V5h6l2 3h10v11z',
  down: 'm6 9 6 6 6-6',
  plus: 'M12 5v14M5 12h14',
  edit: 'M4 20h4L20 8l-4-4L4 16v4m9-13 4 4',
  search: 'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6',
  share: 'M12 15V3m-5 5 5-5 5 5M4 13v7h16v-7',
  board: 'M3 3h7v10H3zM14 3h7v6h-7zM3 17h7v4H3zM14 13h7v8h-7z',
  shield: 'M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM8 12l3 3 5-6',
  bot: 'M3 5h18v12H9l-6 4zM8 10v2m4-4v6m4-4v2',
  file: 'M5 3h9l5 5v13H5zM14 3v6h5M9 13h6m-6 4h6',
  database: 'M3 6c0-5 18-5 18 0S3 11 3 6v12c0 5 18 5 18 0V6M3 12c0 5 18 5 18 0',
  columns: 'M3 4h18v16H3zM9 4v16m6-16v16',
  close: 'M6 6l12 12M18 6 6 18',
  filter: 'M3 5h18l-7 8v5l-4 2v-7z',
  back: 'm14 6-6 6 6 6',
  next: 'm10 6 6 6-6 6',
  clock: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M12 7v5l3 2',
  download: 'M4 14v6h16v-6M12 3v12m-5-5 5 5 5-5',
  chart: 'M4 19V9m5 10V4m5 15v-6m5 6V7',
  raw: 'm7 6-5 6 5 6m10-12 5 6-5 6M14 3l-4 18',
}
function icon(name) {
  return `<svg aria-hidden="true" viewBox="0 0 24 24" class="icon"><path d="${icons[name]}"/></svg>`
}
$$('[data-icon]').forEach((i) => (i.outerHTML = icon(i.dataset.icon)))
const esc = (v) =>
  String(v ?? '').replace(
    /[&<>"']/g,
    (k) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[k],
  )
const num = (v) => Number(v).toLocaleString('es-ES')
const bytes = (n) =>
  n < 1024
    ? n + ' B'
    : n < 1048576
      ? (n / 1024).toFixed(1) + ' KiB'
      : n < 1073741824
        ? (n / 1048576).toFixed(1) + ' MiB'
        : (n / 1073741824).toFixed(2) + ' GiB'
let key = location.hash.slice(1) || sessionStorage.getItem('access') || ''
history.replaceState(null, '', location.pathname + location.search)
let catalog = {},
  c,
  v,
  screen = 'search',
  serial = 0,
  controller,
  busy,
  notice,
  saveTimer,
  saveFailed = false,
  opening = 0,
  markRevision = 0,
  historyAI = [],
  aiCredential,
  lastSelection,
  library,
  lastSave = Promise.resolve()
const pendingMarks = new Map()
const routes = {
  search: ['Explorador', 'search'],
  board: ['Paneles', 'board'],
  rules: ['Detecciones', 'shield'],
  saved: ['Relevantes', 'saved'],
  sources: ['Fuentes', 'database'],
  notes: ['Notas', 'file'],
}
const defaults = [
  'timestamp',
  'vendor',
  'action',
  'src_ip',
  'src_port',
  'dst_ip',
  'dst_port',
  'protocol',
  'rule',
]
const options = (items, chosen) =>
  items.map((x) => `<option ${x === chosen ? 'selected' : ''}>${esc(x)}</option>`).join('')
const selected = () =>
  c.Fields.filter((x) => defaults.includes(x)).sort((a, b) => defaults.indexOf(a) - defaults.indexOf(b))
function toast(msg) {
  const el = $('#toast')
  el.hidden = false
  el.textContent = msg
  clearTimeout(notice)
  notice = setTimeout(() => (el.hidden = true), 5500)
}
function error(e) {
  if (e.name === 'AbortError') return
  if (modal.open && $('.error')) $('.error').textContent = e.message
  else toast(e.message)
}
window.addEventListener('unhandledrejection', (ev) => {
  ev.preventDefault()
  error(ev.reason)
})
async function api(op, obj = {}, signal, id = c?.ID) {
  const res = await fetch('/api/' + op + '?id=' + encodeURIComponent(id || ''), {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + key },
    body: JSON.stringify(obj),
    signal,
  })
  if (!res.ok) throw Error((await res.text()).trim())
  return res.json()
}
function dialog(title, html, style = '') {
  modal.className = style
  modal.innerHTML = `<div class="row top"><h2 id="dialogTitle">${esc(title)}</h2><div class="spacer"></div><button id="close" class="quiet" aria-label="Cerrar">${icon('close')}</button></div><div class="stack">${html}<p class="error" role="alert"></p></div>`
  $('#close').onclick = () => modal.close()
  if (!modal.open) modal.showModal()
}
modal.onclick = (e) => {
  if (!proposalWriting && e.target === modal && e.clientX < modal.getBoundingClientRect().left) modal.close()
}
function loading(label) {
  $('#process').textContent = label
  $('#progress').removeAttribute('value')
  busy = new AbortController()
  $('#abort').onclick = () => busy.abort()
  processing.showModal()
  return busy.signal
}
processing.oncancel = (e) => {
  e.preventDefault()
  busy.abort()
}
async function loadList() {
  catalog = await api('list')
  catalog.Cases.sort((a, b) => b.Created.localeCompare(a.Created))
  $('#status').textContent = catalog.Remote ? 'Servidor HTTPS' : 'Servidor local'
}
async function start() {
  try {
    if (!key) throw Error('')
    await loadList()
    sessionStorage.setItem('access', key)
    if (modal.open) modal.close()
    const id = new URLSearchParams(location.search).get('case')
    if (catalog.Cases.some((x) => x.ID === id)) await openCase(id)
    else if (catalog.Cases.length) await openCase(catalog.Cases[0].ID)
    else welcome()
  } catch (e) {
    dialog(
      'Acceso a LogAnalysis',
      '<form id="login" class="stack"><label>Clave privada del servidor<input type="password" id="token" required autofocus></label><button class="primary">Conectar</button></form>',
    )
    $('.error').textContent = e.message
    $('#close').hidden = true
    $('#login').onsubmit = (ev) => {
      ev.preventDefault()
      key = $('#token').value
      start()
    }
  }
}
modal.oncancel = (e) => {
  if ($('#login') || proposalWriting) e.preventDefault()
}
const activeTab = () => v.Tabs.find((tab) => tab.ID === v.ActiveTab)

function rememberTab() {
  const { Filter, Columns, Charts, Raw, Order } = v
  const tab = activeTab()
  Object.assign(tab, { Filter, Columns, Raw, Order })
  if (c.Fields.length || tab.Charts) tab.Charts = Charts
}

function confirmUnsaved(e) {
  e.preventDefault()
  e.returnValue = true
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden && saveTimer) save()
})

function save() {
  clearTimeout(saveTimer)
  saveTimer = undefined
  if (!c) return
  proposalContext()
  rememberTab()
  const id = c.ID, view = v,
    snapshot = structuredClone(v)
  window.addEventListener('beforeunload', confirmUnsaved)
  $('#saved').textContent = 'Guardando…'
  const job = lastSave.catch(() => {}).then(() => api('save', { View: snapshot }, undefined, id)).then(
    () => {
      savedViews.set(view, snapshot)
      if (lastSave !== job || c?.ID !== id) return
      saveFailed = false
      if (!saveTimer) {
        window.removeEventListener('beforeunload', confirmUnsaved)
        $('#saved').textContent = 'Guardado'
      }
    },
    (e) => {
      if (lastSave === job && c?.ID === id) {
        saveFailed = true
        $('#saved').textContent = 'Error al guardar'
        throw e
      }
    },
  )
  lastSave = job
  return job
}

async function flushSave() {
  if (!c) return
  for (;;) {
    if (saveTimer || saveFailed) save()
    const pending = lastSave
    await Promise.all([pending, pendingMarks.get(c.ID)?.catch(() => {})])
    if (pending === lastSave && !saveTimer && !pendingMarks.has(c.ID)) return
  }
}
function sidebar() {
  $('#export').hidden = $('#upload').hidden = $('#toggleChat').hidden = !c
  $('#toggleChat').disabled = !c?.Total
  const active = screen === 'search' && v?.Filter.Marked ? 'saved' : screen
  $('#bread').textContent = c?.Name || 'Inicio'
  $('#caseName').textContent = c?.Name || 'Seleccionar caso'
  $('#cases').setAttribute('aria-label', c ? 'Casos · ' + c.Name : 'Seleccionar caso')
  const nav = (keys) =>
    keys
      .map(
        (k) =>
          `<button data-route="${k}" class="${active === k && c ? 'active' : ''}" title="${routes[k][0]}" aria-label="${routes[k][0]}">${icon(routes[k][1])}<span>${routes[k][0]}</span>${k === 'sources' && c ? '<small>' + c.Sources.length + '</small>' : k === 'saved' && c ? '<small id="markedCount">' + num(c.MarkCount) + '</small>' : ''}</button>`,
      )
      .join('')
  $('#nav').innerHTML = nav(['search', 'saved', 'board', 'rules'])
  $('#tools').innerHTML = nav(['sources', 'notes'])
  $$('#rail [data-route]').forEach(
    (b) =>
      (b.onclick = () => {
        if (narrow.matches) setMenu(false)
        if (!c) return chooseCase()
        const to = b.dataset.route
        if (to === 'saved') return showMarks()
        if (to === 'search' && v.Filter.Marked) {
          v.Filter = { Equals: {} }
          return refresh('search')
        }
        navigate(to)
      }),
  )
  $('#storage').innerHTML = c
    ? `<small>${num(c.Total)} eventos<br>${bytes(c.Sources.reduce((n, x) => n + x.Size, 0))} en originales</small>`
    : ''
}
async function openCase(id) {
  const turn = ++opening
  let data
  for (;;) {
    await flushSave()
    if (turn !== opening) return false
    const pending = lastSave, marks = markRevision
    data = await api('info', {}, undefined, id)
    if (turn !== opening) return false
    await flushSave()
    if (turn !== opening) return false
    if (c?.ID !== id || (pending === lastSave && marks === markRevision)) break
  }
  if (c?.ID !== id) {
    historyAI = []
    setChat(false)
    $('#chat').replaceChildren()
  }
  c = data
  v = c.View
  savedViews.set(v, structuredClone(v))
  if (c.StaleRule)
    toast('Se quitaron filtros de detección sin resultados vigentes. Vuelve a ejecutar las reglas para usarlos.')
  c.Sources ??= []
  c.Fields ??= []
  if (!v.Tabs?.length) {
    const { Filter, Columns, Charts, Raw, Order } = v
    v.ActiveTab = 'principal'
    v.Tabs = [{ ID: v.ActiveTab, Name: 'Principal', Screen: 'search', Filter, Columns, Charts: Charts?.length ? Charts : undefined, Raw, Order }]
  }
  v.Rules ??= []
  const tab = activeTab()
  loadTab(tab)
  renderTabs()
  history.replaceState(null, '', '?case=' + id)
  $('#saved').textContent = 'Guardado'
  navigate(tab.Screen)
  return true
}

function loadTab(tab) {
  v.ActiveTab = tab.ID
  v.Filter = tab.Filter || {}
  v.Filter.Equals ??= {}
  v.Raw = !!tab.Raw
  v.Order = tab.Order
  v.Columns = (tab.Columns || []).filter((k) => c.Fields.includes(k))
  if (!v.Columns.length) {
    v.Columns = selected()
    if (v.Columns.length < 4) v.Columns = [...new Set([...v.Columns, ...c.Fields])].slice(0, 7)
  }
  v.Charts = tab.Charts ?? ['action', 'vendor', 'src_ip', 'dst_port'].filter((k) => c.Fields.includes(k))
}

function renderTabs() {
  $('#analysisTabs').hidden = false
  const list = $('#tabList')
  list.innerHTML = v.Tabs.map((tab) => {
    const selected = tab.ID === v.ActiveTab
    return `<button type="button" role="tab" id="analysis-${tab.ID}" aria-controls="workspace" aria-selected="${selected}" tabindex="${selected ? 0 : -1}" title="${esc(tab.Name)}">${esc(tab.Name)}</button>`
  }).join('')
  for (const [i, button] of [...list.children].entries()) {
    button.onclick = () => {
      if (v.Tabs[i].ID !== v.ActiveTab) switchTab(v.Tabs[i])
      else if (screen !== activeTab().Screen) navigate(activeTab().Screen)
    }
    button.onkeydown = (e) => {
      const count = v.Tabs.length
      const index = { ArrowLeft: (i + count - 1) % count, ArrowRight: (i + 1) % count, Home: 0, End: count - 1 }[e.key]
      if (index === undefined || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return
      e.preventDefault()
      list.children[index].click()
    }
  }
  $('#newTab').disabled = v.Tabs.length >= 32
  $('#closeTab').disabled = v.Tabs.length === 1
  list.querySelector('[aria-selected="true"]').scrollIntoView({ block: 'nearest', inline: 'nearest' })
}

function switchTab(tab, close = false) {
  if (proposalWriting) return
  if (close) v.Tabs.splice(v.Tabs.indexOf(activeTab()), 1)
  else rememberTab()
  loadTab(tab)
  renderTabs()
  navigate(tab.Screen, true)
  $('#tabList [aria-selected="true"]').focus()
}

function nameTab(tab) {
  dialog(tab ? 'Renombrar pestaña' : 'Nueva pestaña',
    `<form id="tabForm" class="stack"><label>Nombre de la pestaña<input id="tabName" value="${esc(tab?.Name || 'Análisis ' + (v.Tabs.length + 1))}" required maxlength="120" autofocus></label><button class="primary">Guardar</button></form>`)
  $('#tabName').select()
  $('#tabForm').onsubmit = (e) => {
    e.preventDefault()
    const Name = $('#tabName').value.trim()
    if (!Name || [...Name].length > 60 || /\p{Cc}/u.test(Name)) {
      $('.error').textContent = 'Escribe un nombre de hasta 60 caracteres sin caracteres de control.'
      return
    }
    modal.close()
    if (tab) {
      tab.Name = Name
      renderTabs()
      save()
      $('#tabList [aria-selected="true"]').focus()
    } else {
      const created = { ID: crypto.randomUUID(), Name, Screen: 'search' }
      v.Tabs.push(created)
      switchTab(created)
    }
  }
}
$('#newTab').onclick = () => nameTab()
$('#renameTab').onclick = () => nameTab(activeTab())
$('#closeTab').onclick = () => {
  const i = v.Tabs.indexOf(activeTab())
  if (v.Tabs.length > 1) switchTab(v.Tabs[i + 1] || v.Tabs[i - 1], true)
}

function navigate(next, persist = false) {
  const tab = activeTab(), analysis = next === 'search' || next === 'board'
  if (analysis && tab.Screen !== next) {
    tab.Screen = next
    persist = true
  }
  if (persist || (screen === 'notes' && saveTimer)) save()
  if (analysis) {
    work.setAttribute('role', 'tabpanel')
    work.setAttribute('aria-labelledby', 'analysis-' + tab.ID)
  } else {
    work.removeAttribute('role')
    work.removeAttribute('aria-labelledby')
  }
  screen = next
  serial++
  controller?.abort()
  controller = new AbortController()
  sidebar()
  work.scrollTop = 0
  if (!c.Total && ['search', 'board', 'ai', 'rules'].includes(next)) {
    work.innerHTML = `<div class="intake stack"><h1>Añade la primera fuente</h1><button class="drop" id="drop">${icon('share')}Arrastra tus logs aquí o pulsa para elegirlos<small>CSV · Syslog · JSON · XML · XLSX · ZIP · 7z · RAR · GZip</small></button><p>El archivo original se conserva junto a su hash SHA-256.</p></div>`
    $('#drop').onclick = () => $('#input').click()
    if (next === 'search') mountQuickFilters($('.intake'))
    return
  }
  ;({ search: explore, board: dashboard, sources, notes, rules })[next]()
  chatContext()
}
function welcome() {
  sidebar()
  work.innerHTML = `<section class="intake stack"><h1>Casos de investigación</h1><p>Crea un caso para reunir tus registros o abre una copia ZIP de LogAnalysis.</p><div class="actions"><button id="create" class="primary">${icon('plus')}Nuevo caso</button><button id="load">${icon('download')}Importar caso</button></div><button class="case-example" id="demo">${icon('search')}<span>Explorar registros de ejemplo<small>Datos sintéticos de firewall</small></span>${icon('next')}</button></section>`
  $('#create').onclick = create
  $('#load').onclick = () => $('#restore').click()
  $('#demo').onclick = demo
}
async function chooseCase() {
  await loadList()
  dialog(
    'Casos',
    `<div class="actions"><button id="create" class="primary">${icon('plus')}Nuevo caso</button><button id="load">${icon('download')}Importar caso</button></div><div class="list">${catalog.Cases.map((x) => `<button data-id="${x.ID}">${icon('folder')}${esc(x.Name)}<span class="spacer"></span><small>${num(x.Total)} eventos</small></button>`).join('')}</div><small>Ctrl + clic o ⌘ + clic abre el caso en otra pestaña.</small>`,
  )
  $('#create').onclick = create
  $('#load').onclick = () => {
    modal.close()
    $('#restore').click()
  }
  $$('[data-id]').forEach(
    (b) =>
      (b.onclick = (e) => {
        if (e.ctrlKey || e.metaKey) {
          window.open('/?case=' + b.dataset.id, '_blank')
          return
        }
        modal.close()
        openCase(b.dataset.id)
      }),
  )
}
$('#cases').onclick = $('#home').onclick = chooseCase
function create() {
  dialog(
    'Nuevo caso',
    `<form id="new" class="stack"><label>Nombre del caso<input id="name" required maxlength="120" placeholder="Ej. Perímetro · Sede norte" autofocus></label><button class="primary">Crear caso</button></form>`,
  )
  $('#new').onsubmit = async (e) => {
    e.preventDefault()
    const id = await api('new', { Name: $('#name').value })
    modal.close()
    await openCase(id)
  }
}
async function demo() {
  const id = await api('new', { Name: 'Laboratorio · Datos sintéticos' })
  if (!(await openCase(id))) return
  const lines = []
  for (let i = 0; i < 96; i++) {
    const count = Math.floor(
      2 + 8 * Math.sin(i / 9) ** 2 + 11 * Math.cos(i / 6) ** 4 + 44 * Math.exp(-((i - 61) ** 2) / 13),
    )
    for (let j = 0; j < count; j++) {
      const t = new Date(Date.UTC(2026, 10, 16, 8, i, j * 2)),
        ip = ((i * 5 + j * 7) % 29) + 1
      const deny = i > 56 && i < 66 ? j % 4 !== 0 : (i + j) % 5 === 0
      lines.push(
        `date=${t.toISOString().slice(0, 10)} time=${t.toISOString().slice(11, 19)} devname="FW-LAB" devid=FGT100D logid="0000000013" type="traffic" subtype="forward" action=${deny ? 'deny' : 'accept'} srcip=192.0.2.${ip} srcport=${41000 + i * 8 + j} dstip=203.0.113.${1 + (j % 9)} dstport=${[443, 53, 80, 22][(i + j) % 4]} proto=${(i + j) % 4 === 1 ? 17 : 6} policyid=${deny ? 0 : 12} sentbyte=${ip * 184}`,
      )
    }
  }
  lines[4] += ' url="stratum+tcp://pool.example.invalid:443"'
  await upload([new File([lines.join('\n')], 'firewall-demo.log')], false)
}
function sendFile(file, restore, signal, id) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open(
      'POST',
      restore ? '/api/import' : '/api/add?id=' + id + '&name=' + encodeURIComponent(file.name),
    )
    xhr.setRequestHeader('Authorization', 'Bearer ' + key)
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) $('#progress').value = e.loaded / e.total
    }
    xhr.upload.onload = () => {
      $('#process').textContent = 'Indexando ' + file.name + '…'
      $('#progress').removeAttribute('value')
    }
    xhr.onload = () =>
      xhr.status === 200 ? resolve(JSON.parse(xhr.responseText)) : reject(Error(xhr.responseText))
    xhr.onerror = () => reject(Error('Se interrumpió la transferencia'))
    xhr.onabort = () => reject(new DOMException('Cancelado', 'AbortError'))
    signal.addEventListener('abort', () => xhr.abort(), { once: true })
    xhr.send(file)
  })
}
async function upload(files, restore) {
  if (!files.length) return
  const origin = c, turn = opening
  let id = origin?.ID
  await flushSave()
  if (origin !== c || turn !== opening) return
  try {
    for (const file of files) {
      const signal = loading('Copiando ' + file.name + '…')
      const result = await sendFile(file, restore, signal, id)
      if (restore) {
        id = result
        toast('Caso importado. Las reglas se conservan sin ejecutar.')
      }
    }
  } finally {
    processing.close()
    if (id && origin === c && turn === opening) await openCase(id)
  }
}
$('#upload').onclick = () => $('#input').click()
for (const el of [$('#input'), $('#restore')])
  el.onchange = () => {
    const files = Array.from(el.files)
    el.value = ''
    upload(files, el.id === 'restore')
  }
work.ondragover = (e) => {
  e.preventDefault()
  if (c) work.classList.add('drag')
}
work.ondragleave = () => work.classList.remove('drag')
work.ondrop = (e) => {
  e.preventDefault()
  work.classList.remove('drag')
  if (c) upload(Array.from(e.dataTransfer.files), false)
}
$('#export').onclick = async () => {
  const id = c.ID
  await flushSave()
  const f = document.createElement('form')
  f.method = 'POST'
  f.action = '/api/export?id=' + id
  const el = document.createElement('input')
  el.name = 'key'
  el.type = 'hidden'
  el.value = key
  f.append(el)
  document.body.append(f)
  f.submit()
  f.remove()
}

const src = (id) => c.Sources.find((x) => x.ID === id)?.Name || '—'
const utc = (s) => new Date(s * 1000).toISOString().slice(0, 19).replace('T', ' ')
function chips(apply = refresh) {
  const f = v.Filter
  let items = []
  if (f.Marked)
    items.push([
      'Relevantes' + (f.Category ? ' · ' + f.Category : ''),
      () => {
        f.Marked = false
        f.Category = ''
      },
    ])
  if (f.Text) items.push(['Texto · ' + f.Text, () => (f.Text = '')])
  if (f.Source) items.push([
    'Fuente · ' + src(f.Source) + (f.Member ? ' / ' + f.Member : ''),
    () => { f.Source = f.Member = '' },
  ])
  if (f.Rule) items.push(['Regla · ' + f.Rule + ruleCredit(), () => (f.Rule = '')])
  if (f.From || f.To)
    items.push([
      (f.From ? utc(f.From) : '…') + ' – ' + (f.To ? utc(f.To) : '…') + ' UTC',
      () => (f.From = f.To = 0),
    ])
  for (const [k, val] of Object.entries(f.Equals)) items.push([k + ' = ' + val, () => delete f.Equals[k]])
  $('.filters').innerHTML =
    items
      .map(([t], i) => `<button class="chip" data-chip="${i}">${esc(t)} ${icon('close')}</button>`)
      .join('') + (items.length ? '<button id="clear" class="quiet">Limpiar</button>' : '')
  $$('[data-chip]').forEach(
    (b) =>
      (b.onclick = () => {
        items[b.dataset.chip][1]()
        apply()
      }),
  )
  if ($('#clear'))
    $('#clear').onclick = () => {
      v.Filter = { Equals: {} }
      apply()
    }
}
function refresh(to = screen) {
  modal.close()
  navigate(to, true)
}
function filter(k, value) {
  v.Filter.Equals = { ...v.Filter.Equals, [k]: value }
  refresh('search')
}
function pick(prop, title) {
  const picked = new Set(v[prop])
  dialog(
    title,
    `<input type="search" placeholder="Buscar entre ${num(c.Fields.length)} campos" id="find" aria-label="Buscar campo"><div class="list fields"></div><div class="row"><button id="reset">Restablecer</button><div class="spacer"></div><button id="apply" class="primary">Aplicar</button></div>`,
  )
  const show = () => {
    const q = $('#find').value.toLowerCase()
    $('.fields').innerHTML = [...new Set([...picked, ...c.Fields])]
      .filter((k) => k.toLowerCase().includes(q))
      .map(
        (k) =>
          `<label><input type="checkbox" value="${esc(k)}" ${picked.has(k) ? 'checked' : ''}>${esc(k)}</label>`,
      )
      .join('')
    $$('.fields input').forEach(
      (el) => (el.onchange = () => (el.checked ? picked.add(el.value) : picked.delete(el.value))),
    )
  }
  $('#find').oninput = show
  show()
  $('#reset').onclick = () => {
    picked.clear()
    ;(prop === 'Columns'
      ? selected()
      : ['vendor', 'action', 'src_ip', 'dst_port'].filter((k) => c.Fields.includes(k))
    ).forEach((k) => picked.add(k))
    show()
  }
  $('#apply').onclick = () => {
    if (prop === 'Columns' && !picked.size) {
      $('.error').textContent = 'Selecciona al menos una columna.'
      return
    }
    if (prop === 'Charts' && picked.size > 12) {
      $('.error').textContent = 'Selecciona hasta 12 gráficos.'
      return
    }
    v[prop] = [...picked]
    if (prop === 'Columns') v.Raw = false
    refresh()
  }
}
function filterDialog(applyFilter = refresh) {
  const f = v.Filter
  dialog(
    'Filtrar eventos',
    `<label>Fuente<select id="source"><option value="">Todas las fuentes</option>${c.Sources.map((x) => `<option value="${x.ID}" ${x.ID === f.Source ? 'selected' : ''}>${esc(x.Name)}</option>`).join('')}</select></label><label hidden>Archivo interno u hoja<select id="member"></select></label><div class="actions"><label>Desde · UTC<input type="datetime-local" step="1" id="from" value="${f.From ? utc(f.From).replace(' ', 'T') : ''}"></label><label>Hasta · UTC<input type="datetime-local" step="1" id="to" value="${f.To ? utc(f.To).replace(' ', 'T') : ''}"></label></div><label>Campo<select id="field"><option value="">Sin filtro adicional</option>${options(c.Fields)}</select></label><label>Valor exacto<input id="value" autocomplete="off"></label><button class="primary" id="filterApply">Aplicar filtro</button>`,
  )
  const source = $('#source'), member = $('#member'), apply = $('#filterApply')
  let memberLoad
  source.onchange = async () => {
    memberLoad?.abort()
    const request = new AbortController()
    memberLoad = request
    member.parentElement.hidden = true
    member.replaceChildren(new Option('Todos', ''))
    apply.disabled = !!source.value
    if (!source.value) return
    const id = source.value
    try {
      const members = await api('members', { Query: { Filter: { Source: id } } }, request.signal)
      if (request.signal.aborted || !source.isConnected) return
      for (const { Name, Count } of members) member.add(new Option(Name + ' · ' + num(Count), Name))
      if (id === f.Source && members.some((m) => m.Name === f.Member)) member.value = f.Member
      member.parentElement.hidden = !members.length
    } finally {
      if (!request.signal.aborted) apply.disabled = false
    }
  }
  source.onchange()
  apply.onclick = () => {
    const t = (sel) => ($(sel).value ? Date.parse($(sel).value + 'Z') / 1000 : 0)
    const From = t('#from'),
      To = t('#to')
    if (From && To && To < From) {
      $('.error').textContent = 'Revisa el intervalo.'
      return
    }
    Object.assign(f, { Source: source.value, Member: member.value, From, To })
    const field = $('#field').value
    if (field) f.Equals = { ...f.Equals, [field]: $('#value').value }
    applyFilter(field ? 'search' : undefined)
  }
}
function timeline(s) {
  $('#hits').textContent = num(s.Total) + (s.Total === 1 ? ' evento' : ' eventos')
  const peak = Math.max(...s.Bins)
  if (!peak) {
    const chart = $('#timeline')
    chart.hidden = !s.Undated
    if (s.Undated) {
      chart.textContent = s.Undated === 1 ? '1 evento sin fecha utilizable.' : num(s.Undated) + ' eventos sin fecha utilizable.'
      chart.classList.add('undated')
    }
    return
  }
  const a = s.Start,
    h = s.Step
  const bounds = (i) => [a + i * h, a + (i + 1) * h - 1]
  $('#timeline').innerHTML =
    `<div class="row">${icon('chart')}<h3>Actividad</h3><span class="spacer"></span><small>${s.Undated ? num(s.Undated) + ' sin fecha · ' : ''}Intervalos de ${h >= 60 && h % 60 === 0 ? h / 60 + ' min' : h + ' s'} · UTC (asumida si falta zona)</small></div><div class="bars">${s.Bins.map((n, i) => `<button class="${n === peak ? 'peak' : ''}" title="${utc(bounds(i)[0])} UTC · ${num(n)} eventos" aria-label="${utc(bounds(i)[0])}, ${num(n)} eventos" data-bin="${i}"><i style="height:${n ? Math.max(3, (100 * n) / peak) : 0}%"></i></button>`).join('')}</div><div class="axis">${[0, 16, 32, 48, 64, 80, 95].map((i) => `<span>${utc(a + i * h).slice(h > 900 ? 5 : 11, h > 900 ? 16 : 19)}</span>`).join('')}</div>`
  $$('[data-bin]').forEach(
    (el) =>
      (el.onclick = () => {
        const [lo, hi] = bounds(+el.dataset.bin)
        v.Filter.From = lo
        v.Filter.To = hi
        refresh()
      }),
  )
}
function cell(k, val) {
  if (val == null) return '<td class="muted">—</td>'
  const text = esc(val)
  if (k === 'action') {
    const cls = /^(deny|reject|block|drop|denied|blocked|reset|discard)/i.test(val)
      ? 'bad'
      : /^(allow|accept|permit|pass|built)/i.test(val)
        ? 'good'
        : ''
    return `<td><span class="tag ${cls}">${text}</span></td>`
  }
  return `<td class="${k.endsWith('_ip') ? 'ip' : ''}" title="${text}">${text}</td>`
}
function detail(r, onMark) {
  const pairs = Object.entries(r.Fields)
  dialog(
    'Evento #' + num(r.ID),
    `<p class="break event-origin">${esc(src(r.Source))} ${esc(r.Member)} · Línea ${num(r.Line)}${r.Undated ? ' · Sin fecha utilizable' : ''}</p><section class="event-original stack"><h3>Registro original</h3><pre>${esc(r.Raw)}</pre></section><section id="annotate" class="stack"></section><div class="row"><h3>Campos</h3><small>Pulsa un valor para filtrarlo</small></div><div>${pairs.map(([k, a], i) => `<div class="detail"><span>${esc(k)}</span><button data-field="${i}">${esc(a) || '""'}</button></div>`).join('')}</div>`,
    'drawer',
  )
  const m = r.Mark
  $('#annotate').innerHTML = `<form id="annotation" class="stack">
  <label>Clasificación<input list="categories" id="category" required maxlength="64" value="${esc(m?.Category || 'Por revisar')}" placeholder="Elige o escribe una categoría"></label>
  <div class="actions presets">${['Por revisar', 'Sospechoso', 'Confirmado', 'Descartado', 'Contexto'].map((x) => `<button type="button">${x}</button>`).join('')}</div>
  <datalist id="categories">${options([...new Set(['Por revisar', 'Sospechoso', 'Confirmado', 'Descartado', 'Contexto', ...Object.keys(c.Categories || {})])])}</datalist>
  <label>Nota del evento<textarea id="eventNote" maxlength="2000" rows="2" placeholder="¿Por qué es relevante?">${esc(m?.Note)}</textarea></label>
  <div class="actions"><button id="saveMark" class="primary">${icon('saved')}${m ? 'Actualizar marca' : 'Marcar relevante'}</button>${m ? '<button type="button" id="removeMark">Quitar marca</button>' : ''}</div></form>`
  $$('.presets button').forEach(
    (button) => (button.onclick = () => ($('#category').value = button.textContent)),
  )
  $('#annotation').onsubmit = (e) => {
    e.preventDefault()
    const Category = $('#category').value.trim(),
      Note = $('#eventNote').value
    if (!Category) {
      $('.error').textContent = 'Escribe una categoría'
      return
    }
    onMark(r, { Category, Note })
  }
  if (m) $('#removeMark').onclick = () => onMark(r, null)
  $$('[data-field]').forEach((b) => (b.onclick = () => filter(...pairs[b.dataset.field])))
}
function mountQuickFilters(after) {
  if (!catalog.QuickFilters) return
  const id = c.ID, signal = controller.signal
  const panel = document.createElement('section')
  panel.className = 'panel stack'
  panel.hidden = true
  after.after(panel)
  const active = () => panel.isConnected && !signal.aborted
  let timer, state, revision = 0, pending = false
  signal.addEventListener('abort', () => clearTimeout(timer), { once: true })
  const schedule = () => {
    if (active() && !pending && (!state || state.Scope)) timer = setTimeout(poll, state?.Phase === 'running' ? 600 : 2500)
  }
  async function poll() {
    const requested = revision
    try {
      const next = await api('quick-filters', {}, signal, id)
      if (active() && !pending && requested === revision) render(next)
    } catch (e) {
      if (active() && requested === revision && !pending) error(e)
    } finally {
      clearTimeout(timer)
      schedule()
    }
  }
  async function change(op, payload, button) {
    if (!active() || pending) return
    clearTimeout(timer)
    pending = true
    revision++
    button.disabled = true
    try {
      const next = await api('quick-filters-' + op, { Quick: { Scope: state.Scope, ...payload } }, undefined, id)
      if (!active()) return
      if (op === 'apply') {
        const Equals = { ...v.Filter.Equals, ...next.Filters }
        if (Object.keys(Equals).length > 64) throw Error('Quita algún filtro antes de aplicar esta propuesta.')
        v.Filter.Equals = Equals
        refresh('search')
      } else {
        if (op === 'consent' && payload.Consent && button.isConnected && modal.contains(button)) modal.close()
        render(next)
      }
    } finally {
      pending = false
      button.disabled = false
      clearTimeout(timer)
      schedule()
    }
  }
  function render(next) {
    if (JSON.stringify(state) === JSON.stringify(next)) return
    state = next
    panel.hidden = !state.Scope
    if (!state.Scope) {
      panel.replaceChildren()
      return
    }
    const suggestions = state.Suggestions || []
    const status = {
      running: 'Análisis IA en progreso',
      failed: 'Análisis IA interrumpido. ' + (state.Error || ''),
      ready: suggestions.length ? 'Aplica una propuesta a esta vista.' : 'No hay propuestas con coincidencias verificadas.',
      idle: 'El análisis comenzará al añadir eventos al caso.',
    }[state.Phase] || 'Puedes activar el análisis automático para este caso.'
    const coverage = state.Partitions ? ` · ${num(state.Processed)} de ${num(state.Total)} eventos procesados · ${num(state.Sent)} de ${num(state.Partitions)} particiones respondidas` : ''
    panel.innerHTML = `<div class="row"><h2>Filtros rápidos de IA</h2><span class="spacer"></span>${state.Consent ? '<button data-qf="off" class="quiet">Desactivar análisis automático</button>' : '<button data-qf="on">Activar análisis automático</button>'}</div><small role="status">${esc(status + coverage)}</small>${state.Phase === 'failed' ? '<div><button data-qf="retry">Reintentar análisis</button></div>' : ''}${suggestions.length ? '<div class="actions">' + suggestions.map(({Filters, Count}, i) => `<button data-qf-index="${i}" title="Coincidencias en todo el caso">${Object.entries(Filters).map(([field, value]) => esc(field + ' = ' + value)).join(' · ')} <small>(${num(Count)})</small></button>`).join('') + '</div>' : ''}`
    const on = panel.querySelector('[data-qf="on"]')
    if (on) on.onclick = () => {
      const scope = state.Scope
      dialog('Autorizar análisis automático', `<p>El modelo <strong>${esc(state.Model)}</strong> en <strong class="break">${esc(state.Endpoint)}</strong> recibirá recuentos por particiones de acción, protocolo y puerto de destino de todo el índice de este caso. Se incluyen las fuentes actuales y las que añadas mientras esté activo.</p><p>El envío contiene exclusivamente esos agregados y los totales de cobertura. Puedes desactivarlo en el Explorador para cancelar el análisis y detener futuros envíos. La autorización caduca al reiniciar el servidor o cambiar de configuración de IA.</p><div class="actions"><button class="primary" id="qf-confirm">Autorizar envíos automáticos</button></div>`)
      $('#qf-confirm').onclick = (e) => change('consent', { Scope: scope, Consent: true }, e.currentTarget)
    }
    const off = panel.querySelector('[data-qf="off"]')
    if (off) off.onclick = (e) => change('consent', { Consent: false }, e.currentTarget)
    const retry = panel.querySelector('[data-qf="retry"]')
    if (retry) retry.onclick = (e) => change('retry', {}, e.currentTarget)
    for (const button of panel.querySelectorAll('[data-qf-index]')) {
      const { Scope, Version, Result } = state
      button.onclick = () => change('apply', { Scope, Version, Result, Index: Number(button.dataset.qfIndex) }, button)
    }
  }
  poll()
}
function explore() {
  const turn = serial,
    signal = controller.signal
  const marked = v.Filter.Marked
  const order = v.Order || v.DefaultOrder || 'ingest'
  const scopedRule = v.Filter.Rule && hasSelection(v.Filter)
  work.innerHTML = `<div class="title"><h1>${marked ? 'Relevantes' : 'Explorador'}</h1><small id="hits" role="status">Contando…</small><span class="spacer"></span><button id="explain">${icon('chart')}Explicar selección</button></div>
 <div class="query-tools"><form class="search">${icon('search')}<input type="search" aria-label="Buscar en raw" value="${esc(v.Filter.Text)}" placeholder="IP o texto"><button class="primary">Buscar</button></form><button type="button" id="filter">${icon('filter')}Filtros</button></div>
 <div class="filters"></div>${scopedRule ? '<div class="actions"><button id="globalMatches">Ver coincidencias de todo el caso</button></div>' : ''}${marked ? '<div class="actions"><label class="row">Clasificación<select id="classFilter"><option value="">Todas las categorías</option>' + options([...new Set([...Object.keys(c.Categories || {}), v.Filter.Category].filter(Boolean))], v.Filter.Category) + '</select></label></div>' : ''}<div id="timeline" class="chart panel"><small>Calculando actividad…</small></div>
 <div class="events"><div class="event-tools"><h2>Registros</h2><span class="spacer"></span><div class="segment" role="group" aria-label="Vista de registros"><button id="table" class="${!v.Raw ? 'active' : ''}" aria-pressed="${!v.Raw}">Tabla</button><button id="raw" class="${v.Raw ? 'active' : ''}" aria-pressed="${!!v.Raw}">Raw</button></div><button id="columns" title="Columnas visibles" aria-label="Columnas visibles">${icon('columns')}<span>Columnas</span></button></div><div class="scroll"></div><div class="row foot"><span id="range"></span><span class="spacer"></span><label class="row">Orden<select id="recordOrder" aria-label="Orden de registros"><option value="ingest">Orden de ingesta</option><option value="chronological">Fecha ascendente</option></select></label><button id="prev" title="Página anterior" aria-label="Página anterior" disabled>${icon('back')}</button><button id="next" title="Página siguiente" aria-label="Página siguiente" disabled>${icon('next')}</button></div></div>`
  chips()
  if (scopedRule)
    $('#globalMatches').onclick = () => {
      v.Filter = { Equals: {}, Rule: v.Filter.Rule }
      refresh('search')
    }
  $('#explain').onclick = () => explainSelection()
  if (!marked) mountQuickFilters($('.filters'))
  if (marked)
    $('#classFilter').onchange = (e) => {
      v.Filter.Category = e.target.value
      refresh()
    }
  $('.search').onsubmit = (e) => {
    e.preventDefault()
    v.Filter.Text = $('.search input').value
    refresh()
  }
  $('#filter').onclick = () => filterDialog()
  $('#recordOrder').value = order
  $('#recordOrder').onchange = (e) => {
    v.Order = e.target.value
    refresh()
  }
  $('#columns').onclick = () => pick('Columns', 'Columnas visibles')
  $('#table').onclick = () => {
    v.Raw = false
    save()
    render()
  }
  $('#raw').onclick = () => {
    v.Raw = true
    save()
    render()
  }
  let page = [],
    after = [0],
    offset = [0]
  async function onMark(r, details) {
    const id = c.ID, annotation = $('#annotation')
    const pending = (pendingMarks.get(id) || Promise.resolve()).catch(() => {}).then(
      () => api('mark', { Mark: { ID: r.ID, ...details } }, undefined, id),
    )
    pendingMarks.set(id, pending)
    let result
    try {
      result = await pending
    } finally {
      if (pendingMarks.get(id) === pending) pendingMarks.delete(id)
    }
    if (c.ID !== id) return
    markRevision++
    Object.assign(c, result)
    if (annotation && annotation === $('#annotation')) modal.close()
    if (turn !== serial) {
      if (screen === 'search' || screen === 'board') navigate(screen)
      else sidebar()
      return
    }
    r.Mark = details
    $('#markedCount').textContent = num(c.MarkCount)
    if (marked) {
      navigate('search')
      return
    }
    const row = work.querySelector('[data-row="' + page.indexOf(r) + '"]')
    if (row) {
      row.classList.toggle('marked', !!details)
      row.querySelector('.flag').outerHTML = flag(r)
      bind(row)
    }
  }
  function flag(r) {
    const label = r.Mark ? 'Editar marca · ' + r.Mark.Category : 'Marcar como relevante'
    return `<button type="button" title="${esc(label)}" aria-label="${esc(label)}" aria-pressed="${!!r.Mark}" class="flag">${icon('saved')}</button>`
  }
  function bind(row) {
    const r = page[row.dataset.row]
    row.onclick = () => detail(r, onMark)
    row.onkeydown = (e) => {
      if (e.key === 'Enter' && e.target === row) row.click()
    }
    const button = row.querySelector('.flag')
    button.onclick = async (e) => {
      e.stopPropagation()
      if (r.Mark) return detail(r, onMark)
      button.disabled = true
      try {
        await onMark(r, { Category: 'Por revisar', Note: '' })
      } finally {
        button.disabled = false
      }
    }
  }
  function render() {
    $('#raw').classList.toggle('active', v.Raw)
    $('#table').classList.toggle('active', !v.Raw)
    $('#raw').setAttribute('aria-pressed', !!v.Raw)
    $('#table').setAttribute('aria-pressed', !v.Raw)
    $('.scroll').innerHTML = page.length
      ? `<table><thead><tr><th class="flagcell" aria-label="Marca">${icon('saved')}</th><th>#</th>${marked ? '<th>Clasificación</th><th>Nota</th>' : ''}${v.Raw ? '<th>Registro raw</th>' : v.Columns.map((k) => `<th>${esc(k)}</th>`).join('')}</tr></thead><tbody>${page.map((r, i) => `<tr tabindex="0" data-row="${i}" class="${r.Mark ? 'marked' : ''}"><td class="flagcell">${flag(r)}</td><td>${r.Fields.parse_warning ? '<span title="Revisar el formato original" class="tag bad">!</span> ' : ''}${r.ID}</td>${marked ? `<td><span class="tag">${esc(r.Mark.Category)}</span></td><td class="eventnote" title="${esc(r.Mark.Note)}">${esc(r.Mark.Note) || '—'}</td>` : ''}${v.Raw ? `<td class="raw">${esc(r.Raw)}</td>` : v.Columns.map((k) => cell(k, Object.hasOwn(r.Fields, k) ? r.Fields[k] : null)).join('')}</tr>`).join('')}</tbody></table>`
      : marked && !c.MarkCount
        ? '<p class="empty">Aún no hay eventos relevantes. Usa el marcador de una fila del Explorador o abre el evento para clasificarlo.</p>'
        : '<p class="empty">Ningún evento coincide con estos filtros.</p>'
    $('.scroll').scrollTop = 0
    $$('[data-row]').forEach(bind)
  }
  async function load() {
    $('#prev').disabled = $('#next').disabled = true
    const p = await api('search', { Query: { Filter: v.Filter, Order: order, After: after.at(-1) } }, signal)
    if (turn !== serial) return
    page = p.Rows || []
    $('#range').textContent = page.length
      ? num(offset.at(-1) + 1) + ' – ' + num(offset.at(-1) + page.length)
      : '0 eventos'
    if (order === 'chronological' && page.some((r) => r.Undated)) $('#range').textContent += ' · Incluye registros sin fecha'
    $('#prev').disabled = after.length === 1
    $('#next').disabled = !p.More
    render()
  }
  $('#prev').onclick = () => {
    after.pop()
    offset.pop()
    load()
  }
  $('#next').onclick = () => {
    after.push(page.at(-1).ID)
    offset.push(offset.at(-1) + page.length)
    load()
  }
  load()
  api('summary', { Query: { Filter: v.Filter, Order: order } }, signal).then((s) => {
    if (turn === serial) timeline(s)
  })
}
async function dashboard() {
  const turn = serial
  const Query = { Filter: structuredClone(v.Filter), Charts: [...v.Charts] }
  work.innerHTML = `<div class="title"><h1>Paneles</h1><small id="hits" role="status">Calculando…</small><span class="spacer"></span><button id="explain" disabled>${icon('chart')}Explicar selección</button><button id="charts">${icon('chart')}Elegir gráficos</button></div><div class="filters"></div><div id="timeline" class="chart panel"></div><div class="grid rank-grid"></div>`
  chips()
  $('#charts').onclick = () => pick('Charts', 'Agrupar por campo')
  const s = await api('summary', { Query }, controller.signal)
  if (turn !== serial) return
  $('#explain').disabled = false
  $('#explain').onclick = () => explainSelection(Query, s)
  timeline(s)
  for (const k of v.Charts) {
    const data = Object.entries(s.Counts[k] || {}).sort((a, b) => b[1] - a[1])
    const panel = document.createElement('article')
    panel.className = 'panel'
    panel.innerHTML = `<div class="rank-heading row"><h3 class="break">${esc(k)}</h3><div class="spacer"></div><small>Hasta 12 valores</small></div>${data.length ? '' : s.Limited[k] ? '<p>Demasiados valores o textos largos. Acota los filtros.</p>' : '<p>Sin valores.</p>'}`
    data.forEach(([val, n]) => {
      const b = document.createElement('button')
      b.className = 'rank'
      b.title = val
      b.innerHTML = `<span>${esc(val)}</span><b>${num(n)}</b><i style="width:${(n / data[0][1]) * 100}%"></i>`
      b.onclick = () => filter(k, val)
      panel.append(b)
    })
    $('.grid').append(panel)
  }
}

function coverageFilters(apply = () => refresh()) {
  chips(apply)
  if (!$('.filters').childElementCount) $('.filters').textContent = 'Todas las fuentes'
  $('#filter').onclick = () => filterDialog(apply)
}
async function loadCoverage(status, Library, render, signal = controller.signal) {
  const id = c.ID
  try {
    const data = await api('coverage', { Query: { Filter: v.Filter }, Library }, signal, id)
    if (signal.aborted || !status.isConnected || c?.ID !== id) return
    status.textContent = data.Total
      ? num(data.Total) + (data.Total === 1 ? ' fila en la selección' : ' filas en la selección')
      : '0 filas en la selección'
    render(data)
  } catch (e) {
    if (!signal.aborted && status.isConnected && c?.ID === id)
      status.textContent = 'No se pudo calcular la cobertura. ' + e.message
  }
}
function coverageText(label, { NonEmpty, Empty, Absent, Unusable }, total) {
  const detail = [[Empty, Empty === 1 ? 'vacío' : 'vacíos'], [Absent, Absent === 1 ? 'ausente' : 'ausentes'], [Unusable, 'sin fecha utilizable']]
    .filter(([count]) => count)
    .map(([count, state]) => num(count) + ' ' + state)
    .join(' · ')
  return label + ': ' + num(NonEmpty) + ' de ' + num(total) + (detail ? ' (' + detail + ')' : '')
}

async function explainSelection(Query = { Filter: structuredClone(v.Filter), Charts: [...v.Charts] }, summary) {
  const opener = $('#explain'), id = c.ID, turn = serial, signal = controller.signal
  if (!summary) {
    opener.disabled = true
    try {
      summary = await api('summary', { Query }, signal, id)
    } catch (e) {
      if (!modal.open && turn === serial && id === c?.ID) error(e)
      return
    } finally {
      opener.disabled = false
    }
  }
  if (modal.open || turn !== serial || id !== c?.ID) return

  const filters = []
  const distributions = Query.Charts.map((field) => {
    const values = Object.entries(summary.Counts[field] || {}).sort((a, b) => b[1] - a[1])
    const atLimit = !Object.hasOwn(Query.Filter.Equals, field) && Object.keys(Query.Filter.Equals).length >= 64
    return `<article class="panel stack"><h4 class="break">${esc(field)}</h4>${
      values.length ? values.map(([value, count]) => {
        const index = filters.push([field, value]) - 1
        return `<button type="button" class="row explain-value" data-explain-filter="${index}" aria-label="${esc(`Abrir en Explorador: ${field} = ${value}, ${num(count)} eventos`)}" ${atLimit ? 'disabled title="Límite de filtros alcanzado"' : ''}><span class="break">${esc(value)}</span><b>${num(count)}</b></button>`
      }).join('') : `<p>${summary.Limited[field] ? 'Distribución omitida. Demasiados valores o textos largos.' : 'Sin valores.'}</p>`
    }</article>`
  }).join('')
  const defaults = aiDefaults()
  const endpoint = $('#endpoint')?.value.trim() || defaults.endpoint
  const canSend = !aiBlocked()
  dialog('Explicar selección', `<section id="explainMetrics" class="stack" aria-labelledby="localMetrics">
    <h3 id="localMetrics">Datos calculados localmente</h3>
    <div class="actions explain-counts"><span>Total <strong id="explainTotal">${num(summary.Total)}</strong></span><span>Sin fecha <strong id="explainUndated">${num(summary.Undated)}</strong></span></div>
    <button id="openSelection">Abrir selección en Explorador</button>
    ${distributions ? `<small>Hasta 12 valores por campo. Cada cifra cuenta los eventos con ese valor dentro de la selección.</small><div class="grid rank-grid">${distributions}</div>` : ''}
  </section>
  <details class="panel explain-ai" ${canSend ? '' : 'open'}><summary>Interpretación opcional con IA</summary>
    ${canSend ? `<form id="explanationForm" class="stack">
      <label>Endpoint de Chat Completions<input id="explainEndpoint" value="${esc(endpoint)}" ${catalog.Endpoint ? 'readonly' : ''} required></label>
      <label>Modelo<input id="explainModel" value="${esc($('#model')?.value || defaults.model)}" required></label>
      <label>Clave de API (opcional)<input id="explainKey" type="password" autocomplete="off"></label>
      <div class="fields stack"><label><input id="omitIPs" type="checkbox">Omitir IP agregadas</label><label><input id="omitHistory" type="checkbox" checked>Omitir historial del chat</label></div>
      <button id="previewExplanation" class="primary">Revisar envío</button>
    </form><div id="explanationPreview" class="stack" hidden></div><section id="interpretation" class="stack" aria-live="polite"></section>` : `<p>${aiBlockedMessage}</p>`}
  </details>`, 'wide')

  function openSelection(pair) {
    if (turn !== serial || id !== c?.ID) return
    v.Filter = structuredClone(Query.Filter)
    if (pair) v.Filter.Equals = { ...v.Filter.Equals, [pair[0]]: pair[1] }
    refresh('search')
  }
  $('#openSelection').onclick = () => openSelection()
  $$('[data-explain-filter]').forEach((button) => {
    button.onclick = () => openSelection(filters[button.dataset.explainFilter])
  })

  if (!canSend) return
  $('#explainKey').value = aiKey(endpoint)
  const form = $('#explanationForm'), preview = $('#explanationPreview'), request = $('#previewExplanation')
  const interpretation = $('#interpretation')
  const active = () => modal.open && modal.contains(form) && turn === serial && id === c?.ID
  let revision = 0
  function invalidate() {
    revision++
    preview.hidden = true
    preview.replaceChildren()
    interpretation.replaceChildren()
    modal.querySelector('.error').textContent = ''
  }
  form.oninput = invalidate
  $('#explainEndpoint').oninput = () => { $('#explainKey').value = '' }
  form.onsubmit = async (e) => {
    e.preventDefault()
    if (request.disabled) return
    invalidate()
    const reviewed = revision
    const AI = {
      explain: true,
      endpoint: $('#explainEndpoint').value.trim(),
      model: $('#explainModel').value,
      omit_ips: $('#omitIPs').checked,
      omit_history: $('#omitHistory').checked,
      history: historyAI.slice(-3).map(({ question, answer }) => ({ question, answer })),
    }
    const key = $('#explainKey').value
    request.disabled = true
    try {
      const res = await api('ai', { Query, AI }, signal, id)
      if (!active() || reviewed !== revision) return
      preview.innerHTML = aiReview(AI.endpoint, res)
      preview.hidden = false
      preview.querySelector('#send').focus()
      preview.querySelector('#send').onclick = async () => {
        if (!active() || reviewed !== revision) return
        invalidate()
        const confirmed = revision
        request.disabled = true
        interpretation.innerHTML = '<p role="status">Consultando al modelo…</p>'
        try {
          const result = await api('ai', { Query, AI: { ...AI, key, confirm: res.digest } }, signal, id)
          if (!active() || confirmed !== revision) return
          interpretation.innerHTML = `<h3>Interpretación del modelo</h3><pre>${esc(result.answer)}</pre>`
        } catch (e) {
          if (active() && confirmed === revision) error(e)
        } finally {
          request.disabled = false
          if (active() && confirmed === revision) {
            if (interpretation.firstElementChild?.matches('[role=status]')) interpretation.replaceChildren()
            request.focus()
          }
        }
      }
    } catch (e) {
      if (active() && reviewed === revision) error(e)
    } finally {
      request.disabled = false
    }
  }
}

function sources() {
  work.innerHTML = `<div class="title"><h1>Fuentes</h1><small>${c.Sources.length} archivos</small><span class="spacer"></span><button type="button" id="filter">${icon('filter')}Filtros</button></div><div class="filters"></div>
 <section class="panel stack"><h2>Cobertura de campos</h2><small id="sourceCoverage" role="status">Calculando cobertura…</small><div class="stack" id="sourceCoverageFields"></div></section>
 <p>El hash SHA-256 se calcula sobre los bytes originales. Al exportar y restaurar el caso se vuelve a verificar.</p>
 ${c.Sources.map((x, i) => `<article class="panel stack"><div class="title">${icon('file')}<h3 class="break">${esc(x.Name)}</h3><span class="spacer"></span><button data-source="${i}">Ver eventos ${icon('next')}</button></div><p>${bytes(x.Size)} · ${num(x.Count)} eventos</p><pre>${x.SHA256}</pre></article>`).join('')}`
  coverageFilters()
  loadCoverage($('#sourceCoverage'), false, ({ Total, Fields }) => {
    if (!Total) return
    const list = $('#sourceCoverageFields')
    for (const [k, label] of Object.entries({
      timestamp: 'Fecha utilizable', action: 'Acción', src_ip: 'IP origen', dst_ip: 'IP destino',
    })) {
      const field = document.createElement('span')
      field.textContent = coverageText(label, Fields[k], Total)
      list.append(field)
    }
  })
  $$('[data-source]').forEach(
    (b) =>
      (b.onclick = () => {
        v.Filter = { Equals: {}, Source: c.Sources[b.dataset.source].ID }
        refresh('search')
      }),
  )
}
function notes() {
  work.innerHTML = `<div class="title"><h1>Notas de investigación</h1><span class="spacer"></span><button id="save">Guardar</button></div><p>Las notas se conservan dentro del caso y de su copia exportada.</p><textarea id="notes" class="mono spacer" aria-label="Notas del caso" placeholder="Registra fechas, referencias a las fuentes y hallazgos…" maxlength="300000"></textarea>`
  $('#notes').value = v.Notes || ''
  $('#notes').oninput = (e) => {
    v.Notes = e.target.value
    window.addEventListener('beforeunload', confirmUnsaved)
    $('#saved').textContent = 'Cambios pendientes'
    clearTimeout(saveTimer)
    saveTimer = setTimeout(save, 400)
  }
  $('#save').onclick = save
}
const sampleRules = {
  sigma: `title: Tráfico denegado
logsource:
  category: firewall
detection:
  bloqueo:
    action: [deny, drop, block, denied]
  condition: bloqueo`,
  yara: `rule TraficoDenegado {
  strings:
    $deny = "deny" nocase
    $drop = "drop" nocase
  condition:
    any of them
}`,
}
function ruleCredit() {
  const author = v.Rules.find((r) => r.Name === v.Filter.Rule)?.Author
  return author ? ' · ' + author : ''
}
function missingFields(r) {
  return (r.Fields || []).filter((group) => !group.split('|').some((key) => c.Fields.includes(key)))
}
function hasSelection(f) {
  return f.Source || f.Member || f.From || f.To || f.Text || f.Marked || f.Category || Object.keys(f.Equals).length
}
async function rules() {
  const turn = serial, screenSignal = controller.signal
  work.innerHTML = `<div class="title"><h1>Detecciones</h1><small id="rulesCount"></small><span class="spacer"></span><button type="button" id="filter">${icon('filter')}Filtros</button></div><div class="filters"></div>
 <div class="grid rule-layout"><article class="panel stack"><h2>Editor de reglas</h2>
 <div class="row"><label class="spacer">Nombre<input id="ruleName" maxlength="80" value="Tráfico denegado"></label><label>Formato<select id="kind"><option value="sigma">Sigma</option><option value="yara">YARA</option></select></label></div>
 <textarea id="code" class="mono" aria-label="Código de la regla" rows="13" spellcheck="false"></textarea>
 <p>Se examinan todos los eventos del caso. Sigma usa los campos extraídos y YARA el texto raw. Se admite un subconjunto de cada lenguaje.</p>
 <div class="actions"><button id="readRule">Cargar archivo</button><input id="ruleFile" type="file" hidden accept=".yml,.yaml,.yar,.yara,.txt"><button id="scan" class="primary">${icon('shield')}Ejecutar y guardar</button></div>
 <small id="credit" class="break" aria-live="polite"></small>
 <section id="runResult" class="stack" hidden><h3 id="runName" class="break"></h3><p id="runTotals" role="status"></p><div class="actions"><button id="viewSelection" class="primary" aria-describedby="runTotals">Ver coincidencias en esta selección</button><button id="viewGlobal" aria-describedby="runTotals">Ver coincidencias de todo el caso</button></div></section>
 <h2>Reglas del caso</h2><p>Si repites un nombre se actualiza esa regla.</p><div id="caseRules" class="stack"></div></article>
 <article class="panel stack"><div class="row"><h2>Biblioteca local</h2><small id="localCount" aria-live="polite"></small></div>
 <small id="libraryCoverage" role="status">Calculando cobertura…</small>
 <div class="row"><input type="search" class="spacer" id="ruleSearch" aria-label="Buscar regla" placeholder="Regla, campo o autor"><select id="ruleOrigin" aria-label="Origen de reglas"><option value="">Todo origen</option></select></div>
 <label class="available"><input type="checkbox" id="onlyAvailable" disabled> Solo con algún valor en cada campo de la selección</label>
 <div id="library" class="stack" aria-label="Plantillas instaladas"></div></article></div>`
  let updateCoverage
  function applyCoverageFilters() {
    modal.close()
    result.hidden = true
    save()
    coverageFilters(applyCoverageFilters)
    chatContext()
    updateCoverage?.()
  }
  coverageFilters(applyCoverageFilters)
  const code = $('#code'),
    name = $('#ruleName'),
    kind = $('#kind'),
    scan = $('#scan'),
    result = $('#runResult')
  let originalAuthor = ''
  function edit(r) {
    name.value = r.Name
    kind.value = r.Kind
    code.value = r.Source
    originalAuthor = r.Author || ''
    const origin = r.Origin && r.Origin !== 'LogAnalysis' ? r.Origin + ' · DRL 1.1' : ''
    const hint = missingFields(r).length
      ? 'Si faltan columnas, adapta los campos al caso o reimporta su ZIP para reconstruir el índice.'
      : ''
    $('#credit').textContent = [origin, originalAuthor, hint].filter(Boolean).join(' · ')
    code.focus()
    code.setSelectionRange(0, 0)
    code.scrollTop = 0
  }
  kind.onchange = () => {
    originalAuthor = $('#credit').textContent = ''
    code.value = sampleRules[kind.value]
  }
  kind.onchange()
  function renderCaseRules() {
    $('#rulesCount').textContent = `${v.Rules.length} guardadas`
    $('#caseRules').innerHTML = v.Rules.map((r, i) => `<button class="template" data-rule="${i}"><span class="tag">${esc(r.Kind)}</span><strong>${esc(r.Name)}</strong>${r.Author ? `<small>${esc(r.Author)}</small>` : ''}</button>`).join('')
    $$('[data-rule]').forEach((b) => (b.onclick = () => edit(v.Rules[b.dataset.rule])))
  }
  renderCaseRules()
  $('#readRule').onclick = () => $('#ruleFile').click()
  $('#ruleFile').onchange = async (e) => {
    const file = e.target.files[0]
    if (!file) return
    if (file.size > 65536) throw Error('Máximo 64 KiB por regla')
    const Source = await file.text()
    if (turn === serial) edit({ Name: file.name, Kind: /\.yar(a)?$/i.test(file.name) ? 'yara' : 'sigma', Source })
  }
  scan.onclick = async () => {
    const rule = { Name: name.value.trim(), Source: code.value, Kind: kind.value }
    const origin = c, id = c.ID, author = originalAuthor
    const selection = { ...structuredClone(v.Filter), Rule: rule.Name }
    const global = { Equals: {}, Rule: rule.Name }
    const operation = loading('Evaluando ' + num(c.Total) + ' eventos…')
    const signal = AbortSignal.any([operation, screenSignal])
    const matches = (count) => num(count) + (count === 1 ? ' coincidencia' : ' coincidencias')
    const show = (filter) => {
      v.Filter = filter
      refresh('search')
    }
    let nextFocus
    scan.disabled = result.hidden = true
    try {
      const { Count, Author } = await api('run', { Rule: rule, WithAuthor: true }, signal, id)
      if (c !== origin || signal.aborted || turn !== serial) return
      rule.Author = Author || author
      v.Rules = [rule, ...v.Rules.filter((r) => r.Name !== rule.Name)]
      if (!hasSelection(selection)) {
        show(global)
        toast(matches(Count) + ruleCredit())
        return
      }
      renderCaseRules()
      await save()
      if (turn !== serial) return
      if (busy.signal === operation) $('#process').textContent = 'Contando coincidencias en la selección…'
      let total, status = 'Selección: recuento cancelado.'
      try {
        const { Total } = await api('summary', { Query: { Filter: selection } }, signal, id)
        if (!signal.aborted) {
          total = Total
          status = 'Selección: ' + matches(total)
        }
      } catch (e) {
        if (!signal.aborted) status = 'No se pudo contar la selección. ' + e.message
      }
      if (turn !== serial) return
      $('#runName').textContent = rule.Name
      result.hidden = false
      $('#runTotals').textContent = 'Caso: ' + matches(Count) + ' · ' + status
      const localButton = $('#viewSelection'), globalButton = $('#viewGlobal')
      localButton.disabled = total === undefined
      localButton.onclick = () => show(selection)
      globalButton.onclick = () => show(global)
      if ([document.body, scan, $('#abort')].includes(document.activeElement))
        nextFocus = localButton.disabled ? globalButton : localButton
    } catch (e) {
      if (!signal.aborted && turn === serial) throw e
    } finally {
      scan.disabled = false
      if (busy.signal === operation) {
        processing.close()
        if (nextFocus?.isConnected) nextFocus.focus()
      }
    }
  }
  library ??= await api('library', {}, screenSignal)
  if (serial !== turn) return
  const origin = $('#ruleOrigin'), search = $('#ruleSearch'), available = $('#onlyAvailable'), list = $('#library')
  for (const label of new Set(library.map((r) => r.Origin))) origin.add(new Option(label))
  let coverage, coverageRequest
  const status = $('#libraryCoverage')
  const groups = (r) => r.Fields?.length ? r.Fields : ['raw']
  const label = (group) => group === 'raw' ? 'Texto original (raw)' : group.replaceAll('|', ' o ')
  function showRuleCoverage(button, r) {
    const stats = button.querySelector('.coverage-fields')
    stats.textContent = groups(r).map((group) => coverage?.Total
      ? coverageText(label(group), coverage.Fields[group], coverage.Total)
      : label(group)).join('  ·  ')
    stats.classList.toggle('missing', !!coverage?.Total && groups(r).some((g) => !coverage.Fields[g].NonEmpty))
  }
  function renderLibrary() {
    const term = search.value.toLowerCase().trim()
    list.replaceChildren()
    for (const [i, r] of library.entries()) {
      if (origin.value && r.Origin !== origin.value) continue
      if (![r.Name, r.Kind, r.Description, r.Author, r.Fields, r.Origin].join(' ').toLowerCase().includes(term)) continue
      if (available.checked && coverage?.Total && groups(r).some((g) => !coverage.Fields[g].NonEmpty)) continue
      const button = document.createElement('button')
      button.className = 'template'
      button.dataset.template = i
      button.innerHTML = `<span class="tag">${esc(r.Kind)}</span><strong>${esc(r.Name)}</strong><small>${esc(r.Description)}</small><small class="coverage-fields mono"></small><small>${esc(r.Origin)}${r.Author && r.Author !== r.Origin ? ' · ' + esc(r.Author) : ''}</small>`
      showRuleCoverage(button, r)
      button.onclick = () => edit(r)
      list.append(button)
    }
    const count = list.childElementCount
    $('#localCount').textContent = count + ' de ' + library.length
    if (!count) list.textContent = 'Sin plantillas para estos filtros.'
    list.scrollTop = 0
  }
  search.oninput = origin.onchange = available.onchange = renderLibrary
  function updateLibraryRows() {
    if (available.checked) {
      const scroll = list.scrollTop
      const focused = list.contains(document.activeElement) ? document.activeElement.dataset.template : undefined
      renderLibrary()
      if (focused !== undefined)
        (list.querySelector(`[data-template="${focused}"]`) || search).focus({ preventScroll: true })
      list.scrollTop = scroll
      return
    }
    for (const button of list.querySelectorAll('[data-template]'))
      showRuleCoverage(button, library[button.dataset.template])
  }
  renderLibrary()
  updateCoverage = () => {
    coverageRequest?.abort()
    coverageRequest = new AbortController()
    const signal = AbortSignal.any([screenSignal, coverageRequest.signal])
    coverage = undefined
    available.disabled = true
    status.textContent = 'Calculando cobertura…'
    updateLibraryRows()
    loadCoverage(status, true, (data) => {
      coverage = data
      available.disabled = !data.Total
      updateLibraryRows()
    }, signal)
  }
  updateCoverage()
}
function aiReview(endpoint, res) {
  return `<p class="break">Destino · ${esc(endpoint)}</p><small>${num(res.bytes)} bytes · ${res.rtk ? 'RTK' : 'Compactación local'} · Ahorro de ${num(res.saved)} bytes frente a JSON</small><pre>${esc(res.preview)}</pre><button class="primary" id="send">Confirmar y enviar al modelo</button>`
}
const sameValue = (left, right) => JSON.stringify(left) === JSON.stringify(right)
let proposalWriting = false

function proposalContext() {
  const { Filter, Columns, Charts, Raw } = v
  const context = {
    owner: c,
    view: v,
    tab: v.ActiveTab,
    tabName: activeTab().Name,
    selection: structuredClone({ Filter, Columns, Charts, Raw }),
    marks: Filter.Marked || Filter.Category ? JSON.stringify([c.MarkCount, c.Categories]) : '',
  }
  context.revision = (lastSelection?.revision || 0) +
    Number(!lastSelection || !sameProposalSelection(lastSelection, context))
  lastSelection = context
  return context
}

function sameProposalSelection(context, current) {
  return context.owner === current.owner && context.view === current.view &&
    context.tab === current.tab && context.marks === current.marks && sameValue(context.selection, current.selection)
}

const sameProposalContext = (context) => !!c && context.revision === proposalContext().revision

function proposalScope({ owner, tabName, selection: { Filter: f } }) {
  const source = owner.Sources.find(({ ID }) => ID === f.Source)?.Name || f.Source || 'Todas las fuentes'
  return [owner.Name, tabName, source, f.Member].filter(Boolean).join(' · ')
}

function proposalFilters(f) {
  return [
    f.Text && 'Texto · ' + f.Text,
    f.Rule && 'Regla · ' + f.Rule,
    (f.Marked || f.Category) && ['Relevantes', f.Category].filter(Boolean).join(' · '),
    (f.From || f.To) && (f.From ? utc(f.From) : '…') + ' – ' + (f.To ? utc(f.To) : '…') + ' UTC',
    ...Object.entries(f.Equals).map(([field, value]) => field + ' = ' + value),
  ].filter(Boolean).join(' · ') || 'Sin filtros adicionales'
}

function proposalSelection(suggestion, before, fields) {
  const { columns, charts, filters } = suggestion
  const lists = [[columns, 12], [charts, 4]]
  const validFields = lists.every(([items, max]) => items == null ||
    (Array.isArray(items) && items.length <= max && items.every((field) => fields.includes(field))))
  if (!validFields || (filters != null && (typeof filters !== 'object' || Array.isArray(filters)))) {
    throw Error('La vista propuesta contiene campos o filtros inválidos.')
  }
  const entries = Object.entries(filters || {})
  if (entries.length > 3 || entries.some(([field, value]) => !fields.includes(field) || typeof value !== 'string' || !value) ||
      !(columns?.length || charts?.length || entries.length)) {
    throw Error('La vista propuesta está vacía o contiene filtros inválidos.')
  }
  const after = structuredClone(before)
  after.Filter.Equals = { ...after.Filter.Equals, ...filters }
  if (Object.keys(after.Filter.Equals).length > 64) throw Error('La vista supera el máximo de 64 filtros exactos.')
  if (columns?.length) {
    after.Columns = [...new Set(columns)]
    after.Raw = false
  }
  if (charts?.length) after.Charts = [...new Set(charts)]
  return after
}

function proposalDelta(before, after) {
  const changes = []
  for (const prop of ['Columns', 'Charts', 'Raw']) {
    if (!sameValue(before[prop], after[prop])) changes.push({ prop, before: before[prop], after: after[prop] })
  }
  for (const key of Object.keys(after.Filter.Equals)) {
    const old = Object.hasOwn(before.Filter.Equals, key) ? before.Filter.Equals[key] : null
    if (old !== after.Filter.Equals[key]) changes.push({ prop: 'Equals', key, before: old, after: after.Filter.Equals[key] })
  }
  return changes
}

const readProposalValue = (view, { prop, key }) => prop === 'Equals'
  ? (Object.hasOwn(view.Filter.Equals || {}, key) ? view.Filter.Equals[key] : null)
  : view[prop]

function mergeProposalSave(view, initial, startingFilter, baseline, saved) {
  function merge(target, started, old, updated) {
    for (const [field, value] of Object.entries(updated)) {
      if (!sameValue(old[field], value) && sameValue(target[field], started[field])) target[field] = value
    }
  }
  const { Filter, ...rest } = saved
  merge(view, initial, baseline, rest)
  if (view.Filter !== startingFilter || (view.Filter.Source || '') !== (initial.Filter.Source || '') ||
      (view.Filter.Member || '') !== (initial.Filter.Member || '')) return
  const { Equals, ...scope } = Filter
  merge(view.Filter, initial.Filter, baseline.Filter, { Member: '', ...scope })
  const keys = new Set([...Object.keys(baseline.Filter.Equals || {}), ...Object.keys(Equals || {})])
  for (const key of keys) {
    const entry = { prop: 'Equals', key }
    const value = readProposalValue(saved, entry)
    if (value === readProposalValue(baseline, entry) || readProposalValue(view, entry) !== readProposalValue(initial, entry)) continue
    if (value === null) delete view.Filter.Equals[key]
    else view.Filter.Equals = { ...view.Filter.Equals, [key]: value }
  }
}

async function saveProposal(context, changes, undo = false) {
  const { owner, view, tab } = context
  const target = undo ? 'before' : 'after'
  if (saveTimer) save()
  proposalWriting = true
  const close = modal.querySelector('#close')
  if (close) close.disabled = true
  $('#saved').textContent = 'Guardando…'
  const task = lastSave.catch(() => {}).then(async () => {
    if (!sameProposalContext(context)) throw Error('La selección ha cambiado. Revisa la vista de nuevo.')
    const baseline = savedViews.get(view)
    if (!baseline) throw Error('Vuelve a abrir el caso antes de revisar la propuesta.')
    const baselineTab = baseline.Tabs?.find(({ ID }) => ID === tab) || baseline
    const startingFilter = view.Filter
    const initial = structuredClone(view)
    if (undo && changes.some((change) => !sameValue(readProposalValue(view, change), change.after))) {
      throw Error('La vista se ha editado después de aplicarla. Se han conservado esos cambios.')
    }
    const ViewChange = {
      TabID: tab,
      Source: initial.Filter.Source || '',
      Member: initial.Filter.Member || '',
      Filter: undo ? null : initial.Filter,
      Equals: Object.create(null),
    }
    for (const change of changes) {
      const { prop, key } = change
      const pair = { Before: readProposalValue(baselineTab, change), After: change[target] }
      if (prop === 'Equals') ViewChange.Equals[key] = pair
      else ViewChange[prop] = pair
    }
    const saved = await api('save', { ViewChange }, undefined, owner.ID)
    savedViews.set(view, saved)
    const updatedTab = saved.Tabs?.find(({ ID }) => ID === tab) || saved
    const { Columns, Charts, Raw, Filter } = updatedTab
    mergeProposalSave(view, initial, startingFilter, {
      ...baselineTab, Notes: baseline.Notes, Rules: baseline.Rules,
    }, { Columns, Charts, Raw, Filter, Notes: saved.Notes, Rules: saved.Rules })
    rememberTab()
    if (c === owner && v === view && $('#notes') && initial.Notes !== view.Notes) $('#notes').value = view.Notes
  })
  lastSave = task
  try {
    await task
    if (c === owner && v === view) $('#saved').textContent = 'Guardado'
  } catch (e) {
    if (c === owner && v === view) $('#saved').textContent = 'Error al guardar'
    throw e
  } finally {
    proposalWriting = false
    if (close) close.disabled = false
  }
}

function reviewProposal(turn, update) {
  const origin = turn.context
  const inCase = () => c?.ID === origin.owner.ID && historyAI.includes(turn)
  async function review(useCurrent) {
    if (!inCase()) return
    const context = proposalContext()
    const before = context.selection
    const needsReview = !useCurrent && origin.revision !== context.revision
    let after, changes, invalid
    try {
      after = proposalSelection(turn.view, before, c.Fields)
      changes = proposalDelta(before, after)
    } catch (e) {
      invalid = e.message
    }
    dialog('Revisar vista propuesta',
      `<p class="break"><strong>Ámbito consultado</strong> · ${esc(proposalScope(origin))}<br>${esc(proposalFilters(origin.selection.Filter))}</p>
      <p class="break"><strong>Ámbito de aplicación</strong> · ${esc(proposalScope(context))}</p>
      ${after ? [
        ['Filtros', proposalFilters(before.Filter), proposalFilters(after.Filter)],
        ['Columnas', before.Columns.join(', '), after.Columns.join(', ')],
        ['Gráficos', before.Charts.join(', '), after.Charts.join(', ')],
        ['Vista de registros', before.Raw ? 'Raw' : 'Tabla', after.Raw ? 'Raw' : 'Tabla'],
      ].map(([label, old, next]) => `<div class="break"><strong>${label}</strong><br>${old === next
        ? esc(old || 'Ninguno') + ' · Sin cambios'
        : 'Antes · ' + esc(old || 'Ninguno') + '<br>Después · ' + esc(next || 'Ninguno')}</div>`).join('') : ''}
      <p id="proposalCounts" role="status"></p>
      <div class="actions"><button id="proposalRecheck" hidden>Revisar selección actual</button>
      <button id="proposalConfirm" class="primary" disabled>Confirmar y aplicar</button></div>`,
      'wide',
    )
    const counts = $('#proposalCounts'), confirm = $('#proposalConfirm'), recheck = $('#proposalRecheck')
    const warning = modal.querySelector('.error')
    const reviewAgain = (message) => {
      counts.textContent = message
      recheck.hidden = !inCase()
      confirm.disabled = true
    }
    recheck.onclick = () => review(true)
    if (invalid) {
      warning.textContent = invalid
      return
    }
    if (needsReview) return reviewAgain('La selección ha cambiado desde la consulta. Revisa la selección actual.')
    const request = new AbortController()
    const cancelCount = () => request.abort()
    const active = () => modal.open && confirm.isConnected && !request.signal.aborted
    const unchanged = () => inCase() && sameProposalContext(context)
    modal.addEventListener('close', cancelCount, { once: true })
    counts.textContent = 'Calculando recuentos locales…'
    const total = (Filter) => api('summary', { Query: { Filter } }, request.signal, context.owner.ID)
    try {
      const first = total(before.Filter)
      const second = sameValue(before.Filter, after.Filter) ? first : total(after.Filter)
      const [old, next] = await Promise.all([first, second])
      if (!active()) return
      if (!unchanged()) return reviewAgain('La selección ha cambiado. Vuelve a revisar los recuentos.')
      if (![old.Total, next.Total].every((n) => Number.isSafeInteger(n) && n >= 0)) throw Error('Recuento local inválido.')
      counts.textContent = 'Eventos antes · ' + num(old.Total) + ' · Después · ' + num(next.Total) +
        (next.Total === 0 ? ' · La selección propuesta está vacía.' : '') +
        (changes.length ? '' : ' · La vista ya coincide con la propuesta.')
      confirm.disabled = !changes.length
    } catch (e) {
      if (active()) reviewAgain('No se pudieron calcular los recuentos locales. ' + e.message)
      request.abort()
      return
    } finally {
      modal.removeEventListener('close', cancelCount)
    }
    confirm.onclick = async () => {
      if (!unchanged()) return reviewAgain('La selección ha cambiado. Vuelve a revisar los recuentos.')
      confirm.disabled = true
      try {
        const from = screen, started = serial
        await saveProposal(context, changes)
        turn.undo = { context, changes, from }
        if (c !== context.owner || v !== context.view) return
        update()
        if (confirm.isConnected) modal.close()
        if (overlay.matches) setChat(false)
        if (serial === started) navigate(turn.view.charts?.length ? 'board' : 'search')
      } catch (e) {
        if (active()) {
          reviewAgain('Revisa la selección antes de volver a aplicar.')
          warning.textContent = e.message
        } else error(e)
      }
    }
  }
  review(false)
}

async function undoProposal(turn, update) {
  const started = serial
  const { context: applied, changes, from } = turn.undo
  const context = proposalContext()
  const active = context.selection.Filter, original = applied.selection.Filter
  if (context.owner !== applied.owner || context.view !== applied.view || context.tab !== applied.tab ||
      (active.Source || '') !== (original.Source || '') || (active.Member || '') !== (original.Member || '')) {
    return toast('Vuelve a la vista y fuente donde aplicaste la propuesta para deshacerla.')
  }
  dialog('Deshacer vista propuesta', '<p role="status">Restaurando los cambios de la propuesta…</p>')
  const status = modal.querySelector('[role=status]')
  try {
    await saveProposal(context, changes, true)
    turn.undo = null
    if (c !== context.owner || v !== context.view) return
    update()
    if (status.isConnected) modal.close()
    if (serial === started) navigate(from)
  } catch (e) {
    if (modal.open && status.isConnected) {
      status.textContent = 'La propuesta sigue aplicada.'
      modal.querySelector('.error').textContent = e.message
    } else error(e)
  }
}

const localAIEndpoint = 'http://127.0.0.1:11434/v1/chat/completions'
const aiBlockedMessage = 'El administrador debe definir un LOGANALYSIS_AI_ENDPOINT válido.'
const aiBlocked = () => (catalog.Remote || catalog.EndpointManaged) && !catalog.Endpoint
const aiKey = (endpoint) => aiCredential?.endpoint === endpoint ? aiCredential.key : ''
function aiDefaults() {
  let saved
  try {
    saved = JSON.parse(localStorage.getItem('ai-settings'))
  } catch {
    // Older or damaged preferences can be replaced when the user saves again.
  }
  return {
    endpoint: catalog.Endpoint || (typeof saved?.endpoint === 'string' && saved.endpoint) || localAIEndpoint,
    model: (typeof saved?.model === 'string' && saved.model) || catalog.Model || '',
  }
}

function localAIAddress(endpoint) {
  try {
    const url = new URL(endpoint)
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !url.search && !url.hash &&
      url.pathname.endsWith('/chat/completions') &&
      (['localhost', '[::1]'].includes(url.hostname) || /^(127(?:\.\d{1,3}){3}|\[::ffff:7f[\da-f]{2}:[\da-f]{1,4}\])$/.test(url.hostname))
  } catch {
    return false
  }
}

function setupModelDiscovery(url, name) {
  const panel = $('#aiDiscovery'), picker = $('#discoveredModels'), refresh = $('#refreshModels')
  const status = $('#aiDiscoveryStatus'), choice = picker.closest('label')
  let probe, timer

  function discover(delay = 0) {
    probe?.abort()
    clearTimeout(timer)
    const endpoint = url.value.trim()
    panel.hidden = !localAIAddress(endpoint)
    choice.hidden = true
    picker.replaceChildren(new Option('Selecciona uno de los modelos', ''))
    status.textContent = ''
    if (panel.hidden) return

    const signal = (probe = new AbortController()).signal
    const current = () => !signal.aborted && panel.isConnected && modal.open
    refresh.disabled = true
    status.textContent = 'Buscando modelos locales…'
    timer = setTimeout(async () => {
      if (!current()) return
      try {
        const models = await api('ai-models', { AI: { endpoint } }, signal, null)
        if (!current()) return
        for (const { id, loaded } of models) picker.add(new Option(loaded ? `${id} · En memoria` : id, id))
        picker.value = [...picker.options].some((option) => option.value === name.value) ? name.value : ''
        choice.hidden = !models.length
        status.textContent = models.length ? '' : 'El proveedor local no ofrece modelos. Puedes escribir su nombre a mano.'
      } catch (e) {
        if (current()) status.textContent = `${e.message}. Puedes escribir el modelo a mano.`
      } finally {
        if (current()) refresh.disabled = false
      }
    }, delay)
  }

  picker.onchange = () => {
    if (picker.value) {
      name.value = picker.value
      name.dispatchEvent(new Event('input', { bubbles: true }))
    }
  }
  name.oninput = () => { picker.value = [...picker.options].some((option) => option.value === name.value) ? name.value : '' }
  refresh.onclick = () => discover()
  modal.addEventListener('close', () => {
    if (modal.open && panel.isConnected) return
    clearTimeout(timer)
    probe?.abort()
  }, { once: true })
  return discover
}

function ai() {
  const { endpoint, model } = aiDefaults()
  $('#chat').innerHTML =
    `<div class="row chat-head">${icon('bot')}<h2>Asistente IA</h2><span class="spacer"></span><button class="quiet" id="chatSettings" title="Configuración de IA" aria-label="Configuración de IA">${icon('settings')}</button><button class="quiet" id="hideChat" title="Cerrar (Esc)" aria-label="Cerrar chat">${icon('close')}</button></div>
  <div id="scope" class="break"></div>
  <details class="connection" open><summary>Conexión al modelo</summary><div class="stack">
  <label>Endpoint de Chat Completions<input id="endpoint" value="${esc(endpoint)}" ${catalog.Endpoint ? 'readonly' : ''}></label>
  <label>Modelo<input id="model" value="${esc(model)}" placeholder="Nombre del modelo"></label>
  <label>Clave de API (opcional)<input id="key" type="password" autocomplete="off"></label>
  <small>Los cambios aquí se aplican al caso abierto.</small></div></details>
  <div id="answers" class="stack" role="log" aria-live="polite"></div>
  <div class="compose stack">
  <textarea id="question" aria-label="Pregunta" placeholder="Pregunta por los eventos o pide un panel…" rows="3"></textarea>
  <div class="row"><button id="forget" class="quiet">Borrar chat</button><span class="spacer"></span><button id="preview" title="Ctrl + Intro" class="primary">Revisar envío ${icon('next')}</button></div></div>`
  $('#hideChat').onclick = () => setChat(false)
  $('#chatSettings').onclick = openSettings
  $('#key').value = aiKey(endpoint)
  $('#question').onkeydown = (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault()
      $('#preview').click()
    }
  }
  $('#endpoint').oninput = () => {
    $('#key').value = ''
  }
  if (aiBlocked()) {
    $('#preview').disabled = true
    $('#answers').textContent = aiBlockedMessage
    return
  }
  function answers() {
    $('#answers').innerHTML = historyAI.length
      ? ''
      : '<div class="chat-info"><h3>Consulta la selección actual</h3><p>Antes de enviar verás la pregunta, el historial y los agregados, que pueden incluir IP. No se adjuntan registros raw ni notas.</p><button id="example">Crear un panel por destino y acción</button></div>'
    if ($('#example'))
      $('#example').onclick = () => {
        $('#question').value =
          'Crea un panel con un gráfico por acción y otro por IP de destino sin filtros.'
        $('#question').focus()
      }
    for (const turn of historyAI.slice().reverse()) {
      const box = document.createElement('div')
      box.className = 'stack'
      box.innerHTML = `<strong class="break">${esc(turn.question)}</strong><pre>${esc(turn.answer)}</pre><small>${turn.metrics}</small>`
      if (turn.view) {
        box.insertAdjacentHTML(
          'beforeend',
          `<details><summary>Vista propuesta</summary><pre>${esc(JSON.stringify(turn.view, null, 2))}</pre></details>
          <div class="actions"><button>Aplicar vista propuesta</button>${turn.undo ? `<button data-undo-tab="${esc(turn.undo.context.tab)}" ${turn.undo.context.tab !== v.ActiveTab ? 'disabled' : ''}>Deshacer vista propuesta</button>` : ''}</div>`,
        )
        const [apply, undo] = box.querySelectorAll('button')
        apply.onclick = () => reviewProposal(turn, answers)
        if (undo) undo.onclick = () => undoProposal(turn, answers)
      }
      $('#answers').append(box)
    }
  }
  answers()
  $('#forget').onclick = () => {
    historyAI = []
    answers()
  }
  $('#preview').onclick = async () => {
    const AI = {
      model: $('#model').value,
      endpoint: $('#endpoint').value.trim(),
      question: $('#question').value,
      history: historyAI.slice(-3).map(({ question, answer }) => ({ question, answer })),
    }
    const key = $('#key').value
    const context = proposalContext(), turns = historyAI, log = $('#answers')
    const active = () => c?.ID === context.owner.ID && historyAI === turns && $('#answers') === log
    const canSend = () => active() && sameProposalContext(context)
    const Query = { Filter: context.selection.Filter }
    const previewSignal = loading('Preparando agregados locales…')
    let res
    try {
      res = await api('ai', { Query, AI }, previewSignal, context.owner.ID)
    } finally {
      if (busy.signal === previewSignal) processing.close()
    }
    if (!canSend()) return
    dialog(
      'Revisión del envío',
      aiReview(AI.endpoint, res),
      'wide',
    )
    $('#send').onclick = async () => {
      modal.close()
      if (!canSend()) return toast('La selección ha cambiado. Revisa el envío de nuevo.')
      const sendSignal = loading('Consultando al modelo…')
      try {
        const result = await api(
          'ai',
          { Query, AI: { ...AI, key, confirm: res.digest } },
          sendSignal,
          context.owner.ID,
        )
        if (!active()) return
        const metrics =
          result.inputtokens || result.outputtokens
            ? num(result.inputtokens) + ' tokens de entrada · ' + num(result.outputtokens) + ' de salida'
            : 'Consumo no informado por el proveedor'
        historyAI.push({ question: AI.question, answer: result.answer, view: result.view, metrics, context })
        if (canSend() && $('#question').value === AI.question) {
          $('#question').value = ''
          $('.connection').open = false
        }
        answers()
        $('#answers').scrollTop = 0
      } finally {
        if (busy.signal === sendSignal) processing.close()
      }
    }
  }
}
const narrow = matchMedia('(max-width: 900px)')
const overlay = matchMedia('(max-width: 1190px)')
function showMarks() {
  if (!c) return chooseCase()
  v.Filter = { Equals: {}, Marked: true }
  refresh('search')
}
function chatContext() {
  if (!$('#scope')) return
  $$('#chat [data-undo-tab]').forEach((button) => (button.disabled = button.dataset.undoTab !== v.ActiveTab))
  const f = v.Filter
  const n = [f.Text, f.Source, f.Rule, f.From || f.To, f.Marked, ...Object.keys(f.Equals)].filter(
    Boolean,
  ).length
  $('#scope').textContent =
    c.Name + ' · ' + (n ? n + ' filtro' + (n === 1 ? '' : 's') + ' en uso' : num(c.Total) + ' eventos') +
    (f.Rule ? ' · ' + f.Rule + ruleCredit() : '')
}
function syncPanels() {
  const menu = document.body.classList.contains('menu-open')
  const chat = !$('#chat').hidden
  const menuOverlay = menu && narrow.matches
  const chatOverlay = chat && overlay.matches
  $('#toggleMenu').setAttribute('aria-expanded', menu)
  $('#toggleChat').setAttribute('aria-expanded', chat)
  $('#shade').hidden = !(menuOverlay || chatOverlay)
  $('main').inert = menuOverlay || chatOverlay
  $('#rail').inert = chatOverlay
  document.body.classList.toggle('chat-open', chat)
}
function setMenu(open) {
  const returnFocus = !open && narrow.matches && $('#rail').contains(document.activeElement)
  if (narrow.matches && open) $('#chat').hidden = true
  document.body.classList.toggle('menu-open', open)
  if (!narrow.matches) localStorage.setItem('menu', open ? 'open' : 'compact')
  if (!open) $$('#rail details').forEach((el) => (el.open = true))
  syncPanels()
  if (open && narrow.matches) $('#cases').focus()
  if (returnFocus) $('#toggleMenu').focus()
}
function setChat(open) {
  if (open && !c?.Total) return
  if (open && narrow.matches) setMenu(false)
  if (open && !$('#question')) ai()
  $('#chat').hidden = !open
  syncPanels()
  if (open) {
    chatContext()
    if (!$('#model').value) $('#model').focus()
    else $('#question').focus()
  } else if (c) $('#toggleChat').focus()
}
function closePanels() {
  if (!$('#chat').hidden) setChat(false)
  else if (narrow.matches) {
    setMenu(false)
    $('#toggleMenu').focus()
  }
}
$('#shade').onclick = closePanels
$('#toggleChat').onclick = () => setChat($('#chat').hidden)
$('#toggleMenu').onclick = () => setMenu(!document.body.classList.contains('menu-open'))
const adapt = () => setMenu(!narrow.matches && localStorage.getItem('menu') !== 'compact')
narrow.onchange = adapt
overlay.onchange = syncPanels
adapt()
const settings = { compact: 'Filas compactas', noChart: 'Ocultar la gráfica en el explorador' }
for (const k in settings) document.body.classList.toggle(k, localStorage.getItem(k) === '1')
const root = document.documentElement
root.dataset.theme = localStorage.getItem('theme') === 'light' ? 'light' : 'dark'
$('#settings').onclick = openSettings
function openSettings() {
  if (narrow.matches) setMenu(false)
  const { endpoint, model } = aiDefaults()
  dialog(
    'Configuración',
    `<p>El destino, el modelo y las preferencias de vista se guardan en este navegador.</p>
    <div class="settings-grid">
    <section class="panel stack" aria-labelledby="aiSettingsTitle">
      <h3 id="aiSettingsTitle">Conexión de IA</h3>
      ${aiBlocked() ? `<p>${aiBlockedMessage}</p>` : `<form id="aiSettings" class="stack">
        <label>URL de Chat Completions<input id="aiEndpoint" type="url" required maxlength="2048" value="${esc(endpoint)}" aria-describedby="aiEndpointHelp" ${catalog.Endpoint ? 'readonly' : ''}></label>
        <small id="aiEndpointHelp">${catalog.Endpoint ? 'Destino fijado por el administrador.' : 'Usa la URL completa acabada en /chat/completions. Para una API externa, usa HTTPS y escribe el modelo.'}</small>
        <div id="aiDiscovery" class="stack" hidden>
          <label hidden>Modelos detectados<select id="discoveredModels"></select></label>
          <div class="actions"><button type="button" id="refreshModels">Actualizar modelos locales</button></div>
          <span id="aiDiscoveryStatus" role="status" class="muted"></span>
        </div>
        <label>Modelo<input id="aiModel" required maxlength="160" value="${esc(model)}" placeholder="Nombre exacto del modelo"></label>
        <label>Clave de API (opcional)<input id="aiKey" type="password" maxlength="4096" autocomplete="off" aria-describedby="aiKeyHelp"></label>
        <small id="aiKeyHelp">La clave permanece en memoria hasta que recargues o cierres esta pestaña.</small>
        <div class="actions"><button id="saveAI" class="primary">Guardar conexión</button><button type="button" id="resetAI">Restablecer</button></div>
        <span id="aiSettingsStatus" role="status" class="muted"></span><p class="error" role="alert"></p>
      </form>`}
    </section>
    <section class="panel stack" aria-labelledby="viewSettingsTitle">
    <h3 id="viewSettingsTitle">Apariencia</h3>
    <label>Tema<select id="theme"><option value="dark">Oscuro</option><option value="light">Claro</option></select></label>
    <div class="fields stack">${Object.entries(
      settings,
    )
      .map(
        ([k, label]) =>
          `<label><input data-setting="${k}" type="checkbox" ${document.body.classList.contains(k) ? 'checked' : ''}>${label}</label>`,
      )
      .join('')}</div>
    ${c?.Total ? '<h3>Personalizar la pestaña activa</h3><div class="actions"><button id="setColumns">Columnas visibles</button><button id="setCharts">Gráficos del panel</button></div>' : ''}
    </section></div>`,
    'wide',
  )
  $('#theme').value = root.dataset.theme
  $('#theme').onchange = (e) => {
    root.dataset.theme = e.target.value
    localStorage.setItem('theme', e.target.value)
  }
  $$('[data-setting]').forEach(
    (input) =>
      (input.onchange = () => {
        document.body.classList.toggle(input.dataset.setting, input.checked)
        localStorage.setItem(input.dataset.setting, input.checked ? '1' : '0')
      }),
  )
  if ($('#setColumns')) {
    $('#setColumns').onclick = () => pick('Columns', 'Columnas visibles')
    $('#setCharts').onclick = () => pick('Charts', 'Agrupar por campo')
  }
  const form = $('#aiSettings')
  if (!form) return
  const url = $('#aiEndpoint'), name = $('#aiModel'), secret = $('#aiKey'), save = $('#saveAI'), reset = $('#resetAI')
  const status = $('#aiSettingsStatus'), feedback = form.querySelector('.error')
  const discover = setupModelDiscovery(url, name)
  secret.value = aiKey(endpoint)
  url.oninput = () => {
    secret.value = ''
    discover(350)
  }
  form.oninput = () => { status.textContent = feedback.textContent = '' }
  function applyDefaults() {
    const { endpoint, model } = aiDefaults()
    url.value = endpoint
    name.value = model
    secret.value = aiKey(endpoint)
    if (!$('#endpoint')) return
    if ($('#endpoint').value.trim() !== endpoint) $('#forget').click()
    $('#endpoint').value = endpoint
    $('#model').value = model
    $('#key').value = secret.value
  }
  form.onsubmit = async (e) => {
    e.preventDefault()
    if (save.disabled) return
    const values = [url.value, name.value, secret.value]
    const [endpoint, model, key] = values.map((value) => value.trim())
    status.textContent = feedback.textContent = ''
    if (new TextEncoder().encode(key).length > 4096) {
      feedback.textContent = 'La clave de API supera 4096 bytes.'
      return
    }
    save.disabled = reset.disabled = true
    try {
      await api('ai-settings', { AI: { endpoint, model } })
      if (!modal.open || !form.isConnected || [url.value, name.value, secret.value].some((value, i) => value !== values[i])) return
      localStorage.setItem('ai-settings', JSON.stringify({ endpoint: catalog.Endpoint ? '' : endpoint, model }))
      aiCredential = key ? { endpoint, key } : undefined
      applyDefaults()
      status.textContent = 'Conexión guardada.'
    } catch (e) {
      if (modal.open && form.isConnected) feedback.textContent = e.message
    } finally {
      save.disabled = reset.disabled = false
    }
  }
  reset.onclick = () => {
    localStorage.removeItem('ai-settings')
    aiCredential = undefined
    applyDefaults()
    discover()
    feedback.textContent = ''
    status.textContent = 'Conexión restablecida.'
  }
  discover()
}
$('#keys').onclick = () => {
  if (narrow.matches) setMenu(false)
  dialog(
    'Atajos de teclado',
    '<div class="detail"><kbd>Alt + B</kbd>Mostrar u ocultar el menú</div><div class="detail"><kbd>Alt + I</kbd>Abrir o cerrar el asistente</div><div class="detail"><kbd>Alt + G</kbd>Ver eventos relevantes</div><div class="detail"><kbd>Ctrl + Intro</kbd>Revisar la pregunta</div><div class="detail"><kbd>Esc</kbd>Cerrar el panel superpuesto o el chat</div>',
  )
}
document.addEventListener('keydown', (e) => {
  if (modal.open || processing.open || e.repeat) return
  if (e.key === 'Escape') {
    closePanels()
    return
  }
  if (!e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return
  const action = {
    KeyI: () => $('#toggleChat').click(),
    KeyB: () => $('#toggleMenu').click(),
    KeyG: () => {
      closePanels()
      showMarks()
    },
  }[e.code]
  if (action) {
    e.preventDefault()
    action()
  }
})
start()
