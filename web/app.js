'use strict'
const $ = (s) => document.querySelector(s),
  $$ = (s) => [...document.querySelectorAll(s)]
const work = $('#workspace'),
  modal = $('#modal')
const icons = {
  folder: 'M3 19V5h6l2 3h10v11z',
  down: 'm6 9 6 6 6-6',
  plus: 'M12 5v14M5 12h14',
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
  historyAI = [],
  draft = {},
  lastSave = Promise.resolve()
const routes = {
  search: ['Explorador', 'search'],
  board: ['Paneles', 'board'],
  rules: ['Detecciones', 'shield'],
  ai: ['Asistente IA', 'bot'],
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
  modal.innerHTML = `<div class="row top"><h2>${esc(title)}</h2><div class="spacer"></div><button id="close" class="quiet" aria-label="Cerrar">${icon('close')}</button></div><div class="stack">${html}<p class="error" role="alert"></p></div>`
  $('#close').onclick = () => modal.close()
  if (!modal.open) modal.showModal()
}
modal.onclick = (e) => {
  if (e.target === modal && e.clientX < modal.getBoundingClientRect().left) modal.close()
}
function loading(label) {
  $('#process').textContent = label
  $('#busy').hidden = false
  $('#progress').removeAttribute('value')
  busy = new AbortController()
  $('#abort').onclick = () => busy.abort()
  return busy.signal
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
  if ($('#login')) e.preventDefault()
}
async function save() {
  clearTimeout(saveTimer)
  saveTimer = undefined
  if (!c) return
  const id = c.ID,
    snapshot = structuredClone(v)
  $('#saved').textContent = 'Guardando…'
  lastSave = lastSave.catch(() => {}).then(() => api('save', { View: snapshot }, undefined, id))
  try {
    await lastSave
    if (c?.ID === id) $('#saved').textContent = 'Guardado'
  } catch (e) {
    $('#saved').textContent = 'Error al guardar'
    throw e
  }
}
function sidebar() {
  $('#export').hidden = $('#upload').hidden = !c
  $('#bread').textContent = c?.Name || 'Inicio'
  $('#caseName').textContent = c?.Name || 'Seleccionar caso'
  const nav = (keys) =>
    keys
      .map(
        (k) =>
          `<button data-route="${k}" class="${screen === k && c ? 'active' : ''}" title="${routes[k][0]}" aria-label="${routes[k][0]}">${icon(routes[k][1])}<span>${routes[k][0]}</span>${k === 'sources' && c ? '<small>' + c.Sources.length + '</small>' : ''}</button>`,
      )
      .join('')
  $('#nav').innerHTML = nav(['search', 'board', 'rules', 'ai'])
  $('#tools').innerHTML = nav(['sources', 'notes'])
  $$('[data-route]').forEach((b) => (b.onclick = () => (c ? navigate(b.dataset.route) : chooseCase())))
  $('#storage').innerHTML = c
    ? `<small>${num(c.Total)} eventos<br>${bytes(c.Sources.reduce((n, x) => n + x.Size, 0))} en originales</small>`
    : ''
}
async function openCase(id) {
  if (c && saveTimer) await save()
  const data = await api('info', {}, undefined, id)
  if (c?.ID !== id) {
    historyAI = []
    draft = {}
  }
  c = data
  v = c.View
  if (c.StaleRule)
    toast('Hay fuentes nuevas. Se quitó el filtro de detección hasta que vuelvas a ejecutar la regla.')
  c.Sources ??= []
  c.Fields ??= []
  v.Filter ??= {}
  v.Filter.Equals ??= {}
  v.Columns = (v.Columns || []).filter((k) => c.Fields.includes(k))
  if (!v.Columns.length) {
    v.Columns = selected()
    if (v.Columns.length < 4) v.Columns = [...new Set([...v.Columns, ...c.Fields])].slice(0, 7)
  }
  v.Charts = v.Charts?.length
    ? v.Charts
    : ['action', 'vendor', 'src_ip', 'dst_port'].filter((k) => c.Fields.includes(k))
  v.Rules ??= []
  history.replaceState(null, '', '?case=' + id)
  $('#saved').textContent = 'Guardado'
  navigate('search')
}
function navigate(next) {
  if (screen === 'notes' && saveTimer) save()
  screen = next
  serial++
  controller?.abort()
  controller = new AbortController()
  sidebar()
  work.scrollTop = 0
  if (!c.Total && ['search', 'board', 'ai', 'rules'].includes(next)) {
    work.innerHTML = `<div class="empty"><h1>Añade la primera fuente</h1><p>El archivo original se conserva junto a su hash SHA-256.</p><button class="drop" id="drop">${icon('share')}Arrastra tus logs aquí o pulsa para elegirlos<small>CSV · Syslog · JSON · XML · XLSX · ZIP · GZip</small></button></div>`
    $('#drop').onclick = () => $('#input').click()
    return
  }
  ;({ search: explore, board: dashboard, sources, notes, rules, ai })[next]()
}
function welcome() {
  sidebar()
  work.innerHTML = `<div class="welcome"><div class="stack"><div class="eyebrow">LOGANALYSIS &nbsp; / &nbsp; FIREWALL</div><h1>Investiga tus<br>registros de red.</h1><p>Abre un caso, reúne las fuentes y explora los eventos desde una misma vista.</p><div class="actions"><button id="create" class="primary">${icon('plus')}Nuevo caso</button><button id="load">${icon('download')}Importar caso</button></div><button class="quiet" id="demo">Explorar registros de ejemplo ${icon('next')}</button></div><canvas width="920" height="760" aria-hidden="true"></canvas></div>`
  $('#create').onclick = create
  $('#load').onclick = () => $('#restore').click()
  $('#demo').onclick = demo
  const g = $('canvas').getContext('2d')
  for (let j = 0; j < 68; j++) {
    g.beginPath()
    for (let i = 0; i < 241; i++) {
      const x = i / 240,
        y = j / 68,
        peak = (a, b, w) => Math.exp(-((x - a) ** 2 + (y - b) ** 2) / w)
      const z =
        peak(0.49, 0.43, 0.042) * 285 +
        peak(0.24, 0.3, 0.011) * 112 +
        peak(0.76, 0.52, 0.014) * 180 +
        peak(0.41, 0.78, 0.01) * 82
      g.lineTo(
        30 + 720 * x + 140 * y,
        233 +
          405 * y -
          55 * x -
          z *
            (1 +
              0.11 * Math.cos(32 * x + 4 * y) +
              0.06 * Math.sin(74 * x + 9 * y) +
              0.02 * Math.cos(167 * x)),
      )
    }
    g.strokeStyle = j % 11 === 0 ? '#e1fff2' : j < 28 ? '#af90fa' : '#83f5c2'
    g.globalAlpha = 0.54 + 0.39 * Math.sin((Math.PI * j) / 68)
    g.lineWidth = j % 11 === 0 ? 2.2 : 1.55
    g.stroke()
  }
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
  await openCase(id)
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
  await upload([new File([lines.join('\n')], 'firewall-demo.log')], false)
}
function sendFile(file, restore, signal) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open(
      'POST',
      restore ? '/api/import' : '/api/add?id=' + c.ID + '&name=' + encodeURIComponent(file.name),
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
  if (c) await save()
  let id = c?.ID
  try {
    for (const file of files) {
      const signal = loading('Copiando ' + file.name + '…')
      const result = await sendFile(file, restore, signal)
      if (restore) {
        id = result
        toast('Caso importado. Las reglas se conservan sin ejecutar.')
      }
    }
  } finally {
    $('#busy').hidden = true
    if (id) await openCase(id)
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
  await save()
  const f = document.createElement('form')
  f.method = 'POST'
  f.action = '/api/export?id=' + c.ID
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
function chips() {
  const f = v.Filter
  let items = []
  if (f.Text) items.push(['Texto · ' + f.Text, () => (f.Text = '')])
  if (f.Source) items.push(['Fuente · ' + src(f.Source), () => (f.Source = '')])
  if (f.Rule) items.push(['Regla · ' + f.Rule, () => (f.Rule = '')])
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
        refresh()
      }),
  )
  if ($('#clear'))
    $('#clear').onclick = () => {
      v.Filter = { Equals: {} }
      refresh()
    }
}
function refresh(to = screen) {
  modal.close()
  save()
  navigate(to)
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
    if (!picked.size || (prop === 'Charts' && picked.size > 12)) {
      $('.error').textContent = 'Selecciona al menos un campo y hasta 12 gráficos.'
      return
    }
    v[prop] = [...picked]
    if (prop === 'Columns') v.Raw = false
    refresh()
  }
}
function filterDialog() {
  const f = v.Filter
  dialog(
    'Filtrar eventos',
    `<label>Fuente<select id="source"><option value="">Todas las fuentes</option>${c.Sources.map((x) => `<option value="${x.ID}" ${x.ID === f.Source ? 'selected' : ''}>${esc(x.Name)}</option>`).join('')}</select></label><div class="actions"><label>Desde · UTC<input type="datetime-local" step="1" id="from" value="${f.From ? utc(f.From).replace(' ', 'T') : ''}"></label><label>Hasta · UTC<input type="datetime-local" step="1" id="to" value="${f.To ? utc(f.To).replace(' ', 'T') : ''}"></label></div><label>Campo<select id="field"><option value="">Sin filtro adicional</option>${options(c.Fields)}</select></label><label>Valor exacto<input id="value" autocomplete="off"></label><button class="primary" id="filterApply">Aplicar filtro</button>`,
  )
  $('#filterApply').onclick = () => {
    const t = (sel) => ($(sel).value ? Date.parse($(sel).value + 'Z') / 1000 : 0)
    const From = t('#from'),
      To = t('#to')
    if (From && To && To < From) {
      $('.error').textContent = 'Revisa el intervalo.'
      return
    }
    Object.assign(f, { Source: $('#source').value, From, To })
    if ($('#field').value) filter($('#field').value, $('#value').value)
    else refresh()
  }
}
function timeline(s) {
  $('#hits').textContent = num(s.Total) + ' eventos'
  const peak = Math.max(...s.Bins)
  if (!peak) {
    $('#timeline').hidden = true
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
function detail(r) {
  const pairs = Object.entries(r.Fields)
  dialog(
    'Evento #' + num(r.ID),
    `<p class="break">${esc(src(r.Source))} ${esc(r.Member)} · Línea ${num(r.Line)}</p><h3>Raw</h3><pre>${esc(r.Raw)}</pre><div class="row"><h3>Campos</h3><small>Pulsa un valor para filtrarlo</small></div><div>${pairs.map(([k, a], i) => `<div class="detail"><span>${esc(k)}</span><button data-field="${i}">${esc(a) || '""'}</button></div>`).join('')}</div>`,
    'drawer',
  )
  $$('[data-field]').forEach((b) => (b.onclick = () => filter(...pairs[b.dataset.field])))
}
function explore() {
  const turn = serial,
    signal = controller.signal
  work.innerHTML = `<div class="title"><h1>Explorador</h1><small id="hits">Contando…</small><span class="spacer"></span><div class="segment"><button id="table" class="${!v.Raw ? 'active' : ''}">${icon('columns')}Tabla</button><button id="raw" class="${v.Raw ? 'active' : ''}">${icon('raw')}Raw</button></div><button id="columns">${icon('columns')}Columnas</button></div>
 <form class="search">${icon('search')}<input type="search" aria-label="Buscar en raw" value="${esc(v.Filter.Text)}" placeholder="Buscar IP, dominio o texto en el registro original…"><button type="button" id="filter">${icon('filter')}Filtros</button><button class="primary">Buscar</button></form>
 <div class="filters"></div><div id="timeline" class="chart panel"><small>Calculando actividad…</small></div>
 <div class="events"><div class="scroll"></div><div class="row foot"><span id="range"></span><span class="spacer"></span><span>Orden de ingesta</span><button id="prev" title="Página anterior" disabled>${icon('back')}</button><button id="next" title="Página siguiente" disabled>${icon('next')}</button></div></div>`
  chips()
  $('.search').onsubmit = (e) => {
    e.preventDefault()
    v.Filter.Text = $('.search input').value
    refresh()
  }
  $('#filter').onclick = filterDialog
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
  function render() {
    $('#raw').classList.toggle('active', v.Raw)
    $('#table').classList.toggle('active', !v.Raw)
    $('.scroll').innerHTML = page.length
      ? `<table><thead><tr><th>#</th>${v.Raw ? '<th>Registro raw</th>' : v.Columns.map((k) => `<th>${esc(k)}</th>`).join('')}</tr></thead><tbody>${page.map((r, i) => `<tr tabindex="0" data-row="${i}"><td>${r.Fields.parse_warning ? '<span title="Revisar el formato original" class="tag bad">!</span> ' : ''}${r.ID}</td>${v.Raw ? `<td class="raw">${esc(r.Raw)}</td>` : v.Columns.map((k) => cell(k, Object.hasOwn(r.Fields, k) ? r.Fields[k] : null)).join('')}</tr>`).join('')}</tbody></table>`
      : '<p class="empty">Ningún evento coincide con estos filtros.</p>'
    $('.scroll').scrollTop = 0
    $$('[data-row]').forEach((row) => {
      row.onclick = () => detail(page[row.dataset.row])
      row.onkeydown = (e) => {
        if (e.key === 'Enter') row.click()
      }
    })
  }
  async function load() {
    $('#prev').disabled = $('#next').disabled = true
    const p = await api('search', { Query: { Filter: v.Filter, After: after.at(-1) } }, signal)
    if (turn !== serial) return
    page = p.Rows || []
    $('#range').textContent = page.length
      ? num(offset.at(-1) + 1) + ' – ' + num(offset.at(-1) + page.length)
      : '0 eventos'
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
  api('summary', { Query: { Filter: v.Filter } }, signal).then((s) => {
    if (turn === serial) timeline(s)
  })
}
async function dashboard() {
  const turn = serial
  work.innerHTML = `<div class="title"><h1>Paneles</h1><small id="hits">Calculando…</small><span class="spacer"></span><button id="charts">${icon('chart')}Elegir gráficos</button></div><div class="filters"></div><div id="timeline" class="chart panel"></div><div class="grid"></div>`
  chips()
  $('#charts').onclick = () => pick('Charts', 'Agrupar por campo')
  const s = await api('summary', { Query: { Filter: v.Filter, Charts: v.Charts } }, controller.signal)
  if (turn !== serial) return
  timeline(s)
  for (const k of v.Charts) {
    const data = Object.entries(s.Counts[k] || {}).sort((a, b) => b[1] - a[1])
    const panel = document.createElement('article')
    panel.className = 'panel'
    panel.innerHTML = `<div class="row"><h3 class="break">${esc(k)}</h3><div class="spacer"></div><small>Top 12</small></div><br>${data.length ? '' : s.Limited[k] ? '<p>Demasiados valores o textos largos. Acota los filtros.</p>' : '<p>Sin valores.</p>'}`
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

function sources() {
  work.innerHTML = `<div class="title"><h1>Fuentes</h1><small>${c.Sources.length} archivos</small></div><p>El hash SHA-256 se calcula sobre los bytes originales. Al exportar y restaurar el caso se vuelve a verificar.</p>
 ${c.Sources.map((x, i) => `<article class="panel stack"><div class="title">${icon('file')}<h3 class="break">${esc(x.Name)}</h3><span class="spacer"></span><button data-source="${i}">Ver eventos ${icon('next')}</button></div><p>${bytes(x.Size)} · ${num(x.Count)} eventos</p><pre>${x.SHA256}</pre></article>`).join('')}`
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
function rules() {
  work.innerHTML = `<div class="title"><h1>Detecciones</h1><small>${v.Rules.length} guardadas</small></div>
 <div class="grid"><article class="panel stack"><h2>Editor de reglas</h2>
 <div class="row"><label class="spacer">Nombre<input id="ruleName" maxlength="80" value="Tráfico denegado"></label><label>Formato<select id="kind"><option value="sigma">Sigma</option><option value="yara">YARA</option></select></label></div>
 <textarea id="code" class="mono" aria-label="Código de la regla" rows="13" spellcheck="false"></textarea>
 <p>Se examinan todos los eventos del caso. Sigma usa los campos extraídos y YARA el texto raw. Se admite un subconjunto de cada lenguaje.</p>
 <div class="actions"><button id="readRule">Cargar archivo</button><input id="ruleFile" type="file" hidden accept=".yml,.yaml,.yar,.yara,.txt"><button id="scan" class="primary">${icon('shield')}Ejecutar y guardar</button></div></article>
 <article class="panel stack"><h2>Reglas del caso</h2><p>Selecciona una regla para revisarla o volver a ejecutarla. Si repites un nombre se actualiza esa regla.</p>${v.Rules.map((r, i) => `<button class="left" data-rule="${i}"><span class="tag">${esc(r.Kind)}</span>${esc(r.Name)}</button>`).join('')}</article></div>`
  const code = $('#code'),
    name = $('#ruleName'),
    kind = $('#kind')
  kind.onchange = () => (code.value = sampleRules[kind.value])
  kind.onchange()
  $$('[data-rule]').forEach(
    (b) =>
      (b.onclick = () => {
        const r = v.Rules[b.dataset.rule]
        name.value = r.Name
        kind.value = r.Kind
        code.value = r.Source
      }),
  )
  $('#readRule').onclick = () => $('#ruleFile').click()
  $('#ruleFile').onchange = async (e) => {
    const file = e.target.files[0]
    if (!file) return
    if (file.size > 65536) throw Error('Máximo 64 KiB por regla')
    name.value = file.name
    kind.value = /\.yar(a)?$/i.test(file.name) ? 'yara' : 'sigma'
    code.value = await file.text()
  }
  $('#scan').onclick = async () => {
    const rule = { Name: name.value.trim(), Source: code.value, Kind: kind.value }
    const signal = loading('Evaluando ' + num(c.Total) + ' eventos…')
    try {
      const n = await api('run', { Rule: rule }, signal)
      v.Rules = [rule, ...v.Rules.filter((r) => r.Name !== rule.Name)]
      v.Filter = { Equals: {}, Rule: rule.Name }
      refresh('search')
      toast(num(n) + ' coincidencias')
    } finally {
      $('#busy').hidden = true
    }
  }
}
function ai() {
  const endpoint = catalog.Endpoint || draft.endpoint || 'http://127.0.0.1:11434/v1/chat/completions'
  work.innerHTML = `<div class="title"><h1>Asistente IA</h1><small>Solo agregados</small></div><div class="filters"></div>
 <div class="grid"><article class="panel stack"><h2>Consulta sobre la selección</h2><p>El modelo recibe totales y frecuencias, que pueden incluir IP. Revisa la pregunta, el historial y los datos antes de enviarlos.</p>
 <label>Endpoint compatible con Chat Completions<input id="endpoint" value="${esc(endpoint)}" ${catalog.Endpoint ? 'readonly' : ''}></label>
 <div class="actions"><label class="spacer">Modelo<input id="model" placeholder="Nombre del modelo" value="${esc(draft.model || '')}"></label><label class="spacer">Clave de API (opcional)<input id="key" type="password" autocomplete="off"></label></div>
 <label>Pregunta<textarea id="question" placeholder="¿Qué acciones predominan? Crea un panel por IP de origen y puerto de destino."></textarea></label>
 <div class="row"><button id="preview" class="primary">Revisar envío ${icon('next')}</button><button id="forget">Borrar conversación</button></div>
 <small>Las claves y la conversación no se guardan en el caso. Los modelos locales deben exponer una API compatible.</small></article>
 <article class="panel stack"><h2>Conversación</h2><div class="stack" id="answers"></div></article></div>`
  chips()
  if (catalog.Remote && !catalog.Endpoint) {
    $('#preview').disabled = true
    $('#answers').textContent = 'El administrador debe definir LOGANALYSIS_AI_ENDPOINT.'
    return
  }
  function answers() {
    $('#answers').innerHTML = historyAI.length ? '' : '<p>Aún no se ha enviado ninguna consulta.</p>'
    for (const turn of historyAI.slice().reverse()) {
      const box = document.createElement('div')
      box.className = 'stack'
      box.innerHTML = `<strong class="break">${esc(turn.question)}</strong><pre>${esc(turn.answer)}</pre><small>${turn.metrics}</small>`
      if (turn.view) {
        const { columns, filters, charts } = turn.view
        box.insertAdjacentHTML(
          'beforeend',
          `<pre>${esc(JSON.stringify(turn.view, null, 2))}</pre><button>Aplicar vista propuesta</button>`,
        )
        box.querySelector('button').onclick = () => {
          if (columns?.length) {
            v.Columns = columns
            v.Raw = false
          }
          v.Filter.Equals = { ...v.Filter.Equals, ...filters }
          if (charts?.length) v.Charts = charts
          refresh(charts?.length ? 'board' : 'search')
        }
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
    draft = { model: $('#model').value, endpoint: $('#endpoint').value.trim() }
    const AI = {
      ...draft,
      question: $('#question').value,
      history: historyAI.slice(-3).map(({ question, answer }) => ({ question, answer })),
    }
    const Query = { Filter: v.Filter }
    let res
    try {
      res = await api('ai', { Query, AI }, loading('Preparando agregados locales…'))
    } finally {
      $('#busy').hidden = true
    }
    dialog(
      'Revisión del envío',
      `<p class="break">Destino · ${esc(AI.endpoint)}</p><small>${num(res.bytes)} bytes · ${res.rtk ? 'RTK' : 'Compactación local'} · Ahorro de ${num(res.saved)} bytes frente a JSON</small><pre>${esc(res.preview)}</pre><button class="primary" id="send">Confirmar y enviar al modelo</button>`,
      'wide',
    )
    $('#send').onclick = async () => {
      modal.close()
      try {
        const result = await api(
          'ai',
          { Query, AI: { ...AI, key: $('#key').value, confirm: res.digest } },
          loading('Consultando al modelo…'),
        )
        const metrics =
          result.inputtokens || result.outputtokens
            ? num(result.inputtokens) + ' tokens de entrada · ' + num(result.outputtokens) + ' de salida'
            : 'Consumo no informado por el proveedor'
        historyAI.push({ question: AI.question, answer: result.answer, view: result.view, metrics })
        $('#question').value = ''
        answers()
      } finally {
        $('#busy').hidden = true
      }
    }
  }
}
start()
