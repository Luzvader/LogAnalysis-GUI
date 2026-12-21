'use strict'
const $ = (s) => document.querySelector(s),
  $$ = (s) => [...document.querySelectorAll(s)]
const work = $('#workspace'),
  modal = $('#modal'),
  processing = $('#busy'),
  savedViews = new WeakMap()
const icon = client.icon
$$('[data-icon]').forEach((i) => (i.outerHTML = icon(i.dataset.icon)))
const esc = v => client.escape(String(v ?? ''))
const num = (v) => Number(v).toLocaleString('es-ES')
const bytes = client.file_size
let key = client.access()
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
  switching = false,
  importing = false,
  markRevision = 0,
  historyAI = [],
  chatRequest,
  aiCredential,
  lastSelection,
  library,
  lastSave = Promise.resolve()
const pendingMarks = new Map()

const options = (items, chosen) =>
  items.map((x) => `<option ${x === chosen ? 'selected' : ''}>${esc(x)}</option>`).join('')
const selected = () => client.default_fields(c.Fields, false)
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
function api(op, obj = {}, signal, id = c?.ID) {
  return client.request(op, id || '', key, obj, signal)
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
  document.title = c ? c.Name + ' · LogAnalysis · ' + c.ID : 'LogAnalysis'
  $('#cases').title = c?.Name || 'Seleccionar caso'
  $('#bread').textContent = c?.Name || 'Inicio'
  $('#upload').disabled = switching || importing
  $('#caseName').textContent = c?.Name || 'Seleccionar caso'
  $('#cases').setAttribute('aria-label', c ? 'Casos · ' + c.Name : 'Seleccionar caso')
  const nav = tools => client.navigation(c ? active : '', c?.Sources.length || 0, num(c?.MarkCount || 0), tools)
  $('#nav').innerHTML = nav(false)
  $('#tools').innerHTML = nav(true)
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
  switching = $('#upload').disabled = true
  const label = catalog.Cases.find((x) => x.ID === id)?.Name || 'caso'
  $('#bread').textContent = $('#caseName').textContent = 'Abriendo ' + label + '…'
  work.inert = true
  try {
    return await resolveCase(id, turn)
  } finally {
    if (turn === opening) {
      switching = work.inert = false
      sidebar()
      if (c) watchIngest(c.ID)
    }
  }
}

async function resolveCase(id, turn) {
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
    clearConversation()
    setChat(false)
    $('#chat').replaceChildren()
  }
  c = data
  v = c.View
  savedViews.set(v, structuredClone(v))
  if (c.StaleRule)
    toast('Hay vistas pendientes de volver a ejecutar su regla en Detecciones.')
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
  Object.assign(v, client.load_fields(c.Fields, c.PANAliases, tab))

}

function renderTabs() {
  $('#analysisTabs').hidden = false
  const list = $('#tabList')
  list.innerHTML = client.tab_list(v.Tabs, v.ActiveTab)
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
    if (!client.valid_name(Name)) {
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
  work.classList.remove('records-only')
  serial++
  controller?.abort()
  controller = new AbortController()
  sidebar()
  work.scrollTop = 0
  if (analysis && v.Filter.PendingRule) {
    const name = v.Filter.PendingRule
    work.innerHTML = `<section class="panel stack"><h1>Vista pendiente de detección</h1><p>La regla <strong>${esc(name)}</strong> no tiene resultados vigentes. Esta vista permanece en espera para conservar su alcance.</p><div class="actions"><button id="reviewRule" class="primary">Revisar en Detecciones</button><button id="removePending">Quitar filtro de regla y ampliar la vista</button></div></section>`
    $('#reviewRule').onclick = () => navigate('rules')
    $('#removePending').onclick = () => {
      delete v.Filter.PendingRule
      renderTabs()
      refresh()
    }
    chatContext()
    return
  }
  if (!c.Total && ['search', 'board', 'ai', 'rules'].includes(next)) {
    work.innerHTML = `<div class="intake stack"><h1>Añade la primera fuente</h1><button class="drop" id="drop">${icon('share')}Arrastra tus logs aquí o pulsa para elegirlos<small>CSV · Syslog · JSON · XML · XLSX · ZIP · 7z · RAR · GZip</small></button><p>El archivo original se conserva junto a su hash SHA-256.</p></div>`
    $('#drop').onclick = () => $('#input').click()
    if (next === 'search') mountQuickFilters($('.intake'))
    return
  }
  ;({ search: explore, board: dashboard, sources, notes, rules })[next]()
  chatContext()
}
function bindCaseButtons(container) {
  container.querySelector('#create').onclick = create
  container.querySelector('#load').onclick = () => {
    if (modal.open) modal.close()
    $('#restore').click()
  }
}
function welcome() {
  sidebar()
  work.innerHTML = client.welcome(icon('plus'), icon('download'), icon('search'), icon('next'))
  bindCaseButtons(work)
  $('#demo').onclick = demo
}
async function chooseCase() {
  await loadList()
  dialog('Casos', client.case_picker(catalog.Cases, catalog.Ingests, icon('plus'), icon('download'), icon('folder')))
  bindCaseButtons(modal)
  for (const button of modal.querySelectorAll('[data-id]')) {
    button.onclick = (e) => {
      if (e.ctrlKey || e.metaKey) return window.open('/?case=' + encodeURIComponent(button.dataset.id), '_blank')
      modal.close()
      openCase(button.dataset.id)
    }
  }
}
$('#cases').onclick = $('#home').onclick = chooseCase
function create() {
  dialog('Nuevo caso', client.case_form())
  $('#new').onsubmit = async (e) => {
    e.preventDefault()
    const button = $('#new button')
    button.disabled = true
    try {
      const item = await client.new_case(key, $('#name').value)
      catalog.Cases.unshift(item)
      modal.close()
      await openCase(item.ID)
    } finally { button.disabled = false }
  }
}
async function demo() {
  const item = await client.new_case(key)
  if (await openCase(item.ID)) {
    const file = new File([client.demo_records()], 'firewall-demo.log')
    await upload(new client.UploadBatch([file], false, item.ID, item.Name), false)
  }
}

const ingestChannel = new BroadcastChannel('loganalysis-ingest')
let ingestPoll
ingestChannel.onmessage = ({ data }) => {
  if (importing || switching || c?.ID !== data.id) return
  clearTimeout(ingestPoll)
  if (data.done) openCase(data.id)
  else ingestPoll = setTimeout(() => watchIngest(data.id), 300)
}
async function watchIngest(id) {
  clearTimeout(ingestPoll)
  if (importing || switching || c?.ID !== id) return
  const live = await api('progress')
  if (importing || switching || c?.ID !== id) return
  catalog.Ingests = live
  const state = client.watch_progress($('#importStatus'), live, id)
  if (state === 'poll') ingestPoll = setTimeout(() => watchIngest(id), 1200)
  if (state === 'complete') await openCase(id)
}

// XHR exposes upload progress while the server separately reports indexed rows.
async function sendFile(file, url, label, progressID, signal, notify) {
  const status = $('#batchLabel'), bar = $('#batchProgress'), xhr = new XMLHttpRequest()
  const cancel = () => xhr.abort()
  let active = true, timer
  async function poll() {
    try {
      const live = await api('progress', {}, signal)
      if (active && !signal.aborted) client.upload_progress(status, label, progressID, live)
    } catch {
      if (active && !signal.aborted) client.upload_progress(status, label, progressID)
    }
    if (active && !signal.aborted) timer = setTimeout(poll, 1000)
  }
  status.textContent = label + ' · Copiando…'
  bar.hidden = false
  bar.value = 0
  poll()
  try {
    return await new Promise((resolve, reject) => {
      xhr.open('POST', url)
      xhr.setRequestHeader('Authorization', 'Bearer ' + key)
      xhr.upload.onprogress = (e) => { if (e.lengthComputable) bar.value = e.loaded / e.total }
      xhr.upload.onload = () => {
        status.textContent = label + ' · Indexando…'
        bar.hidden = true
      }
      xhr.onload = () => {
        if (xhr.status !== 200) return reject(Error(xhr.responseText))
        try { resolve(JSON.parse(xhr.responseText)) } catch { reject(Error('Respuesta incompleta. Revisa Fuentes.')) }
      }
      xhr.onerror = () => reject(Error('Se interrumpió la transferencia'))
      xhr.onabort = () => reject(new DOMException('Cancelado', 'AbortError'))
      signal.addEventListener('abort', cancel, { once: true })
      xhr.send(file)
      if (notify) ingestChannel.postMessage({ id: progressID })
    })
  } finally {
    active = false
    clearTimeout(timer)
    signal.removeEventListener('abort', cancel)
  }
}
function reviewFiles(files, restore) {
  if (!files.length || switching || importing || (!restore && !c)) return
  const origin = c, turn = opening
  const batch = new client.UploadBatch(files, restore, origin?.ID || '', origin?.Name || '')
  dialog(...batch.review())
  $('#confirmFiles').onclick = () => {
    modal.close()
    if (origin === c && turn === opening) return upload(batch, restore, true)
    toast('El caso ha cambiado. Selecciona de nuevo los archivos.')
  }
}

async function upload(batch, restore, report = false) {
  if (switching || importing) return
  const origin = c, turn = opening, status = $('#importStatus')
  const abort = new AbortController(), { signal } = abort
  importing = $('#upload').disabled = true
  batch.start(status)
  $('#cancelBatch').onclick = () => abort.abort()
  try {
    await flushSave()
    if (origin === c && turn === opening) {
      await batch.send(signal, restore ? crypto.randomUUID() : '', (...args) => sendFile(...args, signal, !restore))
    }
  } finally {
    importing = false
    $('#upload').disabled = switching
    const { id, complete, details } = batch.finish(status, report, icon('close'))
    batch.free()
    if (!restore) ingestChannel.postMessage({ id, done: true })
    $('#closeBatch').onclick = () => { status.hidden = true }
    $('#batchDetails').onclick = () => dialog(...details)
    if (id && origin === c && turn === opening) await openCase(id)
    if (!complete && !modal.open) $('#batchDetails')?.click()
  }
}
$('#upload').onclick = () => $('#input').click()
for (const el of [$('#input'), $('#restore')])
  el.onchange = () => {
    const files = Array.from(el.files)
    el.value = ''
    reviewFiles(files, el.id === 'restore')
  }
work.ondragover = (e) => {
  e.preventDefault()
  if (c) work.classList.add('drag')
}
work.ondragleave = () => work.classList.remove('drag')
work.ondrop = (e) => {
  e.preventDefault()
  work.classList.remove('drag')
  if (c) reviewFiles(Array.from(e.dataTransfer.files), false)
}
$('#export').onclick = async () => {
  const id = c.ID
  await flushSave()
  client.export_case(id, key)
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
  if (f.From || f.To) items.push([timeLabel(f), () => { f.From = f.To = 0; delete f.Exclusive }])
  if (f.Session) items.push(['Sesión · ' + phaseNames[f.Session], () => (f.Session = '')])
  items.push(...advancedChips(f))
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
      v.Filter = f.PendingRule ? { Equals: {}, PendingRule: f.PendingRule } : { Equals: {} }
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
    $('.fields').innerHTML = client.field_list(c.Fields, [...picked], q)
    $$('.fields input').forEach(
      (el) => (el.onchange = () => (el.checked ? picked.add(el.value) : picked.delete(el.value))),
    )
  }
  $('#find').oninput = show
  show()
  $('#reset').onclick = () => {
    picked.clear()
    client.default_fields(c.Fields, prop === 'Charts').forEach(k => picked.add(k))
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
const filterButtons = () => `<div class="actions filter-controls" role="group" aria-label="Filtros de eventos">
  <button type="button" id="filter" aria-haspopup="dialog">${icon('filter')}Campos</button>
  <button type="button" id="filterSource" aria-haspopup="dialog">${icon('database')}Fuente</button>
  <button type="button" id="filterTime" aria-haspopup="dialog">${icon('clock')}Tiempo</button>
  <button type="button" id="exportSelection" title="ZIP con todos los eventos de la selección en orden de ingesta y sus criterios, sin notas">${icon('download')}Exportar selección</button>
</div>`

function bindFilterButtons(applyFilter = refresh) {
  $('#filter').onclick = () => fieldDialog(applyFilter)
  $('#filterSource').onclick = () => sourceFilterDialog(applyFilter)
  $('#filterTime').onclick = () => timeDialog(applyFilter)
  $('#exportSelection').onclick = downloadSelection
  $('#exportSelection').disabled = !!v.Filter.PendingRule
}

function sourceFilterDialog(applyFilter) {
  const f = v.Filter
  dialog(
    'Filtrar por fuente',
    `<label>Fuente<select id="source"><option value="">Todas las fuentes</option>${c.Sources.map((x) => `<option value="${x.ID}" ${x.ID === f.Source ? 'selected' : ''}>${esc(x.Name)}</option>`).join('')}</select></label><label hidden>Archivo interno u hoja<select id="member"></select></label><button class="primary" id="filterApply">Aplicar filtro</button>`,
  )
  const source = $('#source'), member = $('#member'), apply = $('#filterApply')
  let memberLoad
  source.onchange = async () => {
    memberLoad?.abort()
    $('.error').textContent = ''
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
    } catch (e) {
      if (!request.signal.aborted && source.isConnected) error(e)
    } finally {
      if (!request.signal.aborted) apply.disabled = false
    }
  }
  source.onchange()
  apply.onclick = () => {
    Object.assign(f, { Source: source.value, Member: member.value })
    applyFilter()
  }
}
function timeline(s) {
  const view = client.timeline_chart(s, v.Filter)
  $('#hits').textContent = view.hits
  if (view.note) {
    const note = document.createElement('small')
    note.setAttribute('role', 'status')
    note.textContent = view.note
    $('.filters').after(note)
  }
  const timeline = $('#timeline')
  timeline.hidden = !view.html
  timeline.classList.toggle('undated', !!view.empty)
  timeline.innerHTML = view.html
  if (view.empty) return
  const bars = $('#timeline .bars'), bins = [...bars.children]
  const legend = $('#timeline small'), initialLegend = legend.textContent
  const interval = (first, last) => client.timeline_range(v.Filter, s.Start, s.Step, first, last)
  const applyRange = (first, last) => {
    const next = interval(first, last)
    if (!next) return toast('Intervalo fuera de la ventana actual.')
    Object.assign(v.Filter, next.bounds)
    refresh()
  }
  bars.onclick = (e) => {
    const bin = e.target.closest('[data-bin]')
    if (bin) applyRange(+bin.dataset.bin, +bin.dataset.bin)
  }
  let drag
  const binAt = (x, first, step) => Math.max(0, Math.min(bins.length - 1, Math.round((x - first) / step)))
  bars.onpointerdown = (e) => {
    if (!e.isPrimary || e.button !== 0) return
    const bin = e.target.closest('[data-bin]')
    const center = (el) => {
      const rect = el.getBoundingClientRect()
      return rect.left + rect.width / 2
    }
    const first = center(bins[0]), last = center(bins.at(-1))
    const step = (last - first) / (bins.length - 1)
    const start = bin ? +bin.dataset.bin : binAt(e.clientX, first, step)
    drag = { pointer: e.pointerId, startX: e.clientX, start, end: start, first, step, moved: false }
    const target = bin || bars
    target.setPointerCapture(e.pointerId)
  }
  function previewRange(e) {
    if (!drag || drag.pointer !== e.pointerId || (!drag.moved && Math.abs(e.clientX - drag.startX) < 4)) return
    const end = binAt(e.clientX, drag.first, drag.step)
    if (end === drag.end) return
    drag.end = end
    drag.moved = true
    const lo = Math.min(drag.start, end), hi = Math.max(drag.start, end)
    bins.forEach((bin, i) => bin.classList.toggle('in-range', lo <= i && i <= hi))
    const next = interval(drag.start, end)
    legend.textContent = next?.legend || 'Fuera de la ventana actual'
  }
  function clearRange(e) {
    if (drag?.pointer !== e.pointerId) return
    drag = undefined
    bars.querySelectorAll('.in-range').forEach((bin) => bin.classList.remove('in-range'))
    legend.textContent = initialLegend
  }
  bars.onpointermove = previewRange
  bars.onlostpointercapture = bars.onpointercancel = clearRange
  bars.onpointerup = (e) => {
    if (drag?.pointer !== e.pointerId) return
    previewRange(e)
    const { start, end, moved } = drag
    clearRange(e)
    if (moved) applyRange(start, end)
  }
}
function detail(r, onMark) {
  const pairs = Object.entries(r.Fields)
  dialog('Evento #' + num(r.ID), client.event_detail(r, src(r.Source), c.Categories), 'drawer')
  mountCorrelation(r)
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
  if (r.Mark) $('#removeMark').onclick = () => onMark(r, null)
  $$('[data-field]').forEach((b) => (b.onclick = () => filter(...pairs[b.dataset.field])))
}
let quickFiltersOpen = true
function mountQuickFilters(after) {
  if (!catalog.QuickFilters) return
  const id = c.ID, signal = controller.signal
  const panel = document.createElement('details')
  panel.id = 'quickFilters'
  panel.className = 'panel'
  panel.open = quickFiltersOpen
  panel.ontoggle = () => { quickFiltersOpen = panel.open }
  panel.hidden = true
  after.after(panel)
  const active = () => panel.isConnected && !signal.aborted && c?.ID === id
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
        v.Filter.Equals = client.quick_apply(v.Filter.Equals, next.Filters)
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
    const last = state.Review?.LastResponse ? ' · Última respuesta válida ' + new Date(state.Review.LastResponse * 1000).toLocaleString('es-ES') : ''
    panel.innerHTML = client.quick_panel(state, last)
    const on = panel.querySelector('[data-qf="on"]')
    if (on) on.onclick = () => {
      const scope = state.Scope
      dialog('Autorizar análisis automático', `<p>El modelo <strong>${esc(state.Model)}</strong> en <strong class="break">${esc(state.Endpoint)}</strong> recibirá recuentos por partición de acción, protocolo y puerto de destino, además de los máximos de bytes por registro para algunas combinaciones. Se incluyen las fuentes actuales y las que añadas mientras esté activo.</p><p>Puedes desactivarlo en el Explorador para cancelar el análisis y detener futuros envíos. La autorización caduca al reiniciar el servidor o cambiar de configuración de IA.</p><div class="actions"><button class="primary" id="qf-confirm">Autorizar envíos automáticos</button></div>`)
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
async function resultPage(Query, signal, update) {
  const res = await api('results', { Query }, signal)
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader()
  let buffer = ''
  for (;;) {
    const { value, done } = await reader.read()
    if (done) throw Error('La búsqueda se interrumpió antes de completar la página.')
    const parts = (buffer + value).split('\n')
    buffer = parts.pop()
    for (const line of parts) {
      const chunk = JSON.parse(line)
      if (chunk.Error) throw Error(chunk.Error)
      update(chunk)
      if (chunk.Done) return chunk.More
    }
  }
}

function explore() {
  const turn = serial,
    signal = controller.signal
  const { html, marked, order, pageSize } = client.explorer_view({
    Filter: v.Filter, Categories: c.Categories, Order: v.Order, DefaultOrder: v.DefaultOrder, Raw: v.Raw,
    PageSize: localStorage.getItem('loganalysis.pageSize'), Selected: !!hasSelection(v.Filter),
  }, filterButtons())
  work.innerHTML = html
  chips()
  if ($('#globalMatches'))
    $('#globalMatches').onclick = () => {
      v.Filter = { Equals: {}, Rule: v.Filter.Rule }
      refresh('search')
    }
  $('#explain').onclick = () => explainSelection()
  const focus = $('#focusRows'), pages = $('.event-pages'), fold = $('#foldPages')
  focus.onclick = () => {
    const on = work.classList.toggle('records-only')
    focus.setAttribute('aria-pressed', on)
    focus.textContent = on ? 'Mostrar paneles' : 'Solo registros'
    work.scrollTop = 0
  }
  fold.onclick = () => {
    pages.hidden = !pages.hidden
    fold.setAttribute('aria-expanded', !pages.hidden)
  }
  if (!marked) {
    mountTraffic($('#traffic'))
    mountQuickFilters($('.filters'))
  }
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
  bindFilterButtons()
  $('#pageSize').onchange = (e) => {
    localStorage.setItem('loganalysis.pageSize', e.target.value)
    refresh()
    $('#pageSize').focus({ preventScroll: true })
  }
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
  let page = []
  const pager = new client.Pager()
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
      row.querySelector('.flag').outerHTML = client.event_flag(r.Mark)
      bind(row)
    }
  }
  function bind(row) {
    const r = page[row.dataset.row]
    row.onclick = () => detail(r, onMark)
    row.querySelector('.copyRef').onclick = async (e) => {
      e.stopPropagation()
      const origin = c.Sources.find((x) => x.ID === r.Source)
      const reference = client.event_reference(origin, r.Member || '', r.Line, r.ID)
      try {
        await navigator.clipboard.writeText(reference)
        toast('Referencia copiada')
      } catch {
        dialog('Copiar referencia', `<textarea readonly>${esc(reference)}</textarea>`)
        $('#modal textarea').select()
      }
    }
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
    $('.scroll').innerHTML = client.event_rows(page, {
      Filter: v.Filter, Raw: v.Raw, Columns: v.Columns, MarkCount: c.MarkCount, Sources: c.Sources, PANAliases: c.PANAliases,
    })
    $('.scroll').scrollTop = 0
    $$('[data-row]').forEach(bind)
  }
  const cancel = $('#cancelQuery'), query = new AbortController()
  const querySignal = AbortSignal.any([signal, query.signal])
  let counting = true, searching = false
  cancel.onclick = () => {
    query.abort()
    $('#prev').disabled = $('#next').disabled = true
    cancel.hidden = true
    if (searching) $('#range').textContent = `Búsqueda cancelada · ${page.length} filas parciales`
    if (counting) {
      $('#hits').textContent = 'Recuento cancelado'
      $('#timeline').textContent = 'Actividad sin calcular. Pulsa Buscar para reintentar.'
    }
  }
  async function load() {
    searching = true
    cancel.hidden = false
    $('#prev').disabled = $('#next').disabled = true
    const range = $('#range')
    range.textContent = 'Buscando…'
    $('.scroll').replaceChildren()
    page = []
    try {
      const more = await resultPage({ Filter: v.Filter, Order: order, After: pager.after(), Limit: pageSize }, querySignal, (p) => {
        if (turn !== serial || querySignal.aborted) return
        if (p.Rows?.length) {
          page.push(...p.Rows)
          render()
        }
        if (!p.Done) range.textContent = client.query_progress(order, v.Filter, p.Position, c.Total, page.length)
      })
      if (turn !== serial || querySignal.aborted) return
      range.textContent = pager.label(page.length, order === 'chronological' && page.some(r => r.Undated))
      $('#prev').disabled = pager.at_start()
      $('#next').disabled = !more
      if (!page.length) render()
    } catch (e) {
      if (!querySignal.aborted) range.textContent = 'Búsqueda incompleta · ' + e.message
    } finally {
      searching = false
      cancel.hidden = !counting || querySignal.aborted
    }
  }
  $('#prev').onclick = () => {
    pager.back()
    load()
  }
  $('#next').onclick = () => {
    pager.advance(page.at(-1).ID, page.length)
    load()
  }
  load()
  api('summary', { Query: { Filter: v.Filter, Order: order } }, querySignal).then((s) => {
    if (turn === serial && !querySignal.aborted) timeline(s)
  }).catch((e) => {
    if (!querySignal.aborted) {
      $('#hits').textContent = 'Recuento incompleto'
      $('#timeline').textContent = e.message
    }
  }).finally(() => {
    counting = false
    cancel.hidden = !searching || querySignal.aborted
  })
}
async function dashboard() {
  const turn = serial
  const Query = { Filter: structuredClone(v.Filter), Charts: [...v.Charts] }
  work.innerHTML = client.dashboard_view(filterButtons())
  chips()
  bindFilterButtons()
  mountTraffic($('#traffic'))
  $('#charts').onclick = () => pick('Charts', 'Agrupar por campo')
  const s = await api('summary', { Query }, controller.signal)
  if (turn !== serial) return
  $('#explain').disabled = false
  $('#explain').onclick = () => explainSelection(Query, s)
  timeline(s)
  rankCharts(work.querySelector('.rank-grid'), Query.Charts, s, filter)
}

function rankCharts(grid, fields, s, onSelect) {
  const panels = client.chart_panels(fields, s, !!onSelect)
  grid.innerHTML = panels.html
  if (onSelect) grid.querySelectorAll('button.rank').forEach((button, i) => {
    button.onclick = () => onSelect(...panels.actions[i])
  })
}

function coverageFilters(apply = () => refresh()) {
  chips(apply)
  if (!$('.filters').childElementCount) $('.filters').textContent = 'Todas las fuentes'
  bindFilterButtons(apply)
}
async function loadCoverage(status, Library, render, signal = controller.signal) {
  const id = c.ID
  try {
    const Filter = { ...v.Filter }
    if (Library) delete Filter.PendingRule
    const data = await api('coverage', { Query: { Filter }, Library }, signal, id)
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
const coverageText = client.coverage_text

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

  const { filters, distributions } = client.explanation_values(Query, summary)
  const { endpoint, model } = aiDefaults()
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
      <label>Modelo<input id="explainModel" value="${esc(model)}" required></label>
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
      history: client.ai_history(historyAI),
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
          recordInference(AI)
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
  work.innerHTML = client.source_list(c.Sources, filterButtons())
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
  work.innerHTML = client.notes_form()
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

function ruleCredit() {
  const author = v.Rules.find((r) => r.Name === v.Filter.Rule)?.Author
  return author ? ' · ' + author : ''
}
const hasSelection = client.has_selection
async function rules() {
  const turn = serial, screenSignal = controller.signal
  work.innerHTML = client.rule_editor(num(c.Total), filterButtons())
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
    $('#credit').textContent = client.rule_credit(r, c.Fields)
    code.focus()
    code.setSelectionRange(0, 0)
    code.scrollTop = 0
  }
  kind.onchange = () => {
    originalAuthor = $('#credit').textContent = ''
    code.value = client.sample_rule(kind.value)
  }
  kind.onchange()
  function renderCaseRules() {
    $('#rulesCount').textContent = `${v.Rules.length} guardadas`
    $('#caseRules').innerHTML = v.Rules.map((r, i) => `<button class="template" data-rule="${i}"><span class="tag">${esc(r.Kind)}</span><strong>${esc(r.Name)}</strong>${r.Author ? `<small>${esc(r.Author)}</small>` : ''}</button>`).join('')
    $$('[data-rule]').forEach((b) => (b.onclick = () => edit(v.Rules[b.dataset.rule])))
  }
  renderCaseRules()
  if (v.Filter.PendingRule) {
    const rule = v.Rules.find((x) => x.Name === v.Filter.PendingRule)
    if (rule) edit(rule)
    else $('#credit').textContent = 'Falta la definición de ' + v.Filter.PendingRule + '. Revísala antes de ejecutar.'
  }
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
    if (selection.PendingRule && selection.PendingRule !== rule.Name) {
      toast('Para recuperar la vista, revisa y ejecuta la regla ' + selection.PendingRule + '. Usa otra pestaña para una regla distinta.')
      return
    }
    delete selection.PendingRule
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
      for (const tab of v.Tabs) {
        if (tab.Filter?.PendingRule === rule.Name) {
          tab.Filter.Rule = rule.Name
          delete tab.Filter.PendingRule
        }
      }
      renderTabs()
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
  function renderLibrary() {
    list.innerHTML = client.library_rows(library, coverage, search.value, origin.value, available.checked)
    for (const button of list.children) button.onclick = () => edit(library[button.dataset.template])
    const count = list.childElementCount
    $('#localCount').textContent = count + ' de ' + library.length
    if (!count) list.textContent = 'Sin plantillas para estos filtros.'
    list.scrollTop = 0
  }
  search.oninput = origin.onchange = available.onchange = renderLibrary
  function updateLibraryRows() {
    const scroll = list.scrollTop
    const focused = list.contains(document.activeElement) ? document.activeElement.dataset.template : undefined
    renderLibrary()
    if (focused !== undefined)
      (list.querySelector(`[data-template="${focused}"]`) || search).focus({ preventScroll: true })
    list.scrollTop = scroll
  }
  renderLibrary()
  updateCoverage = () => {
    coverageRequest?.abort()
    coverageRequest = new AbortController()
    const signal = AbortSignal.any([screenSignal, coverageRequest.signal])
    coverage = undefined
    available.disabled = true
    status.textContent = 'Calculando cobertura…'
    const scope = $('#scanScope')
    const prefix = v.Filter.PendingRule ? 'Vista pendiente de ' + v.Filter.PendingRule + '. Cobertura antes de ejecutar la regla' : 'Cobertura de la selección'
    scope.textContent = prefix + (hasSelection({ ...v.Filter, PendingRule: '' }) || v.Filter.Rule
      ? ' · calculando… Los filtros no limitan la ejecución.'
      : ' · ' + num(c.Total) + ' de ' + num(c.Total) + ' eventos. Los filtros de la vista no limitan la ejecución.')
    updateLibraryRows()
    loadCoverage(status, true, (data) => {
      scope.textContent = prefix + ' · ' + num(data.Total) + ' de ' + num(c.Total) + ' eventos. Los filtros de la vista no limitan la ejecución.'
      coverage = data
      available.disabled = !data.Total
      updateLibraryRows()
    }, signal)
  }
  updateCoverage()
}
const aiReview = client.ai_review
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

const proposalScope = ({ owner, tabName, selection }) =>
  client.proposal_scope(owner.Name, tabName, owner.Sources, selection.Filter)
const proposalFilters = f =>
  client.proposal_filters(f, phaseNames[f.Session] || '', f.From || f.To ? timeLabel(f) : '', advancedLabels(f))

async function saveProposal(context, changes, undo = false) {
  const { owner, view, tab } = context
  if (saveTimer) save()
  proposalWriting = true
  const close = modal.querySelector('#close')
  if (close) close.disabled = true
  $('#saved').textContent = 'Guardando…'
  const task = lastSave.catch(() => {}).then(async () => {
    if (!sameProposalContext(context)) throw Error('La selección ha cambiado. Revisa la vista de nuevo.')
    const baseline = savedViews.get(view)
    if (!baseline) throw Error('Vuelve a abrir el caso antes de revisar la propuesta.')
    const startingFilter = view.Filter
    const initial = structuredClone(view)
    const ViewChange = client.proposal_patch(tab, initial, baseline, changes, undo)
    const saved = await api('save', { ViewChange }, undefined, owner.ID)
    savedViews.set(view, saved)
    const update = client.proposal_merge(tab, view, initial, baseline, saved, view.Filter === startingFilter)
    Object.assign(view, update.view)
    Object.assign(view.Filter, update.filter)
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
      ;({ after, changes } = client.proposal(turn.view, before, c.Fields))
    } catch (e) {
      invalid = e.message
    }
    dialog('Revisar vista propuesta',
      `<p class="break"><strong>Ámbito consultado</strong> · ${esc(proposalScope(origin))}<br>${esc(proposalFilters(origin.selection.Filter))}</p>
      <p class="break"><strong>Ámbito de aplicación</strong> · ${esc(proposalScope(context))}</p>
      ${after ? client.review_diff(before, after, proposalFilters(before.Filter), proposalFilters(after.Filter)) : ''}
      <p id="proposalCounts" role="status"></p>
      <div class="actions proposal-controls"><button id="proposalRecheck" hidden>Revisar selección actual</button>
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
      counts.textContent = client.review_counts(old.Total, next.Total, changes.length > 0)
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

const aiBlockedMessage = 'El administrador debe definir un LOGANALYSIS_AI_ENDPOINT válido.'
const aiBlocked = () => (catalog.Remote || catalog.EndpointManaged) && !catalog.Endpoint
const aiKey = (endpoint) => aiCredential?.endpoint === endpoint ? aiCredential.key : ''
const aiDefaults = () => client.ai_defaults(catalog.Endpoint || '', catalog.Model || '')
const localAIAddress = client.local_ai_address

const lastInference = new Map()
function recordInference({ endpoint, model, explain }) {
  const task = explain ? 'Explicar selección' : 'chat'
  lastInference.set(endpoint + '\n' + model, task + ' · ' + new Date().toLocaleString('es-ES'))
}
function setupModelDiscovery(url, name) {
  const panel = $('#aiDiscovery'), picker = $('#discoveredModels'), refresh = $('#refreshModels')
  const status = $('#aiDiscoveryStatus'), choice = picker.closest('label')
  let probe, timer, detected
  function displayModel() {
    const model = name.value.trim()
    const { id, message } = client.model_status(detected, model)
    picker.value = id
    const last = lastInference.get(url.value.trim() + '\n' + model)
    $('#lastInference').textContent = model ? 'Última inferencia correcta en esta pestaña · ' + (last || 'Sin confirmar') : ''
    if (detected?.length) status.textContent = message
  }

  function discover(delay = 0) {
    probe?.abort()
    clearTimeout(timer)
    const endpoint = url.value.trim()
    panel.hidden = !localAIAddress(endpoint)
    detected = undefined
    choice.hidden = true
    picker.replaceChildren(new Option('Selecciona uno de los modelos', ''))
    status.textContent = ''
    displayModel()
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
        detected = models
        choice.hidden = !models.length
        status.textContent = models.length ? '' : 'El proveedor local no ofrece modelos. Puedes escribir su nombre a mano.'
        displayModel()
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
  name.oninput = displayModel
  refresh.onclick = () => discover()
  modal.addEventListener('close', () => {
    if (modal.open && panel.isConnected) return
    clearTimeout(timer)
    probe?.abort()
  }, { once: true })
  return discover
}

function updateChatControls() {
  client.chat_controls(Boolean(v?.Filter?.PendingRule), aiBlocked() ? aiBlockedMessage : '', aiDefaults().model, Boolean(chatRequest))
}

function clearConversation() {
  chatRequest?.abort()
  chatRequest = undefined
  for (const turn of historyAI) turn.loadingPanel?.abort()
  historyAI = []
}

function showGeneratedPanel(turn) {
  if (!historyAI.includes(turn) || c?.ID !== turn.context.owner.ID) return
  const { query, summary } = turn.panel
  dialog('Panel generado',
    `<p class="break">${esc(proposalScope(turn.context))}<br>${esc(proposalFilters(query.Filter))}</p>
    <p id="panelTotals"><b>${num(summary.Total)} eventos</b> · ${num(summary.Undated)} sin fecha</p>
    <small>Resultados calculados al generar el panel. La vista de trabajo se conserva.</small>
    <div id="generatedPanel" class="grid rank-grid"></div>`, 'wide')
  rankCharts($('#generatedPanel'), query.Charts, summary)
}

function ai() {
  $('#chat').innerHTML = client.chat_markup(icon('bot'), icon('close'), icon('next'))
  $('#hideChat').onclick = () => setChat(false)
  const compose = $('#chat .compose'), draft = $('#question'), log = $('#answers'), feedback = $('#chatError')
  const label = $('#sendChat span')
  let pending
  draft.oninput = () => {
    label.textContent = 'Enviar'
    feedback.textContent = ''
  }
  draft.onkeydown = (e) => {
    if (!e.isComposing && (e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault()
      $('#sendChat').click()
    }
  }
  $('#cancelChat').onclick = () => {
    chatRequest?.abort()
    draft.focus()
  }
  function panelButton(turn, button) {
    client.chat_button(button, turn.panel?.summary.Total, turn.panelError || '')
    button.onclick = () => turn.panel ? showGeneratedPanel(turn) : generatePanel(turn)
  }
  async function generatePanel(turn) {
    const index = historyAI.indexOf(turn)
    if (index < 0 || turn.loadingPanel) return
    const request = (turn.loadingPanel = new AbortController())
    const refreshButton = () => {
      const button = log.querySelector(`[data-panel="${index}"]`)
      if (!button || historyAI[index] !== turn) return
      const atEnd = log.scrollHeight - log.clientHeight - log.scrollTop < 3
      panelButton(turn, button)
      if (atEnd) log.scrollTop = log.scrollHeight
    }
    turn.panelError = ''
    refreshButton()
    try {
      const { selection, owner } = turn.context
      const { query } = client.proposal(turn.view, selection, owner.Fields)
      const summary = await api('summary', { Query: query }, request.signal, owner.ID)
      if (!request.signal.aborted) turn.panel = { query, summary }
    } catch (e) {
      if (!request.signal.aborted) turn.panelError = 'No se pudo generar el panel. ' + e.message
    } finally {
      delete turn.loadingPanel
      refreshButton()
    }
  }
  function answers() {
    log.innerHTML = historyAI.length || pending
      ? ''
      : '<div class="chat-info"><h3>Consulta la selección actual</h3><button id="example">Crear un panel por destino y acción</button></div>'
    if ($('#example'))
      $('#example').onclick = () => {
        $('#question').value =
          'Crea un panel con un gráfico por acción y otro por IP de destino sin filtros.'
        draft.oninput()
        $('#question').focus()
      }
    for (const [index, turn] of historyAI.entries()) {
      const box = document.createElement('div')
      box.className = 'stack'
      box.innerHTML = client.chat_turn(turn.question, turn.context.tabName, turn.answer, turn.warning, turn.metrics)
      if (turn.view) {
        box.insertAdjacentHTML('beforeend', client.proposal_card(turn.view, index, turn.undo?.context.tab, v.ActiveTab))
        const [show, apply, undo] = box.querySelectorAll('button')
        panelButton(turn, show)
        apply.onclick = () => reviewProposal(turn, answers)
        if (undo) undo.onclick = () => undoProposal(turn, answers)
      }
      log.append(box)
    }
    if (pending) {
      log.insertAdjacentHTML('beforeend', client.chat_turn(pending.question, pending.tabName))
    }
    log.scrollTop = log.scrollHeight
  }
  answers()
  $('#forget').onclick = () => {
    clearConversation()
    pending = undefined
    updateChatControls()
    feedback.textContent = ''
    label.textContent = 'Enviar'
    answers()
  }
  compose.onsubmit = async (e) => {
    e.preventDefault()
    const send = $('#sendChat')
    const { endpoint, model } = aiDefaults()
    const question = draft.value.trim()
    if (send.disabled || !question) return
    if (document.activeElement === send) draft.focus()
    const AI = {
      direct: true, model, endpoint, question, key: aiKey(endpoint),
      history: client.ai_history(historyAI),
    }
    const context = proposalContext(), turns = historyAI, submitted = draft.value
    const request = (chatRequest = new AbortController())
    const active = () => !request.signal.aborted && c?.ID === context.owner.ID && historyAI === turns && log.isConnected
    const Query = { Filter: context.selection.Filter }
    draft.value = ''
    pending = { question, tabName: context.tabName }
    feedback.textContent = ''
    label.textContent = 'Enviar'
    updateChatControls()
    answers()
    try {
      const result = await api('ai', { Query, AI }, request.signal, context.owner.ID)
      if (!active()) return
      recordInference(AI)
      const metrics = client.ai_metrics(result.inputtokens, result.outputtokens)
      const turn = { question, answer: result.answer, view: result.view, warning: result.warning, metrics, context }
      historyAI.push(turn)
      pending = undefined
      if (turn.view) generatePanel(turn)
    } catch (e) {
      if (active()) {
        feedback.textContent = e instanceof SyntaxError ? 'El servidor devolvió una respuesta incompleta.' :
          e instanceof TypeError ? 'No se pudo contactar con LogAnalysis.' : e.message
      }
    } finally {
      if (chatRequest === request) {
        if (pending) {
          if (!draft.value) draft.value = submitted
          if (draft.value === submitted) label.textContent = 'Reintentar'
          else feedback.textContent += ' Pregunta sin respuesta · ' + question
        }
        pending = undefined
        chatRequest = undefined
        updateChatControls()
        answers()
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
  updateChatControls()
  $$('#chat [data-undo-tab]').forEach((button) => (button.disabled = button.dataset.undoTab !== v.ActiveTab))
  const f = v.Filter
  const n = [f.Text, f.Source, f.Rule, f.From || f.To, f.Marked, f.Session, ...advancedLabels(f), ...Object.keys(f.Equals)].filter(
    Boolean,
  ).length
  $('#scope').textContent =
    c.Name + ' · ' + activeTab().Name + ' · ' + (n ? n + ' filtro' + (n === 1 ? '' : 's') + ' en uso' : num(c.Total) + ' eventos') +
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
    $('#answers').scrollTop = $('#answers').scrollHeight
    $('#question').focus()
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
        <small id="lastInference" role="status"></small>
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
  function applyDefaults(previousEndpoint) {
    const { endpoint, model } = aiDefaults()
    url.value = endpoint
    name.value = model
    secret.value = aiKey(endpoint)
    if (previousEndpoint !== endpoint) $('#forget')?.click()
    updateChatControls()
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
      const previousEndpoint = aiDefaults().endpoint
      localStorage.setItem('ai-settings', JSON.stringify({ endpoint: catalog.Endpoint ? '' : endpoint, model }))
      aiCredential = key ? { endpoint, key } : undefined
      applyDefaults(previousEndpoint)
      status.textContent = 'Conexión guardada. El guardado valida los campos sin enviar una consulta al modelo.'
    } catch (e) {
      if (modal.open && form.isConnected) feedback.textContent = e.message
    } finally {
      save.disabled = reset.disabled = false
    }
  }
  reset.onclick = () => {
    const previousEndpoint = aiDefaults().endpoint
    localStorage.removeItem('ai-settings')
    aiCredential = undefined
    applyDefaults(previousEndpoint)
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
    '<div class="detail"><kbd>Alt + B</kbd>Mostrar u ocultar el menú</div><div class="detail"><kbd>Alt + I</kbd>Abrir o cerrar el asistente</div><div class="detail"><kbd>Alt + G</kbd>Ver eventos relevantes</div><div class="detail"><kbd>Ctrl + Intro</kbd>Enviar la pregunta</div><div class="detail"><kbd>Esc</kbd>Cerrar el panel superpuesto o el chat</div>',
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
  }[e.code || ('Key' + e.key.toUpperCase())]
  if (action) {
    e.preventDefault()
    action()
  }
})
start()
