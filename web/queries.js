// Bind the query controls to the shared Rust/Wasm client.
const [phaseNames, clockNames] = client.query_names().map(Object.fromEntries)
const localStamp = (sec, zone) => client.local_stamp(sec, zone || '')
const timeLabel = client.query_interval
function advancedChips(f) {
  return client.query_chips(f, c.Sources, catalog.BlockActions).map(([label, key, index]) =>
    [label, () => { v.Filter = client.remove_query_chip(f, key, index || 0) }])
}
function advancedLabels(f) {
  return advancedChips(f).map(([label]) => label)
}
function updateQuery(change, apply, error = modal.querySelector('.error')) {
  try {
    v.Filter = change()
  } catch (e) {
    error.textContent = e.message || String(e)
    return
  }
  apply()
}
function fieldDialog(apply) {
  const f = v.Filter, actions = catalog.BlockActions
  dialog('Filtrar por campos', client.field_form(c.Fields, actions), 'wide')
  const field = $('#field'), op = $('#fieldOp'), value = $('#value'), upper = $('#valueMax'), blocked = $('#blockSet')
  $('#sessionPhase').value = f.Session || ''
  blocked.value = f.Blocked || ''
  blocked.onchange = () => {
    if (blocked.value && field.value === 'action') { field.value = ''; field.onchange() }
    $('#blockHint').textContent = client.block_hint(actions, blocked.value)
  }
  op.onchange = () => {
    [upper.parentElement.hidden, $('#valueName').textContent, $('#fieldHint').textContent] = client.field_hint(op.value)
  }
  field.onchange = () => {
    [op.value, value.value, upper.value] = client.field_values(f, field.value)
    if (field.value === 'action') { blocked.value = ''; blocked.onchange() }
    op.onchange()
  }
  blocked.onchange()
  op.onchange()
  $('#filterApply').onclick = () => updateQuery(() => client.filter_by_field(f, {
    Field: field.value, Op: op.value, Value: value.value, Upper: upper.value,
    Blocked: blocked.value, Session: $('#sessionPhase').value,
  }), apply)
}

function timeDialog(apply) {
  const f = v.Filter
  dialog('Filtrar por tiempo', client.clock_form(f), 'wide')
  const field = $('#timeField')
  field.onchange = () => { $('#clockHint').textContent = client.clock_hint(field.value) }
  field.onchange()
  const add = (o = {}) => {
    const row = document.createElement('div')
    row.className = 'actions'
    row.innerHTML = client.offset_row(o, c.Sources)
    if (o.Source || f.Source) row.querySelector('select').value = o.Source || f.Source
    row.querySelector('button').onclick = () => row.remove()
    $('#clockOffsets').append(row)
  }
  f.Offsets?.forEach(add)
  $('#addClock').onclick = () => add()
  const read = el => !el.validity.valid ? false : el.value ? el.valueAsNumber : null
  $('#filterApply').onclick = () => updateQuery(() => client.filter_by_clock(f, {
    TimeField: field.value, Zone: $('#timeZone').value, End: $('#timeEnd').value,
    From: read($('#from')), To: read($('#to')),
    Offsets: [...$('#clockOffsets').children].map(row => {
      const [shift, start, end] = row.querySelectorAll('input')
      return { Source: row.querySelector('select').value, Seconds: read(shift), From: read(start), To: read(end) }
    }),
  }), apply)
}

function mountCorrelation(r) {
  const container = document.createElement('div')
  container.className = 'stack'
  modal.querySelector('.event-original').before(container)
  container.innerHTML = client.correlation_form(v.Filter, r, c.Sources)
  const button = container.querySelector('#correlate')
  if (!button) return
  button.onclick = () => {
    if (!$('#corrSeconds').reportValidity()) return
    updateQuery(() => client.filter_by_event(v.Filter, r, {
      Source: $('#corrSource').value, TimeField: $('#corrTime').value,
      Seconds: $('#corrSeconds').valueAsNumber, NAT: $('#corrNAT').checked, Session: $('#corrSession').checked,
    }), () => refresh('search'), container.querySelector('[role=alert]'))
  }
}

function downloadSelection() {
  const form = document.createElement('form')
  form.method = 'POST'
  form.action = '/api/selection?id=' + encodeURIComponent(c.ID)
  for (const [name, value] of Object.entries({ key, filter: JSON.stringify(v.Filter) })) {
    const el = document.createElement('input')
    el.type = 'hidden'
    el.name = name
    el.value = value
    form.append(el)
  }
  document.body.append(form)
  form.submit()
  form.remove()
}
