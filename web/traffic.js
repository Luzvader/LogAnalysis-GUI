const trafficViews = new WeakMap()

function mountTraffic(container) {
  if (!container) return
  const tab = activeTab(), filter = structuredClone(v.Filter), id = c.ID, signal = controller.signal
  if (!trafficViews.has(tab)) trafficViews.set(tab, new window.client.TrafficView())
  const view = trafficViews.get(tab)
  const open = view.mount(container, {
    filter, name: tab.Name, phases: phaseNames, advanced: advancedLabels(filter),
    time: filter.From || filter.To ? timeLabel(filter) : '',
    sources: Object.fromEntries((c.Sources || []).map(s => [s.ID, s.Name]))
  })
  const panel = container.firstElementChild
  const live = () => panel.isConnected && !signal.aborted
  const phases = container.querySelector('[data-phase-coverage]')
  phases.onclick = async () => {
    const output = phases.nextElementSibling
    if (output.innerHTML) {
      output.replaceChildren()
      phases.textContent = 'Ver cobertura de fases por fuente'
      return
    }
    phases.disabled = true
    output.textContent = 'Contando fases…'
    try {
      const bySource = await api('sessionCoverage', { Query: { Filter: filter } }, signal, id)
      if (live()) output.innerHTML = view.coverage(bySource)
    } catch (e) {
      if (live()) output.textContent = e.message
    } finally {
      phases.disabled = false
      phases.textContent = 'Ocultar cobertura'
    }
  }

  let request
  signal.addEventListener('abort', () => request?.abort(), { once: true })
  async function load() {
    request?.abort()
    request = new AbortController()
    const active = request.signal
    try {
      const result = await api('traffic', view.begin(container), active, id)
      if (live() && !active.aborted) view.render(container, result)
    } catch (e) {
      if (live() && !active.aborted) container.querySelector('[data-traffic-status]').textContent = e.message
    }
  }
  panel.ontoggle = () => {
    if (!live() || !view.toggle(panel.open)) return
    if (panel.open) load()
    else request?.abort()
  }
  panel.onchange = ({target}) => { if (view.change(target)) load() }
  panel.onclick = ({target}) => { if (view.click(container, target)) load() }
  if (open) load()
}
