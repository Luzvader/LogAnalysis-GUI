// Run against the packaged executable with the same Chromium setup as ui.cjs.
const { chromium } = require('playwright-core')
const { spawn } = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const { once } = require('node:events')
const assert = require('node:assert/strict')
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'LogAnalysis-traffic-'))
const proc = spawn(process.argv[2], ['-listen', '127.0.0.1:0', '-no-browser', '-data', temp], {
  env: { ...process.env, LOGANALYSIS_TOKEN: '', LOGANALYSIS_AI_ENDPOINT: '', LOGANALYSIS_AI_MODEL: '', LOGANALYSIS_AI_KEY: '' },
  windowsHide: true,
})

async function run() {
  const [first] = await once(proc.stdout, 'data')
  const url = first.toString().match(/http:\/\/[^\s]+/)[0]
  const browser = await chromium.launch({ executablePath: process.env.BROWSER_PATH, headless: true })
  const p = await browser.newPage({ viewport: { width: 1440, height: 900 } })
  const issues = []
  p.on('pageerror', (e) => issues.push(e.message))
  p.on('console', (m) => { if (m.type() === 'error') issues.push(m.text()) })
  await p.route('**/api/ai-models*', (route) => route.fulfill({ json: [] }))
  p.setDefaultTimeout(10000)
  const wait = (selector) => p.locator(selector).first().waitFor()
  const status = (text) => p.locator('[data-traffic-status]').filter({ hasText: text }).waitFor()
  const phase = async (value, n) => {
    await p.click('#filter')
    await p.selectOption('#sessionPhase', value)
    await p.click('#filterApply')
    await wait('#hits:text-is("' + n + (n === 1 ? ' evento' : ' eventos') + '")')
  }
  const sf = (event, src, tx, rx) =>
    'timestamp=2026-02-13T04:05:01Z device=SFW device_name=LAB log_component=Firewall log_subtype=Allowed src_ip=' + src +
    ' dst_ip=198.51.100.1 connevent=' + event + ' sent_bytes=' + tx + ' recv_bytes=' + rx
  const stop = sf('Stop', '192.0.2.1', 570246193, 23978311)
  const asa = '%ASA-6-302014: Teardown TCP connection 73871546 for outside:192.0.2.5/443 to inside:198.51.100.2/54383 duration 0:01:00 bytes 126659517 TCP FINs'
  try {
    await p.goto(url)
    await p.click('#create')
    await p.fill('#name', 'Prueba de tráfico')
    await p.click('#new button')
    await wait('#drop')
    await p.setInputFiles('#input', [
      { name: 'sfos.log', mimeType: 'text/plain', buffer: Buffer.from([
        sf('Start', '192.0.2.1', 0, 0), sf('Interim', '192.0.2.1', 200, 1),
        stop, stop, sf('Stop', '192.0.2.1', 529307408, 0), sf('Stop', '192.0.2.2', 488193604, 0),
      ].join('\n')) },
      { name: 'asa.log', mimeType: 'text/plain', buffer: Buffer.from(asa + '\n' + asa) },
    ])
    await p.click('#confirmFiles')
    await wait('#hits:text-is("8 eventos")')
    await p.click('#closeBatch')
    await phase('end', 6)
    await p.click('[data-phase-coverage]')
    await wait('p:has-text("Cierre 4"):has-text("Intermedio 1"):has-text("2 excluidos")')
    await p.click('.traffic-panel > summary')
    await status('6 de 6')
    await p.selectOption('[data-traffic-mode]', 'closures')
    await status('1.611.725.516 bytes')
    await wait('[data-traffic-audit]:has-text("3 cierres únicos")')
    await p.click('[data-traffic-audit] summary')
    await wait('[data-traffic-audit] p:has-text("línea 4"):has-text("línea 3")')
    await p.selectOption('[data-traffic-metric]', 'sent')
    await status('1.587.747.205 bytes')
    await wait('[data-traffic-table]:has-text("611.359.997 bytes")')
    assert.deepEqual(await p.locator('.traffic-results tbody tr').first().locator('td').allTextContents(),
      ['192.0.2.1', '198.51.100.1', '1.099.553.601', '2'])
    await p.selectOption('[data-traffic-metric]', 'received')
    await status('23.978.311 bytes')
    assert.equal(await p.locator('.traffic-results meter').count(), 2)
    await p.selectOption('[data-sensor="0"]', { label: 'Cisco · asa.log (2)' })
    await status('Sin datos medibles')
    await p.selectOption('[data-traffic-metric]', 'total')
    await status('126.659.517 bytes')
    await p.click('[data-traffic-pin]')
    await status('Grupo B · 126.659.517 bytes')
    await p.click('#newTab')
    await p.fill('#tabName', 'SMB')
    await p.click('#tabForm button')
    await wait('#hits:text-is("8 eventos")')
    assert.equal(await p.locator('.traffic-panel').getAttribute('open'), null)
    await p.click('.traffic-panel > summary')
    await status('8 de 8')
    assert.equal(await p.locator('[data-traffic-clear]').isVisible(), false)
    await p.click('#tabList [role="tab"]:has-text("Principal")')
    await status('Grupo A · 126.659.517 bytes')
    await status('Grupo B · 126.659.517 bytes')
    await p.click('[data-traffic-clear]')
    await p.selectOption('[data-traffic-mode]', 'rows')
    await phase('interim', 1)
    await status('201 bytes')
    await phase('start', 1)
    await status('0 bytes · 1 de 1')
    await p.click('#home')
    await p.click('#create')
    await p.fill('#name', 'PAN sin cabecera')
    await p.click('#new button')
    await wait('#drop')
    const pan = ['THREAT', 'TRAFFIC'].map((kind) => {
      const cells = Array(132).fill('')
      cells.splice(0, 7, '1', '2026/01/02 01:02:21', '0123', kind, 'end', '', '2026/01/02 01:02:03.1234')
      cells[kind === 'THREAT' ? 107 : 102] = '2026-01-02T01:02:21.999+01:00'
      if (kind === 'THREAT') cells[109] = 'synthetic'
      if (kind === 'TRAFFIC') cells[107] = 'client-server'
      cells[131] = 'extension'
      return cells.join(',')
    })
    await p.setInputFiles('#input', { name: 'mixed.log', mimeType: 'text/plain', buffer: Buffer.from(pan.join('\n')) })
    await p.click('#confirmFiles')
    await wait('#hits:text-is("2 eventos")')
    await p.click('#raw')
    await p.locator('.events .raw').first().click()
    await wait('.detail:has-text("high_res_timestamp"):has-text("2026-01-02T01:02:21.999+01:00")')
    assert.equal(await p.locator('.detail:has-text("field_108")').count(), 0)
    assert.equal(await p.locator('#modal pre').first().textContent(), pan[0])
    await wait('.detail:has-text("field_132"):has-text("extension")')
    await p.click('.detail:has-text("justification") button')
    await wait('#hits:text-is("1 evento")')
    await p.click('#clear')
    await wait('#hits:text-is("2 eventos")')
    await p.locator('.events .raw').last().click()
    await wait('.detail:has-text("technology_of_app"):has-text("client-server")')
    await p.click('.detail:has-text("high_res_timestamp") button')
    await wait('.chip:has-text("high_res_timestamp")')
    await wait('#hits:text-is("2 eventos")')
    await wait('#saved:text-is("Guardado")')
    // Simulate an existing saved tab after its original sources have been reindexed.
    await p.route('**/api/info*', async (route) => {
      const response = await route.fetch()
      const info = await response.json()
      const tab = info.View.Tabs.find((item) => item.ID === info.View.ActiveTab)
      tab.Columns = ['field_108', 'high_res_timestamp']
      tab.Raw = false
      await route.fulfill({ response, json: info })
    }, { times: 1 })
    await p.reload()
    await wait('#hits:text-is("2 eventos")')
    await wait('.events th:text-is("field_108")')
    const tableRows = p.locator('.events tbody tr')
    const highRes = '2026-01-02T01:02:21.999+01:00'
    assert.deepEqual((await tableRows.nth(0).locator('td').allTextContents()).slice(-2), [highRes, highRes])
    assert.deepEqual((await tableRows.nth(1).locator('td').allTextContents()).slice(-2), ['client-server', highRes])
    assert.deepEqual(issues, [])
    console.log('Tráfico UI OK · fases, cobertura, sumas, clasificación, sensores, duplicados, cero, ausencia, pestañas y Raw PAN-OS.')
  } catch (e) {
    console.error('Estado', await p.locator('[data-traffic-status], #hits, .error').allTextContents(), issues)
    throw e
  } finally {
    await browser.close()
  }
}
run().catch((err) => { console.error(err); process.exitCode = 1 }).finally(async () => {
  if (proc.exitCode === null) {
    const exited = once(proc, 'exit')
    proc.kill()
    await exited
  }
  fs.rmSync(temp, { recursive: true, force: true })
})
