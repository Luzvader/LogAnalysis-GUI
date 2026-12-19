// Run against a packaged executable with Playwright Core and a local Chromium browser.
const { chromium } = require('playwright-core')
const { spawn } = require('node:child_process')
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os')
const { once } = require('node:events')
const assert = require('node:assert/strict')
const http = require('node:http')
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'LogAnalysis-test-'))
const proc = spawn(process.argv[2], ['-listen', '127.0.0.1:0', '-no-browser', '-data', dir], {
  env: { ...process.env, LOGANALYSIS_TOKEN: '', LOGANALYSIS_AI_ENDPOINT: '' },
  windowsHide: true,
})
let requests = 0
const ai = http.createServer((r, w) => {
  let body = ''
  r.on('data', (x) => (body += x))
  r.on('end', () => {
    requests++
    assert(!body.includes('FW-LAB') && !body.includes('Anotación reservada'))
    w.end(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                answer: 'Prueba local',
                view: { columns: ['action', 'vendor'], filters: { action: 'deny' }, charts: ['action'] },
              }),
            },
          },
        ],
      }),
    )
  })
})
async function run() {
  const [first] = await once(proc.stdout, 'data')
  const url = first.toString().match(/http:\/\/[^\s]+/)[0]
  ai.listen(0, '127.0.0.1')
  await once(ai, 'listening')
  const browser = await chromium.launch({ executablePath: process.env.BROWSER_PATH, headless: true })
  const p = await browser.newPage({ viewport: { width: 1440, height: 900 } })
  const issues = []
  p.on('pageerror', (e) => issues.push(e.message))
  p.on('console', (m) => {
    if (m.type() === 'error') issues.push(m.text())
  })
  const click = (s) => p.locator(s).first().click(),
    wait = (s) => p.locator(s).first().waitFor()
  const nav = (s) => click('[data-route=' + s + ']')
  const screenshot = async (name) => {
    if (process.env.UI_CAPTURE) await p.screenshot({ path: path.join(process.env.UI_CAPTURE, name + '.png') })
  }
  p.setDefaultTimeout(15000)
  try {
    await p.goto(url)
    await wait('#demo')
    await screenshot('start')
    await click('#demo')
    await wait('tbody tr')
    await wait('.bars')
    await p.keyboard.press('Alt+b')
    assert.equal(await p.getAttribute('#toggleMenu', 'aria-expanded'), 'false')
    await click('#toggleMenu')
    await click('#settings')
    await click('[data-setting=compact]')
    await click('[data-setting=noChart]')
    assert.equal(await p.isVisible('#timeline'), false)
    await click('[data-setting=noChart]')
    await click('#close')
    await click('[data-row="0"] .flag')
    await wait('[data-row="0"].marked')
    await click('[data-row="0"] .flag')
    await click('.presets button:text-is("Sospechoso")')
    await p.fill('#eventNote', 'Anotación reservada · Revisar el origen')
    await screenshot('annotation')
    await click('#saveMark')
    await wait('[data-row="0"] .flag[title*="Sospechoso"]')
    await click('[data-row="5"] .flag')
    await wait('#markedCount:text-is("2")')
    await screenshot('events')
    await p.keyboard.press('Alt+g')
    await wait('#hits:text-is("2 eventos")')
    await wait('td.eventnote')
    assert.equal(await p.locator('tbody tr').count(), 2)
    await p.selectOption('#classFilter', 'Sospechoso')
    await wait('#hits:text-is("1 evento")')
    await wait('td.eventnote')
    assert.match(await p.locator('td.eventnote').first().textContent(), /Anotación reservada/)
    await wait('#saved:text-is("Guardado")')
    await p.reload()
    await wait('#classFilter')
    assert.equal(await p.inputValue('#classFilter'), 'Sospechoso')
    await wait('td.eventnote')
    await nav('search')
    await wait('tbody tr')
    assert.equal(await p.locator('tbody tr').count(), 100)
    await click('#next')
    await wait('[data-row="0"] td:text-is("101")')
    await click('#prev')
    await wait('[data-row="0"] td:text-is("1")')
    await click('#raw')
    await wait('td.raw')
    await click('td.raw')
    await wait('.detail')
    await click('#close')
    await click('#columns')
    await p.locator('#find').fill('devname')
    await click('.fields input')
    await click('#apply')
    await wait('th:text-is("devname")')
    await p.locator('.search input').fill('action=deny')
    await click('.search .primary')
    await wait('td .bad')
    await click('#clear')
    await nav('board')
    await wait('.rank')
    await screenshot('panels')
    await click('.rank')
    await wait('.chip')
    await click('#clear')
    await nav('rules')
    await wait('.template')
    assert.equal(await p.locator('.template').count(), 6)
    await click('.template:has-text("Denegaciones de red")')
    assert.match(await p.inputValue('#code'), /condition: blocked/)
    await screenshot('library')
    await click('#scan')
    await wait('#hits:text-is("420 eventos")')
    await click('#clear')
    for (const kind of ['sigma', 'yara']) {
      await nav('rules')
      await p.selectOption('#kind', kind)
      await p.fill('#ruleName', 'Test ' + kind)
      await click('#scan')
      await wait('td .bad')
      await click('#clear')
    }
    await p.keyboard.press('Alt+i')
    await wait('#chat')
    await p.fill('#question', 'Vista de denegaciones')
    await p.keyboard.press('Escape')
    assert.equal(await p.isVisible('#chat'), false)
    await nav('ai')
    assert.equal(await p.inputValue('#question'), 'Vista de denegaciones')
    await wait('tbody tr')
    if (process.env.UI_CAPTURE) {
      await p.locator('#toast').waitFor({ state: 'hidden' })
      await p.setViewportSize({ width: 1640, height: 940 })
      await screenshot('chat')
      await p.setViewportSize({ width: 1440, height: 900 })
    }
    await p.fill('#endpoint', 'http://127.0.0.1:' + ai.address().port + '/v1/chat/completions')
    await p.fill('#model', 'example')
    await p.fill('#question', 'Vista de denegaciones')
    await p.locator('#question').press('Control+Enter')
    await wait('#send')
    assert.equal(requests, 0)
    await click('#send')
    await wait('#answers button')
    assert.equal(requests, 1)
    await click('#answers button')
    await wait('.rank')
    assert.equal(await p.locator('.rank').count(), 1)
    await click('#hideChat')
    await nav('notes')
    await p.fill('#notes', 'Proof <script> test')
    await click('#save')
    await nav('sources')
    await wait('pre')
    const dl = p.waitForEvent('download')
    await click('#export')
    const file = path.join(dir, 'case.zip')
    await (await dl).saveAs(file)
    const initial = p.url()
    await p.setInputFiles('#restore', file)
    await wait('td .bad')
    assert.notEqual(p.url(), initial)
    await nav('notes')
    assert.equal(await p.inputValue('#notes'), 'Proof <script> test')
    await nav('rules')
    assert.equal(await p.locator('[data-rule]').count(), 3)
    await nav('ai')
    assert.equal(await p.inputValue('#question'), '')
    assert.equal(await p.inputValue('#model'), '')
    assert.equal(await p.locator('#answers strong').count(), 0)
    await click('#hideChat')
    await nav('saved')
    await wait('#hits:text-is("2 eventos")')
    await wait('td.eventnote')
    assert.match(await p.locator('td.eventnote').first().textContent(), /Anotación reservada/)
    await click('td.eventnote')
    await click('#removeMark')
    await wait('#markedCount:text-is("1")')
    await nav('search')
    await wait('td .bad')
    await p.setViewportSize({ width: 390, height: 844 })
    await click('#toggleMenu')
    await wait('#rail')
    await p.keyboard.press('Escape')
    assert.equal(await p.isVisible('#rail'), false)
    await click('#toggleChat')
    await wait('#chat')
    await click('#hideChat')
    await screenshot('narrow')
    assert.equal(await p.evaluate(() => document.body.scrollWidth), 390)
    assert.deepEqual(issues, [])
    console.log(
      'UI OK: bookmarks, categories, local library, sidebar, settings, shortcuts, demo, timeline, paging, raw, detail, columns, search, charts, Sigma, YARA, AI, notes, ZIP, mobile',
    )
  } catch (e) {
    await screenshot('failure')
    console.error(
      'UI failure',
      await p.locator('#toast').innerText(),
      await p.locator('.error').allTextContents(),
      issues,
    )
    throw e
  } finally {
    await browser.close()
  }
}
run()
  .catch((e) => {
    console.error(e.message)
    process.exitCode = 1
  })
  .finally(async () => {
    ai.close()
    if (proc.exitCode === null) {
      proc.kill()
      await once(proc, 'exit')
    }
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 4 })
  })
