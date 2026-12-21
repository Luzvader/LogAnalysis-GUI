// Two executables, one disposable store. The first can be a previous release.
const assert = require('node:assert/strict')
const { once } = require('node:events')
const { spawn } = require('node:child_process')
const fs = require('node:fs'), path = require('node:path'), os = require('node:os')
const { createHash, randomBytes } = require('node:crypto')
const [before, after] = process.argv.slice(2)
assert(before && after, 'node tests/compat.cjs <anterior> <nuevo>')
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'la-compat-'))
const key = randomBytes(32).toString('hex')
const events = Array.from({ length: 8201 }, (_, i) =>
  JSON.stringify({ timestamp: i % 2 ? '2026-03-04T11:22:33,123456789Z' : '2026-03-04T11:22:33.123456789Z', action: i % 2 ? 'deny' : 'allow',
    src_ip: '192.0.2.1', dst_ip: '198.51.100.1', bytes: '9007199254740993', msg: 'áé ñ ' + i }))
const payload = Buffer.from(events.join('\n'))
const digest = createHash('sha256').update(payload).digest('hex')

async function withServer(exe, run) {
  const proc = spawn(exe, ['-data', root, '-listen', '127.0.0.1:0', '-no-browser'], {
    env: { ...process.env, LOGANALYSIS_TOKEN: key, LOGANALYSIS_AI_ENDPOINT: '', LOGANALYSIS_AI_MODEL: '', LOGANALYSIS_AI_KEY: '' },
    windowsHide: true
  })
  try {
    const [line] = await once(proc.stdout, 'data')
    const base = line.toString().match(/http:\/\/[^\s]+/)[0] + 'api/'
    const request = async (op, id = '', input = {}) => {
      const body = Buffer.isBuffer(input) || input instanceof URLSearchParams ? input : JSON.stringify(input)
      const res = await fetch(base + op + '?id=' + id + '&name=events.jsonl', {
        headers: { Authorization: 'Bearer ' + key }, method: 'POST', body
      })
      if (!res.ok) throw Error(op + ' ' + res.status + ' ' + await res.text())
      return op === 'export' ? Buffer.from(await res.arrayBuffer()) : res.json()
    }
    assert.equal((await fetch(base + 'list')).status, 405)
    assert.equal((await fetch(base + 'list', {method:'POST', body:'{}'})).status, 401)
    await assert.rejects(request('info','../wrong'),/400/)
    return await run(request)
  } finally {
    if (proc.exitCode === null) { proc.kill(); await once(proc, 'exit') }
  }
}

async function verify(api, id) {
  const info = await api('info',id)
  assert.equal(info.Total, events.length)
  assert.equal(info.MarkCount,1)
  assert.equal(info.View.Notes,'Anotación sintética')
  assert.equal(info.Sources[0].SHA256,digest)
  assert.equal(info.View.Filter.Source,info.Sources[0].ID)
  const Query = { Filter:{Equals:{action:'deny'}}, Charts:['action'] }
  const summary = await api('summary',id,{Query})
  assert.equal(summary.Total,4100)
  assert.equal(summary.Undated,0)
  assert.equal(summary.Counts.action.deny,4100)
  const result = await api('search',id,{Query:{Filter:{Marked:true},Order:'chronological'}})
  assert.equal(result.Rows.length,1)
  assert.equal(result.Rows[0].Raw,events[4096])
  assert.equal(result.Rows[0].Mark.Note,'Revisar')
  const rows = await api('search',id,{Query:{After:8192}})
  assert.equal(rows.Rows.length,9)
  assert.equal(rows.Rows[8].Fields.bytes,'9007199254740993')
}
async function check(writer, reader) {
  const {id,zip} = await withServer(writer,async api=>{
    const id = await api('new','',{Name:'Intercambio'})
    const source = await api('add',id,payload)
    await api('save',id,{View:{Notes:'Anotación sintética',Filter:{Source:source.ID}}})
    await api('mark',id,{Mark:{ID:4097,Category:'Pendiente',Note:'Revisar'}})
    await verify(api,id)
    return {id,zip:await api('export',id,new URLSearchParams({key}))}
  })
  await withServer(reader,async api=>{
    await verify(api,id)
    const imported = await api('import','',zip)
    assert.notEqual(imported,id)
    await verify(api,imported)
    const total = (await api('list')).Cases.length
    await assert.rejects(api('import','',zip.subarray(0,zip.length-80)),/400/)
    assert.equal((await api('list')).Cases.length,total)
  })
}
async function main(){
  await check(before,after)
  await check(after,before)
  console.log('Compatibilidad OK · ambos sentidos, SQLite y ZIP, 8201 filas, marcas, SHA-256, búsquedas, archivo incompleto')
}
main().catch(e=>{ console.error(e);process.exitCode=1 }).finally(()=>fs.rmSync(root,{recursive:true,force:true,maxRetries:4}))
