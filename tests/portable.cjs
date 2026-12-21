// Check the extracted Markdown, never fall back to a source file for a local link.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')

assert(process.argv[2], 'node tests/portable.cjs <directorio extraído>')
const root = path.resolve(process.argv[2])
const repo = path.resolve(__dirname, '..')
const tag = 'v' + fs.readFileSync(path.join(repo, 'Cargo.toml'), 'utf8').match(/^version = "([^"]+)"/m)[1]
const source = /^https:\/\/(?:github\.com\/Luzvader\/LogAnalysis-GUI\/(?:blob|tree)|raw\.githubusercontent\.com\/Luzvader\/LogAnalysis-GUI)\/([^/]+)(?:\/(.*))?$/
const errors = []
let local = 0, pinned = 0
for (const name of ['README.md', 'docs/INSTALACION.md', 'CTFs/README.md']) {
  const file = path.join(root, name)
  const markdown = fs.readFileSync(file, 'utf8')
  for (const [, link] of markdown.matchAll(/(?:\]\(|\b(?:src|href)=["'])([^\s"')]+)/gi)) {
    const [url, fragment] = link.split('#')
    const match = url.match(source)
    if (!match && /^https?:\/\//i.test(url)) continue
    try {
      const base = match ? repo : root
      let dest = file
      if (match) {
        pinned++
        assert.equal(match[1], tag, 'versión del enlace')
        dest = path.resolve(repo, decodeURIComponent(match[2] || '.'))
      } else {
        local++
        if (url) dest = path.resolve(path.dirname(file), decodeURIComponent(url))
      }
      const rel = path.relative(base, dest)
      assert(!path.isAbsolute(rel) && !rel.split(path.sep).includes('..'), 'ruta fuera del directorio')
      assert(fs.existsSync(dest), 'destino ausente')
      if (fragment && dest.endsWith('.md')) {
        const headings = fs.readFileSync(dest, 'utf8').matchAll(/^#{1,6}\s+(.+)$/gm)
        const ids = Array.from(headings, m => m[1].trim().toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').replaceAll(' ', '-'))
        assert(ids.includes(decodeURIComponent(fragment)), 'sección ausente')
      }
    } catch (error) {
      errors.push(name + ' → ' + link + ' · ' + error.message)
    }
  }
}
assert.equal(errors.length, 0, errors.join('\n'))
assert(local > 0 && pinned > 0, 'faltan enlaces locales o de la versión')
console.log(`Documentación del ZIP · ${local} enlaces locales y ${pinned} a ${tag}`)
