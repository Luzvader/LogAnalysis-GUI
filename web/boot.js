import init, * as client from './client.js'

try {
  await init({ module_or_path: '/client_bg.wasm' })
  window.client = client
  const script = document.createElement('script')
  script.src = '/ui.js'
  document.head.appendChild(script)
} catch (error) {
  document.querySelector('#workspace').textContent = 'No se pudo iniciar WebAssembly. ' + error.message
}
