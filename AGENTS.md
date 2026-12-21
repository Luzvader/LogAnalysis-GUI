# Trabajar en LogAnalysis

LogAnalysis es una aplicación de investigación de registros de firewall. El ejecutable Rust sirve una interfaz web en español con un cliente Rust compilado a WebAssembly. Se usa en el equipo del analista o en un servidor sin escritorio. Un caso reúne los originales, el índice recuperable y el trabajo del analista.

## Al empezar

1. Ejecuta `git status --short`. Identifica los cambios locales, incluidos los archivos nuevos. Conserva el trabajo en curso.
2. Busca el síntoma en [arquitectura](docs/development/architecture.md). Sigue la operación de la pantalla a la API, al índice y de vuelta. Para colaborar o retomar un cambio interrumpido consulta [guía de trabajo](docs/development/agents.md).
3. Reproduce el comportamiento con datos sintéticos en un directorio vacío. Usa un puerto libre y conserva el error o recuento original antes de intervenir.

```sh
rustup target add wasm32-unknown-unknown
cargo run --locked -- -no-browser -listen 127.0.0.1:0 -data RUTA_TEMPORAL
```

Sustituye `RUTA_TEMPORAL` por una ruta privada fuera del repositorio. Usa el enlace completo de la consola en el navegador. El fragmento contiene el acceso temporal. No lo incluyas en capturas, informes o commits. [Instalación](docs/INSTALACION.md) detalla las herramientas de cada sistema.

## Contratos que debes conservar

- La aplicación se compila con Cargo desde la raíz. [build.rs](build.rs) compila [client](client/) y enlaza el módulo web. Los cambios en [web](web/) requieren recompilar el servidor. Para [comparar versiones](docs/development/testing.md#intercambio-entre-versiones) usa un paquete publicado con suma verificada fuera del repositorio.
- Conserva originales, SHA-256, miembro, línea, número de evento y marcas. Antes de cambiar el formato lee [almacenamiento](docs/development/storage.md). Prueba lectores antiguos en copias desechables.
- No incluyas casos, credenciales, claves privadas, cargas originales de usuarios ni bases de datos en índices de código, ejemplos, telemetría o paquetes. Para probar IA utiliza el proveedor de bucle local de [tests/analysis.rs](tests/analysis.rs). Respeta el consentimiento por canal.
- Mantén el acceso local por defecto, el modo sin navegador y la exigencia de TLS y clave para la red. Preserva los nombres JSON y el orden de los cursores. Un dato ausente, un valor vacío y un cero tienen significados distintos.
- Conserva el diseño adaptable, foco, teclado, etiquetas accesibles y el español de la interfaz. Trata nombres de archivos, registros, notas y respuestas de modelos como texto sin confianza.

## Al entregar

El [procedimiento de publicación](docs/development/testing.md#publicación-de-windows) distingue las pruebas multiplataforma de la distribución para Windows x64. La versión aparece en ambos manifiestos y archivos de bloqueo, la interfaz y las guías de descarga. Conserva los destinos de compilación local al modificar el flujo de publicación.

Ejecuta las [pruebas](docs/development/testing.md) correspondientes y las comprobaciones generales. Registra el fallo, la causa y la prueba que lo protege en [regresiones](docs/development/regressions.md) si cambia un comportamiento. Si cambias rutas o contratos, actualiza el mapa. Para cambios de coste consulta [rendimiento](docs/development/performance.md). Indica qué ejecutaste, resultados, omisiones, plataformas y riesgos pendientes. No publiques paquetes ni etiquetas sin encargo.
