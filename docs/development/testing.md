# Cómo verificar una entrega

[Arquitectura](architecture.md) · [Regresiones](regressions.md) · [Rendimiento](performance.md) · [Instalación](../INSTALACION.md)

La raíz y el cliente tienen dos manifiestos Cargo. Compilar la raíz incorpora el cliente, pero sus pruebas unitarias se ejecutan por separado. Trabaja con una carpeta privada nueva para cualquier prueba manual. Los recorridos automatizados crean sus propios directorios temporales.

## Qué se comprobó durante la migración

La siguiente tabla describe la validación local inicial de Rust. Al cambiar una dependencia, plataforma o formato repite las pruebas aplicables y registra el nuevo resultado.

| Ámbito | Resultado y alcance |
| --- | --- |
| Windows x64, Rust 1.100.1 MSVC | Formato y Clippy sin avisos. Pasaron 38 pruebas nativas y 16 del cliente. La muestra pública UCI quedó omitida |
| Portable de Windows | SHA-256, nueve entradas, licencias, documentación, ejecutable idéntico al compilado y RTK 1.4.0. Petición HTTPS local a `/api/list` con certificado de prueba, autenticación y respuesta 200 |
| Edge y Chromium | Pasaron los tres recorridos con el ejecutable extraído y la comprobación de RTK. Se compararon diez capturas de la referencia y el cliente nuevo en Chromium, incluidas las vistas de 390 píxeles. Hubo diferencias de renderizado, especialmente durante la transición de tema |
| Casos anteriores | Lectura SQLite y restauración ZIP en ambos sentidos con 8.201 filas, notas, marcas, filtros y contadores de gran tamaño |
| Volumen | Se validaron la ingesta, la última página, el resumen y las dos reglas en [128 MiB y 20 GiB de registros repetidos](performance.md) |
| Linux x64 y ARM64 | Compilación cruzada de desarrollo para GNU con Rust y Zig 0.15.2. Se comprobaron la arquitectura ELF64 y el módulo WebAssembly integrado. Quedan pendientes el arranque en Linux y el ZIP nativo |
| macOS Intel y Apple Silicon | Destinos configurados en CI. Compilación, ejecución y paquete pendientes de verificar en macOS |

La validación utilizó casos desechables y un proveedor de IA simulado. No incluyó bases de investigación reales, proveedores comerciales ni una ejecución remota de la matriz de GitHub Actions.

## Comprobaciones generales

```sh
rustup target add wasm32-unknown-unknown
cargo fmt --all --check
cargo fmt --manifest-path client/Cargo.toml --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --manifest-path client/Cargo.toml --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --manifest-path client/Cargo.toml --locked
cargo build --locked --release --bin LogAnalysis
```

Lee cada resumen de Cargo. Un código de salida correcto puede incluir pruebas ignoradas. Una prueba opcional con ruta no configurada debe quedar identificada como pendiente.

| Cambio | Comando o recorrido | Resultado que importa |
| --- | --- | --- |
| Analizador o archivo | `cargo test --locked --lib firewall::` | Fabricante, campos, codificación, líneas, truncados y límites de archivo |
| Consulta o reloj | `cargo test --locked --lib query::` | Mismos eventos en recuento, selección y paginación. Comprueba los empates |
| Almacenamiento | `cargo test --locked --test storage` | Retroceso al cancelar, escritores simultáneos, restauración estricta y privacidad de descarga |
| IA y reglas | `cargo test --locked --lib analysis::` y `cargo test --locked --test analysis` | Alcance de las detecciones, agregados, claves separadas y revocación del consentimiento |
| Índice o empaquetado | [Intercambio entre versiones](#intercambio-entre-versiones) y [paquete](#paquete) | Un lector anterior puede abrir los casos de prueba nuevos y viceversa |
| Interacción, maquetación o contratos de API | Los tres recorridos de navegador | Sin errores de consola inesperados. Comprueba también teclado, anchos y recarga |

## Navegador real

Instala Node y un navegador Chromium o Edge. La versión de Playwright Core está fijada en [tests/package-lock.json](../../tests/package-lock.json). Ejecuta desde la raíz. En PowerShell define `$env:BROWSER_PATH` con la ruta del ejecutable del navegador y usa `target/release/LogAnalysis.exe` en los comandos. En sistemas POSIX usa `export BROWSER_PATH=/ruta/al/navegador`.

```sh
npm ci --prefix tests --ignore-scripts --no-audit --no-fund
node tests/ui.cjs ./target/release/LogAnalysis
node tests/ui_queries.cjs ./target/release/LogAnalysis
node tests/traffic.cjs ./target/release/LogAnalysis
```

El [recorrido general](../../tests/ui.cjs) usa un proveedor simulado local y cubre el flujo de trabajo de una investigación. [Consultas](../../tests/ui_queries.cjs) prueba intervalos, reloj, NAT y selección. [Tráfico](../../tests/traffic.cjs) verifica fases, sensores, duplicados, contadores y pestañas. Si falla un selector, conserva el primer error de la consola y comprueba la operación HTTP antes de ampliar un tiempo de espera.

Para comparar el diseño, fija `UI_CAPTURE` a una carpeta vacía que ya exista y repite el recorrido general con el mismo navegador para cada ejecutable. Usa carpetas distintas. Contrasta los tamaños, el foco, el menú plegable, el texto y los controles visibles. El instante de la captura puede cambiar el color de un botón durante una transición.

## Intercambio entre versiones

[compat.cjs](../../tests/compat.cjs) acepta dos ejecutables. Para reproducir la comparación de Windows descarga el ZIP de [v0.5.0](https://github.com/Luzvader/LogAnalysis-GUI/releases/tag/v0.5.0), verifica su SHA-256 con la suma publicada y extráelo fuera del proyecto. Usa su ejecutable como primer argumento. La prueba solo necesita Node y los dos binarios.

```powershell
node tests/compat.cjs C:\pruebas\v050\LogAnalysis.exe .\target\release\LogAnalysis.exe
```

La prueba lanza los procesos por turnos en bucle local. Genera 8.201 eventos, marca una fila después del límite de bloque y comprueba acceso, notas, SHA-256, contador exacto, resumen, última página y ZIP truncado. Repite con escritor y lector invertidos. El caso real del usuario queda fuera de esta prueba.

## Paquete

```sh
cargo run --locked --release --bin package
```

Comprueba el ZIP en `dist/rust/` con su archivo de suma, extráelo fuera del árbol y ejecuta los recorridos con el binario extraído. Revisa los permisos en Linux y macOS. El paquete contiene LogAnalysis, RTK, las licencias, README, instalación y los archivos regulares de `CTFs/`. Revisa esa carpeta antes de empaquetar. Los recursos web y las reglas van en el ejecutable. Excluye bases de datos, originales de usuarios, claves, compiladores, dependencias de Node y ejecutables de otras versiones.

Ejecuta `node tests/portable.cjs RUTA_EXTRAIDA` sobre el ZIP extraído. [La prueba](../../tests/portable.cjs) recorre las referencias Markdown y HTML del README, la instalación y el catálogo CTF. Los enlaces locales se resuelven dentro de la extracción. Los destinos externos del propio proyecto deben apuntar a la etiqueta de Cargo y existir en la revisión probada. Actualiza también las URL de imágenes al cambiar de versión.

Para exigir que el asistente utilice el RTK de la distribución durante la vista previa, ejecuta el recorrido general con `TEST_RTK=1`. Usa un navegador configurado como en el apartado anterior. El proveedor de IA sigue siendo local y simulado.

```powershell
$env:TEST_RTK = '1'
node tests/ui.cjs C:\ruta\extraida\LogAnalysis.exe
Remove-Item Env:TEST_RTK
```

```sh
TEST_RTK=1 node tests/ui.cjs /ruta/extraida/LogAnalysis
```

## Pruebas opcionales

La muestra pública UCI se habilita con `LOGANALYSIS_UCI` apuntando al ZIP original y `cargo test --locked --release --test uci -- --ignored`. [La prueba](../../tests/uci.rs) valida el SHA-256, 65.532 filas, recuentos de acciones, puertos, bytes y las reglas de la biblioteca. Usa la [procedencia documentada](../DATASETS.md). El flujo de CI permite solicitarla manualmente.

## Publicación de Windows

En la revisión de v0.6.0 pasaron 40 pruebas nativas y 16 del cliente en Windows x64, además de formato y Clippy. Se mantuvo omitida la muestra UCI. La prueba de intercambio incluyó las dos variantes de separador decimal. En una prueba adicional se interrumpió por HTTP el reemplazo de una regla mientras SQLite mantenía la transacción de escritura sobre 131.072 eventos sintéticos. Tras liberar el bloqueo, tanto `runs.count` como el resumen de la regla conservaron las 131.072 coincidencias originales.

La [configuración de CI/CD](../../.github/workflows/ci.yml) verifica Rust en Windows, Linux y macOS. El empaquetado se ejecuta en Windows x64. Valida la suma, la documentación, el arranque y los tres recorridos con Edge desde el ZIP extraído, incluido RTK. También descarga en una carpeta temporal el paquete anterior, verifica su SHA-256 y prueba el intercambio en ambos sentidos. Los resultados remotos están en [GitHub Actions](https://github.com/Luzvader/LogAnalysis-GUI/actions/workflows/ci.yml).

1. Actualiza la versión en los dos manifiestos Cargo, sus archivos de bloqueo y [el pie de la interfaz](../../web/index.html). Revisa la descarga del README, las instrucciones de actualización y el alcance de las plataformas.
2. Prueba la rama, revisa el contenido que se va a publicar y comprueba la solicitud de integración. El paso de publicación queda omitido hasta crear una etiqueta. Compara el árbol integrado en `main` con el candidato probado.
3. Con autorización de publicación, crea una etiqueta nueva `vX.Y.Z` sobre la revisión integrada. El trabajo de empaquetado comprueba su correspondencia con Cargo. La publicación espera a que terminen correctamente las pruebas, el intercambio y el paquete. Solo adjunta `LogAnalysis-windows-amd64.zip` y `SHA256SUMS.txt`. GitHub añade por separado sus archivos de código fuente.
4. Descarga los dos archivos de la publicación, [verifica la suma](../INSTALACION.md#usar-un-paquete-portable) y repite las pruebas desde una extracción limpia. Si el binario publicado falla, conserva las evidencias del fallo y prepara una corrección en otra versión.
