# Dónde cambiar LogAnalysis

[Guía de entrada](../../AGENTS.md) · [Trabajo en equipo](agents.md) · [Almacenamiento](storage.md) · [Pruebas](testing.md)

Empieza por la operación visible. Si la lista de eventos muestra un puerto incorrecto, compara primero el valor original, el campo normalizado y la fila JSON que recibe el navegador. Así puedes distinguir un error de lectura, una proyección incompleta del índice y un problema de presentación.

| Área o síntoma | Empieza aquí | Comprueba también |
| --- | --- | --- |
| Arranque, rutas, navegador, HTTPS | [main.rs](../../src/main.rs) | [server.rs](../../src/server.rs), argumentos `-listen`, `-data`, `-cert`, `-key`, `-no-browser` y [configuración](../INSTALACION.md) |
| Pantalla vacía o recursos antiguos | [build.rs](../../build.rs), [boot.js](../../web/boot.js) | [index.html](../../web/index.html), respuesta de `/client.js`, `/client_bg.wasm` y `/ui.js`, CSP y tipos MIME |
| Acceso, navegación, pestañas y guardado | [cliente](../../client/src/lib.rs), [shell.rs](../../client/src/shell.rs), [app.js](../../web/app.js) | [view.rs](../../src/db/view.rs), pestaña activa, guardado pendiente y cambios de vista concurrentes |
| Carga, cancelación y lote parcial | [ingest.rs](../../client/src/ingest.rs), [server.rs](../../src/server.rs) | [db/index.rs](../../src/db/index.rs), publicación por fuente, progreso de filas y [archivos](../../src/firewall/archive.rs) |
| Formato de registro, alias o fecha | [firewall.rs](../../src/firewall.rs), [fields.rs](../../src/firewall/fields.rs) | [tablas](../../src/firewall/table.rs), [mensajes](../../src/firewall/message.rs), [PAN](../../src/firewall/pan.rs), [JSON](../../src/firewall/json.rs), [XML](../../src/firewall/xml.rs), [hojas](../../src/firewall/workbook.rs) y [matriz](../../internal/firewall/README.md) |
| Índice, originales, marcas o ZIP | [db.rs](../../src/db.rs), [transfer.rs](../../src/db/transfer.rs) | [códec](../../src/db/codec.rs), [índice](../../src/db/index.rs), huella de cada marca y [prueba de intercambio](../../tests/compat.cjs) |
| Explorador, selección, cursor y cronología | [query.rs](../../src/query.rs), [explorer.rs](../../client/src/explorer.rs) | [filtros](../../src/query/filter.rs), [relojes](../../src/query/clock.rs), [consultas del cliente](../../client/src/queries.rs) y [eventos de formularios](../../web/queries.js) |
| Paneles, cobertura y comparaciones | [stats.rs](../../src/query/stats.rs), [motor de tráfico](../../src/query/traffic.rs) | [vista de tráfico](../../client/src/traffic.rs), [enlace de controles](../../web/traffic.js), fase, sensor, direcciones y registros sin contador |
| Reglas Sigma y YARA | [rules.rs](../../src/analysis/rules.rs), [sigma.rs](../../src/analysis/sigma.rs) | [plantillas](../../internal/localrules/), atribución, disponibilidad de campos y caducidad de resultados al añadir una fuente |
| Chat, explicaciones y filtros rápidos | [analysis.rs](../../src/analysis.rs), [assistant.rs](../../src/analysis/assistant.rs) | [quick.rs](../../src/analysis/quick.rs), [cliente](../../client/src/assistant.rs), consentimiento, versión del índice y [proveedor simulado](../../tests/analysis.rs) |
| Tamaño del paquete, RTK o plataformas | [package.rs](../../src/bin/package.rs), [rtk.rs](../../src/rtk.rs) | [CI](../../.github/workflows/ci.yml), licencias, sumas, arquitectura real del ejecutable y ejecución desde la carpeta extraída |

## Qué se compila y qué se ejecuta

```text
Cargo ── build.rs ── Cargo del cliente ── wasm32-unknown-unknown
                         │
                         └─ wasm-bindgen ── client.js + client_bg.wasm
                                               │
LogAnalysis ◀── recursos web y reglas integrados ┘
    │
    ├── Axum + Tokio ── navegador local o remoto
    │                      HTML y CSS, WebAssembly y eventos del navegador
    ├── trabajo bloqueante ── lectores, SQLite, consultas y exportaciones
    └── análisis opcional ── agregados aprobados ── proveedor configurado
```

El ejecutable nativo se construye con el [manifiesto raíz](../../Cargo.toml). El [manifiesto del cliente](../../client/Cargo.toml) se compila por separado. Ambos usan sus respectivas versiones bloqueadas. Al cambiar wasm-bindgen, actualiza juntas la biblioteca del cliente y la herramienta de enlace. El compilador genera los enlaces JS en la salida de Cargo.

La aplicación funciona sin escritorio en el servidor. La interfaz mantiene HTML y CSS y usa Rust/WASM para peticiones, datos, validación y generación de vistas. JavaScript inicializa WASM, conecta eventos, conserva estado de sesión y pestañas, gestiona transferencias y coordina operaciones asíncronas. La carga de los tres scripts de interfaz se agrupa en `/ui.js`. Las conexiones a proveedores salen del servidor. El navegador no abre las bases de datos.

## Sigue una operación completa

1. **Importar**. El navegador envía el cuerpo de la fuente a `POST /api/add`. El servidor copia y calcula el hash antes de leer el formato. El lector emite registros con miembro y línea. Una transacción publica bloques, columnas, cronología y metadatos. El progreso anterior a la confirmación es provisional.
2. **Investigar**. La vista envía `Query.Filter`. La búsqueda progresiva usa `results` con NDJSON y un mensaje final `Done`. La consulta ordinaria usa `search`. El resumen, la cobertura, el tráfico y la exportación de selección comparten el filtrado. El orden, los campos proyectados y los agregados cambian según la operación.
3. **Clasificar**. Una marca se vincula al evento mediante una huella. Una vista guarda las pestañas. Una regla escribe máscaras en `matches` y su alcance en `runs`. Si cambia el total, la vista queda pendiente hasta que el analista vuelve a ejecutar la regla o la retira.
4. **Transferir**. Los formularios de descarga envían la clave en el cuerpo de un POST. Las demás operaciones utilizan Bearer. Un caso exportado incluye originales y trabajo del analista. Una selección solo contiene los eventos elegidos y sus criterios. [Almacenamiento](storage.md) explica la diferencia.

## Límites entre módulos

Los nombres JSON, incluidos `ID`, `SHA256`, `Filter` y `PendingRule`, forman parte del contrato entre las dos compilaciones y los casos históricos. La comparación decimal y la validación de zona se comparten mediante [query/input.rs](../../src/query/input.rs). Los valores de tráfico grandes viajan como texto para conservar precisión. Para un campo nuevo sigue su nombre desde el lector hasta la proyección, el filtro, las columnas seleccionables, las reglas y la vista guardada. Comprueba qué ve un índice creado antes del cambio.

La estructura de esta guía toma como referencia el [mapa de cambios de VODKA](https://github.com/skuza-oss/vodka/blob/main/docs/development/architecture.md). Las rutas, los contratos y los ejemplos pertenecen a LogAnalysis.
