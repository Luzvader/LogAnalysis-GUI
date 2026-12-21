# Regresiones y casos de control

[Mapa por síntoma](architecture.md) · [Cómo probar](testing.md) · [Almacenamiento](storage.md)

Al corregir un fallo registra la señal observable, el ejemplo sintético mínimo, la causa, el comportamiento esperado y la prueba que lo protege. Indica plataforma o versión si cambia el resultado. Conserva los casos anteriores cuando cambie la implementación.

## Arranque y navegación

El resumen y la página de resultados se solicitan por separado. Tras cambiar el orden, espera tanto el total de `#hits` como el intervalo final de `#range` antes de contar las filas. El [recorrido general](../../tests/ui.cjs) verifica dos registros ordenados aunque el resumen llegue primero.

| Señal | Cómo reproducir y qué revisar | Protección |
| --- | --- | --- |
| El HTML llega, pero la aplicación no se inicia | Arranca el ejecutable fuera del árbol de fuentes. Comprueba que [boot.js](../../web/boot.js) inicializa el módulo correcto antes de cargar `/ui.js`. El servidor debe servir el WASM integrado como `application/wasm` | [Recorrido general](../../tests/ui.cjs) desde un ZIP extraído |
| En Edge, el atajo de marcados deja de responder tras editar notas | Enfoca una fila y luego el editor de notas. En ambos pulsa Alt+I, Escape y Alt+G. Se debe poder elegir la clasificación. El [editor](../../client/src/shell.rs) desactiva las sugerencias de escritura que interferían con esta secuencia | [Recorrido general](../../tests/ui.cjs), espera de `#classFilter` con los dos focos |
| Un intervalo o un ajuste de reloj cambia los resultados al reabrir | Prueba extremos exactos y dos eventos con la misma hora. Comprueba zona, campo temporal, origen y tramo de reloj en la vista guardada | [Pruebas de consulta](../../src/query/tests.rs) y [recorrido de consultas](../../tests/ui_queries.cjs) |

## Datos y exportación

Las fechas con coma decimal como `2026-03-04T11:22:33,123456789Z` deben conservar la misma posición cronológica que con punto. [El lector de fechas](../../src/db/index.rs) normaliza el separador solo para interpretar la fecha. [El intercambio](../../tests/compat.cjs) comprueba ambos formatos al abrir SQLite y restaurar el ZIP. Si una compilación preliminar de Rust ya había indexado esas fechas como ausentes, exporta el caso e importa la copia en un directorio nuevo para reconstruir la cronología desde los originales.

| Señal | Causa que hay que descartar | Protección |
| --- | --- | --- |
| Un manifiesto mal formado aparece como un caso vacío | Tratar un objeto como una lista vacía. Se admite el valor histórico `Sources: null` y se rechaza `Sources: {}` antes de publicar el caso | `malformed_zip_and_invalid_manifest_are_not_published` en [storage.rs](../../tests/storage.rs) |
| Una importación cancelada conserva filas o columnas huérfanas | Confirmación antes de terminar el análisis o publicación prematura del original. Cancela después de escribir un bloque y vuelve a abrir | `cancel_after_first_block_rolls_back_columns_timeline_and_original` en [storage.rs](../../tests/storage.rs) |
| Al guardar desde otra pestaña desaparece una nota o una marca | Escritura de una vista antigua sin comprobar los valores modificados. Compite con dos cambios sobre el mismo campo y cambios independientes | `concurrent_patches_reject_stale_values_and_keep_marks` en [storage.rs](../../tests/storage.rs) |
| Una selección descarga filas de más o revela datos de otro origen | Rechaza propiedades desconocidas del filtro, condiciones, tramos y correlación. Inspecciona ambas entradas del ZIP con una segunda fuente ajena a la selección | `selection_zip_excludes_notes_full_view_and_unrelated_sources` en [storage.rs](../../tests/storage.rs) |
| Una base anterior pierde una fila, una celda o una marca | Comprueba referencias repetidas del códec S2, ausencia frente a vacío y el primer ID tras cambiar de bloque. Abre y restaura en ambos sentidos | [Códec](../../src/db/codec.rs), [consulta](../../src/query/tests.rs) e [intercambio](../../tests/compat.cjs) |
| Un contador grande cambia al llegar al navegador | Mantén el texto decimal de `9007199254740993` y comprueba la dirección, la fase y los sensores antes de sumar | [Intercambio](../../tests/compat.cjs) y [tráfico](../../tests/traffic.cjs) |

## Detecciones, IA y distribución

- Al cancelar una detección que reemplaza otra, la última ejecución confirmada debe seguir disponible. [El servidor](../../src/server.rs) comunica la desconexión a la tarea. [El motor](../../src/analysis/rules.rs) comprueba la cancelación en cada evento y antes de confirmar la transacción. La prueba `cancelled_replacement_preserves_matches_and_total` contrasta las filas y el contador en disco.

- Si falla una sustitución de regla, los resultados válidos anteriores deben seguir disponibles. Si se añaden fuentes, el recuento previo pasa a estar desactualizado. Comprueba [escritura de coincidencias](../../src/analysis/rules.rs) y [recorrido general](../../tests/ui.cjs).
- Si cambia la vista previa de IA, invalida la confirmación anterior. Comprueba con el [proveedor simulado](../../tests/analysis.rs) que preparar el envío no implica enviarlo y que una revocación impide las siguientes consultas de ese canal.
- Si el paquete usa siempre la compactación local con recuentos sencillos, comprueba el SHA-256 de RTK y el orden de las claves. RTK ordena los objetos JSON. El [asistente](../../src/analysis/assistant.rs) elige primero los diez valores más frecuentes y después ordena sus claves para comprobar sin pérdidas cada par. Ejecuta el [recorrido con RTK](testing.md#paquete).
- Si un paquete incluye una versión antigua, compara el ejecutable extraído con la ruta que devuelve Cargo en `compiler-artifact`. Prueba un directorio de compilación alternativo y un reto en una subcarpeta. [El empaquetador](../../src/bin/package.rs) valida los ficheros, omite enlaces dentro de los retos y comprueba las huellas de RTK.
