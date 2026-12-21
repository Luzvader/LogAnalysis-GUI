# Rendimiento de ingesta y consulta

[Arquitectura](architecture.md) · [Almacenamiento](storage.md) · [Pruebas](testing.md) · [Límites de uso](../LIMITES.md)

## Repetir una medición

[volume.rs](../../tests/volume.rs) genera una línea sintética de firewall de 2.048 bytes con IP de documentación, destino 443, acción `deny` y la misma fecha para todos los eventos. Emite los bytes a demanda. Cada prueba crea y elimina su propio caso temporal. El tamaño predeterminado de 8.193 registros fuerza varios bloques. El [indexador](../../src/db/index.rs) cierra cada bloque al alcanzar 4.096 filas, 4 MiB de datos de columnas o 524.288 celdas, lo que suceda primero.

```sh
cargo test --locked --release --test volume -- --nocapture
```

Para 128 MiB configura `LOGANALYSIS_BENCH_ROWS=65536`. Para 20 GiB utiliza 10.485.760 filas. Revisa antes el espacio en el volumen temporal. El original ocupará 20 GiB y hay que sumar el índice, el diario de SQLite y los archivos temporales. En Windows se puede elegir el volumen con `TEMP` y `TMP`. En Linux y macOS utiliza `TMPDIR`. Hazlo en una consola de pruebas.

```powershell
$env:LOGANALYSIS_BENCH_ROWS = '10485760'
cargo test --locked --release --test volume -- --nocapture
Remove-Item Env:LOGANALYSIS_BENCH_ROWS
```

```sh
LOGANALYSIS_BENCH_ROWS=10485760 cargo test --locked --release --test volume -- --nocapture
```

## Referencia de la migración

Resultados de una ejecución por tamaño en Windows x64, Rust estable 1.100.1, perfil de publicación. La prueba de 20 GiB pasó en 367,09 s en total, incluidas las comprobaciones y la limpieza. Hubo compilaciones en paralelo durante parte de la medición. Los tiempos se redondean.

| Entrada | Registros | Ingesta | Últimas 10 filas | Resumen por IP | Sigma | YARA |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 128 MiB | 65.536 | 1,78 s | 14,83 ms | 67,74 ms | 0,54 s | 0,21 s |
| 20 GiB | 10.485.760 | 230,69 s | 0,97 s | 12,27 s | 71,57 s | 30,23 s |

El cronómetro de ingesta incluye la copia local, el SHA-256, el análisis y la escritura del índice. Las diez últimas filas se solicitan con cursor cronológico. Como todas las fechas empatan, el último ID debe ser igual al total. El resumen debe atribuir todos los eventos a `192.0.2.1`. Sigma filtra por acción y puerto. YARA busca un literal en el registro original. Cada regla debe encontrar el total de eventos y el resumen posterior filtrado por la regla debe devolver esa misma cifra.

Las líneas repetidas se comprimen bien y producen una sola clave de agrupación. La medición excluye la subida HTTP, el navegador y el coste de datos heterogéneos. No extrapoles estos resultados a una colección real ni a otras plataformas. Las [cifras históricas](../VERIFICACION.md) utilizan otro programa de pruebas.

## Si una operación empeora

| Operación | Dónde medir | Qué mantener constante |
| --- | --- | --- |
| Carga | [copiado e índice](../../src/db/index.rs), [lector](../../src/firewall.rs) | Fuente, tamaño descomprimido, campos, disco de temporales y perfil Cargo |
| Búsqueda | [proyección y orden](../../src/query.rs), [filtro](../../src/query/filter.rs) | Mismo cursor, límite, orden, columnas, reloj y proporción de coincidencias |
| Resumen y tráfico | [estadísticas](../../src/query/stats.rs) y [tráfico](../../src/query/traffic.rs) | Cardinalidad, sensores, fase, claves ausentes y número de pares |
| Detecciones | [motor de reglas](../../src/analysis/rules.rs) | Misma versión de la regla, fuentes y resultados previos |
| Interacción | [explorador](../../client/src/explorer.rs) y [eventos de pantalla](../../web/app.js) | Mismo navegador, ancho y registros visibles. Separa la primera respuesta del renderizado |

Anota sistema, CPU, versión de Rust, revisión, entrada, tiempos, espacio máximo observado y si la caché estaba caliente. Si comparas dos implementaciones, alterna el orden y repite. Contrasta los identificadores, agregados y aciertos antes de atribuir una mejora a la velocidad.
