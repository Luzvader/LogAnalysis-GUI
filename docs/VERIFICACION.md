# Verificación de LogAnalysis

[Inicio](../README.md) · [Datos públicos](DATASETS.md) · [Pruebas de detección](DETECCIONES.md)

Este historial recoge los ensayos de las versiones 0.1, 0.2 y 0.3. Para comprobar la versión actual en Rust consulta la [guía de pruebas](development/testing.md) y las [mediciones de rendimiento](development/performance.md).

## Versión 0.3

El 19 de diciembre de 2026 se ejecutaron 157 pruebas y subpruebas locales en ocho componentes con los conjuntos opcionales habilitados. Pasaron todas, sin omisiones. También se verificaron los módulos, el análisis estático y la sintaxis de JavaScript.

| Servidor | Casos | Firewall | Reglas | Biblioteca local | Excel | Asistente | Empaquetador |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 49,2 % | 81,4 % | 91,2 % | 92,0 % | 86,7 % | 90,8 % | 79,1 % | 28,3 % |

### Biblioteca y casos

Se probaron las [20 reglas instaladas](DETECCIONES.md) en las 65 532 filas de UCI y en las 1448 líneas de las 17 muestras de Elastic verificadas por SHA-256. El ejecutable de Windows devolvió 920 campos en Elastic. Se identificaron cuatro eventos con consulta DNS, seis con agente HTTP, 240 con URL o nombre de archivo y 21 con método. La ausencia de coincidencias en una regla puede reflejar que la exportación carece de campos relevantes.

Se reprodujeron y corrigieron dos problemas en las reglas de transporte y las exclusiones de red. Se perdían coincidencias con protocolos numéricos y se podían clasificar IPv4 privadas mapeadas en IPv6 como externas. Las pruebas incluyen 432 comparaciones de las adaptaciones de SigmaHQ y 75 de signature-base, además de las 120 comprobaciones de los YAML originales.

El recorrido con el ZIP de Windows y Edge verificó el buscador, la selección por repositorio, los avisos de campos ausentes, el cambio de nombre de una regla, la autoría en filtros y paneles, la recarga, la exportación e importación y la vista móvil. Se comprobaron los CRC, la licencia de reglas y las sumas SHA-256 de los cinco ZIP.

Se abrió con 0.3 un caso creado con [0.2](https://github.com/Luzvader/LogAnalysis-GUI/commit/eac10efe20c9906f213ef0a338149463f76416930ac85f333150526da62a40c4) que contenía dos consultas DNS, una marca y una nota. Al abrirlo se conservó el índice original con `qname`. Al exportar e importar el ZIP se reconstruyó el índice con el alias `query` en la copia, manteniendo el SHA-256 de la fuente, las columnas elegidas, la marca y la nota. La regla **DNS de servicios de resolución comodín**, de MahirAli Khan, seleccionó solo la fila marcada.

### Ingesta y detecciones sobre 20 GiB

Se repitió el ensayo de volumen en Windows con un Ryzen 7 5800X. Cada pasada importó 10 485 760 copias de un registro de firewall de 2048 bytes. Se comprobaron las diez últimas filas, el recuento por IP y los resultados de dos reglas sencillas. Sigma exigió una denegación al puerto 443. YARA buscó una cadena literal de denegación en el registro original. Cada regla encontró los 10 485 760 eventos y se comprobó el total de su filtro.

| Pasada | Ingesta | Filtro y agrupación | Sigma | YARA |
|---|---:|---:|---:|---:|
| Lectura de todas las columnas | 271,53 s | 4,18 s | 72,70 s | 133,54 s |
| Lectura exclusiva del raw para YARA | 267,13 s | 3,46 s | 63,26 s | 69,21 s |

El recorrido YARA tardó un 48,2 % menos en esta comparación al evitar descomprimir columnas y construir un mapa de campos por registro. Las mediciones corresponden a una pasada por variante con otras pruebas en curso. Los datos repetidos favorecen la compresión y el índice final ocupó 58 957 824 bytes. Los tiempos no incluyen subida HTTP ni permiten estimar una muestra heterogénea de 20 GiB o el coste de todas las firmas instaladas.

### Prueba de IA local

Se utilizó [Qwen2.5 1.5B Instruct Q4_K_M](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/tree/91cad51170dc346986eccefdc2dd33a9da36ead9) con [llama.cpp b13368](https://github.com/ggml-org/llama.cpp/releases/tag/b13368) en CPU, temperatura 0, semilla 42, contexto de 4096 y RTK OSS 1.4.0. El caso sintético tenía tres destinos con tres aceptaciones a 443 y una denegación a 80 por destino. Se contrastaron las respuestas y vistas con los agregados reales del caso.

Con las mismas nueve consultas, las dos preguntas de recuento dieron resultados correctos. Al precisar el formato de respuesta, las vistas correctas pasaron de una a cuatro de las siete solicitadas. El servidor rechazó dos propuestas. Una tercera tenía un formato válido pero añadió un filtro y agrupó por un campo distinto del solicitado. Revisa siempre los criterios antes de aplicar una vista.

El tiempo mediano con el modelo ya cargado fue de 2,79 segundos. Los cuerpos de petición ocuparon entre 1257 y 1467 bytes, de 171 a 179 menos que los mismos agregados en JSON. La diferencia se midió en bytes. El ensayo usa la misma muestra para ajustar y evaluar la instrucción y no estima el rendimiento en otros casos. No se hicieron llamadas comerciales.

## Versión 0.2

La suite local del 19 de diciembre de 2026 ejecutó 137 pruebas y subpruebas en ocho componentes con los conjuntos opcionales habilitados. Pasaron todas, sin omisiones. También pasaron la verificación de módulos, el análisis estático y la comprobación de sintaxis de JavaScript. Cobertura de sentencias por paquete en esta ejecución.

| Servidor | Casos | Firewall | Reglas | Biblioteca local | Excel | Asistente | Empaquetador |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 48,0 % | 81,3 % | 91,1 % | 91,6 % | 100 % | 90,8 % | 79,1 % | 28,9 % |

- Se contrastaron [6 293 733 eventos adicionales](DATASETS.md), incluidos 6 083 409 mensajes syslog generales de Cyber Czech. La suma incluye tráfico de red, registros de firewall y mensajes de otros servicios.
- Se comprobaron seis reglas locales con UCI y Elastic. Cinco son Sigma y pasaron también la validación del esquema oficial y la lectura con pySigma 2.5.0. Ocho reglas externas de SigmaHQ generaron 120 comparaciones correctas, nueve positivas y 111 negativas.
- Las 17 muestras de Elastic conservaron las 1448 líneas. La versión 0.1 mostraba 922 campos distintos. En la 0.2 se contaron 919 porque en una fila IPv6 de pfSense se reconocieron los puertos y la longitud en lugar de tres campos numerados. Se contrastaron ambas versiones evento a evento.
- Se probó la apertura de una base real creada con el ejecutable 0.1 y la importación de su ZIP. Las notas y columnas sobrevivieron en los dos casos. Las pruebas verifican el aislamiento de las marcas y rechazan una copia con una marca reasignada.
- El recorrido de navegador cubre los dos paneles laterales, atajos, preferencias, selección de una regla local, clasificación, recuperación tras recarga, exportación, restauración y retirada de la marca. Se utilizó un proveedor simulado y se comprobó que la nota del evento no se incorporaba al cuerpo enviado.
- Se compilaron cinco paquetes portables y se comprobaron los ZIP y sus sumas SHA-256. Se probó el ejecutable empaquetado en Windows y se comprobó la interfaz en Edge y en Chrome sobre Linux. Quedan fuera de esta prueba los modelos comerciales y la evaluación de la calidad de sus respuestas.

Las fichas de [muestras públicas](DATASETS.md) y [SigmaHQ y UCI](DETECCIONES.md) identifican las fuentes de estos ensayos. La prueba de 20 GiB de la versión 0.1 se documenta debajo. No se repitió en esta ronda.

## Versión 0.1

Pruebas del 19 de diciembre de 2026 en Windows amd64, Ryzen 7 5800X y 32 GiB de RAM. Se usaron directorios temporales separados, datos sintéticos y muestras públicas. Ningún archivo de laboratorio ni credencial se incluye en el repositorio.

## Resultado

| Comprobación | Resultado |
|---|---|
| Siete componentes con UCI habilitado | 103 pruebas y subpruebas aprobadas, cero fallos y cero omisiones |
| Dependencias y análisis estático | Verificación de dependencias, análisis estático y sintaxis de JavaScript correctos |
| Navegador | Edge sin escritorio en Windows, 1440 × 900 y comprobación de desbordamiento a 390 × 844 |
| Paquetes | Windows amd64, Linux amd64 y arm64, macOS amd64 y arm64. Se verificaron los cinco ZIP, sus CRC, contenido, permisos y SHA-256 |
| Ejecución | Windows amd64 probado desde el ZIP final. Linux y macOS solo compilados |
| IA | API local simulada con respuesta JSON, RTK OSS Windows verificado y prueba de vista previa y confirmación |

La cobertura de sentencias fue 90,9 % en firewall, 90,8 % en XLSX, 90,4 % en reglas, 81,0 % en casos, 79,1 % en IA, 48,8 % en el servidor principal y 28,9 % en el empaquetador. El recorrido del navegador y la creación real de paquetes se ejecutaron aparte. Estos porcentajes no certifican la cobertura de variantes comerciales.

## Datos públicos

### Internet Firewall Data

[UCI Machine Learning Repository, 2019](https://archive.ics.uci.edu/dataset/542/internet+firewall+data), [DOI 10.24432/C5131M](https://doi.org/10.24432/C5131M), CC BY 4.0. El [ZIP original](https://archive.ics.uci.edu/static/public/542/internet+firewall+data.zip) contiene `log2.csv`. Su SHA-256 se valida en [la prueba opcional de Rust](../tests/uci.rs).

Se contrastaron las 656 páginas HTTP con un recuento independiente mediante el lector CSV de Python. Coincidieron 65 532 filas, las doce columnas originales, cuatro alias y los registros raw. Se obtuvieron 37 640 eventos `allow`, 14 987 `deny`, 12 851 `drop` y 54 `reset-both`. Los contadores suman 6 364 726 697 bytes. Al cruzar puerto de destino 445 con acción `deny` aparecen 40 filas. El conjunto carece de fechas y direcciones IP.

### Exportaciones de laboratorio

Se descargaron 17 muestras de texto de [Elastic Integrations](https://github.com/elastic/integrations/tree/2719e5ef330bf608eab5e2aaac878b8448051a35) y se comprobó su SHA-256. La [matriz de muestras](../internal/firewall/README.md) enlaza cada original y describe las condiciones de uso y los resultados por familia.

La prueba HTTP con el ejecutable empaquetado reunió las 17 fuentes en el mismo caso e identificó 922 columnas diferentes. Coincidieron las 1448 líneas raw y sus números de línea. El recuento por fabricante fue de 439 Palo Alto, 282 Cisco, 225 WatchGuard, 184 SonicWall, 141 Fortinet, 76 Check Point, 50 Sophos, 31 Juniper y 20 pfSense.

La primera prueba del índice dejó 368 eventos fuera del histograma. Se corrigieron cuatro variantes de hora de Cisco, Sophos y SonicWall, y se añadió una prueba de fechas y horas del laboratorio. La repetición agrupó 1421 eventos por fecha y conservó 27 sin hora completa, 24 sin año y tres sin marca temporal. Tres entradas PAN THREAT con comillas no estándar se señalan para revisión. La coincidencia del texto y el fabricante no permite inferir que todos los campos sean semánticamente correctos.

## Escala y persistencia

El ensayo de la versión 0.1 repitió una línea de 2048 bytes hasta completar 20 GiB, guardó el original y construyó el índice. La primera pasada tardó 353,03 segundos. La segunda tardó 326,22 segundos (65,83 MB/s). Se verificaron 10 485 760 eventos, un filtro de igualdad y agrupación por IP en 3,30 segundos y las diez últimas filas. El cronómetro de ingesta incluye la copia local y el hash. No mide subida HTTP. Las líneas repetidas favorecen la compresión y el rendimiento. No se midieron 20 GiB de tráfico heterogéneo, búsquedas de texto libre ni reglas sobre ese volumen.

Las pruebas de integración cubren dos fuentes concurrentes, 4103 eventos en 42 páginas, filtros por hora, campos vacíos y ausentes, detecciones, invalidación tras añadir fuentes, fallos de lectura, restauración bajo un identificador nuevo y rechazo de originales alterados. Quedó pendiente la detección de condiciones de carrera.

## Interfaz e IA

El recorrido de navegador crea el caso de demostración y comprueba paginación, vista raw, inspector, selección de columnas, búsqueda, paneles, Sigma, YARA, notas, descarga del ZIP y reimportación en otro caso. El proveedor de prueba no recibe peticiones al preparar la vista previa y recibe una al confirmar. Se aplica el panel propuesto y se contrasta el filtro.

La prueba específica con RTK activo produjo un cuerpo de 2023 bytes, 83 menos que el mismo contexto en JSON. En una segunda prueba con tres eventos, la solicitud fue de 1156 bytes y la diferencia de 155 bytes. Son medidas de tamaño, sin inferir un ahorro de tokens o coste. No se hicieron llamadas a modelos comerciales ni se evaluó la calidad de respuestas de un modelo real.

## Comprobaciones actuales en Rust

Desde la raíz, ejecuta las pruebas de [archivos comprimidos](../src/firewall/tests.rs), [cronología y filtros](../src/query/tests.rs) y [persistencia](../tests/storage.rs) con los [requisitos de compilación](INSTALACION.md#ejecutar-desde-el-código-fuente).

```sh
cargo test --locked --lib firewall::tests::archive_members_and_truncation
cargo test --locked --lib query::tests
cargo test --locked --test storage
```

La primera prueba utiliza las [muestras sintéticas versionadas](../internal/cases/testdata/archive/README.md). El [ensayo de volumen](../tests/volume.rs) permite verificar la ingesta, la última página, el resumen y las coincidencias de Sigma y YARA. Para generar 20 GiB reserva espacio adicional para el índice, el diario y los temporales. Sigue las [instrucciones de rendimiento](development/performance.md) para seleccionar la entrada y el volumen temporal.

La [guía de pruebas](development/testing.md) explica cómo verificar el navegador, exigir el uso del RTK incluido en el paquete y activar la muestra de UCI. Registra los resultados de cada versión por separado.
