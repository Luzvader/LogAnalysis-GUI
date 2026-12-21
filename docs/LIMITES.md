# Cobertura y límites

| Entrada | Alcance |
|---|---|
| Fortinet, Palo Alto, Check Point, WatchGuard y SonicWall | Variantes de syslog y exportaciones específicas recogidas en la [matriz de compatibilidad](../internal/firewall/README.md) |
| Cisco ASA/FTD, Juniper SRX, Sophos, pfSense, Netfilter, Proxmox y Windows Firewall | Parsers parciales por estructura y tipo de mensaje |
| Texto, CSV, TSV, CEF, LEEF, JSON, JSONL y XML | Extracción dinámica, campos de origen y alias comunes cuando hay información suficiente |
| XLSX, ZIP, 7z, RAR4/RAR5 y GZip | [Lectura de hojas](../internal/workbook/README.md) y archivos de registros comprimidos. Se detectan por firma y se guarda el contenedor original |

La detección de fabricante y estructura es heurística. Los formatos personalizados pueden producir campos parciales, numerados o únicamente texto. Las bases binarias propietarias, PCAP, XLS clásico y los lectores específicos de EDR, KAPE y THOR quedan fuera de esta versión.

- La tabla conserva el tiempo extraído y el orden cronológico normaliza a UTC con la precisión disponible hasta nanosegundos. La referencia para horas sin zona es UTC. Los registros sin fecha interpretable, incluidas las marcas syslog sin año, siguen disponibles al final del orden cronológico y quedan fuera de las barras. El nombre del archivo y las fechas del contenedor quedan fuera de la normalización.
- El raw es texto decodificado del evento. En XLSX corresponde al CSV derivado de la hoja. La referencia para comparar bytes es el archivo original.
- Cada caso admite hasta 10 000 fuentes, 256 GiB de originales, 4096 campos combinados y nombres de campo de hasta 512 bytes. Cada evento admite hasta 16 MiB.
- El índice SQLite organiza los datos en bloques con columnas comprimidas. El [lector de columnas](../src/db/codec.rs) admite Snappy y las extensiones S2 de índices anteriores. La interfaz permite elegir entre 25, 50, 100, 250 y 500 eventos por página. Una página puede contener menos registros por el volumen de texto. El índice cronológico se mantiene al añadir fuentes. En casos anteriores, al abrir el caso o consultar eventos puede completarse a partir de los campos almacenados. El índice ocupa espacio adicional en disco por evento. Los filtros y las agregaciones pueden recorrer muchos registros, especialmente si tienen pocas coincidencias. Los gráficos omiten campos con más de 100 000 valores distintos o valores de más de 256 bytes.
- Los casos y las exportaciones se guardan **sin cifrado propio**. Protege el directorio, el volumen y los ZIP. El hash permite contrastar los bytes con el manifiesto. Conserva una referencia independiente para acreditar el origen y la integridad del propio manifiesto. La vista se guarda por caso y prevalece la última escritura si se edita el mismo caso desde varias pestañas.

## Contenedores de registros

El [lector de Rust](../src/firewall/archive.rs) identifica el formato por la firma del archivo. Cada contenedor admite hasta 256 GiB descomprimidos. ZIP, 7z y RAR admiten hasta 10 000 entradas. Si falla la lectura de un miembro, se descarta la fuente completa. Los demás archivos que ya se incorporaron al lote se conservan.

| Formato | Compatibilidad y límites |
|---|---|
| ZIP y ZIP64 | Entradas sin comprimir o con Deflate. Se rechazan los nombres internos duplicados y los enlaces simbólicos. Para un paquete de caso con `manifest.json`, usa **Importar caso**. |
| GZip | Se leen los segmentos concatenados como un solo flujo de registros. Un TAR comprimido con GZip requiere extracción previa. |
| 7z | Se admiten archivos sólidos. El límite de 256 MiB se aplica por separado a los metadatos de cabecera y a cada diccionario o modelo de descompresión. El proceso puede consumir más memoria en total. |
| RAR4 y RAR5 | Se usa `rar-reader` con 256 MiB de memoria para la decodificación. Se rechazan RAR4 sólidos, métodos antiguos de RAR 1.5 y 2.x, RAR5 con tamaño de salida desconocido y enlaces. Para entradas de más de 16 MiB, el cociente entero entre tamaño expandido y comprimido no puede superar 4096. |
| XLSX | Hasta 8 GiB de contenido ZIP expandido y 8 GiB de CSV derivado. Se aplican además los [límites de hojas, filas y celdas](../internal/workbook/README.md). |

Para archivos cifrados, divididos en volúmenes, anidados o con un método de compresión incompatible, conserva el original y prepara una copia con los registros legibles en un solo nivel. El SHA-256 del caso corresponderá a la copia que incorpores.
