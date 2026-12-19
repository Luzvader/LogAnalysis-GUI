# Cobertura y límites

| Entrada | Alcance |
|---|---|
| Fortinet, Palo Alto, Check Point, WatchGuard y SonicWall | Variantes de syslog y exportaciones específicas recogidas en la [matriz de compatibilidad](../internal/firewall/README.md) |
| Cisco ASA/FTD, Juniper SRX, Sophos, pfSense, Netfilter, Proxmox y Windows Firewall | Parsers parciales por estructura y tipo de mensaje |
| Texto, CSV, TSV, CEF, LEEF, JSON, JSONL y XML | Extracción dinámica, campos de origen y alias comunes cuando hay información suficiente |
| XLSX, ZIP y GZip | [Lectura de hojas](../internal/workbook/README.md) y archivos de registros comprimidos. Se guarda el original completo |

La detección de fabricante y estructura es heurística. Los formatos personalizados pueden producir campos parciales, numerados o únicamente texto. Las bases binarias propietarias, PCAP, XLS clásico y los lectores específicos de EDR, KAPE y THOR quedan fuera de esta versión.

- La tabla conserva el tiempo extraído. La gráfica normaliza a UTC y toma UTC como referencia si falta la zona. Un registro sin año o sin fecha interpretable queda fuera de las barras y sigue disponible en la tabla. El instante Unix cero se reserva como fecha ausente. Revisa las zonas de cada dispositivo antes de correlacionar fuentes.
- El raw es texto decodificado del evento. En XLSX corresponde al CSV derivado de la hoja. La referencia para comparar bytes es el archivo original.
- Cada caso admite hasta 10 000 fuentes, 256 GiB de originales, 4096 campos combinados y nombres de campo de hasta 512 bytes. Cada evento admite hasta 16 MiB. El lector XLSX tiene límites propios. Los ZIP anidados y cifrados requieren preparación previa.
- El índice SQLite organiza los datos en bloques con columnas comprimidas. La interfaz pagina hasta 100 eventos por petición. El texto libre, las reglas y las agregaciones pueden recorrer el caso completo. Los gráficos omiten campos con más de 100 000 valores distintos o valores de más de 256 bytes.
- Los casos y las exportaciones se guardan **sin cifrado propio**. Protege el directorio, el volumen y los ZIP. El hash permite contrastar los bytes con el manifiesto. Conserva una referencia independiente para acreditar el origen y la integridad del propio manifiesto. La vista se guarda por caso y prevalece la última escritura si se edita el mismo caso desde varias pestañas.
