# LogAnalysis-GUI

LogAnalysis es una aplicación web en Go para investigar exportaciones de firewall. El ejecutable sirve la interfaz y procesa los archivos en el equipo donde se inicia. Funciona sin escritorio, sin base de datos externa y sin conexión a un proveedor de IA.

![Explorador con datos sintéticos, histograma y columnas extraídas de los eventos](docs/explorador.png)

## Inicio rápido

Si ya tienes un paquete, extrae el ZIP completo y abre `LogAnalysis.exe` en Windows o ejecuta `./LogAnalysis` en Linux y macOS. El navegador se abre en el equipo local cuando hay escritorio. La consola indica el enlace privado y la carpeta de casos. Usa Ctrl+C para apagar el servidor.

Para compilar desde la raíz con Go 1.27.5 se puede ejecutar directamente el proyecto.

```sh
go run .
```

Para generar un ZIP con la aplicación, RTK OSS verificado y las licencias, elige el destino. Este paso descarga dependencias y RTK. Los paquetes se escriben en `dist/`.

```sh
go run ./cmd/package -os windows -arch amd64
go run ./cmd/package -os linux -arch amd64
go run ./cmd/package -os linux -arch arm64
go run ./cmd/package -os darwin -arch amd64
go run ./cmd/package -os darwin -arch arm64
```

### Servidor sin escritorio

En el servidor, usa una carpeta privada en un volumen con suficiente espacio para originales, índice, archivos temporales y copias. Por defecto se escucha en `127.0.0.1:8787`. Sin `LOGANALYSIS_TOKEN` la aplicación crea una clave temporal y la incluye en el fragmento del enlace local. Evita compartir la consola o sus registros.

```sh
./LogAnalysis -no-browser -data /ruta/privada/casos
```

Desde el equipo de análisis se puede redirigir el puerto por SSH y abrir en el navegador el enlace indicado por la aplicación.

```sh
ssh -N -L 8787:127.0.0.1:8787 usuario@servidor
```

Para escuchar directamente en otra interfaz, provisiona una clave aleatoria de al menos 32 caracteres en la variable de entorno `LOGANALYSIS_TOKEN` y un certificado TLS para el nombre del servidor. Abre el nombre del servidor mediante HTTPS e introduce la clave en la pantalla de acceso.

```sh
./LogAnalysis -no-browser -listen 0.0.0.0:8787 -cert /ruta/cert.pem -key /ruta/key.pem -data /ruta/privada/casos
```

La clave da acceso a todos los casos de esa instancia. La aplicación está pensada para un analista o un equipo de confianza en red privada. Para separar permisos utiliza instancias y directorios distintos. Las claves de API se introducen en el navegador y pasan por el servidor de LogAnalysis.

## Flujo de investigación

1. **Casos** permite crear un proyecto, recuperar un ZIP o abrir un caso existente. Ctrl + clic o ⌘ + clic abre otra pestaña. La pantalla inicial también permite crear un laboratorio sintético.
2. **Añadir logs** acepta varios archivos o arrastre desde el escritorio. Cada fuente se confirma por separado. En **Fuentes** se puede comprobar el nombre, tamaño, SHA-256 y número de eventos.
3. **Explorador** permite cambiar entre el registro raw y la tabla, seleccionar columnas y combinar texto, fuente, intervalo y valores exactos. Pulsa una barra para acotar el tiempo o una fila para inspeccionar sus campos. El orden de presentación es el de ingesta.
4. **Paneles** calcula las doce frecuencias principales por campo sobre toda la selección. Pulsa un valor para investigar sus eventos. Cuando se supera el límite de cardinalidad se avisa y se pide acotar los filtros.
5. **Detecciones** admite reglas [Sigma y YARA](internal/rules/README.md) dentro del subconjunto documentado. Se ejecutan localmente contra el caso completo. Si se añaden fuentes, hay que volver a ejecutar las reglas. Las coincidencias no son un veredicto.
6. **Asistente IA** admite una API externa o un modelo local con Chat Completions y salida JSON. La vista previa muestra el destino y el cuerpo exacto. Solo al confirmar se envían la pregunta, el historial limitado y los agregados, que pueden incluir direcciones IP. La respuesta puede proponer columnas, filtros y gráficos. El analista decide si aplica la vista. En modo de red se exige `LOGANALYSIS_AI_ENDPOINT`. Consulta [privacidad, límites y RTK](internal/assistant/README.md).
7. **Notas** guarda los hallazgos del caso. **Exportar caso** descarga un ZIP con los originales y un manifiesto con hashes, notas, vista, filtros y reglas. La restauración verifica los hashes, crea un caso independiente y reconstruye el índice. Las reglas importadas quedan inactivas. No se exportan la conversación, las claves ni las coincidencias calculadas.

## Cobertura y límites

| Entrada | Alcance |
|---|---|
| Fortinet, Palo Alto, Check Point, WatchGuard y SonicWall | Variantes de syslog y exportaciones específicas recogidas en la [matriz de compatibilidad](internal/firewall/README.md) |
| Cisco ASA/FTD, Juniper SRX, Sophos, pfSense y Windows Firewall | Parsers parciales por estructura y tipo de mensaje |
| Texto, CSV, TSV, CEF, LEEF, JSON, JSONL y XML | Extracción dinámica, campos de origen y alias comunes cuando hay información suficiente |
| XLSX, ZIP y GZip | [Lectura de hojas](internal/workbook/README.md) y archivos de registros comprimidos. Se guarda el original completo |

La detección de fabricante y estructura es heurística. Los formatos personalizados pueden producir campos parciales, numerados o únicamente texto. Las bases binarias propietarias, PCAP, XLS clásico y los lectores específicos de EDR, KAPE y THOR quedan fuera de esta versión.

- La tabla conserva el tiempo extraído. La gráfica normaliza a UTC y toma UTC como referencia si falta la zona. Un registro sin año o sin fecha interpretable queda fuera de las barras y sigue disponible en la tabla. El instante Unix cero se reserva como fecha ausente. Revisa las zonas de cada dispositivo antes de correlacionar fuentes.
- El raw es texto decodificado del evento. En XLSX corresponde al CSV derivado de la hoja. La referencia para comparar bytes es el archivo original.
- Cada caso admite hasta 10 000 fuentes, 256 GiB de originales, 4096 campos combinados y nombres de campo de hasta 512 bytes. Cada evento admite hasta 16 MiB. El lector XLSX tiene límites propios. Los ZIP anidados y cifrados requieren preparación previa.
- El índice SQLite organiza los datos en bloques con columnas comprimidas. La interfaz pagina hasta 100 eventos por petición. El texto libre, las reglas y las agregaciones pueden recorrer el caso completo. Los gráficos omiten campos con más de 100 000 valores distintos o valores de más de 256 bytes.
- Los casos y las exportaciones se guardan **sin cifrado propio**. Protege el directorio, el volumen y los ZIP. El hash permite contrastar los bytes con el manifiesto. Conserva una referencia independiente para acreditar el origen y la integridad del propio manifiesto. La vista se guarda por caso y prevalece la última escritura si se edita el mismo caso desde varias pestañas.

## Verificación y desarrollo

Consulta el [informe de pruebas](docs/VERIFICACION.md) con las muestras públicas, las mediciones de 20 GiB y el recorrido de navegador. La interfaz está embebida en el binario. Node y Playwright solo se usan para la prueba de navegador.

Los lectores de firewall están en `internal/firewall`. Entregan eventos en flujo al índice de `internal/cases`. Los módulos de reglas y asistencia reciben respectivamente eventos individuales y agregados. El diseño del explorador toma como referencias funcionales la [tabla de Elastic Discover](https://www.elastic.co/docs/explore-analyze/discover/document-explorer) y el [inspector de Grafana](https://grafana.com/docs/grafana/latest/visualizations/simplified-exploration/logs/view-logs/). La interfaz y la ilustración son originales.

Código bajo [Apache 2.0](LICENSE). Las dependencias y RTK conservan sus propias licencias.
