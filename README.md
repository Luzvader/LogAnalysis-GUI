<p align="center">
  <img src="web/mark.svg" width="70" alt="">
</p>
<h1 align="center">LogAnalysis</h1>
<p align="center">
  <strong>Investiga registros de firewall, clasifica eventos y conserva el contexto de cada caso.</strong>
</p>
<p align="center">
  <a href="docs/INSTALACION.md"><img src="https://img.shields.io/badge/Go-1.27.5-00ADD8?style=flat-square&amp;logo=go&amp;logoColor=white" alt="Go 1.27.5"></a>
  <img src="https://img.shields.io/badge/Windows_%C2%B7_Linux_%C2%B7_macOS-222837?style=flat-square" alt="Windows, Linux y macOS">
  <a href="docs/DETECCIONES.md"><img src="https://img.shields.io/badge/reglas-Sigma_%2B_YARA-b998ff?style=flat-square" alt="Sigma y YARA"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-Apache_2.0-8af5c3?style=flat-square" alt="Licencia Apache 2.0"></a>
</p>
<p align="center">
  <a href="#inicio-rápido">Inicio rápido</a> ·
  <a href="docs/INSTALACION.md">Instalación</a> ·
  <a href="internal/firewall/README.md">Formatos</a> ·
  <a href="CTFs/">CTFs</a> ·
  <a href="#documentación">Documentación</a>
</p>

![Explorador de LogAnalysis con dos eventos marcados y el asistente lateral. Datos sintéticos.](docs/explorador.png)

LogAnalysis procesa las exportaciones en el equipo donde se ejecuta. Abre la interfaz en tu navegador, incluso si el servidor no tiene escritorio. Puedes hacer todo el análisis local sin una cuenta de IA.

## Inicio rápido

### Con un paquete portable

En [GitHub Releases](https://github.com/Luzvader/LogAnalysis-GUI/releases), busca el ZIP de tu sistema y arquitectura. Hay destinos de empaquetado para Windows x64, Linux x64 y ARM64, y macOS Intel y Apple Silicon. Extrae el ZIP completo. En Windows ejecuta `LogAnalysis.exe`. En Linux y macOS abre una terminal en la carpeta extraída y ejecuta `./LogAnalysis`.

Para usar el ZIP solo necesitas un navegador y espacio de escritura para los casos. Si GitHub Releases todavía no tiene un ZIP, puedes arrancar desde el código fuente o [generar tu propio paquete](docs/INSTALACION.md#generar-un-zip-portable).

### Desde el código fuente

Instala Go 1.27.5, la versión indicada en [`go.mod`](go.mod), y Git para clonar el repositorio. La guía incluye los pasos para [Windows](docs/INSTALACION.md#instalar-go-y-git-en-windows), [Linux](docs/INSTALACION.md#instalar-go-y-git-en-linux) y [macOS](docs/INSTALACION.md#instalar-go-y-git-en-macos). En PowerShell o en una terminal de Linux o macOS, comprueba los requisitos y arranca la aplicación.

```sh
go version
git --version
git clone https://github.com/Luzvader/LogAnalysis-GUI.git
cd LogAnalysis-GUI
go run .
```

En el primer arranque desde el código fuente, Go descarga las dependencias. Si el navegador no se abre, copia la URL privada completa que aparece en la consola. Para un servidor sin escritorio, consulta [acceso web por SSH o HTTPS](docs/INSTALACION.md#servidor-sin-escritorio).

> [!TIP]
> Prueba **Explorar registros de ejemplo** en la pantalla inicial. En **Detecciones**, selecciona **Denegaciones de red** y pulsa **Ejecutar y guardar**. La muestra contiene 420 coincidencias. Abre una, añade una nota y vuelve a ella con <kbd>Alt</kbd> + <kbd>G</kbd>.

### Configurar la IA

El modelo local recomendado es **Gemma 3 12B** (`gemma3:12b`) con Ollama. Abre **Configuración → Conexión de IA**, elígelo entre los modelos detectados y guarda la conexión. Para una API externa, escribe la URL completa de Chat Completions, el identificador del modelo y la clave si el proveedor la requiere. [Instalación y configuración de la IA](docs/INSTALACION.md#configurar-la-ia).

## De los registros a los hallazgos

| | |
| --- | --- |
| **Explorar** | Alterna entre el texto raw y las columnas detectadas. Combina filtros, selecciona intervalos del histograma y abre el registro de origen. |
| **Investigar** | Filtra las 14 reglas Sigma y 6 YARA por origen, autor o campos disponibles. Ejecuta una de ellas sin conexión o carga una propia. |
| **Clasificar** | Marca una fila, asígnale una categoría propia y anota el motivo. La vista **Relevantes** reúne las selecciones de cada caso. |
| **Comparar** | Crea paneles por campo. Pulsa una frecuencia para volver a los eventos que la componen. |
| **Consultar** | Abre el asistente junto a la tabla con <kbd>Alt</kbd> + <kbd>I</kbd>. Revisa los agregados antes de enviarlos y decide si aplicas los filtros o gráficos propuestos. |
| **Conservar** | Exporta originales, hashes SHA-256, marcas, notas, vista y reglas en un ZIP. La importación crea un caso independiente. |

<table>
  <tr>
    <td width="50%"><a href="docs/marcas.png"><img src="docs/marcas.png" alt="Inspector de eventos con categoría y nota"></a></td>
    <td width="50%"><a href="docs/reglas.png"><img src="docs/reglas.png" alt="Reglas de SigmaHQ, autoría y aviso de campos ausentes en el caso"></a></td>
  </tr>
  <tr>
    <td align="center"><a href="docs/CASOS.md">Marcadores y clasificación</a></td>
    <td align="center"><a href="docs/DETECCIONES.md">Detecciones locales</a></td>
  </tr>
</table>

### Reglas de la comunidad

La aplicación incluye [nueve adaptaciones de SigmaHQ](internal/localrules/public/sigma) y [cinco reglas de signature-base](internal/localrules/public/yara) para analizar tráfico, consultas DNS y solicitudes web. Prueba **Puertos de protocolos en texto claro** y **URI de minería Stratum** en el laboratorio de ejemplo. Deberías obtener 188 eventos y un evento, respectivamente.

El código de LogAnalysis se distribuye bajo [Apache 2.0](LICENSE). Las reglas externas conservan la [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) y los créditos de sus autores. Consulta [qué busca cada regla y cómo interpretar los resultados](docs/DETECCIONES.md).

## Compatibilidad

Los lectores cubren variantes de Fortinet, Palo Alto, Check Point, WatchGuard, SonicWall, Cisco, Juniper, Sophos, pfSense, Netfilter, Proxmox y Windows Firewall. Se admiten texto, syslog, CSV/TSV, CEF, LEEF, JSON, JSONL, XML, XLSX, ZIP, 7z, RAR4, RAR5 y GZip. Los archivos con varios logs se pueden explorar como una sola secuencia cronológica. La [matriz de formatos](internal/firewall/README.md) indica qué campos se interpretan y qué variantes requieren revisión.

> [!IMPORTANT]
> Los casos y los ZIP contienen datos sensibles y se guardan sin cifrado propio. Protégelos en el almacenamiento. En el chat, revisas y confirmas cada envío. El resumen puede incluir IP y texto de la conversación. Si activas los filtros rápidos de IA, autorizas una vez por caso que el proveedor reciba únicamente recuentos agregados.

## Documentación

| Guía | Contenido |
| --- | --- |
| [Instalación y servidor](docs/INSTALACION.md) | Paquetes, compilación, acceso sin escritorio y configuración de red |
| [Casos, interfaz y atajos](docs/CASOS.md) | Fuentes, columnas, filtros, clasificación, paneles, copias e importación |
| [Compatibilidad y límites](docs/LIMITES.md) | Volumen, interpretación de horas y conservación de originales |
| [Lectores de firewall](internal/firewall/README.md) · [Excel](internal/workbook/README.md) | Formatos por fabricante, alias y lectura de hojas |
| [Detecciones](docs/DETECCIONES.md) · [Sintaxis](internal/rules/README.md) | Biblioteca local, reglas de SigmaHQ y límites de Sigma y YARA |
| [Asistente y privacidad](internal/assistant/README.md) | API compatible, modelos locales, RTK y presupuesto de contexto |
| [Datos públicos](docs/DATASETS.md) | Procedencia, licencias, hashes y reproducción de las pruebas |
| [Verificación](docs/VERIFICACION.md) | Pruebas de navegador, importación de 20 GiB, resultados y cobertura pendiente |
