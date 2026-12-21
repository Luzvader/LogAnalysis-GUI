<p align="center">
  <img src="https://raw.githubusercontent.com/Luzvader/LogAnalysis-GUI/v0.6.0/web/mark.svg" width="70" alt="">
</p>
<h1 align="center">LogAnalysis</h1>
<p align="center">
  <strong>Investiga registros de firewall, clasifica eventos y conserva el contexto de cada caso.</strong>
</p>
<p align="center">
  <a href="docs/INSTALACION.md"><img src="https://img.shields.io/badge/Rust-WebAssembly-B7472A?style=flat-square&amp;logo=rust&amp;logoColor=white" alt="Rust y WebAssembly"></a>
  <a href="https://github.com/Luzvader/LogAnalysis-GUI/releases/tag/v0.6.0"><img src="https://img.shields.io/badge/v0.6.0-Windows_x64-222837?style=flat-square" alt="v0.6.0 para Windows x64"></a>
  <a href="https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/DETECCIONES.md"><img src="https://img.shields.io/badge/reglas-Sigma_%2B_YARA-b998ff?style=flat-square" alt="Sigma y YARA"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-Apache_2.0-8af5c3?style=flat-square" alt="Licencia Apache 2.0"></a>
</p>
<p align="center">
  <a href="#inicio-rápido">Inicio rápido</a> ·
  <a href="docs/INSTALACION.md">Instalación</a> ·
  <a href="https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/internal/firewall/README.md">Formatos</a> ·
  <a href="CTFs/README.md">CTFs</a> ·
  <a href="#documentación">Documentación</a>
</p>

**[Descargar v0.6.0 para Windows x64](https://github.com/Luzvader/LogAnalysis-GUI/releases/download/v0.6.0/LogAnalysis-windows-amd64.zip)** · [SHA-256](https://github.com/Luzvader/LogAnalysis-GUI/releases/download/v0.6.0/SHA256SUMS.txt) · [Documentación completa con capturas](https://github.com/Luzvader/LogAnalysis-GUI/tree/v0.6.0#readme)

![Explorador de LogAnalysis con dos eventos marcados y el asistente lateral. Datos sintéticos.](https://raw.githubusercontent.com/Luzvader/LogAnalysis-GUI/v0.6.0/docs/explorador.png)

LogAnalysis procesa las exportaciones en el equipo donde se ejecuta. Abre la interfaz en tu navegador, incluso si el servidor no tiene escritorio. Puedes hacer todo el análisis local sin una cuenta de IA.

## Inicio rápido

### Con un paquete portable

La [versión 0.6.0](https://github.com/Luzvader/LogAnalysis-GUI/releases/tag/v0.6.0) estrena el servidor Rust y el cliente WebAssembly. El paquete publicado es exclusivo de Windows x64. Extrae el ZIP completo en una carpeta nueva y abre `LogAnalysis.exe`. Para Linux y macOS puedes compilar desde el código fuente.

Necesitas un navegador con WebAssembly, espacio de escritura y las bibliotecas de Visual C++ x64. Si ya tienes casos, conserva una copia antes de abrirlos con la versión nueva. Consulta [instalación y actualización](docs/INSTALACION.md#usar-un-paquete-portable). Las capturas, el código y las guías de desarrollo se consultan en la documentación completa enlazada arriba.

### Desde el código fuente

El ejecutable Rust lleva dentro SQLite y la interfaz web. Cargo compila el cliente Rust a WebAssembly. Necesitas [Rust, las herramientas nativas de tu sistema](docs/INSTALACION.md#ejecutar-desde-el-código-fuente) y Git para clonar el proyecto.

```sh
git clone https://github.com/Luzvader/LogAnalysis-GUI.git
cd LogAnalysis-GUI
rustup target add wasm32-unknown-unknown
cargo run --locked --release
```

En la primera compilación Cargo descarga las dependencias. Si el navegador no se abre, copia la URL privada completa que aparece en la consola. Para un servidor sin escritorio, consulta [acceso web por SSH o HTTPS](docs/INSTALACION.md#servidor-sin-escritorio).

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
| **Consultar** | Abre el asistente junto a la tabla con <kbd>Alt</kbd> + <kbd>I</kbd>. Envía preguntas sobre la selección actual y revisa los filtros o gráficos propuestos antes de aplicarlos. |
| **Conservar** | Exporta originales, hashes SHA-256, marcas, notas, vista y reglas en un ZIP. La importación crea un caso independiente. |

<table>
  <tr>
    <td width="50%"><a href="https://raw.githubusercontent.com/Luzvader/LogAnalysis-GUI/v0.6.0/docs/marcas.png"><img src="https://raw.githubusercontent.com/Luzvader/LogAnalysis-GUI/v0.6.0/docs/marcas.png" alt="Inspector de eventos con categoría y nota"></a></td>
    <td width="50%"><a href="https://raw.githubusercontent.com/Luzvader/LogAnalysis-GUI/v0.6.0/docs/reglas.png"><img src="https://raw.githubusercontent.com/Luzvader/LogAnalysis-GUI/v0.6.0/docs/reglas.png" alt="Reglas de SigmaHQ, autoría y aviso de campos ausentes en el caso"></a></td>
  </tr>
  <tr>
    <td align="center"><a href="https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/CASOS.md">Marcadores y clasificación</a></td>
    <td align="center"><a href="https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/DETECCIONES.md">Detecciones locales</a></td>
  </tr>
</table>

### Reglas de la comunidad

La aplicación incluye [nueve adaptaciones de SigmaHQ](https://github.com/Luzvader/LogAnalysis-GUI/tree/v0.6.0/internal/localrules/public/sigma) y [cinco reglas de signature-base](https://github.com/Luzvader/LogAnalysis-GUI/tree/v0.6.0/internal/localrules/public/yara) para analizar tráfico, consultas DNS y solicitudes web. Prueba **Puertos de protocolos en texto claro** y **URI de minería Stratum** en el laboratorio de ejemplo. Deberías obtener 188 eventos y un evento, respectivamente.

El código de LogAnalysis se distribuye bajo [Apache 2.0](LICENSE). Las reglas externas conservan la [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) y los créditos de sus autores. Consulta [qué busca cada regla y cómo interpretar los resultados](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/DETECCIONES.md).

## Compatibilidad

Los lectores cubren variantes de Fortinet, Palo Alto, Check Point, WatchGuard, SonicWall, Cisco, Juniper, Sophos, pfSense, Netfilter, Proxmox y Windows Firewall. Se admiten texto, syslog, CSV/TSV, CEF, LEEF, JSON, JSONL, XML, XLSX, ZIP, 7z, RAR4, RAR5 y GZip. Los archivos con varios logs se pueden explorar como una sola secuencia cronológica. La [matriz de formatos](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/internal/firewall/README.md) indica qué campos se interpretan y qué variantes requieren revisión.

> [!IMPORTANT]
> Los casos y los ZIP contienen datos sensibles y se guardan sin cifrado propio. Protégelos en el almacenamiento. **Enviar** en el chat comparte la pregunta, el historial reciente y agregados que pueden incluir IP con el proveedor configurado. Si activas los filtros rápidos de IA, autorizas una vez por caso el envío de recuentos y estadísticas de volumen por servicio.

## Documentación

Para retomar el desarrollo, empieza por [AGENTS.md](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/AGENTS.md) y el [mapa de arquitectura](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/development/architecture.md). La [guía de pruebas](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/development/testing.md) cubre el cliente, el servidor y la compatibilidad con los casos anteriores.

| Guía | Contenido |
| --- | --- |
| [Instalación y servidor](docs/INSTALACION.md) | Paquetes, compilación, acceso sin escritorio y configuración de red |
| [Casos, interfaz y atajos](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/CASOS.md) | Fuentes, columnas, filtros, clasificación, paneles, copias e importación |
| [Compatibilidad y límites](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/LIMITES.md) | Volumen, interpretación de horas y conservación de originales |
| [Lectores de firewall](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/internal/firewall/README.md) · [Excel](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/internal/workbook/README.md) | Formatos por fabricante, alias y lectura de hojas |
| [Detecciones](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/DETECCIONES.md) · [Sintaxis](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/internal/rules/README.md) | Biblioteca local, reglas de SigmaHQ y límites de Sigma y YARA |
| [Asistente y privacidad](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/internal/assistant/README.md) | API compatible, modelos locales, RTK y presupuesto de contexto |
| [Datos públicos](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/DATASETS.md) | Procedencia, licencias, hashes y reproducción de las pruebas |
| [Verificación](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/VERIFICACION.md) | Histórico previo a Rust, incluida la prueba de 20 GiB |
