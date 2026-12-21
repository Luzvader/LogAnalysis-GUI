# Instalación y acceso web

**LogAnalysis v0.6.0** se distribuye para Windows x64. El ZIP incluye esta guía, el README y el catálogo de retos. Las demás guías y el código están en la [documentación completa de esta versión](https://github.com/Luzvader/LogAnalysis-GUI/tree/v0.6.0#documentación).

[Inicio](../README.md) · [Paquete portable](#usar-un-paquete-portable) · [Configurar la IA](#configurar-la-ia) · [Código fuente](#ejecutar-desde-el-código-fuente) · [Servidor sin escritorio](#servidor-sin-escritorio) · [Guía de investigación](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/CASOS.md)

## Requisitos

- **Paquete portable.** Usa un navegador actualizado con WebAssembly. El ZIP incluye la aplicación, la interfaz y RTK. Ambos ejecutables requieren las bibliotecas de Visual C++ x64. Si Windows indica que falta `VCRUNTIME140.dll`, instala o repara [Microsoft Visual C++ Redistributable x64](https://learn.microsoft.com/es-es/cpp/windows/latest-supported-vc-redist?view=msvc-170). La IA es opcional y requiere un proveedor compatible. Consulta la [guía del asistente](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/internal/assistant/README.md).
- **Código fuente.** Usa Rust estable con Cargo y rustup, el destino `wasm32-unknown-unknown` y un compilador C para SQLite y las dependencias nativas. La primera compilación necesita conexión. Los archivos [Cargo.lock](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/Cargo.lock) y [client/Cargo.lock](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/client/Cargo.lock) fijan las dependencias.
- **Disco y memoria.** Usa una carpeta con permisos de escritura y deja espacio para los originales, el índice, los archivos temporales y las copias que exportes. El consumo depende del volumen y los formatos de los registros. Consulta los [límites por caso](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/LIMITES.md) y las [mediciones con Rust](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/development/performance.md).

### Sistemas y arquitecturas

El [flujo de CI](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/.github/workflows/ci.yml) comprueba el código en Windows, Linux y macOS. El único ZIP de la publicación v0.6.0 es el de Windows x64. El empaquetador conserva los demás destinos para compilación local en el sistema correspondiente. Consulta las [pruebas](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/development/testing.md).

| Sistema | Arquitectura | Nombre al generar el paquete localmente |
| --- | --- | --- |
| Windows | x64 | `LogAnalysis-windows-amd64.zip` |
| Linux | x64 | `LogAnalysis-linux-amd64.zip` |
| Linux | ARM64 | `LogAnalysis-linux-arm64.zip` |
| macOS | Intel | `LogAnalysis-darwin-amd64.zip` |
| macOS | Apple Silicon | `LogAnalysis-darwin-arm64.zip` |

En Windows, consulta **Configuración → Sistema → Acerca de → Tipo de sistema**. En Linux, ejecuta `uname -m`. En macOS, **Acerca de este Mac** indica si el equipo tiene chip Apple o procesador Intel.

## Usar un paquete portable

Descarga `LogAnalysis-windows-amd64.zip` y `SHA256SUMS.txt` de la [publicación v0.6.0](https://github.com/Luzvader/LogAnalysis-GUI/releases/tag/v0.6.0) a la misma carpeta. Desde PowerShell en esa carpeta, comprueba los bytes antes de extraerlos.

```powershell
$zip = 'LogAnalysis-windows-amd64.zip'
$esperado = (Get-Content -LiteralPath SHA256SUMS.txt -Raw).Trim()
if ($esperado -ne "$((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash)  $zip") {
    throw 'La suma no coincide. Vuelve a descargar ambos archivos.'
}
```

**Al actualizar**, cierra la instancia anterior y copia la carpeta completa de casos a otra ubicación privada. El índice SQLite puede actualizarse al abrir un caso. Conserva una copia intacta y prueba con otra mediante `-data`. También puedes importar un ZIP creado con la versión anterior en una carpeta vacía. Los paquetes ZIP de casos son independientes del ZIP de la aplicación.

1. Extrae el ZIP completo en una carpeta nueva y conserva todos sus archivos juntos.
2. En **Windows**, abre `LogAnalysis.exe` o ejecuta `.\LogAnalysis.exe` desde PowerShell en esa carpeta. En **Linux y macOS**, abre una terminal en la carpeta extraída y ejecuta `./LogAnalysis`. Si la extracción quitó el permiso de ejecución, restáuralo con `chmod u+x ./LogAnalysis ./rtk` y vuelve a arrancar.
3. Si el navegador no se abre, copia la URL privada completa que muestra la consola, incluido el fragmento después de `#`. La consola también muestra la carpeta en la que se guardan los casos. Pulsa **Ctrl+C** para detener la aplicación.

## Configurar la IA

El modelo local recomendado es **Gemma 3 12B** (`gemma3:12b`). Su descarga en Ollama ocupa unos 8,2 GB. La memoria necesaria depende del contexto y de cómo se ejecute el modelo. [Ficha de Gemma 3 12B en Ollama](https://ollama.com/library/gemma3:12b).

1. Instala y arranca [Ollama](https://ollama.com/download) en el equipo donde se ejecuta LogAnalysis. Descarga el modelo con `ollama pull gemma3:12b`.
2. En LogAnalysis, abre **Configuración → Conexión de IA**. Para Ollama, usa `http://127.0.0.1:11434/v1/chat/completions`. Selecciona `gemma3:12b` en **Modelos detectados** y pulsa **Guardar conexión**. Si acabas de descargarlo, pulsa **Actualizar modelos locales**.
3. Abre **Asistente IA**, escribe una pregunta y pulsa **Enviar**. En **Explicar selección**, revisa el contenido antes de confirmar.

También puedes usar un proveedor local que publique un catálogo compatible, como LM Studio o llama.cpp. Introduce la URL de Chat Completions de ese servidor. Para una API externa, introduce la URL HTTPS completa y escribe el identificador exacto del modelo y la clave si se requiere.

## Ejecutar desde el código fuente

Instala [Rust con rustup](https://rustup.rs/) y las herramientas nativas correspondientes. Si vas a clonar el repositorio instala también [Git](https://git-scm.com/downloads).

- En **Windows x64**, selecciona el entorno MSVC de Rust y las herramientas de compilación de Visual Studio con Desarrollo para el escritorio con C++ y el SDK de Windows.
- En **Linux**, instala el compilador C, el enlazador y las cabeceras de desarrollo. En Debian o Ubuntu puedes usar `sudo apt install build-essential git`.
- En **macOS**, instala las herramientas de línea de comandos con `xcode-select --install`.

### Descargar y arrancar

```sh
git clone https://github.com/Luzvader/LogAnalysis-GUI.git
cd LogAnalysis-GUI
rustc -V
cargo -V
rustup target add wasm32-unknown-unknown
cargo run --release --locked
```

Si ya tienes el código, sitúate en la carpeta con [Cargo.toml](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/Cargo.toml) y empieza en `rustc -V`. El proceso compila la interfaz, el servidor y sus recursos. Node solo se utiliza en las pruebas. Si el puerto 8787 está ocupado, usa `cargo run --release --locked -- -listen 127.0.0.1:8788`.

Por defecto se usa `LogAnalysis/cases` dentro de la carpeta de configuración del usuario. En Windows es `%APPDATA%`, en Linux `$XDG_CONFIG_HOME` o `~/.config`, y en macOS `~/Library/Application Support`. Al evaluar la migración emplea `-data` con otra carpeta y una copia de los casos. Un índice antiguo puede actualizarse al abrirlo. Consulta [almacenamiento y recuperación](https://github.com/Luzvader/LogAnalysis-GUI/blob/v0.6.0/docs/development/storage.md).

## Generar un ZIP portable

Desde la raíz, en el sistema y la arquitectura de destino, ejecuta

```sh
cargo run --release --locked --bin package
```

El empaquetador compila el ejecutable, descarga la versión fijada de RTK OSS, comprueba los dos SHA-256 e incluye sus licencias. Guarda el ZIP y su archivo `.sha256` en `dist/rust/`. Volver a ejecutar el comando reemplaza ese paquete del mismo destino. El ejecutable de desarrollo puede trabajar sin RTK usando la representación local de los agregados.

## Servidor sin escritorio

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
