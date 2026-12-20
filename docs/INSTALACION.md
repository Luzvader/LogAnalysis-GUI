# Instalación y acceso web

[Inicio](../README.md) · [Paquete portable](#usar-un-paquete-portable) · [Configurar la IA](#configurar-la-ia) · [Código fuente](#ejecutar-desde-el-código-fuente) · [Servidor sin escritorio](#servidor-sin-escritorio) · [Guía de investigación](CASOS.md)

## Requisitos

- **Paquete portable.** Usa un navegador actualizado en el equipo desde el que accedes a LogAnalysis. El ZIP incluye la aplicación, su interfaz web y RTK. Go y Git solo intervienen al trabajar desde el código fuente. La IA es opcional y, si la activas, necesita un proveedor compatible. Consulta la [guía del asistente](../internal/assistant/README.md).
- **Código fuente.** Usa Go 1.27.5 según [`go.mod`](../go.mod), Git si clonas el repositorio y conexión a Internet para descargar el código y los módulos la primera vez. Las dependencias se descargan con Go. SQLite y la interfaz web vienen integrados en la aplicación.
- **Disco y memoria.** Usa una carpeta con permisos de escritura y deja espacio para los originales, el índice, los archivos temporales y las copias que exportes. El consumo depende del volumen y los formatos de los registros. Consulta los [límites por caso](LIMITES.md) y las [mediciones de referencia](VERIFICACION.md#ingesta-y-detecciones-sobre-20-gib).

### Sistemas y arquitecturas

Los mínimos de sistema de la tabla corresponden a Go 1.27. Los destinos de los ZIP son los que genera el empaquetador del proyecto. Consulta los [requisitos de Go](https://go.dev/wiki/MinimumRequirements) y la [matriz de empaquetado](../.github/workflows/ci.yml).

| Sistema | Arquitectura | ZIP | Mínimo de Go |
| --- | --- | --- | --- |
| Windows | x64 (`amd64`, Intel o AMD) | `LogAnalysis-windows-amd64.zip` | Windows 10 o Windows Server 2016 |
| Linux | x64 (`x86_64` o `amd64`) | `LogAnalysis-linux-amd64.zip` | Kernel 3.2 o posterior |
| Linux | ARM64 (`aarch64` o `arm64`) | `LogAnalysis-linux-arm64.zip` | Kernel con soporte para AArch64 |
| macOS | Intel (`x86_64` o `amd64`) | `LogAnalysis-darwin-amd64.zip` | macOS 13 Ventura |
| macOS | Apple Silicon (`arm64`) | `LogAnalysis-darwin-arm64.zip` | macOS 13 Ventura |

En Windows, consulta **Configuración → Sistema → Acerca de → Tipo de sistema**. En Linux, ejecuta `uname -m`. En macOS, **Acerca de este Mac** indica si el equipo tiene chip Apple o procesador Intel.

## Usar un paquete portable

Busca el ZIP de tu sistema y arquitectura en [GitHub Releases](https://github.com/Luzvader/LogAnalysis-GUI/releases). Si la página todavía no tiene binarios, puedes [ejecutar la aplicación desde el código fuente](#ejecutar-desde-el-código-fuente) o [generar un ZIP](#generar-un-zip-portable).

1. Extrae el ZIP completo en una carpeta y conserva todos sus archivos juntos.
2. En **Windows**, abre `LogAnalysis.exe` o ejecuta `.\LogAnalysis.exe` desde PowerShell en esa carpeta. En **Linux y macOS**, abre una terminal en la carpeta extraída y ejecuta `./LogAnalysis`. Si la extracción quitó el permiso de ejecución, restáuralo con `chmod u+x ./LogAnalysis ./rtk` y vuelve a arrancar.
3. Si el navegador no se abre, copia la URL privada completa que muestra la consola, incluido el fragmento después de `#`. La consola también muestra la carpeta en la que se guardan los casos. Pulsa **Ctrl+C** para detener la aplicación.

## Configurar la IA

El modelo local recomendado es **Gemma 3 12B** (`gemma3:12b`). Su descarga en Ollama ocupa unos 8,2 GB. La memoria necesaria depende del contexto y de cómo se ejecute el modelo. [Ficha de Gemma 3 12B en Ollama](https://ollama.com/library/gemma3:12b).

1. Instala y arranca [Ollama](https://ollama.com/download) en el equipo donde se ejecuta LogAnalysis. Descarga el modelo con `ollama pull gemma3:12b`.
2. En LogAnalysis, abre **Configuración → Conexión de IA**. Para Ollama, usa `http://127.0.0.1:11434/v1/chat/completions`. Selecciona `gemma3:12b` en **Modelos detectados** y pulsa **Guardar conexión**. Si acabas de descargarlo, pulsa **Actualizar modelos locales**.
3. Abre **Asistente IA** o **Explicar selección** y revisa el contenido antes de confirmar el primer envío.

También puedes usar un proveedor local que publique un catálogo compatible, como LM Studio o llama.cpp. Introduce la URL de Chat Completions de ese servidor. Para una API externa, introduce la URL HTTPS completa y escribe el identificador exacto del modelo y la clave si se requiere.

## Ejecutar desde el código fuente

### Instalar Go y Git en Windows

1. Descarga `go1.27.5.windows-amd64.msi` desde [las descargas oficiales de Go](https://go.dev/dl/#go1.27.5). Abre el instalador y sigue sus pasos.
2. Si te falta Git, ejecuta el instalador oficial de [Git para Windows](https://git-scm.com/install/windows) y conserva la opción que permite usar `git` desde la terminal.
3. Cierra y vuelve a abrir PowerShell. Ejecuta `go version` y `git --version`.

### Instalar Go y Git en Linux

1. Descarga `go1.27.5.linux-amd64.tar.gz` para x64 o `go1.27.5.linux-arm64.tar.gz` para ARM64 desde [las descargas oficiales de Go](https://go.dev/dl/#go1.27.5).
2. Extrae Go en tu carpeta de usuario. El ejemplo usa x64 y la carpeta `Downloads`. Ajusta el nombre del archivo y su ruta según la descarga.

   ```sh
   mkdir -p "$HOME/.local/opt/go1.27.5"
   tar -xzf "$HOME/Downloads/go1.27.5.linux-amd64.tar.gz" -C "$HOME/.local/opt/go1.27.5"
   export PATH="$HOME/.local/opt/go1.27.5/go/bin:$PATH"
   ```

   Para conservar el cambio en futuras terminales, añade la línea `export PATH=…` del ejemplo a `~/.bashrc` si usas Bash o a `~/.zshrc` si usas Zsh.

3. Si te falta Git, en Debian o Ubuntu ejecuta `sudo apt update` y luego `sudo apt install git`. En Fedora ejecuta `sudo dnf install git`. Para otras distribuciones consulta [Git para Linux](https://git-scm.com/install/linux).
4. Ejecuta `go version` y `git --version`.

### Instalar Go y Git en macOS

1. Descarga `go1.27.5.darwin-arm64.pkg` para Apple Silicon o `go1.27.5.darwin-amd64.pkg` para Intel desde [las descargas oficiales de Go](https://go.dev/dl/#go1.27.5). Abre el `.pkg` y completa la instalación.
2. Si te falta Git, ejecuta `xcode-select --install` en Terminal y completa el asistente de las herramientas de línea de comandos. Consulta [Git para macOS](https://git-scm.com/install/mac).
3. Abre otra ventana de Terminal y ejecuta `go version` y `git --version`.

### Descargar y arrancar

Una vez que `go version` muestre `go1.27.5`, ejecuta estos comandos desde PowerShell en Windows o una terminal en Linux o macOS. Si descargaste el código como ZIP desde **Code → Download ZIP**, extráelo y ejecuta `go run .` en la carpeta que contiene `go.mod`.

```sh
git clone https://github.com/Luzvader/LogAnalysis-GUI.git
cd LogAnalysis-GUI
go run .
```

Al arrancar se muestra la URL privada de acceso y la ruta de casos. Si el puerto local `8787` ya está ocupado, ejecuta `go run . -listen 127.0.0.1:8788` o añade `-listen 127.0.0.1:8788` al comando de tu ejecutable. Para elegir otra carpeta de casos, añade `-data` seguido de una ruta con permisos de escritura.

## Generar un ZIP portable

Desde la carpeta del proyecto, ejecuta el comando del destino que necesitas. Este paso descarga los módulos y RTK OSS, verifica RTK e incluye las licencias. El ZIP se guarda en `dist/`.

```sh
go run ./cmd/package -os windows -arch amd64
go run ./cmd/package -os linux -arch amd64
go run ./cmd/package -os linux -arch arm64
go run ./cmd/package -os darwin -arch amd64
go run ./cmd/package -os darwin -arch arm64
```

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
