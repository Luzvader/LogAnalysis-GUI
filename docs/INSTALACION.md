# Instalación y acceso web

[Inicio](../README.md) · [Guía de investigación](CASOS.md)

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
