# Datos públicos para verificar la ingesta

La segunda ronda incorporó **6 293 733 eventos** de cuatro procedencias. Los originales se mantuvieron fuera del repositorio. La prueba usa un caso temporal por archivo y coteja el SHA-256 antes de validar resultados. No requiere proveedor de IA.

| Procedencia | Eventos | Comprobación destacada |
|---|---:|---|
| Binus University · Log Firewall | 160 742 | 539 eventos con código de acción 2 y puerto de destino 445 |
| PDMFC · Flujos obtenidos con pfSense | 49 515 | 93 flujos con etiqueta `Normal` y destino 443 |
| CrowdSec · Registros de laboratorio | 67 | 53 de Netfilter, 10 de Proxmox y 4 de pfSense |
| Cyber Czech · Syslog del ejercicio de defensa | 6 083 409 | 11 323 eventos de `sshd` y severidad 3 |

La primera ronda incluye [Internet Firewall Data de UCI](VERIFICACION.md) y [17 muestras de Elastic](../internal/firewall/README.md). Cada fuente cubre una parte distinta del flujo de trabajo.

## Qué se comprobó

**Log Firewall.** [Binus University, 2025](https://doi.org/10.5281/zenodo.15766671), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). El CSV publicado está preprocesado. Se conservaron las 31 columnas, incluidos los códigos de acción, y se contaron 159 585 filas con `Status=benign` y 1157 con `Status=threat`. Las columnas sugieren Palo Alto, sin confirmación del equipo. Las direcciones y los tiempos están codificados. No se inventan IP ni instantes de calendario.

**PDMFC Dataset.** [Projecto Desenvolvimento Manutenção Formação e Consultadoria, 2025](https://doi.org/10.5281/zenodo.16943481), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Se procesó el CSV de flujos CICFlowMeter derivado de una captura de pfSense. El lector lo clasifica como genérico. Se conservaron 95 columnas, entre ellas `Label` y `label` con valores distintos. Todos los flujos pudieron agruparse temporalmente. No se utilizaron capturas binarias.

Se contrastaron por HTTP las 210 257 filas de ambos CSV con una lectura independiente mediante `csv.DictReader` de Python. Coincidieron el texto de cada fila, su número físico y todas las columnas de origen. Se comprobaron los alias de puertos, acción y regla de Binus, y los de direcciones, puertos y hora de PDMFC.

**CrowdSec Hub.** [CrowdSecurity, revisión 04d0d2f](https://github.com/crowdsecurity/hub/tree/04d0d2facfbfc2da296612a684ad935beb42ed3b/.tests), [licencia MIT](https://github.com/crowdsecurity/hub/blob/04d0d2facfbfc2da296612a684ad935beb42ed3b/LICENSE). Las muestras de laboratorio permitieron reproducir y corregir varios fallos.

- En pfSense con syslog RFC 5424, la cabecera quedaba pegada a la regla. Un registro IPv6 con `TCP` en mayúsculas perdía los puertos. Ahora se separa la cabecera y se recuperan los cuatro pares de puertos.
- Proxmox aporta fecha con zona, VMID y cadena. En nueve mensajes figura una acción. El décimo carece de ella y se conserva sin veredicto.
- Los 53 registros de Netfilter incluyen hora y día, pero carecen de año. Están disponibles en la tabla y quedan fuera del histograma. La longitud de paquete usa el primer `LEN` y conserva los sucesivos.
- Las 67 filas coinciden con el texto original y conservan los campos de IP y puerto de ambos extremos y la longitud. Se omite la línea vacía final de pfSense.

**Cyber Czech.** [Daniel Tovarňák, Stanislav Špaček y Jan Vykopal, 2020](https://doi.org/10.5281/zenodo.3746129), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Se procesó exclusivamente el archivo Syslog del ejercicio de defensa celebrado en la plataforma KYPO de Masaryk University. Contiene eventos de múltiples servicios y sirve para verificar JSON por líneas, GZip, tiempo Unix en milisegundos, filtros y carga sostenida. El total no equivale a tráfico de firewall. Se contrastaron las siete severidades y el filtro combinado mediante una lectura independiente con `gzip` y `json`. Los 6 083 409 registros quedaron en el histograma. No se revisó manualmente el contenido de cada mensaje.

## Reproducción

Descarga los seis primeros archivos con sus nombres originales en una carpeta fuera del repositorio. La última prueba utiliza el miembro comprimido `data.json.gz` del archivo de Cyber Czech. La aplicación admite directamente el GZip interno. El contenedor TAR requiere extraer ese miembro primero.

| Archivo | SHA-256 |
|---|---|
| [dataset_ready.csv](https://zenodo.org/records/15766671/files/dataset_ready.csv?download=1) | `48c2267b439a8c4bdf63651dc78ab838d243b0216aefc9177570b8f921950697` |
| [labeled_cicflow_genelen.csv](https://zenodo.org/records/16943481/files/labeled_cicflow_genelen.csv?download=1) | `2e1498a3f1825a2a43589a8a24a2a91d0e7144ae6725a6ab2c0840f8147bc0d5` |
| [iptables-logs.log](https://raw.githubusercontent.com/crowdsecurity/hub/04d0d2facfbfc2da296612a684ad935beb42ed3b/.tests/iptables-logs/iptables-logs.log) | `2057ff4e1b1fd961e8c6a9147d26db86e103d9ee2b0def498d2aa398bab9eb1e` |
| [iptables-scan-multi-port.log](https://raw.githubusercontent.com/crowdsecurity/hub/04d0d2facfbfc2da296612a684ad935beb42ed3b/.tests/iptables-scan-multi-port/iptables-scan-multi-port.log) | `d7de7cd585037131c0bfb95820ef6c0408ce0c10bd9c8a643d7d9a75747be6fa` |
| [proxmox-iptables.log](https://raw.githubusercontent.com/crowdsecurity/hub/04d0d2facfbfc2da296612a684ad935beb42ed3b/.tests/proxmox-iptables-logs/proxmox-iptables.log) | `9c535e2b3c415e34bc4bb2203187a7ee865ff6c776679abef4de6ff014426d99` |
| [pfsense-rfc5424-filterlog.log](https://raw.githubusercontent.com/crowdsecurity/hub/04d0d2facfbfc2da296612a684ad935beb42ed3b/.tests/pfsense-rfc5424-filterlog/pfsense-rfc5424-filterlog.log) | `ed93121179f82e7c278fbe41912faf11f62c7ea24e85b85612ae42349fc682c9` |
| [cz.muni.csirt.SyslogEntry.tgz](https://zenodo.org/records/3746129/files/cz.muni.csirt.SyslogEntry.tgz?download=1) | `864102f084e49b91d7c568d8c0191279d348fa2dcd2ce408407e60be277d2df9` |
| `cz.muni.csirt.SyslogEntry/data.json.gz` | `761ffa831d85a59ded945cc7e31b65b887c5f75e7fdaa858ef63358500a536e6` |

Ejecuta desde la raíz en una terminal compatible con POSIX. Cada variable activa una prueba independiente. Sin las variables se omiten las pruebas externas y continúan las regresiones sintéticas.

```sh
export LOGANALYSIS_DATASETS=/ruta/privada/muestras
go test ./internal/cases -count=1 -run '^TestPublicDatasets$' -v

tar -xzf "$LOGANALYSIS_DATASETS/cz.muni.csirt.SyslogEntry.tgz" \
    -C "$LOGANALYSIS_DATASETS" cz.muni.csirt.SyslogEntry/data.json.gz
export LOGANALYSIS_CYBER_CZECH="$LOGANALYSIS_DATASETS/cz.muni.csirt.SyslogEntry/data.json.gz"
go test ./internal/cases -count=1 -run '^TestCyberCzech$' -v -timeout=10m
```

En PowerShell establece las variables con `$env:LOGANALYSIS_DATASETS` y `$env:LOGANALYSIS_CYBER_CZECH` y ejecuta los mismos comandos de Go. Las [pruebas](../internal/cases/datasets_test.go) no hacen descargas ni remiten registros a la IA.
