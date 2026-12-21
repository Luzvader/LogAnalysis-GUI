# Lectura de exportaciones de firewall

En Rust, [`firewall::read`](../../src/firewall/archive.rs) recibe la ruta de la copia local, el nombre original y una función que procesa cada miembro y [evento](../../src/firewall.rs). Para un archivo de texto sin contenedor, el nombre de miembro queda vacío. Los campos `raw`, `line`, `vendor` y `fields` conservan el texto decodificado, la primera línea física (desde 1), la marca estimada y los campos del registro. La API los expone como `Raw`, `Line`, `Vendor` y `Fields`. La identificación es heurística. Si faltan indicios se utiliza `Generic`. Antes de fundamentar una conclusión en un campo normalizado, contrástalo con el registro y con el archivo original del caso.

## Variantes verificadas con datos sintéticos

| Familia | Entradas interpretadas | Alcance |
|---|---|---|
| Fortinet | [FortiOS](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/313871/source-and-destination-uuid-logging) de texto y [CEF](https://docs.fortinet.com/document/fortigate/7.4.6/fortios-log-message-reference/949981/traffic-log-support-for-cef) | Claves entrecomilladas, direcciones, política, protocolo, hora, zona y bytes. |
| Palo Alto | [PAN-OS](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions) con cabecera o por posición, [XML](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/retrieve-logs) y LEEF | Mapa por tipo para los CSV posicionales estándar. Las extensiones desconocidas quedan numeradas. |
| Check Point | [Log Exporter](https://sc1.checkpoint.com/documents/Log_Exporter/EN/CP_Log_Exporter_AdminGuide.pdf), [syslog estructurado](https://community.checkpoint.com/t5/Firewall-Security-Management/Log-exporter-send-logs-in-UTC-time-zone-to-syslog-server/m-p/63222), LEEF y CSV con punto y coma | Atributos con dos puntos y comillas, `s_port` de origen y `service` de destino cuando es numérico. |
| WatchGuard | [Firebox Traffic Monitor](https://www.watchguard.com/help/docs/help-center/EN-US/Content/en-US/Fireware/logging/read_log-msg.html) y CSV con disposición e interfaces | Patrones de permiso y denegación con puertos o ICMP, servicio, política y sufijo de atributos. |
| SonicWall | [SonicOS syslog](https://www.sonicwall.com/support/technical-documentation/docs/sonicos8-log-events/Content/SyslogEvents/examples-standard-syslog.htm) | Se separan IP, puerto e interfaz. Incluye IPv6 entre corchetes o con sufijo de interfaz X. |
| Sophos | [SFOS](https://docs.sophos.com/nsg/sophos-firewall/21.5/syslog/index.html) | Campos de firewall de texto, regla y subtipo. |
| Cisco | [ASA](https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/asa-syslog/syslog-messages-302003-to-342008.html) y prefijo FTD | Patrones de conexión Built, Teardown y Deny con direcciones, interfaces y puertos. Se prueba el orden de extremos en Built outbound. |
| Juniper | [SRX RT_FLOW_SESSION](https://apps.juniper.net/syslog-explorer/?msg=RT_FLOW_SESSION_CLOSE&rel=22.2R3&sw=Junos+OS) | Campos estructurados y pares de extremos en texto. |
| pfSense | [filterlog](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/raw-filter-format.html) y syslog RFC 5424 | Separa el identificador de regla de la cabecera. Posiciones IPv4 e IPv6 y puertos TCP o UDP sin distinguir mayúsculas. |
| Netfilter y Proxmox | [Mensajes del kernel y registros de Proxmox Firewall](../../docs/DATASETS.md) | IP, puertos y longitud del paquete. En Proxmox se extraen también VMID, cadena, fecha con desplazamiento y acción cuando aparece. |
| Windows Firewall | Texto con `#Fields:` | Nombres obtenidos del archivo, registros separados por espacios. |

## Formatos transversales

- CSV con coma, tabulador, punto y coma o barra vertical. La primera fila determina la cabecera por nombres conocidos o etiquetas textuales. Se admiten campos entrecomillados y multilínea con cabecera. Los campos sobrantes o sin etiqueta usan `field_N`, desde 1. Para filas sin cabecera de tres o más valores sin signo igual, se intenta la numeración sin asignar significados.
- Texto con pares `clave=valor`, syslog, CEF con cabecera de siete segmentos y [LEEF 1 y 2](https://www.ibm.com/docs/SS42VS_DSM/pdf/b_Leef_format_guide.pdf) con delimitador literal o hexadecimal. El contenido original de CEF se conserva aunque se interpreten escapes.
- JSON por líneas, objetos multilínea, matrices de objetos y respuestas con una matriz de objetos en `logs`, `records` o `events` en la raíz. Cada elemento es un evento. Los metadatos de la respuesta quedan en el archivo original. Las rutas anidadas usan puntos e índices, por ejemplo `source.ip` y `tags[0]`.
- XML con eventos `entry`, `row`, `event`, `record`, `logentry` o `logrecord`. Extrae atributos y texto de elementos por nombre local. Conserva el marcado de cada evento. Se rechazan las declaraciones DTD y los documentos sin eventos reconocibles.

## CSV de PAN-OS sin cabecera

Se sigue el orden de la sección *Format* de cada referencia del fabricante. Las posiciones empiezan en 1. La cuarta columna determina el tipo. Los huecos reservados conservan su valor en `future_use` o `future_use_N`. Las columnas posteriores al esquema se guardan en `field_N`. Con cabecera se respetan los nombres del archivo.

| Tipo y referencia oficial | Posiciones | Posición de `high_res_timestamp` |
|---|---:|---:|
| [TRAFFIC](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/traffic-log-fields) | 131 | 103 |
| [THREAT](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/threat-log-fields) | 123 | 108 |
| [URL, URLFILTERING](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/url-filtering-log-fields) | 125 | 110 |
| [SYSTEM](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/system-log-fields) | 26 | 26 |
| [CONFIG](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/config-log-fields) | 28 | 28 |
| [AUTH, AUTHENTICATION](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/authentication-log-fields) | 47 | 34 |
| [USERID](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/user-id-log-fields) | 37 | 34 |
| [HIPMATCH](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/hip-match-log-fields) | 32 | 31 |
| [GLOBALPROTECT](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/globalprotect-log-fields) | 50 | 37 |
| [DECRYPTION](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/decryption-log-fields) | 107 | 73 |

En THREAT, la posición 108 contiene la hora de recepción de alta resolución. En TRAFFIC, la misma posición contiene `technology_of_app`. Se mantiene la hora de generación si existe y se aprovecha el huso explícito de recepción cuando falta en la generación. El detalle conserva Raw. Las consultas sobre índices anteriores resuelven los nombres por evento sin modificar la fuente. Se pueden seguir usando filtros guardados `field_N`.

El mapa supone el orden estándar documentado. En plantillas personalizadas, variantes antiguas con columnas intermedias distintas o CSV con advertencias de comillas, contrasta los campos con el original y con la configuración del exportador.

## Convenciones y límites

- Desde 0.3 se añaden campos para las [reglas de red](../../docs/DETECCIONES.md). Se reconocen nombres DNS como `qname`, `dns.question.name` o `dns_query` en `query`. Una dirección IP o un nombre de equipo no se interpretan como consulta DNS. Se mantiene el punto final de los nombres completos.
- Para HTTP, `user_agent` admite `c-useragent`, `http.user_agent`, `user_agent.original` y `agent` en Fortinet. `method` admite `cs-method` y `httpmethod`. `url` admite `c-uri`, `url.full` y `url_filename`. Este último también puede contener un nombre de archivo. Contrasta el tipo de evento y el texto original.
- Se conservan las claves nativas. Las repetidas llevan sufijo numérico. Cuando hay información suficiente se añaden `timestamp`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `action`, `rule` y `bytes`. Las acciones conservan la terminología del fabricante. Para derivar `bytes` se requiere el total explícito o ambos contadores sin desbordamiento.
- `bytes_sent` y `bytes_received` se leen por separado, entre otros de `sent_bytes` y `recv_bytes` en Sophos y `sentbyte` y `rcvdbyte` en Fortinet. Un sentido ausente queda sin medir. El panel de tráfico puede calcular estos alias a partir de las columnas nativas de índices anteriores.
- En las conexiones ASA TCP y UDP reconocidas se recupera `sessionid`. En aperturas con traducciones entre paréntesis se conservan `nat_src_ip`, `nat_src_port`, `nat_dst_ip` y `nat_dst_port` en el mismo orden que los extremos normalizados. La duración del cierre se expresa en segundos. Su campo `bytes` es un total sin desglose y el orden de extremos en el cierre puede diferir del de la apertura.
- Las fechas Unix de 10, 13, 16 o 19 cifras se convierten a UTC. Se incorpora el desplazamiento horario explícito a fechas y horas compatibles. En ausencia de zona o año se conserva el texto, sin suponer la ubicación del dispositivo. Si cambia un `timestamp` nativo, el valor anterior queda en `timestamp_original`.
- El lector admite UTF-8 y UTF-16 LE o BE con BOM. El texto raw excluye el BOM y el final de línea exterior. Se omiten las líneas vacías, cabeceras y metadatos W3C. El archivo de origen es la referencia para comparar bytes.
- Límite de 16 MiB por registro, 4096 campos nativos y 64 niveles de JSON o XML. El índice del caso aplica además sus límites sobre las columnas combinadas. Los errores de lectura, de estructura reconocida o del consumidor interrumpen la importación.
- Un mensaje desconocido de Cisco, un texto sin atributos, una plantilla syslog personalizada o una versión que altere la disposición de columnas puede quedarse solo con el raw, campos parciales o posiciones numeradas. En CSV sin cabecera, una primera fila íntegramente textual puede confundirse con etiquetas. El detector de tipo se aplica por archivo. Conviene separar formatos distintos antes de importarlos.
- No se han certificado versiones de firmware con volcados de equipos. Las bases binarias propietarias, las capturas PCAP y los formatos de configuración de los equipos quedan fuera de este lector. Para esas fuentes hace falta una exportación de eventos legible. Consulta los [límites de contenedores](../../docs/LIMITES.md#contenedores-de-registros) para ZIP, GZip, 7z, RAR y XLSX.

## Comprobación con muestras públicas de laboratorio

Esta tabla conserva las fuentes, los recuentos y las huellas SHA-256 del [ensayo histórico con 17 muestras de Elastic](../../docs/VERIFICACION.md#exportaciones-de-laboratorio). Las [pruebas actuales de Rust](../../src/firewall/tests.rs) utilizan muestras sintéticas del repositorio. Para comparar versiones, registra por separado los recuentos obtenidos con los originales verificados.

Se descargaron 17 archivos de texto (649 663 bytes) de [elastic/integrations, revisión 2719e5ef330b](https://github.com/elastic/integrations/tree/2719e5ef330bf608eab5e2aaac878b8448051a35). Se comprobó el [aviso de licencia del repositorio](https://github.com/elastic/integrations/blob/2719e5ef330bf608eab5e2aaac878b8448051a35/LICENSE.txt), que establece [Elastic License 2.0](https://github.com/elastic/integrations/blob/2719e5ef330bf608eab5e2aaac878b8448051a35/licenses/Elastic-2.0.txt) por defecto. No se encontraron avisos alternativos al inicio de estas muestras ni archivos de licencia en sus subárboles. Los originales se usaron fuera del proyecto y no se distribuyen aquí.

Se calculó SHA-256 sobre los bytes descargados antes de interpretarlos. Se contó cada línea física no vacía, se comprobó su coincidencia con `Event.Raw` sin terminador y `Event.Line`, y se comparó `Vendor` con la integración de origen. Las tres comprobaciones coinciden en los 1448 registros. Las últimas columnas cuentan registros con ambas direcciones aceptadas por `netip.ParseAddr`, acción no vacía y marca temporal no vacía. Miden presencia. La exactitud de cada valor y su interpretación temporal requieren contrastar el evento original.

| Integración | Muestra original | Líneas | Par IP | Acción | Fecha | SHA-256 |
|---|---|---:|---:|---:|---:|---|
| fortinet_fortigate | [test-fortinet-6-2.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/fortinet_fortigate/data_stream/log/_dev/test/pipeline/test-fortinet-6-2.log) | 57 | 37 | 52 | 57 | `6bc2d9721c7b386ce2c499ab3bb50e08845625b78ae0076730a02ca6929ed8e6` |
| fortinet_fortigate | [test-fortinet-7-4.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/fortinet_fortigate/data_stream/log/_dev/test/pipeline/test-fortinet-7-4.log) | 82 | 47 | 70 | 82 | `ef04aa4d229c924ee2a0fd44923cbe412392ea40a37b083ba756857d7a671d97` |
| fortinet_fortigate | [test-fortinet-kv-edge.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/fortinet_fortigate/data_stream/log/_dev/test/pipeline/test-fortinet-kv-edge.log) | 2 | 0 | 2 | 2 | `d1f5f89c0c8efd77a604970786364a9df3b047d4da748f310b93197cdf40d40f` |
| panw | [test-panw-panos-traffic-sample.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/panw/data_stream/panos/_dev/test/pipeline/test-panw-panos-traffic-sample.log) | 208 | 208 | 208 | 208 | `496ba1b7a1d9804ea5453f9b1a54de7c72063b380bc8783da7d65602984f45ef` |
| panw | [test-panw-panos-threat-sample.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/panw/data_stream/panos/_dev/test/pipeline/test-panw-panos-threat-sample.log) | 219 | 219 | 219 | 219 | `b697b9a427b9d5b248d68d35eaa1713cf93c8f578a948d55c352d9119c38c7fe` |
| panw | [test-panw-panos-globalprotect-sample.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/panw/data_stream/panos/_dev/test/pipeline/test-panw-panos-globalprotect-sample.log) | 12 | 0 | 12 | 12 | `37aa409f231e873d22f562247d3f391f24661baa10ea220e6af02533f2a08e64` |
| checkpoint | [test-checkpoint.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/checkpoint/data_stream/firewall/_dev/test/pipeline/test-checkpoint.log) | 53 | 25 | 44 | 53 | `2240390d90756f5160f34fd02ecb2670965a29594b3fa20e34dcb159b505cf3c` |
| checkpoint | [test-r81x.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/checkpoint/data_stream/firewall/_dev/test/pipeline/test-r81x.log) | 21 | 7 | 15 | 21 | `8a4496f0ba850d2d85dc8434bf3fe0266b98829cfc1c0d56a14603caf5856ad4` |
| checkpoint | [test-r80x.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/checkpoint/data_stream/firewall/_dev/test/pipeline/test-r80x.log) | 2 | 0 | 2 | 2 | `5f6e7c985cd4387f45a758300ea0277e55df205790587379f8b7f42dbd807aaf` |
| watchguard_firebox | [test-traffic.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/watchguard_firebox/data_stream/log/_dev/test/pipeline/test-traffic.log) | 221 | 221 | 221 | 221 | `10b8d8e4f4d1ef8d07c6be400f982d9d0a7c36f9997dabb77cf45e59e4be8348` |
| watchguard_firebox | [test-traffic-fqdn.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/watchguard_firebox/data_stream/log/_dev/test/pipeline/test-traffic-fqdn.log) | 4 | 4 | 4 | 4 | `b6830ecf91d6931a7395fd2a0f4d821f6d427286c6a0fc81241609be7c379dd1` |
| sonicwall_firewall | [test-general.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/sonicwall_firewall/data_stream/log/_dev/test/pipeline/test-general.log) | 38 | 35 | 12 | 38 | `9a5aae68071b97e10e0f4fa694cf36c76ca84a3204b017ab98c88174899eae71` |
| sonicwall_firewall | [test-sonicos70-aws.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/sonicwall_firewall/data_stream/log/_dev/test/pipeline/test-sonicos70-aws.log) | 146 | 146 | 146 | 146 | `7bf2450fb105f4181374a7875cec4c6eaf9322479c0147643064ff017a169ef4` |
| sophos | [test-xg-firewall-new.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/sophos/data_stream/xg/_dev/test/pipeline/test-xg-firewall-new.log) | 50 | 50 | 50 | 50 | `d45c19ac090e93c845a8edac5b2b570e16bc2dc935606bced72fee20623f09c1` |
| juniper_srx | [test-flow.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/juniper_srx/data_stream/log/_dev/test/pipeline/test-flow.log) | 31 | 31 | 31 | 31 | `44681891ec7aaa2ac122ba8cc39b2b79b3ad34d2bace307b7988ce5857174085` |
| pfsense | [test-pfsense-bsd.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/pfsense/data_stream/log/_dev/test/pipeline/test-pfsense-bsd.log) | 20 | 20 | 20 | 20 | `50305fde1c67622d7738e467a736a5cc3bee157ea1007bf0273e58fa3678ab1a` |
| cisco_asa | [test-asa.log](https://raw.githubusercontent.com/elastic/integrations/2719e5ef330bf608eab5e2aaac878b8448051a35/packages/cisco_asa/data_stream/log/_dev/test/pipeline/test-asa.log) | 282 | 188 | 269 | 279 | `0fc3d2cd58d0d67a08efcc09ad95d55249347cb9f2e4dd8668fa6cce644a7cbd` |
| **Total** | **17 archivos** | **1448** | **1238** | **1377** | **1445** | |

La primera pasada identificó 1427 fabricantes, 1008 pares de IP y 1058 acciones. Se añadieron pruebas sintéticas para los patrones observados en el laboratorio.

- WatchGuard envía por syslog un orden distinto al del monitor. Se ajustaron las posiciones de interfaces, longitudes, protocolos y extremos, con o sin metadatos FQDN. Se extrajeron los 225 pares de IP.
- Palo Alto THREAT incluyó comillas fuera de la sintaxis CSV estricta en las líneas 77 a 79. Se conserva el raw y se señala `parse_warning=nonstandard_csv_quotes`. Las columnas posteriores a la comilla irregular requieren revisión.
- Check Point R81 incluyó el identificador CP-GW. Juniper añadió APPTRACK. En SonicWall aparecieron ID personalizados, puertos vacíos y nombres tras la interfaz.
- En Cisco ASA se separaron los extremos reales y traducidos de NAT en `real_ip` y `mapped_ip`. Los 81 registros de traducción no se contabilizan como pares origen/destino. Los mensajes con código genérico pueden quedarse con severidad e identificador sin interpretar el cuerpo.
- Quedan 210 registros sin par IP, 71 sin acción y 3 sin marca temporal. Estas cifras se solapan. Incluyen mensajes sin esos datos, eventos de gestión y VPN, y variantes parcialmente interpretadas. En GlobalProtect se conservan las IP pública y privada por separado. Un fabricante reconocido no implica cobertura de todos sus tipos de mensaje.

## Comprobación reproducible

Desde la raíz del proyecto, con las herramientas de [instalación](../../docs/INSTALACION.md), ejecuta `cargo test --locked --lib firewall::tests` y `cargo clippy --locked --lib --tests`. Las [pruebas](../../src/firewall/tests.rs) cubren la [matriz sintética](../../src/firewall/formats.json), los esquemas PAN-OS, las líneas originales, las codificaciones, la cancelación, los archivos truncados y las hojas XLSX. Para repetir solo el ensayo de ZIP, 7z, RAR4 y RAR5 usa `cargo test --locked --lib firewall::tests::archive_members_and_truncation`.
