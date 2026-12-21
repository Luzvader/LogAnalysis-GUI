# Detecciones en registros de firewall

[Inicio](../README.md) · [Biblioteca local](../internal/localrules) · [Sintaxis y límites del motor](../internal/rules/README.md)

Las reglas se ejecutan en el servidor de LogAnalysis contra cada evento del caso. Funcionan sin conexión a una API de IA. Una coincidencia indica qué conviene revisar y requiere contexto antes de clasificar el evento como incidente.

## Ejecutar una regla

1. Abre un caso con registros. Para una primera prueba puedes usar el laboratorio sintético de la pantalla inicial.
2. En **Detecciones**, elige una de las 20 plantillas de **Biblioteca local**. Puedes buscar por nombre, lenguaje, campo o autor y filtrar por origen. **Solo con campos presentes en el caso** comprueba la lista de columnas del caso completo. En un caso con varias fuentes, algunas filas pueden carecer de esos campos. YARA busca en el texto original. El editor recibe una copia editable. Para probar otra regla usa **Cargar archivo**.
3. Comprueba los campos en **Explorador**. Los nombres distinguen mayúsculas y minúsculas. Por ejemplo, `dst_port` es un alias normalizado y `dstport` puede ser la clave original.
4. Adapta la regla y dale un nombre propio si quieres conservar otra variante. **Ejecutar y guardar** recorre el caso completo, aunque el explorador tuviese filtros previos. Reutilizar un nombre actualiza la regla del caso.
5. Comprueba las coincidencias en el explorador, inspecciona el raw y contrasta la línea con su fuente. Marca y clasifica los eventos que quieras recuperar más adelante.
6. Si añades fuentes, vuelve a ejecutar la detección. Al importar un ZIP se conservan las definiciones de las reglas y se requiere una ejecución explícita para reconstruir las coincidencias.

## Reglas públicas instaladas

Las 14 reglas de la comunidad se distribuyen dentro del ejecutable. No requieren descargar repositorios ni se actualizan por su cuenta. Cada archivo incluye el origen y la revisión utilizados. Conserva los autores y el enlace a la [DRL 1.1](https://github.com/SigmaHQ/Detection-Rule-License) al editar o compartir una regla. Puedes cambiar el nombre de la regla en el caso sin perder el crédito de la detección.

![Selección de reglas por origen y aviso de columnas ausentes](reglas.png)

### SigmaHQ

Las [adaptaciones](../internal/localrules/public/sigma) proceden de la [revisión 9860d0e de SigmaHQ](https://github.com/SigmaHQ/sigma/tree/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules). Cada YAML tiene un identificador nuevo y conserva la referencia al original en `related`. Los criterios se adaptaron a registros de dispositivos de red. Por ejemplo, la regla RDP original utiliza información de Zeek. El perfil de firewall reconoce el puerto, el transporte y la acción observada, sin confirmar el protocolo de aplicación ni una sesión iniciada.

| Selección | Campos necesarios | Interpretación |
| --- | --- | --- |
| [Puertos de protocolos en texto claro](../internal/localrules/public/sigma/net_firewall_cleartext_protocols.yml) | `dst_port` y `action` o, en su ausencia, `blocked` | Tráfico permitido por alguno de 16 puertos. El puerto por sí solo no demuestra que los datos circularan sin cifrar. Se omite la acción numérica 2 por depender del fabricante. |
| [RDP permitido desde redes no privadas](../internal/localrules/public/sigma/zeek_rdp_public_listener.yml) | `src_ip`, `dst_port`, `protocol`, `action` | TCP o UDP al 3389 desde una IP fuera de los prefijos excluidos. Contrasta los rangos con las redes de tu organización. |
| [Interacción externa](../internal/localrules/public/sigma/net_dns_external_service_interaction_domains.yml), [minería de Monero](../internal/localrules/public/sigma/net_dns_pua_cryptocoin_mining_xmr.yml), [resolución comodín](../internal/localrules/public/sigma/net_dns_wildcard_dns_service.yml) | `query` | Nombre consultado en DNS. Revisa herramientas autorizadas y servicios de desarrollo. Un registro de puerto 53 puede carecer del nombre. |
| [Agente de minería](../internal/localrules/public/sigma/proxy_ua_cryptominer.yml) y [rclone](../internal/localrules/public/sigma/proxy_ua_rclone.yml) | `user_agent` | Prefijos del agente HTTP. Comprueba los usos legítimos y la identidad del equipo. |
| [Acceso directo a texto compartido](../internal/localrules/public/sigma/proxy_raw_paste_service_access.yml) | `url` | Rutas concretas de servicios de publicación de texto. Hace falta que el dispositivo registre la ruta. |
| [Envío WebDAV](../internal/localrules/public/sigma/zeek_http_webdav_put_request.yml) | `method`, `user_agent`, `dst_ip` | PUT mediante WebDAV fuera de los prefijos excluidos. Contrasta la autorización y la respuesta HTTP. |

### YARA

Las [cinco firmas de signature-base](../internal/localrules/public/yara/README.md) buscan texto en cada registro. **Stratum** identifica esquemas de URI. **JNDI** y **ScreenConnect** requieren cadenas de la petición HTTP visibles en el log. **Serv-U** y **TG-3390** son indicadores históricos de 2021 y 2015. La titularidad de IP y dominios puede haber cambiado. Comprueba la fecha, la dirección y si la acción permitía el tráfico antes de atribuir un incidente.

### Probar la instalación

Abre **Explorar registros de ejemplo**. Elige **SigmaHQ** y ejecuta **Puertos de protocolos en texto claro**, de Alexandr Yampolskyi, SOC Prime y Tim Shelton. La demo tiene 188 coincidencias. Cambia a **signature-base**, selecciona **URI de minería Stratum**, de Florian Roth (Nextron Systems), y comprueba la única fila resultante. La URI usa un dominio ficticio. Ninguna regla establece una conexión de red.

**Casos anteriores a 0.3.** Los índices existentes se conservan. Si el caso no incluye los [nuevos alias](../internal/firewall/README.md#convenciones-y-límites), cambia la regla para usar los campos originales o exporta el ZIP e impórtalo en un caso nuevo. Esto vuelve a procesar los registros y requiere espacio para la copia. Comprueba primero el espacio disponible.

## Plantillas propias de LogAnalysis

| Regla editable | Criterio | Revisiones habituales |
|---|---|---|
| [Denegaciones de red](../internal/localrules/denied.yml) · Sigma | Acciones de bloqueo o rechazo, incluidas `deny`, `drop` y `reject`. | Tráfico detenido conforme a la política. Un bloqueo aislado puede ser normal. |
| [Acceso remoto permitido](../internal/localrules/remote.yml) · Sigma | Acción permitida y TCP a 22, 3389 o 5900, o UDP a 3389. | Administración autorizada, túneles y servicios que compartan puertos. Se exige el protocolo. |
| [Sesión de gran volumen](../internal/localrules/volume.yml) · Sigma | Un registro con al menos 104 857 600 bytes (100 MiB). | Copias de seguridad y actualizaciones. El contador puede sumar ambos sentidos. |
| [SMB fuera de redes privadas](../internal/localrules/smb.yml) · Sigma | TCP permitido al puerto 445 desde una dirección privada hacia una dirección fuera de las exclusiones. | Almacenamiento en la nube y redes corporativas con direcciones públicas. |
| [DNS fuera de redes privadas](../internal/localrules/dns.yml) · Sigma | Tráfico permitido por TCP o UDP a 53 o 853 desde una dirección privada hacia una dirección fuera de las exclusiones. | Reenviadores y resolutores públicos aprobados. Otros transportes, como DNS sobre HTTPS, requieren criterios propios. |
| [Fallos de autenticación](../internal/localrules/auth.yar) · YARA | Frases inglesas de fallo de acceso en el raw sin distinguir mayúsculas. | Errores de usuario, mensajes de prueba y texto citado. Revisa traducciones y vocabulario del dispositivo. |

Las dos plantillas con redes usan RFC 1918 y direcciones locales únicas de IPv6 como orígenes privados. Excluyen como destino esos rangos, las direcciones de bucle local y las de enlace local. Ajusta `excluded` a tus rangos y resolutores. El puerto solo orienta sobre el servicio. Verifica las direcciones antes y después de NAT y la política que permitió el tráfico.

## Adaptar Sigma al caso

La siguiente selección busca cambios en el campo de origen cuando una exportación incluye la dirección original y su traducción. Sustituye `translated_src_ip` por el nombre exacto de la columna de tu dispositivo.

```yaml
title: Cambio de dirección de origen
logsource:
    category: firewall
detection:
    translated:
        src_ip|fieldref|neq: translated_src_ip
    condition: translated
```

- `fieldref` compara dos campos presentes del mismo registro. La combinación con `neq` exige que sean distintos. Una lista en `action|neq` excluye todos sus valores y exige que exista `action`.
- `cased` distingue mayúsculas. Las comparaciones ordinarias las ignoran. Para comparar con el registro completo puedes usar `raw|contains`.
- `logsource` es descriptivo. Para limitar un análisis a un fabricante, añade `vendor` a la selección. Los valores ausentes, los vacíos y el valor literal cero tienen significados distintos.
- Se admite un documento Sigma por ejecución. Las correlaciones entre eventos, los umbrales de frecuencia y los modificadores ajenos al [subconjunto disponible](../internal/rules/README.md) requieren otro análisis. Una regla puede compilar y devolver cero coincidencias si los nombres o valores de sus campos difieren de los de la fuente.

## Validación reproducible

Desde la raíz del proyecto, con los [requisitos de compilación](INSTALACION.md), ejecuta las pruebas sintéticas del motor en Rust.

```sh
cargo test --locked --lib analysis::rules::
cargo test --locked --lib analysis::sigma::
```

La [biblioteca y el evaluador](../src/analysis/rules.rs) compilan las 20 plantillas, comprueban su autoría y verifican los límites de YARA. La prueba `matches_survive_failed_replacement` escribe un caso temporal y comprueba que un error durante la evaluación mantiene las coincidencias anteriores. Las [pruebas de Sigma](../src/analysis/sigma.rs) distinguen los campos ausentes de los vacíos y cubren modificadores, condiciones y documentos inválidos. La [prueba de navegador](../tests/ui.cjs) recorre la demo y ejecuta detecciones desde el editor.

## Resultados históricos anteriores a la migración

Las cifras siguientes corresponden a comprobaciones de la versión anterior. Para comparar motores, repite el análisis con los mismos registros y revisiones de las reglas. Las pruebas de Cargo anteriores usan datos sintéticos y no descargan los conjuntos externos.

Los 14 YAML pasaron el [esquema oficial de detecciones](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/json-schema/sigma-detection-rule-schema.json) con jsonschema 4.26.0 y se analizaron por separado con [pySigma](https://github.com/SigmaHQ/pySigma) 2.5.0. Se cruzaron 48 eventos con las nueve adaptaciones de SigmaHQ, con 22 positivos y 410 negativos. Se cruzaron 15 eventos con las cinco reglas YARA. YARA 4.5.4 y el motor de LogAnalysis coincidieron en los 9 positivos y los 66 negativos. La aplicación no necesita Python.

| Plantilla | [UCI](https://archive.ics.uci.edu/dataset/542/internet+firewall+data) · 65 532 eventos | [Muestras de Elastic](../internal/firewall/README.md) · 1448 eventos |
|---|---:|---:|
| Denegaciones de red | 27 838 | 364 |
| Acceso remoto permitido | 0 | 1 |
| Sesión de gran volumen | 8 | 0 |
| SMB fuera de redes privadas | 0 | 0 |
| DNS fuera de redes privadas | 0 | 51 |
| Fallos de autenticación | 0 | 0 |
| Puertos de protocolos en texto claro · Alexandr Yampolskyi, SOC Prime, Tim Shelton | 4306 | 46 |
| Otras 13 reglas de la comunidad | 0 | 0 |

Los resultados pueden solaparse. En UCI hubo 14 987 acciones `deny` y 12 851 `drop`. Aunque 237 eventos aceptados tenían uno de los puertos de acceso remoto de la plantilla, el CSV carece de protocolo. En las 17 muestras de Elastic se contrastaron los identificadores devueltos por la API con filtros independientes sobre los campos extraídos y el raw. Estas comprobaciones miden coincidencias, sin evaluar la tasa de incidentes reales.

Como control adicional se probaron ocho originales de [SigmaHQ](https://github.com/SigmaHQ/sigma/tree/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/network). Este control utilizó los YAML originales por separado.

- Siete reglas de [FortiGate](https://github.com/SigmaHQ/sigma/tree/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/network/fortinet/fortigate), de Marco Pedrinazzi (@pedrinazziM, InTheCyber).
- [Cleartext Protocol Usage](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/network/firewall/net_firewall_cleartext_protocols.yml), de Alexandr Yampolskyi, SOC Prime y Tim Shelton.

Cada YAML se probó con los mismos 15 registros sintéticos. Las 120 comparaciones dieron las nueve coincidencias y 111 descartes previstos. En las muestras de Elastic, la regla de protocolos obtuvo cinco coincidencias y las de configuración de FortiGate ninguna. Ese resultado depende del tipo de evento y de los campos disponibles.

El control histórico utilizó el [ZIP de UCI](https://archive.ics.uci.edu/static/public/542/internet+firewall+data.zip) y verificó las huellas de los YAML originales. Las variables `LOGANALYSIS_UCI` y `LOGANALYSIS_SIGMAHQ` pertenecían a aquella batería de pruebas.
