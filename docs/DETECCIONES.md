# Detecciones en registros de firewall

[Inicio](../README.md) · [Biblioteca local](../internal/localrules) · [Sintaxis y límites del motor](../internal/rules/README.md)

Las reglas se ejecutan en el servidor de LogAnalysis contra cada evento del caso. Funcionan sin conexión a una API de IA. Una coincidencia indica qué conviene revisar y requiere contexto antes de clasificar el evento como incidente.

## Ejecutar una regla

1. Abre un caso con registros. Para una primera prueba puedes usar el laboratorio sintético de la pantalla inicial.
2. En **Detecciones**, selecciona **Denegaciones de red** en **Biblioteca local**. El **Editor de reglas** recibe una copia editable. Para probar una regla externa, usa **Cargar archivo** y revisa el contenido antes de ejecutarla.
3. Comprueba los campos en **Explorador**. Los nombres distinguen mayúsculas y minúsculas. Por ejemplo, `dst_port` es un alias normalizado y `dstport` puede ser la clave original.
4. Adapta la regla y dale un nombre propio si quieres conservar otra variante. **Ejecutar y guardar** recorre el caso completo, aunque el explorador tuviese filtros previos. Reutilizar un nombre actualiza la regla del caso.
5. Comprueba las coincidencias en el explorador, inspecciona el raw y contrasta la línea con su fuente. Marca y clasifica los eventos que quieras recuperar más adelante.
6. Si añades fuentes, vuelve a ejecutar la detección. Al importar un ZIP se conservan las definiciones de las reglas y se requiere una ejecución explícita para reconstruir las coincidencias.

## Qué detectan las plantillas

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

Los cinco YAML locales pasaron el [esquema oficial de detecciones](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/json-schema/sigma-detection-rule-schema.json) con jsonschema 4.26.0 y se analizaron por separado con [pySigma](https://github.com/SigmaHQ/pySigma) 2.5.0. Son comprobaciones de formato independientes del motor de LogAnalysis. La aplicación no necesita Python.

| Plantilla | [UCI](https://archive.ics.uci.edu/dataset/542/internet+firewall+data) · 65 532 eventos | [Muestras de Elastic](../internal/firewall/README.md) · 1448 eventos |
|---|---:|---:|
| Denegaciones de red | 27 838 | 364 |
| Acceso remoto permitido | 0 | 1 |
| Sesión de gran volumen | 8 | 0 |
| SMB fuera de redes privadas | 0 | 0 |
| DNS fuera de redes privadas | 0 | 51 |
| Fallos de autenticación | 0 | 0 |

Los resultados pueden solaparse. En UCI hubo 14 987 acciones `deny` y 12 851 `drop`. Aunque 237 eventos aceptados tenían uno de los puertos de acceso remoto de la plantilla, el CSV carece de protocolo. En las 17 muestras de Elastic se contrastaron los identificadores devueltos por la API con filtros independientes sobre los campos extraídos y el raw. Estas comprobaciones miden coincidencias, sin evaluar la tasa de incidentes reales.

Se probaron también ocho reglas externas de [SigmaHQ](https://github.com/SigmaHQ/sigma/tree/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/network) con autorización según la [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Las reglas externas se obtienen por separado y mantienen su autoría.

- Siete reglas de [FortiGate](https://github.com/SigmaHQ/sigma/tree/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/network/fortinet/fortigate), de Marco Pedrinazzi (@pedrinazziM, InTheCyber).
- [Cleartext Protocol Usage](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/network/firewall/net_firewall_cleartext_protocols.yml), de Alexandr Yampolskyi, SOC Prime y Tim Shelton.

Cada YAML se probó con los mismos 15 registros sintéticos. Las 120 comparaciones dieron las nueve coincidencias y 111 descartes previstos. En las muestras de Elastic, la regla de protocolos obtuvo cinco coincidencias y las de configuración de FortiGate ninguna. Ese resultado depende del tipo de evento y de los campos disponibles.

Desde la raíz, ejecuta las [pruebas locales](../internal/localrules/localrules_test.go) y la [prueba de SigmaHQ](../internal/rules/sigmahq_test.go).

```sh
go test -count=1 -v ./internal/localrules ./internal/rules
```

Para activar las comprobaciones opcionales, define `LOGANALYSIS_UCI` con la ruta al [ZIP de UCI](https://archive.ics.uci.edu/static/public/542/internet+firewall+data.zip) y `LOGANALYSIS_SIGMAHQ` con una carpeta que contenga los ocho archivos `.yml` originales de los enlaces anteriores, sin cambiar nombres ni finales de línea. Las pruebas verifican los hashes. Sin esas variables se omiten los conjuntos externos y las pruebas sintéticas siguen activas.
