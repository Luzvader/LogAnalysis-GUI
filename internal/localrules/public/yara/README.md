# YARA para registros de red

Las cinco reglas proceden de [Neo23x0/signature-base, revisión a64d708](https://github.com/Neo23x0/signature-base/tree/a64d7083c60480dac8771b5b8ed3f156c193d93c). Conservan la [Detection Rule License 1.1](LICENSE). Cada archivo incluye enlaces al original y a la licencia. Las variantes de LogAnalysis llevan el prefijo `FW_` y conservan el identificador original en `upstream_id`.

**Las coincidencias son pistas para revisión.** YARA busca en el texto de un único registro, incluidos posibles comentarios y mensajes de bloqueo. Los indicadores históricos pueden haber cambiado de titular. Antes de atribuir actividad, comprueba cuándo ocurrió, la dirección del tráfico, la acción del firewall y el campo exacto donde apareció el texto.

| Regla y procedencia | Qué necesita el registro | Adaptación |
| --- | --- | --- |
| [Serv-U](servu.yar) · [original de 2021](https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/yara/yara_mixed_ext_vars.yar#L355-L372) | Una de cinco direcciones IPv4 históricas en origen, destino u otro campo. | Se retiró la condición sobre el nombre del archivo. |
| [Threat Group 3390](tg3390.yar) · [original de 2015](https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/yara/apt_threatgroup_3390.yar#L204-L323) | Nombre de host visible en DNS, SNI, HTTP o texto libre. Los puntos y guiones pueden delimitar una palabra dentro de un dominio más largo. | Se conservaron 76 dominios, se omitieron direcciones IP y correos, y se sustituyó el requisito de cabecera PE por una búsqueda con `nocase fullword`. |
| [Stratum](stratum.yar) · [original de 2018, revisado en 2021](https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/yara/pua_cryptocoin_miner.yar#L2-L18) | URI explícita de minería Stratum sobre TCP o UDP. El puerto por sí solo resulta insuficiente. | Solo se conservan los dos esquemas URI, sin distinguir mayúsculas. Se retiraron las etiquetas y se expresó el umbral en bytes. |
| [JNDI](jndi.yar) · [original de 2021](https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/yara/expl_log4j_cve_2021_44228.yar#L16-L49) | Ruta visible en el registro web o del proxy. Se excluye el marcador HTML de la regla original. | Se conserva el cuerpo original. |
| [ScreenConnect](screenconnect.yar) · [original de 2024](https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/yara/expl_connectwise_screenconnect_vuln_feb24.yar#L3-L18) | Petición HTTP con espacio, método y ruta consecutivos, como en IIS. Si el proxy separa los campos, la cadena puede faltar. | Se conserva el cuerpo original. |

Florian Roth (Nextron Systems) es el autor de las cuatro primeras reglas. La quinta acredita a Huntress DE&TH Team (modified by Florian Roth). Conserva los créditos al distribuir reglas o comunicar coincidencias.

## Comprobación

En el [ensayo de la versión 0.3](../../../../docs/VERIFICACION.md#biblioteca-y-casos) se cruzaron las cinco reglas con 15 eventos sintéticos de más de 1 KiB. Las 9 coincidencias y los 66 resultados negativos se contrastaron también con YARA 4.5.4. Las cadenas de estas reglas son literales. Consulta los [límites del motor](../../../rules/README.md#yara) para otras expresiones.

Las [pruebas actuales de Rust](../../../../src/analysis/rules.rs) comprueban la compilación, autoría y coincidencias de la biblioteca con un evento sintético. También cubren las condiciones y expresiones admitidas por el motor. Ejecuta desde la raíz con los [requisitos de compilación](../../../../docs/INSTALACION.md#ejecutar-desde-el-código-fuente).

```sh
cargo test --locked --lib analysis::rules::tests::library_rules
cargo test --locked --lib analysis::rules::tests::checked_yara
```
