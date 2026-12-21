# Muestras sintéticas de FortiGate

Las muestras representan un laboratorio ficticio con direcciones IPv4 e IPv6 reservadas para documentación. Los identificadores de usuario, equipo, dominio y sesión son inventados.

| Archivo | Eventos | Cobertura |
| --- | ---: | --- |
| `fortios.txt` | 8 | Tráfico de cierre y denegación, inicio de sesión administrativo, VPN, consulta DNS, filtro web, alerta IPS en CEF y control de aplicaciones. Incluye syslog, TCP, UDP, ICMPv6 y NAT. |
| `fortios.csv` | 6 | Exportación tabular representativa con encabezados FortiOS. Incluye columnas duplicadas, celdas vacías, comas y saltos de línea entre comillas, offsets horarios y marcas de tiempo parciales. |

`TestFortiGateDataset` comprueba la cantidad de eventos, la línea física, el fabricante, los valores esperados y la diferencia entre campos vacíos y ausentes. Una fecha y hora completas conservan su zona declarada. Cuando falta una parte, `eventtime` permite reconstruir el instante si está disponible. Sin fecha ni hora ni otro reloj, se conserva la ausencia de marca temporal.

```sh
cargo test --locked --lib firewall::tests::fortigate_native_and_csv
```

El conjunto cubre familias representativas. Los modelos, versiones y exportadores pueden variar en los campos publicados.

- Estructura, convenciones de nombres y categorías. [Campos de los mensajes](https://docs.fortinet.com/document/fortigate/7.6.0/fortios-log-message-reference/357866/log-message-fields) · [Ejemplos oficiales por tipo](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/986892/sample-logs-by-log-type)
- Campos de VPN, DNS, filtro web, IPS en CEF y control de aplicaciones. [VPN](https://docs.fortinet.com/document/fortigate/7.4.4/fortios-log-message-reference/39424/39424-log-id-event-ssl-vpn-user-tunnel-up) · [DNS](https://docs.fortinet.com/document/fortigate/7.6.6/fortios-log-message-reference/54000/54000-log-id-dns-query) · [Web](https://docs.fortinet.com/document/fortigate/7.6.0/fortios-log-message-reference/13056/13056-log-id-web-ftgd-cat-blk) · [IPS en CEF](https://docs.fortinet.com/document/fortigate/7.4.9/fortios-log-message-reference/311596/ips-log-support-for-cef) · [Control de aplicaciones](https://docs.fortinet.com/document/fortigate/7.6.0/new-features/679448/application-control-support-for-generative-ai-7-6-4)
