# Reglas locales por evento

[Cómo ejecutar las plantillas y comprobar coincidencias](../../docs/DETECCIONES.md)

Se admite texto UTF-8 de hasta 64 KiB. El [motor en Rust](../../src/analysis/rules.rs) compila la regla una vez y la evalúa por bloques del índice. Si la ejecución se interrumpe por un error, SQLite revierte los cambios y conserva los resultados anteriores. Cada coincidencia indica que el evento cumple los criterios de búsqueda. Confirma los hallazgos con el original.

## Sigma

```yaml
title: Tráfico denegado en la red de ejemplo
logsource:
  category: firewall
detection:
  seleccion:
    action: [deny, drop, block, denied]
    src_ip|cidr: 192.0.2.0/24
  condition: seleccion
```

Usa un documento YAML con `detection` y `condition`. Los nombres de campo distinguen mayúsculas y coinciden con las columnas. `raw` representa el registro completo. `logsource` es un metadato. Para restringir la búsqueda a un fabricante incluye `vendor` en la selección. Los valores ausentes se distinguen de las cadenas vacías. Pon comillas en fechas y códigos con ceros iniciales.

- Un mapa exige que se cumplan todos sus elementos. Las listas de mapas o valores admiten cualquiera. Las listas de palabras buscan en el texto completo.
- `fieldref` compara con otro campo y `fieldref|neq` exige que ambos existan y difieran. `neq` exige un campo presente que no coincida con ninguno de los valores proporcionados. Para buscar un campo ausente usa `null` por separado, sin mezclarlo en una lista.
- `cased` exige coincidencia de mayúsculas. Funciona solo o tras `contains`, `startswith` y `endswith`. Consulta la [lista oficial de modificadores](https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html).
- Se admiten comparaciones de texto sin distinguir mayúsculas, `*`, `?`, `contains`, `startswith`, `endswith`, `all` al final, `exists`, `cidr`, `gt`, `gte`, `lt`, `lte` con enteros de 64 bits y `re` con la sintaxis de [regex](https://docs.rs/regex/) de Rust y opción `i`, `m` o `s`.
- Cada condición admite hasta 2048 bytes. Se admiten paréntesis, `and`, `or`, `not`, `1 of them`, `all of them`, patrones como `1 of seleccion*` y listas de condiciones. Los cuantificadores omiten las selecciones que empiezan por `_`.
- En `cidr`, una dirección IPv4 mapeada en IPv6 se contrasta con su representación original y con la IPv4 equivalente. Por ejemplo, `::ffff:10.0.0.5` también pertenece a `10.0.0.0/8` para el filtro. Las reglas instaladas de transporte admiten `tcp` y `udp`, además de los códigos nativos 6 y 17.
- Sin correlaciones, agregaciones, tablas de equivalencias ni expansión de marcadores. Las claves superiores descriptivas se ignoran.

Consulta la [especificación de Sigma](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html). El [compilador local](../../src/analysis/sigma.rs) usa `serde_yaml` para el documento, `ipnet` para las redes y un analizador de condiciones que admite hasta 64 niveles de anidamiento. Si migras una expresión regular, comprueba los resultados con ejemplos que deban coincidir y otros que deban quedar fuera.

## YARA

```yara
rule Bloqueo {
    strings:
        $d = "deny" nocase
        $b = "block" nocase
    condition:
        any of them
}
```

LogAnalysis valida el documento con `boreal-parser` y usa [Boreal](https://docs.rs/boreal/) para comparar en memoria los bytes del registro `raw`. Una coincidencia de cualquier regla selecciona el evento. `filesize` y las posiciones se refieren al registro. Admite cadenas, `nocase`, `fullword`, literales hexadecimales, expresiones regulares compatibles con Boreal, `at` con posición literal, operadores booleanos, `any of` y `all of`. El editor admite también las formas equivalentes `1 of them` y `1 of ($x*)`. Otros umbrales numéricos quedan fuera de este subconjunto.

Por compatibilidad, LogAnalysis mantiene el límite de 512 bytes por registro cuando la regla contiene expresiones regulares o hexadecimal complejo. El análisis devuelve un error al superar ese límite. Para mensajes largos usa literales o `raw|re` en Sigma. El escaneo tiene un límite de un segundo por evento. El tamaño máximo admitido por evento es 2 097 152 bytes divididos entre el número de patrones declarados, con divisor mínimo de uno.

Se excluyen `include`, `import`, llamadas a funciones, bucles, `wide`, `xor`, `base64` y otros elementos del [lenguaje YARA](https://yara.readthedocs.io/en/stable/writingrules.html) ajenos a este subconjunto.
