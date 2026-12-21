# Cómo retomar un cambio sin el chat anterior

[Entrada del proyecto](../../AGENTS.md) · [Mapa por síntoma](architecture.md) · [Pruebas](testing.md)

## Averigua qué versión tienes delante

Desde la raíz, usa `git status --short`, `git diff --stat` y `git log -1 --oneline`. Comprueba los dos archivos Cargo.lock, el ejecutable que estás lanzando y el directorio de casos. Si la interfaz ignora un cambio, comprueba primero si abriste un ZIP antiguo de `dist/`, el nuevo de `dist/rust/` o el ejecutable de `target/`. Las pestañas abiertas pueden apuntar a otro puerto.

La ruta de desarrollo está en [src](../../src/), [client/src](../../client/src/) y [web](../../web/). En [internal](../../internal/) quedan las plantillas, muestras de prueba y guías por dominio. Para comparar dos versiones usa [compat.cjs](../../tests/compat.cjs) con el ejecutable anterior extraído en una carpeta temporal y el candidato actual. No añadas ejecutables ni copias de versiones anteriores al árbol de desarrollo.

## Elige la prueba que aísla el problema

| Síntoma | Primer control | Segundo control |
| --- | --- | --- |
| Una fuente se importa con menos filas | Analizador del fabricante con una línea y una entrada de archivo | Ingesta completa y lectura por miembro. Verifica línea, recuento y hash |
| El total y la tabla divergen | Repite el mismo filtro en búsqueda, resumen y selección | Compara los identificadores paginados, fechas ausentes, reloj, fase y límites |
| Desaparece una propuesta o una marca | Captura solo los identificadores sintéticos y revisiones pertinentes | Abre dos conexiones, guarda un cambio independiente y repite la operación |
| Una regla funciona solo en algunos equipos | Compara el texto y el autor de la plantilla integrada y la cobertura real de campos | Prueba el motor con campos ausentes, vacíos y tipos de contador diferentes |
| Funciona en desarrollo pero falla el portable | Extrae el ZIP en una carpeta nueva, verifica suma y arranca con `-no-browser` | Mira la descarga de `client_bg.wasm`, el tipo MIME, la consola, el permiso de ejecución y el proveedor TLS |

## Coordina cambios simultáneos

Asigna un propietario por archivo o por función compartida. Antes de repartir trabajo, fija cómo se representa una fila, qué campos son opcionales, quién escribe cada módulo y quién ejecuta las pruebas completas. Revisa las diferencias después de integrar. Ejecuta el navegador contra una copia identificada del binario para que otro proceso pueda recompilar en Windows.

Evita regenerar recursos de terceros durante una corrección. Si cambia un formato de caso, registra qué cambia en disco, cómo se detecta la versión antigua y qué ocurre si se interrumpe la actualización. Si cambia un proveedor, comprueba los datos que salen del proceso y qué se invalida al cambiar origen o modelo.

## Deja un relevo reproducible

Anota en la descripción del cambio el síntoma y el resultado esperado, las rutas tocadas, las muestras sintéticas utilizadas, los comandos y sus códigos de salida, la comprobación en navegador, los riesgos y la próxima comprobación concreta. Para las decisiones duraderas actualiza el documento correspondiente. Los datos personales y los enlaces privados de arranque quedan fuera del relevo.
