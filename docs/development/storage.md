# Formato de caso y recuperación

[Arquitectura](architecture.md) · [Pruebas](testing.md) · [Guía del analista](../CASOS.md)

## Antes de cambiar el índice

Cierra el servidor y copia el directorio completo del caso, incluidos los archivos auxiliares de SQLite si existen. Conserva la copia inicial sin abrir. Usa una segunda copia con `-data` apuntando a su directorio padre. Abrir un índice antiguo puede crear tablas o completar la cronología. Importar un ZIP en una carpeta nueva permite contrastar los lectores sin reemplazar el caso anterior.

Cada directorio de caso tiene un ID de 26 caracteres de base32 en minúsculas. [db.rs](../../src/db.rs) valida el ID antes de abrir `index.db`. Cada original se conserva en `<ID de fuente>.bin`. El nombre del fichero recibido es metadato. Los casos y las exportaciones carecen de cifrado propio. Mantén privados los directorios de trabajo y los archivos temporales.

| Tabla | Responsabilidad | Invariante |
| --- | --- | --- |
| `info` | Nombre, fecha UTC y vista JSON en BLOB | La pestaña activa refleja columnas, gráficos, filtro, orden y modo Raw |
| `sources`, `fields` | Fuentes en orden de alta y catálogo de columnas | El SHA-256 corresponde a los bytes recibidos, antes de descomprimir |
| `blocks`, `cols` | Tramos contiguos de eventos por fuente y miembro | `first` empieza en 1. La posición dentro del bloque es relativa a ese valor |
| `timeline`, `timeline_complete` | Segundo, nanosegundo e ID de desempate | Sin fecha se ordena al final. La versión vigente de la cronología es 2 |
| `matches`, `runs` | Máscara por regla y bloque, cobertura y total | Solo se usa una ejecución cuyo `upto` coincide con los eventos actuales |
| `marks` | Categoría, nota y huella | Se rechaza una marca que al reconstruir apunte a un evento distinto |

La huella de marca concatena ID de evento, SHA-256 de la fuente, miembro, número de línea y texto original decodificado con el byte cero entre campos. El ID de fuente puede cambiar al importar. El orden de alta y la numeración física son relevantes.

## Columnas y compatibilidad

[El indexador](../../src/db/index.rs) conserva `raw`, `line` y `ts`. Las claves de campo llevan un prefijo `f`. Cada celda empieza con un entero de longitud variable sin signo. Cero indica ausencia, uno indica una cadena vacía y el resto codifica la longitud UTF-8 más uno. Las ausencias finales pueden quedar implícitas. El [lector](../../src/db/codec.rs) entiende Snappy y las extensiones de repetición de S2. El escritor genera bloques Snappy compatibles con la referencia.

Un bloque se cierra al cambiar de miembro o al alcanzar un umbral de filas, bytes o celdas. La proyección debe incluir las dependencias de alias antiguos. En PAN el mismo campo numerado puede tener otro significado según el tipo de la fila. Compara los nombres expuestos por `info` con los datos que devuelven `project` y `rows`. Una lectura antigua puede ofrecer menos campos que una reconstrucción.

## Publicación y concurrencia

- Crear o importar prepara un directorio temporal dentro de la raíz, cierra la base y cambia el nombre al finalizar. Una restauración con errores se descarta.
- Añadir copia y sincroniza la fuente, valida su hash si procede, adquiere una transacción de escritura y construye el índice. Si la confirmación falla, se retira la copia publicada. Ante una interrupción física, investiga cualquier fichero huérfano sobre una copia antes de decidir qué hacer.
- El progreso indica filas procesadas. La confirmación de `add` establece qué fuente se ha incorporado. En un lote, las fuentes ya confirmadas sobreviven a la cancelación de las siguientes.
- Una modificación parcial compara los valores anteriores con la vista almacenada dentro de la transacción. Si otro cambio afecta a ese dato, vuelve a leer la vista y revisa la propuesta. Evita reintentar un guardado completo con una instantánea antigua.

## Formatos de descarga

| Uso | Entradas | Comprobación |
| --- | --- | --- |
| Caso v1 | `manifest.json`, `sources/<ID>` | Sin marcas. Valida nombres, tamaño, número de entradas y SHA-256 |
| Caso v2 | Las de v1 más `marks.jsonl` | Marcas ordenadas y únicas. Se recalcula cada huella |
| Selección | `eventos.jsonl`, `criterios.json` | Orden de ingesta y fuentes necesarias. Excluye notas, vista completa y archivos originales |

[transfer.rs](../../src/db/transfer.rs) genera el ZIP en un archivo temporal y lo sirve una vez completadas las verificaciones. Reserva espacio para la copia. La selección puede incluir texto original sensible. El restaurador vuelve a analizar los originales y reasigna ID de fuente en filtros, tramos de reloj y correlaciones. Las reglas importadas esperan ejecución expresa.

Para comprobar una evolución, ejecuta [storage.rs](../../tests/storage.rs) y [compat.cjs](../../tests/compat.cjs) en ambos sentidos. Añade un caso mínimo que falle con la versión anterior del cambio. Documenta el alcance si un formato nuevo requiere reconstruir desde los originales.
