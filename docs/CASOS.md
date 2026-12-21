# Guía de investigación

[Inicio](../README.md) · [Formatos de firewall](../internal/firewall/README.md) · [Detecciones](DETECCIONES.md) · [Asistente](../internal/assistant/README.md)

## Crear un caso

1. Abre **Casos → Nuevo caso** y usa un nombre que distinga la investigación. Para una prueba sin datos propios, el inicio ofrece un laboratorio sintético.
2. Pulsa **Añadir logs** o arrastra archivos al área de trabajo. Comprueba la lista y los tamaños antes de confirmar. El navegador solo puede enumerar los ficheros que recibió del selector. Sigue la copia y el recuento provisional del caso mientras se indexa. Consulta **Resumen de carga** para verificar éxitos, errores y pendientes. Cada fuente se guarda por separado. Los ZIP, 7z y RAR4/RAR5 se abren como una sola fuente. Si falla un miembro, se descarta esa fuente completa. Si se cancela una carga múltiple, las fuentes ya confirmadas permanecen.
3. En **Fuentes** contrasta el número de eventos, el tamaño y el SHA-256 con los originales. **Ver eventos** aplica un filtro por fuente. Para un ZIP, 7z o RAR con varios archivos, o un XLSX con varias hojas, usa el botón **Fuente** y elige **Archivo interno u hoja**. El selector muestra la cantidad de eventos indexados de cada elemento.

Para investigar dos proyectos a la vez, abre el selector de casos y usa Ctrl + clic o ⌘ + clic sobre el segundo. Cada caso conserva su vista. Evita editar la misma vista en dos pestañas, ya que prevalece la última escritura.

## Recuperar un hallazgo

El icono a la izquierda de la fila guarda el evento como **Por revisar**. También puedes abrir la fila con un clic o Intro y marcarla directamente desde su ficha. Allí se ven la fuente, el miembro del archivo si corresponde, la línea, el registro raw y sus campos.

![Ficha de un evento sintético marcado como sospechoso](marcas.png)

- **Clasificación** permite seleccionar Por revisar, Sospechoso, Confirmado, Descartado o Contexto. También puedes escribir una categoría propia. El límite es de 96 bytes UTF-8.
- **Nota del evento** sirve para anotar el motivo, una hipótesis o una referencia a otro hallazgo. Pulsa **Actualizar marca** para guardar. El límite del servidor es de 4096 bytes UTF-8.
- **Relevantes** reúne las marcas de todas las fuentes del caso. Al entrar se retiran los filtros anteriores. Usa el selector de clasificación y la búsqueda para acotar la lista. Los paneles y el chat utilizan la selección activa.
- **Quitar marca** elimina la clasificación y la nota de ese evento. El registro original permanece disponible. Usa la categoría Descartado cuando quieras conservar la justificación.
- **Notas** guarda el resumen general de la investigación, separado de las fichas individuales.

## Explorar y comparar

Pulsa **Tabla** o **Raw** para alternar la presentación sin cambiar de página. **Columnas** muestra los campos disponibles en todas las fuentes. Usa los controles encima de la gráfica para avanzar de página, elegir el orden o seleccionar entre 25 y 500 registros por página. El listado tiene desplazamiento propio. **Solo registros** retira temporalmente los paneles y **Paginación** pliega sus controles. El número de evento es global. Las columnas Archivo, Miembro y Línea y la acción de copiar referencia identifican la ubicación original y el SHA-256 de la fuente. En una consulta larga puedes ver filas parciales y cancelar la búsqueda y el recuento. El orden por un reloj derivado necesita examinar toda la selección antes de confirmar la primera página.

En **Orden**, elige **Fecha ascendente** para combinar los eventos de todos los miembros y fuentes del caso. Los empates conservan el orden por número de evento. Los registros sin fecha aparecen al final. Cuando la primera fuente es un archivo comprimido con eventos en varios miembros, esa opción queda como predeterminada. Los casos anteriores abren con **Orden de ingesta** hasta que cambies la selección. Cada pestaña guarda su filtro y orden en el caso y en la copia exportada.

La búsqueda de texto consulta el registro raw sin distinguir mayúsculas. Desde una ficha se filtra por valor exacto. **Campos** añade listas, comparadores e intervalos numéricos. Los criterios se combinan. Elegir un conjunto de bloqueos incluye las acciones visibles para cada fabricante. Un filtro literal `deny` deja fuera `drop`.

En **Tiempo** elige la fecha del evento, generación, recepción, inicio o cierre. Ajusta la zona mediante un desplazamiento UTC fijo y elige si el segundo superior se incluye. Sin información de zona se toma UTC. Las correcciones por fuente se suman en segundos, con tramos de inicio incluido y fin excluido. No modifican el original. Si cambia el horario estacional, define tramos separados. El segundo cero de Unix representa un extremo abierto por compatibilidad. La columna adicional muestra el instante de consulta.

**Correlacionar este evento** busca candidatos en ambos sentidos por IP, puertos y protocolo cuando está disponible. Ajusta fuente, ventana y extremos NAT. Se puede exigir la misma sesión, cuyo identificador puede variar entre sensores. Comprueba los avisos de ambigüedad y las referencias antes de atribuir una conexión.  El [documento de límites](LIMITES.md) explica las fechas incompletas.

En **Tráfico por pareja de IP** selecciona Total, Enviados o Recibidos. Un contador medido de cero se distingue de una métrica sin datos. Las barras representan sumas. Se muestran las primeras 50 parejas y la ventaja del primer puesto. A partir de 250.000 parejas, la clasificación utiliza archivos temporales de IP y contadores. El grupo A queda vinculado a la pestaña mientras esté abierta. Ajusta los filtros para comparar B con A.

**Todos los registros** puede sumar duplicados, observaciones de distintos sensores y actualizaciones intermedias. **Cierres únicos por sensor** conserva un ejemplar de cada cierre con texto Raw idéntico en el sensor elegido. Si no consta el equipo se separa por fuente. Consulta las referencias excluidas. Esta estimación no une cierres diferentes ni elimina los originales. **Campos → Fase de la sesión** permite revisar inicios, intermedios, cierres y eventos sin fase reconocida. Hay cobertura para PAN TRAFFIC, FortiOS, Sophos, Cisco ASA y Juniper en los formatos admitidos.

En **Paneles → Elegir gráficos** se pueden agrupar los resultados por hasta doce campos. Pulsa una frecuencia para volver al explorador con ese valor aplicado. Para ver los hallazgos de una regla, abre **Detecciones** y sigue la [guía de reglas](DETECCIONES.md).

![Paneles por campo para el laboratorio sintético](paneles.png)

## Paneles laterales y atajos

El menú izquierdo agrupa las funciones de investigación y del caso. Pulsa el título de un grupo para plegarlo. En **Configuración** puedes cambiar el tema, la densidad de filas y la gráfica del Explorador. También puedes ajustar las columnas y los gráficos de la pestaña activa y guardar la [conexión de IA](../internal/assistant/README.md).

| Tecla | Acción |
|---|---|
| Alt + B | Alternar el menú de navegación |
| Alt + I | Abrir o cerrar el chat lateral |
| Alt + G | Mostrar los eventos relevantes |
| Ctrl + Intro o ⌘ + Intro | Enviar la pregunta del chat |
| Esc | Cerrar el diálogo activo o el panel superpuesto |

El chat mantiene el borrador al plegarse. En pantallas estrechas ocupa una capa sobre el área de trabajo. Pulsa **Enviar** para consultar al proveedor configurado. El chat muestra **Pensando…** y permite cancelar la solicitud. Cambiar de caso borra la conversación. Recargar también borra la clave. [Qué se comparte](../internal/assistant/README.md).

## Exportar y restaurar

**Exportar selección** descarga un ZIP sin cifrar con las filas filtradas en orden de ingesta (`eventos.jsonl`) y `criterios.json`. Omite las notas privadas. Para restaurar un caso se necesita la exportación completa.

**Exportar caso** descarga un ZIP sin cifrar con los originales y un manifiesto con hashes, notas, vista, filtros y reglas. Si hay eventos relevantes se añade `marks.jsonl`. El paquete no contiene claves de API, conversación, índice SQLite ni coincidencias precalculadas.

En **Casos → Importar caso** selecciona el ZIP. Se crea una copia independiente y se reconstruye el índice. Las reglas importadas se conservan sin ejecutar. Cada pestaña que dependía de ellas queda pendiente hasta que abras **Revisar en Detecciones** y ejecutes explícitamente la regla, o quites el filtro para ampliar el alcance. Junto al botón se distingue la cobertura de la selección de la ejecución sobre todo el caso. Si se añaden nuevas fuentes, repite las detecciones.

La versión 0.2 puede abrir índices y paquetes de 0.1. Los paquetes con marcas requieren 0.2. Durante la restauración se verifica cada marca contra el número de evento, el hash de la fuente, el miembro, la línea y el texto raw. Si la reconstrucción cambia esa correspondencia, la importación se interrumpe antes de publicar el caso. Conserva el ZIP original y la versión de la aplicación con que se creó.
