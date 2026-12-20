# Guía de investigación

[Inicio](../README.md) · [Formatos de firewall](../internal/firewall/README.md) · [Detecciones](DETECCIONES.md) · [Asistente](../internal/assistant/README.md)

## Crear un caso

1. Abre **Casos → Nuevo caso** y usa un nombre que distinga la investigación. Para una prueba sin datos propios, el inicio ofrece un laboratorio sintético.
2. Pulsa **Añadir logs** o arrastra archivos al área de trabajo. Cada fuente se guarda por separado. Los ZIP, 7z y RAR4/RAR5 se abren como una sola fuente. Si falla un miembro, se descarta esa fuente completa. Si se cancela una carga múltiple, las fuentes ya confirmadas permanecen.
3. En **Fuentes** contrasta el número de eventos, el tamaño y el SHA-256 con los originales. **Ver eventos** aplica un filtro por fuente. Para un ZIP, 7z o RAR con varios archivos, o un XLSX con varias hojas, abre **Filtros**, selecciona la fuente y elige **Archivo interno u hoja**. El selector muestra la cantidad de eventos indexados de cada elemento.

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

Pulsa **Tabla** o **Raw** para alternar la presentación sin cambiar de página. **Columnas** muestra los campos disponibles en todas las fuentes. Elige los que sirvan para contrastar tu hipótesis y pulsa **Aplicar**.

En **Orden**, elige **Fecha ascendente** para combinar los eventos de todos los miembros y fuentes del caso. Los empates conservan el orden por número de evento. Los registros sin fecha aparecen al final. Cuando la primera fuente es un archivo comprimido con eventos en varios miembros, esa opción queda como predeterminada. Los casos anteriores abren con **Orden de ingesta** hasta que cambies la selección. Cada pestaña guarda su filtro y orden en el caso y en la copia exportada.

La búsqueda de texto consulta el registro raw sin distinguir mayúsculas. Los valores elegidos desde la ficha o **Filtros** se comparan por igualdad exacta. Cada campo admite un valor a la vez. Los filtros de distintos campos se combinan. Pulsa una barra para acotar el intervalo. Las horas sin zona se interpretan como UTC en la gráfica. El [documento de límites](LIMITES.md) explica las fechas incompletas.

En **Paneles → Elegir gráficos** se pueden agrupar los resultados por hasta doce campos. Pulsa una frecuencia para volver al explorador con ese valor aplicado. Para ver los hallazgos de una regla, abre **Detecciones** y sigue la [guía de reglas](DETECCIONES.md).

![Paneles por campo para el laboratorio sintético](paneles.png)

## Paneles laterales y atajos

El menú izquierdo agrupa las funciones de investigación y del caso. Pulsa el título de un grupo para plegarlo. En **Configuración** puedes cambiar el tema, la densidad de filas y la gráfica del Explorador. También puedes ajustar las columnas y los gráficos de la pestaña activa y guardar la [conexión de IA](../internal/assistant/README.md).

| Tecla | Acción |
|---|---|
| Alt + B | Alternar el menú de navegación |
| Alt + I | Abrir o cerrar el chat lateral |
| Alt + G | Mostrar los eventos relevantes |
| Ctrl + Intro o ⌘ + Intro | Desde la pregunta del chat, abrir la vista previa del envío |
| Esc | Cerrar el diálogo activo o el panel superpuesto |

El chat mantiene el borrador al plegarse. En pantallas estrechas ocupa una capa sobre el área de trabajo. La consulta requiere confirmación tras revisar la vista previa. Cambiar de caso o recargar borra la conversación y la clave. Consulta [qué se comparte](../internal/assistant/README.md).

## Exportar y restaurar

**Exportar caso** descarga un ZIP sin cifrar con los originales y un manifiesto con hashes, notas, vista, filtros y reglas. Si hay eventos relevantes se añade `marks.jsonl`. El paquete no contiene claves de API, conversación, índice SQLite ni coincidencias precalculadas.

En **Casos → Importar caso** selecciona el ZIP. Se crea una copia independiente y se reconstruye el índice. Las reglas importadas se conservan sin ejecutar. Si se añaden nuevas fuentes, repite las detecciones.

La versión 0.2 puede abrir índices y paquetes de 0.1. Los paquetes con marcas requieren 0.2. Durante la restauración se verifica cada marca contra el número de evento, el hash de la fuente, el miembro, la línea y el texto raw. Si la reconstrucción cambia esa correspondencia, la importación se interrumpe antes de publicar el caso. Conserva el ZIP original y la versión de la aplicación con que se creó.
