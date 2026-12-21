# Importar XLSX

El [lector XLSX en Rust](../../src/firewall/workbook.rs) convierte cada fila de la hoja en texto CSV UTF-8 para el [lector de firewalls](../firewall/README.md). Se sigue el orden del libro, incluidas las hojas ocultas. La primera fila con datos debe contener los nombres de las columnas. La aplicación conserva el archivo XLSX original. La vista raw y los números de línea corresponden al CSV derivado. Se contabilizan las líneas en blanco entre filas dispersas y las celdas con saltos de línea pueden ocupar varias líneas de CSV.

El lector admite la [estructura SpreadsheetML habitual](https://learn.microsoft.com/en-us/office/open-xml/spreadsheet/structure-of-a-spreadsheetml-document), [cadenas compartidas](https://learn.microsoft.com/en-us/office/open-xml/spreadsheet/working-with-the-shared-string-table), texto enriquecido e inline y valores de celda almacenados. Las fechas numéricas conservan el número de serie de Excel, sin aplicar estilos ni inferir zona horaria. Para búsquedas temporales exporta las marcas de tiempo como texto ISO 8601. Se usa el último resultado guardado de las fórmulas, que puede estar desactualizado. Las fórmulas sin resultado generan un error. No se ejecutan macros o fórmulas, ni se consultan enlaces externos.

El [lector de contenedores](../../src/firewall/archive.rs) reconoce el libro por la parte `xl/workbook.xml` del ZIP. Se rechazan libros cifrados, entradas duplicadas, relaciones de hoja externas, hojas de gráficos y libros incompatibles con la estructura habitual. El formato binario XLS queda fuera de este lector.

| Límite | Valor |
|---|---:|
| Partes ZIP | 10 000 |
| Tamaño descomprimido y CSV generado | 8 GiB cada uno |
| Metadatos de libro y relaciones | 2 MiB por parte |
| Tabla de cadenas compartidas | 128 MiB y 1 048 576 cadenas |
| Hojas | 128 |
| Filas por hoja | 1 048 576 |
| Columnas por hoja | 4096 |
| Texto de la fila antes y después del escapado CSV | 16 MiB en cada etapa |
| Token XML, celda o cadena compartida individual | 1 MiB cada uno |

Desde la raíz, ejecuta `cargo test --locked --lib firewall::tests::workbook_sheets_order_sparse_cells_and_rejections`. La [prueba](../../src/firewall/tests.rs) genera un libro sintético y comprueba el orden, las celdas dispersas, los valores guardados de fórmulas, el escapado CSV y el rechazo de hojas y relaciones inválidas.
