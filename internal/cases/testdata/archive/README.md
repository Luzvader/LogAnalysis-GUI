# Archivos de prueba

Los cuatro archivos reproducen 213 registros ficticios de firewall en tres miembros con fechas solapadas, desplazamientos UTC, marcas con precisión de un nanosegundo, empates y registros sin fecha. Los datos se generaron para este proyecto y se distribuyen bajo su [licencia](../../../../LICENSE).

ZIP usa Deflate, 7z usa LZMA2 con un bloque sólido y RAR4/RAR5 almacenan los miembros con sus CRC. Ejecuta `cargo test --locked --lib firewall::tests::archive_members_and_truncation` en la raíz para comprobar el número de miembros, el total de registros y el rechazo de los cuatro contenedores truncados. La prueba abre estos archivos directamente sin necesitar Python ni 7-Zip.

Para regenerarlos usa Python 3 y la CLI de 7-Zip. El generador comprueba los cuatro archivos con la propia CLI.

```sh
python internal/cases/testdata/archive/generate.py /ruta/a/7z
```
