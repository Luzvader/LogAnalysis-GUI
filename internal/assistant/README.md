# Asistente de investigación

Usa un proveedor compatible con [Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create), con modo JSON y `max_completion_tokens`. La URL es la de la petición completa.

Abre **Configuración → Conexión de IA** y guarda el destino y el modelo para el chat y **Explicar selección**. Los dos valores se conservan en este navegador. La clave de API se conserva en memoria para ese destino hasta que recargues o cierres la pestaña. Guardar valida los campos en LogAnalysis y el proveedor recibe la consulta cuando confirmas el envío.

- Para [Ollama](https://docs.ollama.com/api/openai-models), el modelo recomendado es `gemma3:12b`. Usa `http://127.0.0.1:11434/v1/chat/completions` y selecciónalo en **Modelos detectados**. Ollama marca los modelos que ya están cargados como **En memoria**. [Instalación del modelo](../../docs/INSTALACION.md#configurar-la-ia).
- La detección sirve para proveedores que escuchan en loopback en el equipo de LogAnalysis y publican un listado compatible, como [LM Studio](https://lmstudio.ai/docs/developer/openai-compat/models) o llama.cpp. Consulta el catálogo sin enviar la clave ni datos del caso. Puedes escribir el modelo si el catálogo no está disponible o requiere autenticación.
- Para OpenAI, indica `https://api.openai.com/v1/chat/completions` y escribe el modelo y tu clave. Revisa las condiciones del proveedor antes de compartir datos.
- Un servidor compartido requiere `LOGANALYSIS_AI_ENDPOINT`. Esta variable fija el único destino permitido. Para una red privada aislada puede ser `http://ollama:11434/v1/chat/completions`. Elige HTTPS si hay datos o claves sensibles. Sin esa variable solo se admite HTTP hacia loopback. Se rechazan redirecciones, parámetros y credenciales en la URL.

## Ejemplo con un modelo local

Si ya dispones de llama.cpp y un modelo GGUF compatible con conversación, puedes iniciar un servidor local. En la [prueba con Qwen2.5 1.5B](../../docs/VERIFICACION.md#prueba-de-ia-local) se utilizó el siguiente perfil en CPU. Sustituye la ruta al archivo por la tuya.

```sh
llama-server -m qwen.gguf -a qwen-fwlabs --host 127.0.0.1 --port 8080 --offline --no-ui --seed 42 --temp 0 -ngl 0 -t 3 -tb 3 -c 4096 -np 1
```

En **Configuración → Conexión de IA** introduce `http://127.0.0.1:8080/v1/chat/completions` como destino y `qwen-fwlabs` como modelo. La dirección local corresponde al equipo donde se ejecuta LogAnalysis. El modelo y llama.cpp se instalan por separado.

Prueba «Crea un panel con un gráfico por acción y otro por IP de destino sin filtros». Despliega **Vista propuesta** y comprueba que los gráficos corresponden a `action` y `dst_ip`, y que `filters` está vacío. El botón **Aplicar vista propuesta** conserva los filtros anteriores. Límpialos antes de preguntar si quieres trabajar con todo el caso.

## Qué se comparte

En el chat, revisas y confirmas cada envío. La vista previa se prepara en el servidor de LogAnalysis sin contactar al proveedor. Al confirmar, el servidor verifica que el cuerpo y el destino coinciden con la vista previa y envía el JSON por POST. La clave se emplea en la cabecera de autorización. Este módulo no guarda claves, historial ni respuestas en disco.

El contexto del caso incluye el total filtrado, hasta 80 nombres de campos y hasta 10 valores frecuentes por fabricante, acción, protocolo, IP de origen y destino, y puerto de destino. **Las IP, los nombres de campos y la conversación pueden identificar personas o sistemas.** Revisa el cuerpo antes de confirmar. La aplicación no incorpora eventos originales al contexto. Si pegas uno en la pregunta, irá con ella.

Las frecuencias por campo se calculan de forma independiente. Para estudiar una combinación, filtra la tabla primero. La IA propone columnas, hasta tres filtros de igualdad con valores observados y hasta cuatro gráficos por campo. Solo se admiten campos del resumen. No se ejecutan código, consultas SQL ni herramientas del modelo. Contrasta sus conclusiones con los registros originales.

## Filtros rápidos de IA en el Explorador

Configura `LOGANALYSIS_AI_ENDPOINT` y `LOGANALYSIS_AI_MODEL` en el servidor. Si el proveedor requiere una clave, usa `LOGANALYSIS_AI_KEY`. En el Explorador, pulsa **Activar análisis automático** y revisa el destino y el alcance. Autorizas una vez por caso que el proveedor reciba únicamente recuentos agregados. La autorización se conserva en memoria hasta que la desactives, reinicies LogAnalysis o cambie la configuración del proveedor.

El análisis cubre todos los eventos en particiones de 4096 eventos. Para los casos grandes aumenta el tamaño de las particiones, con un máximo de 64 peticiones. Cada partición aporta recuentos de acción, protocolo y puerto de destino. Para cada campo se envían hasta 48 valores permitidos, el recuento de los demás valores y el de eventos sin valor. El Explorador muestra cuántos eventos se procesaron y cuántas particiones respondió el proveedor. Las propuestas muestran el recuento de coincidencias del caso calculado localmente y el clic combina los filtros con la vista abierta.

## Presupuesto y RTK

Se conservan los últimos tres turnos, con hasta 400 bytes por pregunta anterior y 800 por respuesta anterior. La pregunta actual admite 2400 bytes. Se limita la petición a 24 KiB, la generación a 1000 tokens y la respuesta a 128 KiB y 90 segundos. Los contadores de tokens proceden de `usage` cuando el proveedor los facilita. El ahorro indicado en bytes compara el cuerpo con otro que usa los mismos agregados en JSON compacto.

`go run ./cmd/package -os linux -arch amd64` empaqueta [RTK OSS 1.4.0](https://github.com/rtk-ai/rtk/releases/tag/v1.4.0) en la [edición Apache 2.0](https://github.com/rtk-ai/rtk/blob/develop/docs/guide/resources/editions.md). También admite Windows amd64, Linux arm64 y macOS (`darwin`) amd64 y arm64. La compilación descarga y verifica el archivo y el binario. Extrae los archivos del ZIP juntos.

El asistente comprueba el SHA-256 del binario junto a LogAnalysis. Ejecuta exclusivamente `rtk json -` por entrada estándar con los recuentos, telemetría y recuperación desactivadas y seguimiento en memoria. Si falta RTK, caduca a los dos segundos o altera valores, se usa JSON compacto nativo. La marca `rtk` indica si se utilizó su salida.

Desde la raíz, `go test ./internal/assistant ./cmd/package` usa datos sintéticos y una API de prueba. Para exigir RTK en la prueba de integración, compila con `go test -c -o <ruta_junto_a_rtk> ./internal/assistant` y ejecuta ese binario de prueba con `TEST_RTK=1`.
