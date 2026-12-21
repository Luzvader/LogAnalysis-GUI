# Asistente de investigación

Usa un proveedor compatible con [Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create), con modo JSON y `max_completion_tokens`. La URL es la de la petición completa.

Abre **Configuración → Conexión de IA** y guarda el destino y el modelo para el chat y **Explicar selección**. Los dos valores se conservan en este navegador. La clave de API se conserva en memoria para ese destino hasta que recargues o cierres la pestaña. Guardar valida los campos en LogAnalysis sin realizar una inferencia. Al actualizar el catálogo local se comprueba la disponibilidad del proveedor, si el modelo figura en la lista y, cuando el proveedor lo permite, si está cargado. La última inferencia correcta corresponde a ese destino y modelo en la pestaña actual desde la última recarga.

- Para [Ollama](https://docs.ollama.com/api/openai-models), el modelo recomendado es `gemma3:12b`. Usa `http://127.0.0.1:11434/v1/chat/completions` y selecciónalo en **Modelos detectados**. Ollama marca los modelos que ya están cargados como **En memoria**. [Instalación del modelo](../../docs/INSTALACION.md#configurar-la-ia).
- La detección sirve para proveedores que escuchan en loopback en el equipo de LogAnalysis y publican un listado compatible, como [LM Studio](https://lmstudio.ai/docs/developer/openai-compat/models) o llama.cpp. Consulta el catálogo sin enviar la clave ni datos del caso. Puedes escribir el modelo si el catálogo no está disponible o requiere autenticación.
- Para OpenAI, indica `https://api.openai.com/v1/chat/completions` y escribe el modelo y tu clave. Revisa las condiciones del proveedor antes de compartir datos.
- Un servidor compartido requiere `LOGANALYSIS_AI_ENDPOINT`. Esta variable fija el único destino permitido. Para una red privada aislada puede ser `http://ollama:11434/v1/chat/completions`. Elige HTTPS si hay datos o claves sensibles. Sin esa variable solo se admite HTTP hacia loopback. Se rechazan redirecciones, parámetros y credenciales en la URL.

## Ejemplo con un modelo local

Si ya dispones de llama.cpp y un modelo GGUF compatible con conversación, puedes iniciar un servidor local. En la [prueba histórica con Qwen2.5 1.5B](../../docs/VERIFICACION.md#prueba-de-ia-local) se utilizó el siguiente perfil en CPU. Sustituye la ruta al archivo por la tuya.

```sh
llama-server -m qwen.gguf -a qwen-fwlabs --host 127.0.0.1 --port 8080 --offline --no-ui --seed 42 --temp 0 -ngl 0 -t 3 -tb 3 -c 4096 -np 1
```

En **Configuración → Conexión de IA** introduce `http://127.0.0.1:8080/v1/chat/completions` como destino y `qwen-fwlabs` como modelo. La dirección local corresponde al equipo donde se ejecuta LogAnalysis. El modelo y llama.cpp se instalan por separado.

Prueba «Crea un panel con un gráfico por acción y otro por IP de destino sin filtros». La pregunta aparece al momento al final de la conversación. La respuesta se añade debajo. Si el modelo propone una vista válida, LogAnalysis genera el panel con datos locales y con los filtros de la consulta más los cambios propuestos. **Ver panel** muestra el resultado calculado, aunque después cambies de selección. Para este ejemplo verás gráficos de frecuencia de `action` y `dst_ip`. Si el cálculo falla, **Recalcular panel** vuelve a consultar el caso sin llamar al modelo.

**Ver JSON** permite revisar los detalles técnicos. **Aplicar vista propuesta** muestra los cambios y los recuentos antes de confirmar. Los criterios existentes se conservan salvo que la propuesta cambie una igualdad para ese mismo campo. Abrir el panel generado deja la vista de trabajo intacta.

El chat acepta un objeto JSON con `answer` de texto y una vista opcional, también si llega en un bloque Markdown de JSON. Si el texto es válido y la vista tiene campos, tipos o valores inadmisibles, el chat muestra el texto con el motivo del descarte. Ante una respuesta vacía, truncada o mal formada, la pregunta queda en el editor para **Reintentar**. El historial solo incorpora respuestas aceptadas. Al reintentar se usa la selección actual.

## Qué se comparte

El chat consulta al proveedor cuando pulsas **Enviar**. Para **Explicar selección**, LogAnalysis prepara una vista previa local. Al confirmar, verifica que el cuerpo y el destino coinciden con la vista previa y envía la consulta. La clave se emplea en la cabecera de autorización. Este módulo no guarda claves, historial ni respuestas en disco.

El contexto del caso incluye el total filtrado, hasta 80 nombres de campos y hasta 10 valores frecuentes por fabricante, acción, protocolo, IP de origen y destino, y puerto de destino. El chat añade el alcance temporal y de sesión, las indicaciones de bloqueo, correlación y corrección de reloj y hasta ocho parejas de IP por métrica de tráfico. Cada métrica suma registros e indica su propia cobertura. `Bytes` suma ambos sentidos, `Sent` mide enviados y `Received` recibidos. Una métrica ausente es desconocida. Los acumulados pueden incluir duplicados, parciales y registros de distintos sensores. **Las IP, los nombres de campos y la conversación pueden identificar personas o sistemas.** La aplicación no incorpora eventos originales al contexto. Si pegas uno en la pregunta, irá con ella.

Las frecuencias por campo se calculan de forma independiente. Para estudiar una combinación, filtra la tabla primero. La IA propone columnas, hasta tres filtros de igualdad con valores observados y hasta cuatro gráficos por campo. Solo se admiten campos del resumen. No se ejecutan código, consultas SQL ni herramientas del modelo. Contrasta sus conclusiones con los registros originales.

## Filtros rápidos de IA en el Explorador

Configura `LOGANALYSIS_AI_ENDPOINT` y `LOGANALYSIS_AI_MODEL` en el servidor. Si el proveedor requiere una clave, usa `LOGANALYSIS_AI_KEY`. En el Explorador, pulsa **Activar análisis automático** y revisa el destino y el alcance. Autorizas una vez por caso el envío de recuentos y estadísticas de bytes por servicio. La autorización se conserva en memoria hasta que la desactives, reinicies LogAnalysis o cambie la configuración del proveedor.

El análisis cubre todos los eventos en particiones de 4096 eventos. Para los casos grandes aumenta el tamaño de las particiones, con un máximo de 64 peticiones. Cada partición aporta recuentos de acción, protocolo y puerto de destino. Para cada campo se envían hasta 48 valores permitidos, el recuento de los demás valores y el de eventos sin valor. Se incluyen hasta ocho combinaciones priorizadas por el mayor número de bytes en un registro. El Explorador muestra la cobertura y verifica localmente las coincidencias de las propuestas. También ofrece un filtro por la combinación que contiene el mayor registro medible del caso. Al pulsar una propuesta, sus filtros se combinan con la vista abierta.

Despliega **Filtros rápidos de IA** para consultar la hora de la última respuesta válida del análisis automático del caso. Al finalizar, **Propuestas del modelo** desglosa las respuestas vacías y los descartes por formato, campos ausentes, valores fuera del resumen, coincidencias conjuntas, redundancia y límites. También indica la cobertura de los tres campos normalizados, incluidos los valores excluidos por política. Se verifican hasta 32 candidatas y se muestran hasta ocho filtros. El filtro adicional calculado localmente por máximo de bytes se identifica por separado.

## Presupuesto y RTK

El envío incluye como máximo los últimos tres turnos. Las preguntas anteriores se recortan a 400 bytes y las respuestas a 800, con puntos suspensivos si se recortan. La pregunta actual admite 2400 bytes. El chat y la explicación limitan la petición a 24 KiB y la generación a 1000 tokens. Cada partición de filtros rápidos solicita hasta 640 tokens. La respuesta admite hasta 128 KiB y 90 segundos. Los contadores de tokens proceden de `usage` cuando el proveedor los facilita. El ahorro indicado en bytes compara el cuerpo con otro que usa los mismos agregados en JSON compacto.

`cargo run --locked --release --bin package` genera el ZIP de la plataforma actual en `dist/rust/` e incluye [RTK OSS 1.4.0](https://github.com/rtk-ai/rtk/releases/tag/v1.4.0) en la [edición Apache 2.0](https://github.com/rtk-ai/rtk/blob/develop/docs/guide/resources/editions.md). La distribución de v0.6.0 se limita a Windows x64. El [empaquetador](../../src/bin/package.rs) descarga RTK y contrasta el archivo y el ejecutable con las [huellas fijadas](../../src/rtk.rs). Extrae los archivos del ZIP juntos.

El asistente comprueba el SHA-256 del binario junto a LogAnalysis. Ejecuta exclusivamente `rtk json -` por entrada estándar con los recuentos, telemetría y recuperación desactivadas y seguimiento en memoria. Si falta RTK, caduca a los dos segundos o altera valores, se usa JSON compacto nativo. La marca `rtk` indica si se utilizó su salida.

## Código y comprobación

| Si cambia el comportamiento de… | Revisa |
|---|---|
| Destino, catálogo, historial, agregados, confirmación o respuesta | [Servidor en Rust](../../src/analysis/assistant.rs) y [cliente WebAssembly](../../client/src/assistant.rs) |
| Consentimiento, particiones, recuento o cancelación al añadir una fuente | [Trabajos por caso](../../src/analysis/quick.rs) y [rutas HTTP](../../src/server.rs) |
| Confirmación y deshacer una propuesta | [Cálculo de cambios](../../client/src/assistant.rs), [eventos de la interfaz](../../web/app.js) y [guardado del caso](../../src/db/view.rs) |

Ejecuta desde la raíz con los [requisitos de compilación](../../docs/INSTALACION.md).

```sh
cargo test --locked --lib analysis::
cargo test --locked --test analysis
cargo test --locked --manifest-path client/Cargo.toml assistant::
cargo test --locked --bin package
```

La [prueba de integración](../../tests/analysis.rs) inicia el ejecutable con un directorio temporal y un proveedor simulado en loopback. Comprueba el catálogo sin clave, la vista previa, el rechazo al cambiar opciones y los filtros rápidos sobre 4300 eventos sintéticos en dos particiones. También añade una fuente para verificar que se invalidan las propuestas anteriores y revoca el consentimiento. Estas pruebas funcionan sin modelo real ni RTK instalado. Para comprobar un paquete con RTK, abre **Explicar selección** con frecuencias disponibles y revisa la marca de la vista previa antes de enviar.
