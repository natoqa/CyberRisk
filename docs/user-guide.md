# Manual de usuario

## Primera sesión

Inicia sesión con una cuenta creada por administración. El menú de cuenta permite elegir español o inglés y el tema claro, oscuro o del sistema. Ctrl+K abre la búsqueda de espacios y CVE. Las opciones operativas dependen del rol asignado. Los visitantes pueden ejecutar el simulador y los experimentos sintéticos.

## Flujo de evaluación

1. Registra un activo con un identificador, nombre y criticidad de 1 a 5. Añade responsable, software y versiones cuando estén disponibles.
2. Registra los CVE manualmente, importa un CSV UTF‑8 con encabezados `cve_id,description` o consulta las fuentes con permisos de administración.
3. Abre el activo y elige **Asociar CVE**. Registra la evidencia que permite concluir que el CVE afecta al activo.
4. Una vez que exista una política activa, pulsa **Evaluar** en la asociación. La bitácora conserva la versión, señales, procedencia y resultado.
5. Usa **Operaciones** para revisar alertas ciertas, solicitudes de revisión, tickets y evaluaciones históricas. Un ticket puede llevar responsable, vencimiento, evidencia y comentarios.

Un valor desconocido de KEV se muestra como indeterminado. EPSS y CVSS ausentes se conservan como intervalos. La alerta describe la revisión de una señal de amenaza y la prioridad describe la regla contextual.

## Política y verificación

En **Policy Lab**, selecciona original, nominal o robusta, luego cambia las entradas o edita los parámetros como decimales con punto o fracciones `p/q`. La auditoría muestra la unión de intervalos, los huecos, los testigos, las contradicciones y los conjuntos robustos con y sin cobertura positiva.

En **Versiones**, crea el borrador, envíalo a revisión y examina el reporte. El administrador aprueba y activa explícitamente. La activación calcula de nuevo la auditoría y conserva una versión rechazada para revisión. En **Comparar políticas**, puedes descargar la comparación sintética o estimar el impacto de dos versiones sobre las últimas entradas guardadas por asociación.

## Investigación y asistente

En **Investigación**, selecciona un experimento, ejecútalo y descarga sus agregados. Los CSV públicos incluyen un manifiesto con su procedencia y su hash. Streamlit ejecuta el mismo motor como aplicación independiente.

En **Asistente**, escribe una consulta sobre un CVE, una evaluación por UUID, el inventario o la auditoría. El botón de micrófono inicia el reconocimiento del navegador cuando está disponible. Revisa la transcripción antes de enviarla. Usa los controles de lectura para reproducir, pausar o detener la voz.
