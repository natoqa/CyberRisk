# Especificación funcional

| Espacio | Flujo y aceptación |
| --- | --- |
| Overview | Indicadores de consultas reales, CVE únicos separados del número de asociaciones, estado de fuentes y versión activa. |
| Assets | CRUD, criticidad 1–5, responsable/software e historial. Vinculación explícita del analista con evidencia. |
| Vulnerabilities | Búsqueda, paginación, importación/exportación CSV, CVSS/EPSS/KEV por separado y procedencia. Sincronización controlada por administrador. |
| Policy Lab | Edición exacta, auditoría, contraejemplos, síntesis, evaluación parcial y comparación. Transición borrador → revisión → aprobada → activa → archivada. Simulador independiente del inventario. |
| Operations | Alertas ciertas y revisiones por incertidumbre, tickets con responsables, comentarios, evidencias e historial, bitácora append-only. |
| Research | Seis experimentos ejecutables, datos sintéticos públicos, exportación exacta, laboratorio autónomo y comparación de verificadores. |
| Assistant | Texto español/inglés y voz opcional del navegador, consultas con los permisos del actor, respuestas deterministas con datos del motor. |
| Administración | Cuentas, permisos, sesiones y preferencias, actualización de fuentes, aprobación explícita y activación. |

| Rol | Atribuciones |
| --- | --- |
| Administrador | Usuarios, configuración, fuentes, auditoría, aprobación y activación. |
| Analista | Inventario, asociaciones, evaluaciones, borradores, alertas y tickets. |
| Auditor | Historial y exportaciones, verificación de solo lectura. |
| Investigador | Laboratorio y experimentos públicos. |
| Demostración | Solo datos sintéticos y simulaciones limitadas. |

## Criterios científicos

La auditoría muestra Crítica global por precedencia y puede mostrarla inalcanzable específicamente sin KEV. La unión no-KEV, los huecos y el supremo se analizan sobre el índice sin truncar según el artículo. Para visualización se puede mostrar la imagen truncada por separado. Las bandas siguen siendo equivalentes con h ≤ H. En la síntesis se informa el conjunto de mera alcanzabilidad y el de cobertura positiva, incluida su diferencia en ρ = 1/7. Si K o C requiere revisión, se permite conservar una decisión que se deduce de una entrada confirmada, como K = 1, y se omite el intervalo oficial hasta completar K y C.

La cobertura sintética es una medida de diseño. EPSS es una entrada externa, CVSS describe severidad, KEV registra pertenencia al catálogo y C aporta contexto del activo. R es un índice ordinal de política.

## Implementación incremental

1. Extraer contrato, arquitectura, especificación y trazabilidad del documento V7.
2. Implementar y probar paquete racional, verificador independiente y los cuatro algoritmos. Reproducir Tablas 3–11 antes de integrar.
3. Construir API, migraciones y RBAC. Verificar persistencia, historial y transiciones.
4. Conectar React y probar navegación, accesibilidad, temas e idiomas.
5. Integrar y probar fuentes de inteligencia y modo offline.
6. Integrar asistente determinista, historial y voz.
7. Construir laboratorio Streamlit autónomo y exportadores reproducibles.
8. Medir cobertura, ejecutar CI, comprobar migraciones, revisar dependencias y verificar despliegues reales.

Python 3.13 es el objetivo de despliegue. El equipo local expone 3.14 y al inicio el motor de Docker no responde. Las comprobaciones deben identificar la versión y el servicio utilizados. Las verificaciones locales y el despliegue con proveedores se registrarán por separado.
