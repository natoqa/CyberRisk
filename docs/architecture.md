# Arquitectura y modelo de datos

El directorio de trabajo parte vacío. El monolito modular sirve /api/v1 y OpenAPI. React administra presentación, navegación, filtros y formularios. FastAPI autoriza, valida, coordina transacciones y emite decisiones. Streamlit y FastAPI importan el mismo paquete cyberrisk_engine, independiente de HTTP, almacenamiento y visualización. PostgreSQL conserva datos operativos, versiones e historial. Las simulaciones públicas operan sobre entradas de ejemplo y carecen de acceso al inventario.

## C4

```mermaid
flowchart LR
  Analyst["Analista / auditor / administrador"] --> Web["React · espacios de trabajo"]
  Researcher["Investigador / visitante"] --> Lab["Streamlit · laboratorio público"]
  Web --> API["FastAPI · REST v1"]
  API --> DB[("PostgreSQL")]
  API --> Engine["cyberrisk_engine"]
  Lab --> Engine
  Lab --> Data["Datos sintéticos reproducibles"]
  API --> Feeds["NVD · CISA KEV · FIRST EPSS"]
```

```mermaid
flowchart TD
  Routes["Rutas y validación"] --> Auth["Sesiones y RBAC"]
  Routes --> Work["Inventario · operaciones · investigación"]
  Routes --> Policies["Servicio de políticas y evaluaciones"]
  Routes --> Assistant["Asistente · consultas autorizadas"]
  Work --> Repo["Repositorios / transacciones"]
  Auth --> Repo
  Assistant --> Work
  Policies --> Repo
  Policies --> Engine["Motor racional y oráculo"]
  Work --> Connectors["Conectores con caché y procedencia"]
  Connectors --> Repo
  Repo --> DB[("PostgreSQL")]
```

## Relaciones principales

```mermaid
erDiagram
  USERS ||--o{ USER_ROLES : assigned
  ROLES ||--o{ USER_ROLES : grants
  ROLES ||--o{ ROLE_PERMISSIONS : includes
  PERMISSIONS ||--o{ ROLE_PERMISSIONS : assigned
  USERS ||--|| USER_PREFERENCES : configures
  USERS ||--o{ SESSIONS : opens
  ASSETS ||--o{ ASSET_SOFTWARE : includes
  ASSETS ||--o{ ASSET_VULNERABILITIES : has
  VULNERABILITIES ||--o{ ASSET_VULNERABILITIES : affects
  VULNERABILITIES ||--o{ VULNERABILITY_SIGNALS : observed
  DATA_SOURCES ||--o{ SYNCHRONIZATION_RUNS : produces
  SYNCHRONIZATION_RUNS ||--o{ VULNERABILITY_SIGNALS : records
  RISK_POLICIES ||--o{ POLICY_VERSIONS : versioned
  POLICY_VERSIONS ||--o{ RISK_ASSESSMENTS : evaluates
  ASSET_VULNERABILITIES ||--o{ RISK_ASSESSMENTS : assessed
  POLICY_VERSIONS ||--o{ POLICY_AUDIT_RESULTS : audited
  POLICY_AUDIT_RESULTS ||--o{ POLICY_COUNTEREXAMPLES : records
  POLICY_VERSIONS ||--o{ ROBUST_SYNTHESIS_RUNS : synthesized
  RISK_ASSESSMENTS ||--o| ALERTS : produces
  ALERTS ||--o| REMEDIATION_TICKETS : tracked
  REMEDIATION_TICKETS ||--o{ TICKET_COMMENTS : discussed
  REMEDIATION_TICKETS ||--o{ TICKET_HISTORY : changes
  EXPERIMENTS ||--o{ EXPERIMENT_RUNS : runs
  DATASETS ||--o{ DATASET_VERSIONS : versioned
  USERS ||--o{ CHATBOT_CONVERSATIONS : owns
  CHATBOT_CONVERSATIONS ||--o{ CHATBOT_MESSAGES : contains
  USERS ||--o{ AUDIT_LOGS : acts
```

## Diccionario de persistencia previsto

| Grupos | Datos e invariantes |
| --- | --- |
| Usuarios, roles, permisos y sesiones | UUID, correo normalizado único, hash Argon2id, pertenencias únicas, idioma y tema, refresh opaco hasheado y revocado al rotar. |
| Activos, software y asociaciones | UUID, identificador único, criticidad entera 1–5, evidencia de asociación; clave única (activo, CVE). |
| CVE y señales | UUID con CVE estandarizado único. Señales con fuente, instante, versión y valor decimal NUMERIC. KEV distingue presencia, ausencia tras última consulta completa y estado desconocido. Nuevas observaciones se añaden al historial. |
| Fuentes y sincronizaciones | Fuente de nombre único, inicio y fin UTC, cursor, ejecución, error filtrado y caché validada. Una falla conserva señales previas. |
| Políticas y versiones | UUID, versión creciente, configuración exacta JSONB, estado y aprobador. Restricción de política activa única. Bloqueo transaccional al activar. |
| Evaluaciones, auditorías, contraejemplos y síntesis | UUID, versión de política, asociación y entradas con identificadores de señales, instantes, variables exactas y resultados JSONB. |
| Alertas y tickets | Clave idempotente por asociación, tipo y versión. Diferencia estados de revisión y alerta cierta. Historial de cambios y evidencia. |
| Experimentos y datos | Catálogo, versión del motor, parámetros, agregados, duración y SHA-256. Cuadrículas extensas regenerables fuera de PostgreSQL. |
| Conversaciones y auditoría | Propiedad de conversación por usuario; mensajes en texto, sin audio. Auditoría con correlación, actor, entidad y cambios filtrados; permisos y trigger restringen UPDATE y DELETE. |

Índices previstos para asociación por activo/CVE, estado de ticket y alerta, señales por CVE/fuente/fecha, auditoría por fecha/actor y evaluaciones por asociación/fecha. Los instantes se guardan en UTC. Las decisiones racionales se serializan como decimales exactos o fracciones n/d.
