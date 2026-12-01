# API REST

La API se sirve bajo `/api/v1`. FastAPI expone la interfaz OpenAPI navegable en `/docs` y el esquema en `/openapi.json`. Las rutas de diagnóstico también se exponen en la raíz. Los errores tienen código estable, detalles de validación filtrados e ID de correlación.

| Dominio | Rutas y operaciones |
| --- | --- |
| Identidad | POST `/auth/login`, `/auth/refresh`, `/auth/logout`; GET/PATCH `/auth/me`; GET/POST `/users`, PATCH `/users/{id}`. |
| Inventario | GET/POST `/assets`; GET/PATCH/DELETE `/assets/{id}`; POST `/assets/{id}/vulnerabilities`. DELETE archiva el activo. |
| Vulnerabilidades | GET/POST `/vulnerabilities`; GET `/vulnerabilities/{cve_id}`; POST `/vulnerabilities/import`; GET `/vulnerabilities/export`. |
| Fuentes | GET `/sources`, `/sync-runs`; POST `/sources/{source}/sync` para `nvd`, `kev` o `epss`. |
| Riesgo | POST `/risk/evaluate` con UUID `association_id`; GET `/risk/assessments` y `/risk/assessments/{id}`. |
| Políticas | GET/POST `/policies`; POST `/policies/compare`, `/policies/synthesize`, `/policies/{id}/versions`, `/audit`, `/review`, `/approve`, `/activate`. Las acciones sobre versión aceptan su número mediante `?version=`. |
| Operaciones | GET `/overview`, `/alerts`, `/tickets`; PATCH `/alerts/{id}`, `/tickets/{id}`; POST `/tickets` y `/tickets/{id}/comments`; GET `/tickets/{id}`. |
| Investigación | GET `/experiments`; POST `/experiments/{slug}/run`; GET `/experiment-runs/{id}`, `/experiment-runs/{id}/export`. |
| Asistente | POST `/assistant/chat`; GET `/assistant/conversations`, `/assistant/conversations/{id}`. |
| Bitácora | GET `/audit-logs`, `/audit-logs/{id}`, `/audit-logs/export`. |
| Laboratorio público | GET `/public/presets`, `/public/compare`, `/public/experiments`, `/public/experiments/{slug}`, `/public/datasets` y `/public/datasets/{filename}`; POST `/public/simulate`, `/public/regions`. |

Las colecciones principales admiten `offset` y `limit`. El radar admite `q`, `min_cvss`, `min_epss`, `sort` y `synthetic`. Las señales sensibles se reciben como cadenas decimales o fracciones p/q en el motor. El radar y las evaluaciones incluyen la procedencia de los valores. `null` indica una observación ausente.

Las rutas privadas exigen un JWT Bearer con el alcance de la sesión. El cliente usa `X-CyberRisk-Client: web` en las rutas de sesión del navegador. El token de renovación se conserva en una cookie HttpOnly de la ruta de autenticación.

### Evaluación sintética reproducible

```http
POST /api/v1/public/simulate
Content-Type: application/json

{"preset":"nominal","k":0,"e":null,"v":"10","c":5}
```

La respuesta conserva el intervalo exacto [25,50] y la lista de pares categoría–alerta conjuntamente factibles. HTTP 409 indica conflictos de estado, datos duplicados o un rechazo formal de activación.
