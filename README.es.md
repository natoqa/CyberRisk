# CyberRisk Intelligence

Plataforma defensiva para gestionar vulnerabilidades por asociación activo–CVE. Integra React, FastAPI, PostgreSQL y un laboratorio autónomo de Streamlit. El mismo paquete Python reproduce el contrato formal y los experimentos del manuscrito V7 de Ericson Renato Quiñones Arriaga y Ernesto David Guevara Sánchez.

CVSS describe severidad técnica, EPSS estima la probabilidad de explotación de un CVE, KEV registra pertenencia al catálogo de explotación conocida y la criticidad aporta contexto. R representa un índice ordinal de política.

## Puesta en marcha

Copia `.env.example` a `.env`, asigna secretos aleatorios locales y configura el correo y la contraseña inicial de administración.

```sh
docker compose --profile lab up --build
```

Abre la aplicación en `http://localhost:5173`, el laboratorio en `http://localhost:8501` o el esquema OpenAPI en `http://localhost:8000/docs`. El simulador y los experimentos sintéticos están disponibles sin iniciar sesión. El inventario requiere una cuenta autorizada. Las políticas semilla quedan en borrador y pasan por revisión, aprobación y activación explícita.

## Guías

- [Instalación y arranque local](docs/install.md) y [manual de usuario](docs/user-guide.md)
- [Arquitectura, C4, modelo relacional y datos](docs/architecture.md)
- [Especificación funcional](docs/functional-spec.md) y [trazabilidad científica](docs/scientific-traceability.md)
- [API REST](docs/api.md), [laboratorio autónomo](streamlit_app/README.md) y [datasets](datasets/README.md)
- [Despliegue académico](docs/deployment.md), [seguridad](SECURITY.md) y [resultado de las verificaciones](docs/verification.md)
- [Licencia](LICENSE) y [citación](CITATION.cff)
