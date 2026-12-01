# Resultados de verificación

Ejecución local del 1 de diciembre de 2026. Se usó CPython 3.13.5, PostgreSQL 16.15 en Ubuntu WSL, Node 24 y Microsoft Edge controlado por Playwright. La base de pruebas y la base de navegador son distintas de la operativa.

| Comprobación | Resultado medido |
| --- | --- |
| Pytest para motor, API y laboratorio | 26 pruebas principales y 8 subpruebas aprobadas. |
| Cobertura de líneas del motor | 459 / 462, 99,35 %. |
| Cobertura de líneas del backend | 1 721 / 1 885, 91,30 %. |
| Navegador | 4 pruebas E2E aprobadas. Incluyen navegación por teclado, idioma, tema, diseño móvil, incertidumbre conjunta, descarga de datos, inventario y asistente. |
| Código y migraciones | Ruff, TypeScript, build Vite, dos migraciones aplicadas y `alembic check` sin operaciones nuevas. Configuración Compose validada. |
| Dependencias | `npm audit --omit=dev` y `pip-audit` reportaron 0 vulnerabilidades conocidas en las dependencias consultadas. El motor propio se comprueba con sus pruebas. |
| Arranque local | HTTP 200 en FastAPI, React, el proxy REST de Vite y la comprobación de salud de Streamlit. |
| Datos reproducibles | Ocho archivos regenerados, con huellas SHA-256 idénticas en CPython 3.13.5 y 3.14 al usar el compresor fijado. |
| Fuentes en vivo | NVD y FIRST EPSS devolvieron la muestra solicitada. La sincronización KEV validó el catálogo y guardó la pertenencia de la muestra. Se verificó el historial ante fallo de fuente con datos de prueba. |

## Contraste científico

| Experimento | Resultado calculado |
| --- | --- |
| Original y nominal | 102 010 estados. 3 117 cambios Media → Alta, con puntuación y alerta invariantes en cada estado. |
| Enumeración factorial | 24/24 coincidencias. 1 224 120 estados, 6 configuraciones con categorías inalcanzables, 14 con contradicción y 4 conformes. |
| Fronteras | Seis casos. La envolvente global omite un hueco y la cuadrícula pierde una banda estrecha y una contradicción cercana al supremo. |
| Oráculo racional | 24/24, 6/6 y 81/81. Total 111/111 coincidencias. |
| Señales ausentes | 104 040 estados observables. 2 030 incompletos. 478 ambigüedades con EPSS ausente, 325 con CVSS ausente y 5 con ambas señales ausentes. |
| Sensibilidad | Cobertura ponderada Alta entre 0 y 80/505 a t=40. A ±10 %, L=41,25, B=45, t*=43,125 y margen=1,875. A ρ=1/7 se conserva un umbral de alcance puntual y se pierde la cobertura positiva. |

## Alcance de la comprobación

Las pruebas automáticas cubren selección de idioma, tema, controles principales y navegación en Edge de escritorio y con viewport móvil. El micrófono físico, la reproducción audible y la conformidad WCAG completa requieren evaluación adicional. GitHub Actions y el despliegue público requieren los destinos descritos en la [guía de despliegue](deployment.md).

## Verificación con Docker Compose

Docker Engine 29.7.2 y Compose 5.3.1 arrancaron PostgreSQL, FastAPI, Nginx con el build de React y Streamlit en un proyecto de prueba aislado. Se comprobó la disponibilidad de la web, el proxy REST y la salud del laboratorio. La API autenticó al administrador de prueba, escribió un activo en PostgreSQL y volvió a leerlo. El motor devolvió 43,125 como umbral robusto y 111/111 coincidencias con el oráculo. El proyecto de prueba y su volumen se retiraron al finalizar.
