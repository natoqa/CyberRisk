# Instalación local

Usa Python 3.13 y Node 24. La instalación automatizada de referencia se compila en Docker. La ejecución directa admite un PostgreSQL local, uno en WSL o una instancia remota de desarrollo con TLS.

## Docker Compose

1. Copia `.env.example` a `.env`. Asigna valores hexadecimales aleatorios distintos a `POSTGRES_PASSWORD` y `JWT_SECRET`. Indica el correo y una contraseña inicial de al menos 12 caracteres en las variables `BOOTSTRAP_ADMIN_*`.
2. Ejecuta `docker compose --profile lab up --build` en la raíz. El contenedor de la API aplica las migraciones y las semillas antes de servir.
3. Abre `http://localhost:5173`. Los puntos de diagnóstico locales son `http://localhost:8000/ready`, `http://localhost:8000/docs` y `http://localhost:8501`.

El volumen `pgdata` conserva el inventario entre reinicios. El servicio PostgreSQL de Compose se mantiene dentro de su red.

## Instalación directa

Crea una base PostgreSQL y un usuario dedicado con control del esquema. En Windows con PostgreSQL 16 instalado en la distribución Ubuntu de WSL, `scripts/setup-wsl.ps1` inicializa una base operativa, una base de integración, una base de navegador y un archivo `.env` ignorado. El script se usa una sola vez por entorno nuevo. Para instaladores distintos, configura manualmente `DATABASE_URL` y las variables del ejemplo.

Desde la raíz, con el entorno de Python 3.13 activo:

```sh
python -m pip install -r backend/requirements-dev.txt -r streamlit_app/requirements.txt
python -m alembic -c backend/alembic.ini upgrade head
python -m uvicorn --app-dir backend app.main:app --host 127.0.0.1 --port 8000
```

Para sembrar roles y la cuenta inicial, ejecuta `python -m app.bootstrap` con `backend` en `PYTHONPATH` después de la migración. PowerShell:

```powershell
$env:PYTHONPATH = 'backend'
python -m app.bootstrap
```

En una segunda terminal:

```sh
cd frontend
npm ci
npm run dev -- --host 127.0.0.1
```

En una tercera terminal desde la raíz:

```sh
python -m streamlit run streamlit_app/app.py
```

Para iniciar los tres servicios directamente en Windows una vez migrada la base, ejecuta `powershell -ExecutionPolicy Bypass -File scripts/start-local.ps1`.

En este equipo, el entorno local de Python 3.13.5 quedó en `.tools/venv313`. PowerShell puede invocarlo con `.\.tools\venv313\Scripts\python.exe`. El administrador local usa el correo y la contraseña de `BOOTSTRAP_ADMIN_*` en el archivo `.env`.

## Pruebas

`CYBERRISK_TEST_DATABASE_URL` debe apuntar a una base dedicada y descartable. La suite recrea sus tablas por prueba. SQLite en memoria es el valor de respaldo para pruebas rápidas.

```sh
python -m pytest engine/tests backend/tests --cov=cyberrisk_engine --cov=backend/app
python scripts/generate_datasets.py --check
```

En este equipo puedes ejecutar `powershell -ExecutionPolicy Bypass -File scripts/verify-local.ps1` para comprobar el repositorio de principio a fin. Playwright levanta la API y Vite en puertos locales. Usa una segunda base de prueba migrada y sembrada para verificar las escrituras de navegador. Configura `E2E_ADMIN_EMAIL`, `E2E_ADMIN_PASSWORD` y, si hace falta, `E2E_PYTHON` y `E2E_BROWSER`; ejecuta `npm run test:e2e` desde `frontend`.
