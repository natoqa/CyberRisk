# Despliegue académico

## Estado

El repositorio contiene la configuración de servicios, automatización de CI y el laboratorio autónomo. La configuración local usa PostgreSQL 16. Es necesario conectar los proveedores y seleccionar un repositorio GitHub de destino para obtener enlaces públicos reales.

## Secuencia

1. En GitHub crea el repositorio `cyberrisk-intelligence` en la cuenta u organización elegida. Desde la raíz ejecuta `git remote add origin URL_REAL_DEL_REPOSITORIO` y `git push -u origin main`. Confirma el estado de **Quality and reproduction** en GitHub Actions.
2. En Neon crea un proyecto Free y crea una base separada para la demostración. Copia su conexión TLS al secreto `DATABASE_URL` de Render. Las migraciones usan la conexión directa con `sslmode=require`. Para un volumen académico pequeño, el backend usa un pool SQLAlchemy con comprobación previa de conexión. Usa `pg_dump` para copias verificadas y prueba la restauración en una base distinta.
3. En Render vincula el repositorio mediante **New Blueprint** y selecciona `render.yaml`. Al definir secretos usa `SECURE_COOKIES=1`, un JWT aleatorio de al menos 32 bytes y el correo y contraseña de arranque. `NVD_API_KEY` es opcional. Introduce posteriormente el origen HTTPS de Vercel en `APP_ORIGINS`. Si la cuenta requiere configurar variables secretas antes de continuar, también puedes crear el Web Service Docker Free manualmente usando `infrastructure/backend.Dockerfile` y `/ready`.
4. Copia el origen HTTPS real de Render y ejecuta `node scripts/configure-vercel.mjs <origen-https-render>`. Revisa y registra `frontend/vercel.json` para que el build remoto lo lea. En Vercel Hobby importa la raíz `frontend` y selecciona Vite. El proxy Vercel mantiene las sesiones de navegador en el mismo origen. Define `VITE_SCIENTIFIC_LAB_URL` cuando tengas el enlace real de Streamlit.
5. En Streamlit Community Cloud selecciona el repositorio y la ruta `streamlit_app/app.py`. Elige Python 3.13 en las opciones avanzadas. `streamlit_app/requirements.txt` instala el paquete local `./engine` y dependencias del laboratorio desde la raíz. Deja el laboratorio con datos del repositorio.
6. Verifica los endpoints `/health`, `/ready` y `/version`, una sesión HTTPS a través del dominio frontend, una simulación, una descarga y la ejecución del oráculo en la URL de Streamlit.

## Cuotas consultadas el 1 de diciembre de 2026

- Render Free hiberna tras 15 minutos sin tráfico y ofrece 750 horas de instancia por espacio al mes. Usa almacenamiento externo y sincronizaciones iniciadas por el usuario. [Render Free](https://render.com/docs/free)
- Vercel Hobby está destinado a uso personal no comercial. Consulta los límites de build y tráfico antes de compartir la instancia académica. [Vercel Hobby](https://vercel.com/docs/plans/hobby)
- Neon Free lista 1 GB y 100 CU-h por proyecto al mes. Comprueba el consumo de historial, índices y caché. [Neon Pricing](https://neon.com/pricing)
- Streamlit Community Cloud hiberna tras 12 horas sin tráfico y las cuotas de recursos publicadas son aproximadas. El laboratorio pone límites al tamaño de la caché y agrega las cuadrículas grandes. [Recursos de Streamlit Community Cloud](https://docs.streamlit.io/deploy/streamlit-community-cloud/manage-your-app#resource-limits) · [Creación del despliegue](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy)

Arranques en frío pueden tardar alrededor de un minuto en Render. El cliente muestra el estado de conexión mientras espera la API.
