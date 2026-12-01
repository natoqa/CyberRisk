FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY engine ./engine
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir ./engine -r backend/requirements.txt
COPY backend ./backend
COPY datasets ./datasets
COPY infrastructure/start-api.sh /app/start-api.sh
RUN useradd --uid 10001 --create-home cyberrisk
USER cyberrisk
WORKDIR /app/backend
EXPOSE 8000
CMD ["sh", "/app/start-api.sh"]
