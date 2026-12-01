FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY engine ./engine
COPY streamlit_app/requirements.txt streamlit_app/requirements.txt
RUN pip install --no-cache-dir -r streamlit_app/requirements.txt
COPY streamlit_app ./streamlit_app
COPY datasets ./datasets
COPY .streamlit ./.streamlit
RUN useradd --uid 10001 --create-home cyberrisk
USER cyberrisk
EXPOSE 8501
CMD ["streamlit", "run", "streamlit_app/app.py", "--server.address", "0.0.0.0"]
