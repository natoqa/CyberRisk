import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[3] / ".env")


class Settings:
    database_url = os.getenv("DATABASE_URL", "postgresql+psycopg://cyberrisk@localhost:5432/cyberrisk")
    database_url = database_url.replace("postgresql://", "postgresql+psycopg://", 1)
    jwt_secret = os.getenv("JWT_SECRET", "")
    secure_cookie = os.getenv("SECURE_COOKIES", "1") == "1"
    cors_origins = tuple(filter(None, os.getenv("APP_ORIGINS", "").split(",")))
    nvd_api_key = os.getenv("NVD_API_KEY", "")
    bootstrap_email = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "").strip().lower()
    bootstrap_password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")
    source_mode = os.getenv("SOURCE_MODE", "offline")


settings = Settings()
