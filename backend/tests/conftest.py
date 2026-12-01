import os
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["DATABASE_URL"] = os.environ.get("CYBERRISK_TEST_DATABASE_URL", "sqlite://")
os.environ["JWT_SECRET"] = "integration-tests-only-cyberrisk-key-2026"
os.environ["SECURE_COOKIES"] = "0"

from fastapi.testclient import TestClient
from app.bootstrap import seed
from app.core.db import Base, engine, transaction
from app.main import app
from app.models.identity import Preference, User, UserRole
from app.security.auth import passwords

HEADER = {"X-CyberRisk-Client": "web"}
PASSWORD = "A-long-test-credential-123"


@pytest.fixture()
def client():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with transaction() as db:
        seed(db)
        digest = passwords.hash(PASSWORD)
        for role in ("ADMIN", "ANALYST", "AUDITOR", "RESEARCHER", "DEMO"):
            user = User(email=f"{role.lower()}@example.test", name=role, password_hash=digest)
            db.add(user)
            db.flush()
            db.add_all([Preference(user_id=user.id), UserRole(user_id=user.id, role_name=role)])
    with TestClient(app) as instance:
        yield instance


def login(client, role="admin"):
    result = client.post("/api/v1/auth/login", headers=HEADER,
                         json={"email": f"{role}@example.test", "password": PASSWORD})
    assert result.status_code == 200, result.text
    return {"Authorization": "Bearer " + result.json()["access_token"]}
