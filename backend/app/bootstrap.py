from sqlalchemy import select, text

from cyberrisk_engine.experiments import EXPERIMENTS
from cyberrisk_engine.policy import PRESETS, exact

from .core.config import settings
from .core.db import transaction
from .models.identity import Permission, Preference, Role, RolePermission, User, UserRole
from .models.operations import Source
from .models.policy import Experiment, PolicyVersion, RiskPolicy
from .security.auth import ADMIN, ROLE_PERMISSIONS, passwords


def seed(db):
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(6254101)"))
    for permission in sorted(set.union(*ROLE_PERMISSIONS.values())):
        db.merge(Permission(name=permission))
    for name in ROLE_PERMISSIONS:
        db.merge(Role(name=name))
    db.flush()
    for role, permissions in ROLE_PERMISSIONS.items():
        for permission in permissions:
            db.merge(RolePermission(role_name=role, permission_name=permission))
    for key, policy in PRESETS.items():
        name = "Article · " + key
        if not db.scalar(select(RiskPolicy).where(RiskPolicy.name == name)):
            item = RiskPolicy(name=name)
            db.add(item)
            db.flush()
            db.add(PolicyVersion(policy_id=item.id, number=1, state="DRAFT", config=exact(policy)))
    for key, label in (("nvd", "NIST NVD"), ("epss", "FIRST EPSS"), ("kev", "CISA KEV")):
        if not db.scalar(select(Source).where(Source.name == key)):
            db.add(Source(name=key, label=label))
    for slug in EXPERIMENTS:
        if not db.scalar(select(Experiment).where(Experiment.slug == slug)):
            db.add(Experiment(slug=slug))


def bootstrap():
    with transaction() as db:
        seed(db)
        if settings.bootstrap_email or settings.bootstrap_password:
            if not settings.bootstrap_email or len(settings.bootstrap_password) < 12:
                raise RuntimeError("Configure a bootstrap email and password of at least 12 characters")
            user = db.scalar(select(User).where(User.email == settings.bootstrap_email))
            if user is None:
                user = User(email=settings.bootstrap_email, name="Administrator",
                            password_hash=passwords.hash(settings.bootstrap_password))
                db.add(user)
                db.flush()
                db.add_all([UserRole(user_id=user.id, role_name=ADMIN), Preference(user_id=user.id)])


if __name__ == "__main__":
    bootstrap()
