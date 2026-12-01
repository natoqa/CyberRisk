"""Enforce append-only audit and immutable policy versions."""
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_context().dialect.name == "postgresql":
        op.execute("""
            CREATE FUNCTION cyberrisk_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'audit history is append-only';
            END;
            $$;
        """)
        op.execute("""
            CREATE TRIGGER audit_rows_append_only
            BEFORE UPDATE OR DELETE ON audit_logs
            FOR EACH ROW EXECUTE FUNCTION cyberrisk_audit_append_only()
        """)
        op.execute("""
            CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_logs
            FOR EACH STATEMENT EXECUTE FUNCTION cyberrisk_audit_append_only()
        """)
        op.execute("""
            CREATE FUNCTION cyberrisk_policy_frozen_config() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.config IS DISTINCT FROM OLD.config OR
                   NEW.policy_id IS DISTINCT FROM OLD.policy_id OR
                   NEW.number IS DISTINCT FROM OLD.number THEN
                    RAISE EXCEPTION 'version configuration is immutable';
                END IF;
                RETURN NEW;
            END;
            $$;
        """)
        op.execute("""
            CREATE TRIGGER policy_frozen_config BEFORE UPDATE ON policy_versions
            FOR EACH ROW EXECUTE FUNCTION cyberrisk_policy_frozen_config()
        """)
    elif op.get_context().dialect.name == "sqlite":
        for action in ("UPDATE", "DELETE"):
            op.execute(f"""
              CREATE TRIGGER audit_prevent_{action.lower()} BEFORE {action} ON audit_logs
              BEGIN SELECT RAISE(ABORT, 'audit history is append-only'); END
            """)
        op.execute("""
          CREATE TRIGGER policy_frozen_config BEFORE UPDATE OF config, policy_id, number ON policy_versions
          WHEN NEW.config IS NOT OLD.config OR NEW.policy_id IS NOT OLD.policy_id OR NEW.number IS NOT OLD.number
          BEGIN SELECT RAISE(ABORT, 'version configuration is immutable'); END
        """)


def downgrade():
    if op.get_context().dialect.name == "postgresql":
        op.execute("DROP TRIGGER policy_frozen_config ON policy_versions")
        op.execute("DROP FUNCTION cyberrisk_policy_frozen_config()")
        op.execute("DROP TRIGGER audit_no_truncate ON audit_logs")
        op.execute("DROP TRIGGER audit_rows_append_only ON audit_logs")
        op.execute("DROP FUNCTION cyberrisk_audit_append_only()")
    elif op.get_context().dialect.name == "sqlite":
        op.execute("DROP TRIGGER policy_frozen_config")
        op.execute("DROP TRIGGER audit_prevent_update")
        op.execute("DROP TRIGGER audit_prevent_delete")
