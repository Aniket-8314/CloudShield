import os

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker, declarative_base


DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./cloudshield.db")

# Render provides postgres:// or postgresql:// URLs; normalize for psycopg v3
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)


if DATABASE_URL.startswith("sqlite"):
    engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
else:
    engine = create_engine(
        DATABASE_URL,
        pool_pre_ping=True,
        pool_recycle=300,
    )


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


Base = declarative_base()


def ensure_schema(bind_engine=engine):
    """Add any new nullable/defaulted columns missing from pre-existing tables."""
    inspector = inspect(bind_engine)
    existing_tables = set(inspector.get_table_names())
    migrations = {
        "users": [
            ("workspace_id", "INTEGER"),
            ("token_version", "INTEGER NOT NULL DEFAULT 0"),
            ("recovery_code_hashes", "VARCHAR"),
            ("totp_secret", "VARCHAR"),
            ("totp_enabled", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ],
        "workspaces": [
            ("slug", "VARCHAR"),
            ("owner_id", "INTEGER"),
            ("allowed_origins", "VARCHAR DEFAULT '*'"),
            ("signing_secret", "VARCHAR NOT NULL DEFAULT ''"),
            ("rate_limit_per_minute", "INTEGER NOT NULL DEFAULT 60"),
            ("forward_authorization", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("cache_enabled", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("cache_ttl_seconds", "INTEGER NOT NULL DEFAULT 30"),
            ("alert_webhook_url", "VARCHAR"),
            ("alert_threshold", "INTEGER NOT NULL DEFAULT 10"),
            ("maintenance_mode", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("auto_ban_enabled", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("auto_ban_threshold", "INTEGER NOT NULL DEFAULT 15"),
            ("auto_ban_minutes", "INTEGER NOT NULL DEFAULT 15"),
            ("keep_alive_enabled", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("keep_alive_path", "VARCHAR NOT NULL DEFAULT '/health'"),
            ("backup_upstream_url", "VARCHAR"),
            ("last_security_score", "INTEGER"),
            ("last_security_grade", "VARCHAR"),
        ],
        "policies": [
            ("workspace_id", "INTEGER"),
            ("priority", "INTEGER NOT NULL DEFAULT 0"),
        ],
        "audit_logs": [
            ("workspace_id", "INTEGER"),
            ("request_id", "VARCHAR"),
            ("upstream_id", "INTEGER"),
        ],
    }
    with bind_engine.begin() as conn:
        for table_name, columns in migrations.items():
            if table_name not in existing_tables:
                continue
            existing_cols = {col["name"] for col in inspector.get_columns(table_name)}
            for col_name, col_type in columns:
                if col_name not in existing_cols:
                    conn.execute(
                        text(
                            f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}"
                        )
                    )


def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()
