import os
from sqlalchemy.orm import Session

from app import models
from app.auth import hash_password
from app.database import SessionLocal


def ensure_default_admin():
    db: Session = SessionLocal()
    try:
        default_username = os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
        default_password = os.getenv("DEFAULT_ADMIN_PASSWORD", "admin123")

        admin_exists = (
            db.query(models.User)
            .filter(models.User.role == "admin")
            .first()
        )
        if admin_exists:
            return

        existing_user = (
            db.query(models.User)
            .filter(models.User.username == default_username)
            .first()
        )

        if existing_user:
            existing_user.role = "admin"
            existing_user.password_hash = hash_password(default_password)
            db.commit()
            return

        admin_user = models.User(
            username=default_username,
            password_hash=hash_password(default_password),
            role="admin",
        )
        db.add(admin_user)
        db.commit()
    finally:
        db.close()


def ensure_default_sources():
    db: Session = SessionLocal()
    try:
        otx_api_key = os.getenv("OTX_API_KEY", "").strip()
        abuseipdb_api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

        default_sources = [
            {
                "name": "Mock Feed",
                "source_type": "mock_feed",
                "enabled": True,
                "base_url": "",
                "api_key": "",
                "extra_config": None,
            },
        ]

        existing_names = {
            row.name for row in db.query(models.SourceConfig).all()
        }

        need_commit = False
        for item in default_sources:
            if item["name"] in existing_names:
                continue
            db.add(models.SourceConfig(**item))
            need_commit = True

        if need_commit:
            db.commit()
    finally:
        db.close()