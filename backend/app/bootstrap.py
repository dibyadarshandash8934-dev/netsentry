"""Create the initial analyst account from environment configuration."""
import os

from sqlalchemy import select

from .database import SessionLocal
from .models import User
from .security import hash_password


def main():
    username = os.getenv("NETSENTRY_ADMIN_USER", "admin")
    password = os.getenv("NETSENTRY_ADMIN_PASSWORD")
    if not password:
        print("NETSENTRY_ADMIN_PASSWORD is unset; skipping analyst bootstrap")
        return
    with SessionLocal() as db:
        existing = db.scalar(select(User).where(User.username == username))
        if existing:
            print(f"Analyst account {username!r} already exists")
            return
        db.add(User(username=username, password_hash=hash_password(password), is_active=True))
        db.commit()
        print(f"Created analyst account {username!r}")


if __name__ == "__main__":
    main()
