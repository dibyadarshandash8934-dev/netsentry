import os
from datetime import datetime, timedelta, timezone
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from pwdlib import PasswordHash
from sqlalchemy.orm import Session

from .database import get_db
from .models import User

JWT_SECRET = os.getenv("NETSENTRY_JWT_SECRET", "netsentry-local-development-secret-change-me")
if len(JWT_SECRET.encode("utf-8")) < 32:
    raise RuntimeError("NETSENTRY_JWT_SECRET must contain at least 32 bytes")
JWT_ALGORITHM = "HS256"
TOKEN_MINUTES = int(os.getenv("NETSENTRY_TOKEN_MINUTES", "30"))
password_hash = PasswordHash.recommended()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, encoded: str) -> bool:
    return password_hash.verify(password, encoded)


def create_access_token(username: str) -> str:
    expires = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_MINUTES)
    return jwt.encode({"sub": username, "exp": expires}, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_username(token: str) -> str:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        username = payload.get("sub")
        if not username:
            raise jwt.InvalidTokenError("Missing subject")
        return username
    except jwt.PyJWTError as exc:
        raise ValueError("Invalid or expired access token") from exc


def get_current_user(token: Annotated[str, Depends(oauth2_scheme)], db: Annotated[Session, Depends(get_db)]) -> User:
    unauthorized = HTTPException(status_code=401, detail="Invalid or expired access token", headers={"WWW-Authenticate": "Bearer"})
    try:
        username = decode_username(token)
    except ValueError:
        raise unauthorized
    user = db.query(User).filter(User.username == username).first()
    if user is None or not user.is_active:
        raise unauthorized
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]
