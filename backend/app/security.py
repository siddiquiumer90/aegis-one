import base64
import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet

from . import config

# Argon2id (argon2-cffi default type). Fast params only when explicitly set for tests.
if os.environ.get("ARGON2_FAST") == "1":
    _ph = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)
else:
    _ph = PasswordHasher()


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(pw: str, hashed: str) -> bool:
    try:
        return _ph.verify(hashed, pw)
    except (VerifyMismatchError, Exception):
        return False


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def create_access_token(user) -> str:
    payload = {
        "sub": user.id,
        "org": user.organization_id,
        "role": user.role,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=config.ACCESS_TOKEN_MINUTES),
        "iat": datetime.now(timezone.utc),
        "type": "access",
    }
    return jwt.encode(payload, config.JWT_SECRET, algorithm="HS256")


def decode_access_token(token: str):
    return jwt.decode(token, config.JWT_SECRET, algorithms=["HS256"])


def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def new_agent_key() -> str:
    return "aegis_" + secrets.token_urlsafe(32)


def _fernet() -> Fernet:
    if config.FERNET_KEY:
        return Fernet(config.FERNET_KEY.encode())
    # Dev-only derivation; set FERNET_KEY (Fernet.generate_key()) in production.
    key = base64.urlsafe_b64encode(hashlib.sha256(config.JWT_SECRET.encode()).digest())
    return Fernet(key)


def encrypt_text(plain: str) -> str:
    return _fernet().encrypt(plain.encode()).decode()


def decrypt_text(cipher: str) -> str:
    return _fernet().decrypt(cipher.encode()).decode()
