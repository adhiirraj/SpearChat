import base64
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError

import db

PASSWORD_HASHER = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)
LEGACY_PBKDF2_ITERATIONS = 100000


def hash_password(password):
    return PASSWORD_HASHER.hash(password)


def verify_password(stored_hash, password):
    if stored_hash.startswith("$argon2id$"):
        try:
            return PASSWORD_HASHER.verify(stored_hash, password)
        except (VerifyMismatchError, InvalidHashError):
            return False
    try:
        salt_b64, key_b64 = stored_hash.split("$", 1)
        salt = base64.b64decode(salt_b64, validate=True)
        expected = base64.b64decode(key_b64, validate=True)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, LEGACY_PBKDF2_ITERATIONS
        )
        return hmac.compare_digest(expected, actual)
    except (ValueError, TypeError):
        return False


def _clean_username(username):
    if not isinstance(username, str):
        return None, "Invalid username"
    username = username.strip().lower()
    if not 3 <= len(username) <= 20:
        return None, "Username must be 3–20 characters"
    if not re.fullmatch(r"[a-z0-9_]+", username):
        return None, "Username can only contain letters, numbers, and underscores"
    return username, None


def register(username, password):
    username, error = _clean_username(username)
    if error:
        return {"error": error}
    if not isinstance(password, str) or len(password) < 12 or len(password) > 1024:
        return {"error": "Password must be at least 12 characters"}
    if db.fetch_user_by_username(username):
        return {"error": "Username already taken"}
    try:
        db.add_user(username, hash_password(password), "")
    except Exception:
        return {"error": "Could not create account"}
    return {"success": True}


def login(username, password):
    username, error = _clean_username(username)
    if error:
        return {"error": error}
    if not isinstance(password, str) or not password or len(password) > 1024:
        return {"error": "Invalid username or password"}
    user = db.fetch_user_by_username(username)
    if not user or not verify_password(user["argon2_hash"], password):
        return {"error": "Invalid username or password"}

    stored_hash = user["argon2_hash"]
    try:
        needs_rehash = not stored_hash.startswith("$argon2id$") or PASSWORD_HASHER.check_needs_rehash(stored_hash)
    except InvalidHashError:
        needs_rehash = True
    if needs_rehash:
        db.update_password_hash(user["id"], hash_password(password))

    token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(days=7)
    db.add_session(user["id"], token, expires_at)
    return {"token": token, "user_id": user["id"], "username": user["username"]}


def verify_session(token):
    if not isinstance(token, str) or len(token) < 32 or len(token) > 256:
        return None
    session = db.fetch_session_by_token(token)
    if not session:
        return None
    try:
        expires_at = datetime.fromisoformat(str(session["expires_at"]))
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
    except ValueError:
        db.delete_session(token)
        return None
    if expires_at <= datetime.now(timezone.utc):
        db.delete_session(token)
        return None
    return {"user_id": session["user_id"], "expires_at": expires_at}


def verify_token(token):
    session = verify_session(token)
    return session["user_id"] if session else None
