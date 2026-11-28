import atexit
import hashlib
import json
import os
from datetime import datetime, timezone

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

IS_POSTGRES = True

DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is required for the PostgreSQL backend.")

# Neon requires TLS. Keep the pool small for Render's free single-instance service.
if "sslmode=" not in DATABASE_URL:
    separator = "&" if "?" in DATABASE_URL else "?"
    DATABASE_URL = f"{DATABASE_URL}{separator}sslmode=require"

pool = ConnectionPool(
    conninfo=DATABASE_URL,
    min_size=0,
    max_size=5,
    max_idle=240,
    max_lifetime=600,
    timeout=15,
    max_waiting=20,
    kwargs={"row_factory": dict_row},
    check=ConnectionPool.check_connection,
    open=True,
)
atexit.register(pool.close)


def _dict(row):
    return dict(row) if row is not None else None


def _token_digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _parse_timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("Invalid message timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("Invalid message timestamp") from error
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def add_user(username, password_hash, public_key=""):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO users
                    (username, argon2_hash, public_key,
                     signature_public_key, public_key_signature)
                VALUES (%s, %s, %s, '', '')
                """,
                (username, password_hash, public_key),
            )


def update_password_hash(user_id, password_hash):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET argon2_hash = %s WHERE id = %s",
                (password_hash, user_id),
            )


def add_session(user_id, token, expires_at):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO sessions (token, user_id, expires_at) VALUES (%s, %s, %s)",
                (_token_digest(token), user_id, expires_at),
            )


def fetch_session_by_token(token):
    digest = _token_digest(token)
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM sessions WHERE token = %s", (digest,))
            row = cursor.fetchone()
            if row is None:
                # Transitional lookup for tokens created before digest-only storage.
                cursor.execute("SELECT * FROM sessions WHERE token = %s", (token,))
                row = cursor.fetchone()
                if row is not None:
                    cursor.execute(
                        "UPDATE sessions SET token = %s WHERE token = %s",
                        (digest, token),
                    )
                    row["token"] = digest
            return _dict(row)


def delete_session(token):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM sessions WHERE token IN (%s, %s)",
                (token, _token_digest(token)),
            )


def fetch_user_by_username(username):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
            return _dict(cursor.fetchone())


def fetch_user_by_id(user_id):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
            return _dict(cursor.fetchone())


def update_public_keys(user_id, kem_public_key, signature_public_key, public_key_signature):
    if not isinstance(kem_public_key, str) or len(kem_public_key) > 5000:
        raise ValueError("Invalid ML-KEM public key")
    if not isinstance(signature_public_key, str) or len(signature_public_key) > 5000:
        raise ValueError("Invalid ML-DSA public key")
    if not isinstance(public_key_signature, str) or len(public_key_signature) > 5000:
        raise ValueError("Invalid ML-KEM identity certificate")
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE users
                SET public_key = %s, signature_public_key = %s,
                    public_key_signature = %s
                WHERE id = %s
                """,
                (kem_public_key, signature_public_key, public_key_signature, user_id),
            )


def fetch_public_keys(username):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, username, public_key, signature_public_key,
                       public_key_signature
                FROM users WHERE username = %s
                """,
                (username,),
            )
            return _dict(cursor.fetchone())


def fetch_all_users(exclude_id):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, username, public_key, signature_public_key,
                       public_key_signature
                FROM users WHERE id != %s ORDER BY username
                """,
                (exclude_id,),
            )
            return [dict(row) for row in cursor.fetchall()]


def create_room(name, owner_id, member_ids):
    unique_ids = sorted(set([owner_id, *member_ids]))
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO rooms (name, created_by) VALUES (%s, %s) RETURNING id",
                (name, owner_id),
            )
            room_id = cursor.fetchone()["id"]
            cursor.executemany(
                """
                INSERT INTO memberships (user_id, room_id)
                VALUES (%s, %s) ON CONFLICT (user_id, room_id) DO NOTHING
                """,
                [(user_id, room_id) for user_id in unique_ids],
            )
            return room_id


def fetch_user_rooms(user_id):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT r.id, r.name
                FROM rooms r JOIN memberships m ON r.id = m.room_id
                WHERE m.user_id = %s ORDER BY r.id DESC
                """,
                (user_id,),
            )
            return [dict(row) for row in cursor.fetchall()]


def is_room_member(user_id, room_id):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT 1 FROM memberships WHERE user_id = %s AND room_id = %s",
                (user_id, room_id),
            )
            return cursor.fetchone() is not None


def fetch_room_members(room_id):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT u.id, u.username, u.public_key, u.signature_public_key,
                       u.public_key_signature
                FROM users u JOIN memberships m ON m.user_id = u.id
                WHERE m.room_id = %s ORDER BY u.username
                """,
                (room_id,),
            )
            return [dict(row) for row in cursor.fetchall()]


def fetch_room_by_room_id(room_id):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM rooms WHERE id = %s", (room_id,))
            return _dict(cursor.fetchone())


def add_message(sender_id, ciphertext, nonce, timestamp, envelopes,
                room_id=None, recipient_id=None, signature=""):
    message_timestamp = _parse_timestamp(timestamp)
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO messages
                    (sender_id, room_id, recipient_id, ciphertext, nonce,
                     timestamp, envelopes, signature)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    sender_id, room_id, recipient_id, ciphertext, nonce,
                    message_timestamp,
                    json.dumps(envelopes, separators=(",", ":"), sort_keys=True),
                    signature,
                ),
            )
            return cursor.fetchone()["id"]


def _message_rows(query, args):
    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(query, args)
            rows = [dict(row) for row in reversed(cursor.fetchall())]

    for row in rows:
        try:
            row["envelopes"] = json.loads(row["envelopes"] or "{}")
        except (TypeError, json.JSONDecodeError):
            row["envelopes"] = {}
        row["senderId"] = row["sender_id"]
        row["roomId"] = row["room_id"]
        row["recipientId"] = row["recipient_id"]
        row["sender"] = row.pop("sender_username")
        if isinstance(row["timestamp"], datetime):
            row["timestamp"] = row["timestamp"].isoformat().replace("+00:00", "Z")
    return rows


def fetch_dm_messages(user_id, other_user_id, limit=100):
    query = """
        SELECT m.*, sender.username AS sender_username,
               sender.signature_public_key AS sender_signature_public_key,
               sender.public_key AS sender_public_key,
               sender.public_key_signature AS sender_public_key_signature
        FROM messages m JOIN users sender ON sender.id = m.sender_id
        WHERE m.room_id IS NULL
          AND ((m.sender_id = %s AND m.recipient_id = %s)
            OR (m.sender_id = %s AND m.recipient_id = %s))
        ORDER BY m.id DESC LIMIT %s
    """
    return _message_rows(query, (
        user_id, other_user_id, other_user_id, user_id,
        min(max(int(limit), 1), 200),
    ))


def fetch_room_messages(room_id, limit=100):
    query = """
        SELECT m.*, sender.username AS sender_username,
               sender.signature_public_key AS sender_signature_public_key,
               sender.public_key AS sender_public_key,
               sender.public_key_signature AS sender_public_key_signature
        FROM messages m JOIN users sender ON sender.id = m.sender_id
        WHERE m.room_id = %s ORDER BY m.id DESC LIMIT %s
    """
    return _message_rows(query, (room_id, min(max(int(limit), 1), 200)))
