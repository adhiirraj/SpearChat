import hashlib
import json
import os
import sqlite3

IS_POSTGRES = False
from datetime import datetime, timezone

_DB_PATH = os.environ.get(
    "SPEARCHAT_DB_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "database.db"),
)
os.makedirs(os.path.dirname(os.path.abspath(_DB_PATH)), exist_ok=True)
connection = sqlite3.connect(_DB_PATH, timeout=15)
connection.row_factory = sqlite3.Row
connection.execute("PRAGMA foreign_keys = ON")
connection.execute("PRAGMA journal_mode = WAL")
cursor = connection.cursor()


def _dict(row):
    return dict(row) if row is not None else None


def _token_digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def add_user(username, password_hash, public_key=""):
    cursor.execute(
        "INSERT INTO Users (username, argon2_hash, public_key, signature_public_key, public_key_signature) VALUES (?, ?, ?, '', '')",
        (username, password_hash, public_key),
    )
    connection.commit()


def update_password_hash(user_id, password_hash):
    cursor.execute("UPDATE Users SET argon2_hash = ? WHERE id = ?", (password_hash, user_id))
    connection.commit()


def add_session(user_id, token, expires_at):
    cursor.execute(
        "INSERT INTO Sessions (token, user_id, expires_at) VALUES (?, ?, ?)",
        (_token_digest(token), user_id, expires_at.isoformat()),
    )
    connection.commit()


def fetch_session_by_token(token):
    digest = _token_digest(token)
    cursor.execute("SELECT * FROM Sessions WHERE token = ?", (digest,))
    row = cursor.fetchone()
    if row is None:
        # Transitional lookup for sessions created before tokens were hashed.
        cursor.execute("SELECT * FROM Sessions WHERE token = ?", (token,))
        row = cursor.fetchone()
        if row is not None:
            cursor.execute("UPDATE Sessions SET token = ? WHERE token = ?", (digest, token))
            connection.commit()
    return _dict(row)


def delete_session(token):
    cursor.execute(
        "DELETE FROM Sessions WHERE token IN (?, ?)",
        (token, _token_digest(token)),
    )
    connection.commit()


def fetch_user_by_username(username):
    cursor.execute("SELECT * FROM Users WHERE username = ?", (username,))
    return _dict(cursor.fetchone())


def fetch_user_by_id(user_id):
    cursor.execute("SELECT * FROM Users WHERE id = ?", (user_id,))
    return _dict(cursor.fetchone())


def update_public_keys(user_id, kem_public_key, signature_public_key, public_key_signature):
    if not isinstance(kem_public_key, str) or len(kem_public_key) > 5000:
        raise ValueError("Invalid ML-KEM public key")
    if not isinstance(signature_public_key, str) or len(signature_public_key) > 5000:
        raise ValueError("Invalid ML-DSA public key")
    if not isinstance(public_key_signature, str) or len(public_key_signature) > 5000:
        raise ValueError("Invalid ML-KEM identity certificate")
    cursor.execute(
        "UPDATE Users SET public_key = ?, signature_public_key = ?, public_key_signature = ? WHERE id = ?",
        (kem_public_key, signature_public_key, public_key_signature, user_id),
    )
    connection.commit()


def fetch_public_keys(username):
    cursor.execute(
        "SELECT id, username, public_key, signature_public_key, public_key_signature FROM Users WHERE username = ?",
        (username,),
    )
    return _dict(cursor.fetchone())


def fetch_all_users(exclude_id):
    cursor.execute(
        """
        SELECT id, username, public_key, signature_public_key, public_key_signature
        FROM Users WHERE id != ? ORDER BY username
        """,
        (exclude_id,),
    )
    return [dict(row) for row in cursor.fetchall()]


def create_room(name, owner_id, member_ids):
    unique_ids = sorted(set([owner_id, *member_ids]))
    with connection:
        cursor.execute("INSERT INTO Rooms (name, created_by) VALUES (?, ?)", (name, owner_id))
        room_id = cursor.lastrowid
        cursor.executemany(
            "INSERT OR IGNORE INTO Memberships (user_id, room_id) VALUES (?, ?)",
            [(user_id, room_id) for user_id in unique_ids],
        )
    return room_id


def fetch_user_rooms(user_id):
    cursor.execute(
        """
        SELECT r.id, r.name
        FROM Rooms r JOIN Memberships m ON r.id = m.room_id
        WHERE m.user_id = ? ORDER BY r.id DESC
        """,
        (user_id,),
    )
    return [dict(row) for row in cursor.fetchall()]


def is_room_member(user_id, room_id):
    cursor.execute(
        "SELECT 1 FROM Memberships WHERE user_id = ? AND room_id = ?",
        (user_id, room_id),
    )
    return cursor.fetchone() is not None


def fetch_room_members(room_id):
    cursor.execute(
        """
        SELECT u.id, u.username, u.public_key, u.signature_public_key, u.public_key_signature
        FROM Users u JOIN Memberships m ON m.user_id = u.id
        WHERE m.room_id = ? ORDER BY u.username
        """,
        (room_id,),
    )
    return [dict(row) for row in cursor.fetchall()]


def fetch_room_by_room_id(room_id):
    cursor.execute("SELECT * FROM Rooms WHERE id = ?", (room_id,))
    return _dict(cursor.fetchone())


def add_message(sender_id, ciphertext, nonce, timestamp, envelopes,
                room_id=None, recipient_id=None, signature=""):
    cursor.execute(
        """
        INSERT INTO Messages
          (sender_id, room_id, recipient_id, ciphertext, nonce, timestamp, envelopes, signature)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            sender_id, room_id, recipient_id, ciphertext, nonce, timestamp,
            json.dumps(envelopes, separators=(",", ":"), sort_keys=True), signature,
        ),
    )
    connection.commit()
    return cursor.lastrowid


def _message_rows(query, args):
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
    return rows


def fetch_dm_messages(user_id, other_user_id, limit=100):
    query = """
        SELECT m.*, sender.username AS sender_username,
               sender.signature_public_key AS sender_signature_public_key,
               sender.public_key AS sender_public_key,
               sender.public_key_signature AS sender_public_key_signature
        FROM Messages m JOIN Users sender ON sender.id = m.sender_id
        WHERE m.room_id IS NULL
          AND ((m.sender_id = ? AND m.recipient_id = ?)
            OR (m.sender_id = ? AND m.recipient_id = ?))
        ORDER BY m.id DESC LIMIT ?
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
        FROM Messages m JOIN Users sender ON sender.id = m.sender_id
        WHERE m.room_id = ? ORDER BY m.id DESC LIMIT ?
    """
    return _message_rows(query, (room_id, min(max(int(limit), 1), 200)))
