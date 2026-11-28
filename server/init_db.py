import os
import sqlite3


def _init_postgres():
    from db_postgres import pool

    with pool.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id BIGSERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    argon2_hash TEXT NOT NULL,
                    public_key TEXT,
                    signature_public_key TEXT NOT NULL DEFAULT '',
                    public_key_signature TEXT NOT NULL DEFAULT '',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at TIMESTAMPTZ NOT NULL
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS rooms (
                    id BIGSERIAL PRIMARY KEY,
                    name TEXT NOT NULL,
                    created_by BIGINT NOT NULL REFERENCES users(id)
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS memberships (
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    room_id BIGINT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
                    PRIMARY KEY (user_id, room_id)
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    id BIGSERIAL PRIMARY KEY,
                    sender_id BIGINT NOT NULL REFERENCES users(id),
                    room_id BIGINT REFERENCES rooms(id),
                    recipient_id BIGINT REFERENCES users(id),
                    ciphertext TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    envelopes TEXT NOT NULL DEFAULT '{}',
                    signature TEXT NOT NULL DEFAULT ''
                )
            """)
            cursor.execute("""
                ALTER TABLE users
                ADD COLUMN IF NOT EXISTS signature_public_key TEXT NOT NULL DEFAULT ''
            """)
            cursor.execute("""
                ALTER TABLE users
                ADD COLUMN IF NOT EXISTS public_key_signature TEXT NOT NULL DEFAULT ''
            """)
            cursor.execute("""
                ALTER TABLE messages
                ADD COLUMN IF NOT EXISTS envelopes TEXT NOT NULL DEFAULT '{}'
            """)
            cursor.execute("""
                ALTER TABLE messages
                ADD COLUMN IF NOT EXISTS signature TEXT NOT NULL DEFAULT ''
            """)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS messages_dm_lookup
                ON messages (sender_id, recipient_id, id DESC)
                WHERE room_id IS NULL
            """)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS messages_room_lookup
                ON messages (room_id, id DESC)
                WHERE room_id IS NOT NULL
            """)


def init_db():
    if os.environ.get("DATABASE_URL"):
        _init_postgres()
        return

    db_path = os.environ.get(
        "SPEARCHAT_DB_PATH",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "database.db"),
    )
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    connection = sqlite3.connect(db_path)
    cursor = connection.cursor()
    cursor.execute("PRAGMA foreign_keys = ON")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            argon2_hash TEXT NOT NULL,
            public_key TEXT,
            signature_public_key TEXT NOT NULL DEFAULT '',
            public_key_signature TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES Users(id) ON DELETE CASCADE
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Rooms (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            created_by INTEGER NOT NULL,
            FOREIGN KEY(created_by) REFERENCES Users(id)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Memberships (
            user_id INTEGER NOT NULL,
            room_id INTEGER NOT NULL,
            FOREIGN KEY(user_id) REFERENCES Users(id) ON DELETE CASCADE,
            FOREIGN KEY(room_id) REFERENCES Rooms(id) ON DELETE CASCADE,
            PRIMARY KEY(user_id, room_id)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            room_id INTEGER,
            recipient_id INTEGER,
            ciphertext TEXT NOT NULL,
            nonce TEXT NOT NULL,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            envelopes TEXT NOT NULL DEFAULT '{}',
            signature TEXT NOT NULL DEFAULT '',
            FOREIGN KEY(sender_id) REFERENCES Users(id),
            FOREIGN KEY(room_id) REFERENCES Rooms(id),
            FOREIGN KEY(recipient_id) REFERENCES Users(id)
        )
    """)

    user_columns = {row[1] for row in cursor.execute("PRAGMA table_info(Users)").fetchall()}
    if "signature_public_key" not in user_columns:
        cursor.execute("ALTER TABLE Users ADD COLUMN signature_public_key TEXT NOT NULL DEFAULT ''")
    if "public_key_signature" not in user_columns:
        cursor.execute("ALTER TABLE Users ADD COLUMN public_key_signature TEXT NOT NULL DEFAULT ''")

    message_columns = {row[1] for row in cursor.execute("PRAGMA table_info(Messages)").fetchall()}
    if "envelopes" not in message_columns:
        cursor.execute("ALTER TABLE Messages ADD COLUMN envelopes TEXT NOT NULL DEFAULT '{}'")
    if "signature" not in message_columns:
        cursor.execute("ALTER TABLE Messages ADD COLUMN signature TEXT NOT NULL DEFAULT ''")

    connection.commit()
    connection.close()


if __name__ == "__main__":
    init_db()
