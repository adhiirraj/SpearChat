import os
import sqlite3


def init_db():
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
