import sqlite3
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
DB_PATH = APP_DIR.parent / "instance" / "gatepass.db"
SCHEMA_PATH = APP_DIR / "schema.sql"


def get_connection():
    """Open a connection with safe defaults."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row          # access columns by name
    conn.execute("PRAGMA foreign_keys = ON")  # SQLite ignores FKs unless enabled
    return conn


def init_db():
    """Create all tables from schema.sql (safe to run more than once)."""
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = get_connection()
    try:
        conn.executescript(SCHEMA_PATH.read_text())
        conn.commit()
    finally:
        conn.close()