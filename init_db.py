from app.db import init_db, get_connection

init_db()

conn = get_connection()
tables = conn.execute(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
).fetchall()
conn.close()

print("Database created. Tables:", [t["name"] for t in tables])