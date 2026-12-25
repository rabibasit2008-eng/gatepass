from app.db import get_connection, init_db

print("This rebuilds the guests and passes tables for the new issue-immediately flow.")
print("All test guests and passes will be deleted. Users, venues and audit logs stay.")
if input("Type yes to continue: ").strip().lower() != "yes":
    raise SystemExit("Cancelled. Nothing was changed.")

conn = get_connection()
conn.execute("DROP TABLE IF EXISTS passes")
conn.execute("DROP TABLE IF EXISTS guests")
conn.commit()
conn.close()

init_db()

conn = get_connection()
tables = [r["name"] for r in conn.execute(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
columns = [r["name"] for r in conn.execute("PRAGMA table_info(passes)")]
conn.close()
print("Tables:", tables)
print("passes now has resident_name:", "resident_name" in columns)