from app.db import get_connection, init_db

init_db()
conn = get_connection()
cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)")]
if "venue_id" in cols:
    print("users.venue_id already exists. Nothing to do.")
else:
    conn.execute("ALTER TABLE users ADD COLUMN venue_id INTEGER REFERENCES venues(id)")
    conn.commit()
    print("Added users.venue_id. Existing managers/guards have no hostel until the administrator allots one.")
conn.close()
