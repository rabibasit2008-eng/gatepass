from app.db import get_connection

answer = input("Delete ALL guests and passes (users and venues stay). Type yes to continue: ")
if answer.strip().lower() != "yes":
    raise SystemExit("Cancelled. Nothing was deleted.")

conn = get_connection()
conn.execute("DELETE FROM passes")
conn.execute("DELETE FROM guests")
conn.commit()
left = (conn.execute("SELECT COUNT(*) FROM guests").fetchone()[0],
        conn.execute("SELECT COUNT(*) FROM passes").fetchone()[0])
conn.close()
print("Done. Guests and passes left:", left)