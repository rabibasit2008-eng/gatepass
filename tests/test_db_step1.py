import sqlite3
from pathlib import Path

schema = (Path(__file__).resolve().parent.parent / "app" / "schema.sql").read_text()

conn = sqlite3.connect(":memory:")
conn.execute("PRAGMA foreign_keys = ON")
conn.executescript(schema)

# Test 1: normal insert and read back (parameterized queries use ?)
conn.execute(
    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
    ("manager1", "dummy_hash", "manager"),
)
row = conn.execute("SELECT username, role, failed_attempts FROM users WHERE username = ?", ("manager1",)).fetchone()
print("Test 1 insert/read:", row, "-> OK" if row == ("manager1", "manager", 0) else "-> FAIL")

# Test 2: duplicate username must be rejected
try:
    conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", ("manager1", "x", "guard"))
    print("Test 2 duplicate username: FAIL (was accepted)")
except sqlite3.IntegrityError as e:
    print("Test 2 duplicate username rejected -> OK:", e)

# Test 3: invalid role must be rejected
try:
    conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", ("hacker", "x", "superuser"))
    print("Test 3 invalid role: FAIL (was accepted)")
except sqlite3.IntegrityError as e:
    print("Test 3 invalid role rejected -> OK:", e)

# Test 4: SQL injection text is stored as plain text, not executed
evil = "admin' OR '1'='1"
conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", (evil, "x", "guard"))
found = conn.execute("SELECT username FROM users WHERE username = ?", ("admin",)).fetchall()
print("Test 4 injection attempt matched", len(found), "users for 'admin' -> OK" if len(found) == 0 else "-> FAIL")

# Test 5: venue type check
conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Hostel A", "hostel"))
try:
    conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Bad", "casino"))
    print("Test 5 invalid venue type: FAIL")
except sqlite3.IntegrityError:
    print("Test 5 invalid venue type rejected -> OK")

conn.close()