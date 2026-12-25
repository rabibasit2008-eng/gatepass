import getpass

from app.auth import create_user
from app.db import get_connection, init_db

init_db()
username = input("Username: ").strip()
role = input("Role (manager/admin/guard): ").strip()
password = getpass.getpass("Password: ")
confirm = getpass.getpass("Confirm password: ")

if password != confirm:
    raise SystemExit("Passwords do not match")

conn = get_connection()
try:
    print("User created with id", create_user(conn, username, password, role))
except ValueError as e:
    print("Error:", e)
finally:
    conn.close()