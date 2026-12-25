import re
import sqlite3
from datetime import datetime, timedelta, timezone

from app.audit import write_audit
from app.security import hash_password, verify_password

VALID_ROLES = ("manager", "admin", "guard")
MIN_PASSWORD_LENGTH = 8
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,30}$")

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"  # UTC, sorts correctly as plain text

# A real hash of a throwaway password. Used to burn the same time when the
# username doesn't exist or the account is locked, so response time reveals nothing.
_DUMMY_HASH = hash_password("dummy-password-for-timing")


def _utc_now():
    return datetime.now(timezone.utc)


def create_user(conn, username, password, role, actor_id=None, venue_id=None):
    """Create a user. Raises ValueError with a clear message on bad input."""
    if not USERNAME_PATTERN.match(username or ""):
        raise ValueError("Username must be 3-30 letters, digits or underscores")
    if role not in VALID_ROLES:
        raise ValueError("Invalid role")
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")

    if venue_id is not None and conn.execute(
            "SELECT 1 FROM venues WHERE id = ?", (venue_id,)).fetchone() is None:
        raise ValueError("Choose a valid hostel")

    try:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role, venue_id) VALUES (?, ?, ?, ?)",
            (username, hash_password(password), role, venue_id),
        )
        new_id = cur.lastrowid
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()  # never leave a half-finished transaction behind
        raise ValueError("Username already exists")

    write_audit(conn, "USER_CREATED", user_id=actor_id,
                details=f"new_user={username} role={role} venue_id={venue_id}")
    return new_id


def authenticate(conn, username, password, info=None):
    """Return {'id', 'username', 'role'} on success, or None on ANY failure.

    If the account is locked, and an `info` dict was passed in, info["locked_until"]
    is set so the caller can show a lockout message.
    """
    username = (username or "")[:100]  # cap length before it goes in the log
    password = password or ""

    row = conn.execute(
        "SELECT id, username, password_hash, role, is_active, locked_until "
        "FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if row is None:
        verify_password(password, _DUMMY_HASH)  # equalise timing
        write_audit(conn, "LOGIN_FAILED", username=username, details="reason=unknown_user")
        return None

    user_id, db_username, password_hash, role, is_active, locked_until = row
    now = _utc_now().strftime(TIME_FORMAT)

    if locked_until is not None:
        if locked_until > now:
            # Locked: refuse even a correct password, and never reveal that it was correct
            verify_password(password, _DUMMY_HASH)
            write_audit(conn, "LOGIN_BLOCKED", user_id=user_id, username=db_username,
                        details=f"reason=account_locked until={locked_until}")
            if info is not None:
                info["locked_until"] = locked_until
            return None
        # The lock has expired: start fresh
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
            (user_id,),
        )
        conn.commit()

    if not verify_password(password, password_hash):
        lock_until = (_utc_now() + timedelta(minutes=LOCKOUT_MINUTES)).strftime(TIME_FORMAT)
        # One atomic statement: increment the counter and lock if it reaches the limit
        conn.execute(
            "UPDATE users SET failed_attempts = failed_attempts + 1, "
            "locked_until = CASE WHEN failed_attempts + 1 >= ? THEN ? ELSE locked_until END "
            "WHERE id = ?",
            (MAX_FAILED_ATTEMPTS, lock_until, user_id),
        )
        conn.commit()
        attempts = conn.execute(
            "SELECT failed_attempts FROM users WHERE id = ?", (user_id,)
        ).fetchone()[0]
        write_audit(conn, "LOGIN_FAILED", user_id=user_id, username=db_username,
                    details=f"reason=wrong_password attempt={attempts}")
        if attempts == MAX_FAILED_ATTEMPTS:
            write_audit(conn, "ACCOUNT_LOCKED", user_id=user_id, username=db_username,
                        details=f"minutes={LOCKOUT_MINUTES}")
            if info is not None:
                info["locked_until"] = lock_until
        return None

    if not is_active:
        write_audit(conn, "LOGIN_FAILED", user_id=user_id, username=db_username,
                    details="reason=account_disabled")
        return None

    # Success: reset the failure counter
    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
        (user_id,),
    )
    conn.commit()
    write_audit(conn, "LOGIN_SUCCESS", user_id=user_id, username=db_username)
    return {"id": user_id, "username": db_username, "role": role}