import re
from datetime import datetime, timedelta, timezone

LOCAL_TZ = timezone(timedelta(hours=5))  # Pakistan Standard Time (no daylight saving)
STORE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"      # how times are stored (UTC)
FORM_FORMAT = "%Y-%m-%dT%H:%M"           # what <input type="datetime-local"> sends
MAX_WINDOW = timedelta(days=7)

PERSON_NAME = re.compile(r"^[A-Za-z][A-Za-z .'\-]{1,79}$")
RESIDENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,'()#/\-]{1,59}$")
PURPOSE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,'()#/&:\-]{2,199}$")


def clean_text(value):
    """Trim and collapse repeated whitespace."""
    return " ".join((value or "").split())


def parse_cnic(value):
    """Return the 13 digits, or None. [0-9] is used on purpose: \\d accepts Unicode digits."""
    digits = re.sub(r"[\s-]", "", value or "")
    return digits if re.fullmatch(r"[0-9]{13}", digits) else None


def _parse_local(value):
    """Parse a Pakistan-time form value and convert it to UTC."""
    try:
        local = datetime.strptime(value or "", FORM_FORMAT).replace(tzinfo=LOCAL_TZ)
        return local.astimezone(timezone.utc)
    except (ValueError, OverflowError):   # OverflowError: year 0001 has no earlier UTC time
        return None


def validate_pass_form(form, valid_venue_ids, now=None):
    """Return (clean_data, errors). Nothing is trusted until it passes here."""
    now = now or datetime.now(timezone.utc)
    errors = []
    data = {}

    data["guest_name"] = clean_text(form.get("guest_name"))
    if not PERSON_NAME.match(data["guest_name"]):
        errors.append("Guest name must be 2-80 letters (spaces and . ' - are allowed).")

    data["cnic"] = parse_cnic(form.get("cnic"))
    if data["cnic"] is None:
        errors.append("CNIC must be exactly 13 digits (dashes are fine).")

    data["resident_name"] = clean_text(form.get("resident_name"))
    if not RESIDENT.match(data["resident_name"]):
        errors.append("Resident name or ID must be 2-60 characters (letters, digits and . , ' ( ) # / - only).")

    data["purpose"] = clean_text(form.get("purpose"))
    if not PURPOSE.match(data["purpose"]):
        errors.append("Purpose must be 3-200 characters (letters, digits and . , ' ( ) # / & : - only).")

    try:
        data["venue_id"] = int(form.get("venue_id", ""))
    except ValueError:
        data["venue_id"] = None
    if data["venue_id"] not in valid_venue_ids:
        errors.append("Choose a valid venue.")

    start = _parse_local(form.get("valid_from"))
    end = _parse_local(form.get("expires_at"))
    if start is None or end is None:
        errors.append("Enter valid start and expiry times.")
    elif end <= start:
        errors.append("Expiry must be after the start time.")
    elif end <= now:
        errors.append("This pass would already be expired.")
    elif end - start > MAX_WINDOW:
        errors.append("A pass can be valid for at most 7 days.")
    else:
        data["valid_from"] = start.strftime(STORE_FORMAT)
        data["expires_at"] = end.strftime(STORE_FORMAT)

    return data, errors