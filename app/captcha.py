"""A small image CAPTCHA, made here so it needs no outside service.

The answer is never stored in the session. The session holds only a keyed fingerprint (HMAC) of the answer,
so someone reading their own cookie learns nothing. Each challenge allows exactly ONE guess, even if an old
cookie is replayed, because the server remembers which challenge numbers were already used.
(That memory is per server process, which is fine for this project.)
"""
import hashlib
import hmac
import io
import random
import secrets
import threading
import time

from PIL import Image, ImageDraw, ImageFilter, ImageFont

from app.qr import png_data_uri

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no I, O, 0 or 1: they look alike
LENGTH = 5
LIFETIME_SECONDS = 300
WIDTH, HEIGHT = 220, 76

_look = random.SystemRandom()   # used only for the drawing
_used = {}
_used_lock = threading.Lock()


def random_text():
    return "".join(secrets.choice(ALPHABET) for _ in range(LENGTH))


def _mac(secret, nonce, answer):
    key = hmac.new(str(secret).encode("utf-8"), b"gatepass-captcha", hashlib.sha256).digest()
    return hmac.new(key, f"{nonce}|{answer}".encode("utf-8"), hashlib.sha256).hexdigest()


def _normalise(typed):
    """Ignore spaces and letter case. Anything that is not plain ASCII is refused."""
    if not isinstance(typed, str):
        return None
    text = "".join(typed.split())
    if not text or len(text) > 12 or not text.isascii():
        return None
    return text.upper()


def make_state(secret, answer, now=None):
    """What the session keeps: a challenge number, the keyed fingerprint of the answer, and the time."""
    nonce = secrets.token_hex(8)
    issued = time.time() if now is None else now
    return {"n": nonce, "m": _mac(secret, nonce, answer), "t": issued}


def _claim(nonce, now):
    """Remember that this challenge was used. Returns False if it was already used."""
    with _used_lock:
        for old in [n for n, t in _used.items() if now - t > LIFETIME_SECONDS]:
            del _used[old]
        if nonce in _used:
            return False
        _used[nonce] = now
        return True


def check(secret, state, typed, now=None):
    """True only for a fresh, never-used challenge answered correctly. One guess per challenge."""
    now = time.time() if now is None else now
    try:
        nonce, mac, issued = str(state["n"]), str(state["m"]), float(state["t"])
    except (KeyError, TypeError, ValueError):
        return False
    if not 0 <= now - issued <= LIFETIME_SECONDS:
        return False
    if not _claim(nonce, now):          # used up by the first guess, right or wrong
        return False
    guess = _normalise(typed)
    if guess is None:
        return False
    return hmac.compare_digest(_mac(secret, nonce, guess), mac)


def render_png(text):
    """Draw the characters with rotation, lines and specks. Returns PNG bytes."""
    font = ImageFont.load_default(size=40)
    image = Image.new("RGB", (WIDTH, HEIGHT), (244, 247, 250))
    draw = ImageDraw.Draw(image)

    for _ in range(7):   # lines behind the letters
        shade = _look.randint(150, 210)
        draw.line([(_look.randint(0, WIDTH), _look.randint(0, HEIGHT)),
                   (_look.randint(0, WIDTH), _look.randint(0, HEIGHT))],
                  fill=(shade, shade + 10, shade + 20), width=_look.randint(1, 2))

    step = (WIDTH - 24) / len(text)
    for index, character in enumerate(text):
        layer = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        ImageDraw.Draw(layer).text(
            (14, 6), character, font=font,
            fill=(_look.randint(10, 60), _look.randint(50, 110), _look.randint(80, 140), 255))
        layer = layer.rotate(_look.uniform(-25, 25), resample=Image.Resampling.BICUBIC)
        image.paste(layer, (int(8 + index * step) + _look.randint(-3, 3), _look.randint(0, 8)), layer)

    for _ in range(2):   # lines across the letters
        draw.line([(_look.randint(0, 40), _look.randint(10, HEIGHT - 10)),
                   (_look.randint(WIDTH - 40, WIDTH), _look.randint(10, HEIGHT - 10))],
                  fill=(70, 100, 130), width=2)
    for _ in range(150):   # specks
        draw.point((_look.randint(0, WIDTH - 1), _look.randint(0, HEIGHT - 1)), fill=(90, 110, 130))

    image = image.filter(ImageFilter.SMOOTH)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def new_challenge(secret, now=None):
    """Return (state_for_the_session, picture_as_a_data_uri)."""
    answer = random_text()
    return make_state(secret, answer, now), png_data_uri(render_png(answer))