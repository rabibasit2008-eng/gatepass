import base64
import io

import qrcode
from qrcode.constants import ERROR_CORRECT_M


def make_qr_png(payload):
    """Return the QR code for the payload as PNG bytes (made in memory, never saved)."""
    qr = qrcode.QRCode(error_correction=ERROR_CORRECT_M, box_size=6, border=4)
    qr.add_data(payload)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def png_data_uri(png_bytes):
    return "data:image/png;base64," + base64.b64encode(png_bytes).decode("ascii")