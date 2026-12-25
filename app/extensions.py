from flask import request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect()

limiter = Limiter(
    key_func=get_remote_address,          # count requests per client IP address
    default_limits=["300 per minute"],
    default_limits_exempt_when=lambda: request.endpoint == "static",
    storage_uri="memory://",
)