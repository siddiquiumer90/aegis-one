import os

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./aegis.db")
JWT_SECRET = os.environ.get("JWT_SECRET", "dev-only-change-me-in-production")
FERNET_KEY = os.environ.get("FERNET_KEY", "")  # if empty, derived from JWT_SECRET (dev only)
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
AUDIT_ANCHOR_PATH = os.environ.get(
    "AUDIT_ANCHOR_PATH",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "audit_anchor.json"),
)
CORS_ORIGINS = [o.strip() for o in os.environ.get(
    "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]
ACCESS_TOKEN_MINUTES = 15
REFRESH_TOKEN_DAYS = 7
APPROVAL_EXPIRY_MINUTES = 30
