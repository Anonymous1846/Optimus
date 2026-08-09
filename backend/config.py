"""
OPTIMUS Configuration

Centralized environment-variable-based configuration with hardened defaults.
"""

import os
import secrets
from pathlib import Path

# ─────────────────────────────────────────────
# Neo4j Database
# ─────────────────────────────────────────────
NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "")  # No default — must be set explicitly

# ─────────────────────────────────────────────
# Authentication & Authorization
# ─────────────────────────────────────────────
_SECRET_FILE = Path(__file__).parent / ".optimus_secret"

def _get_or_create_secret() -> str:
    """Gets JWT secret from env, or generates and persists one on first boot."""
    env_key = os.getenv("JWT_SECRET_KEY")
    if env_key:
        return env_key
    if _SECRET_FILE.exists():
        return _SECRET_FILE.read_text().strip()
    # Auto-generate on first boot
    generated = secrets.token_urlsafe(64)
    try:
        _SECRET_FILE.write_text(generated)
    except OSError:
        pass  # Fall back to ephemeral key
    return generated

JWT_SECRET_KEY = _get_or_create_secret()
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = int(os.getenv("JWT_EXPIRY_HOURS", "8"))

# ─────────────────────────────────────────────
# CORS
# ─────────────────────────────────────────────
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "http://localhost:5173").split(",")
    if origin.strip()
]

# ─────────────────────────────────────────────
# NVD API
# ─────────────────────────────────────────────
NVD_API_KEY = os.getenv("NVD_API_KEY", "")

# ─────────────────────────────────────────────
# Server
# ─────────────────────────────────────────────
PORT = int(os.getenv("PORT", 8000))
HOST = os.getenv("HOST", "0.0.0.0")
