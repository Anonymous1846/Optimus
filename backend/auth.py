"""
Authentication & Authorization Module

JWT-based authentication with role-based access control (RBAC).
Roles: admin, analyst, viewer — each with escalating permissions.

Users are stored in a file-backed JSON database with bcrypt-hashed passwords.
"""

import os
import json
import uuid
import logging
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel

from backend.config import JWT_SECRET_KEY, JWT_ALGORITHM, JWT_EXPIRY_HOURS

logger = logging.getLogger("optimus.auth")

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)

# ─────────────────────────────────────────────
# Models
# ─────────────────────────────────────────────

class User(BaseModel):
    id: str
    username: str
    role: str  # "admin", "analyst", "viewer"
    created_at: str

class UserInDB(User):
    hashed_password: str

class LoginRequest(BaseModel):
    username: str
    password: str

class RegisterRequest(BaseModel):
    username: str
    password: str
    role: str = "analyst"

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: User

# ─────────────────────────────────────────────
# Role Hierarchy
# ─────────────────────────────────────────────

ROLE_HIERARCHY = {
    "admin": 3,
    "analyst": 2,
    "viewer": 1,
}

VALID_ROLES = set(ROLE_HIERARCHY.keys())

# ─────────────────────────────────────────────
# User Store (file-backed JSON)
# ─────────────────────────────────────────────

USERS_FILE = Path(__file__).parent / "users.json"

class UserStore:
    """File-backed user database with bcrypt password hashing."""

    def __init__(self):
        self.users: dict[str, dict] = {}
        self._load()

    def _load(self):
        if USERS_FILE.exists():
            try:
                with open(USERS_FILE, "r") as f:
                    data = json.load(f)
                for entry in data:
                    self.users[entry["username"]] = entry
                logger.info(f"Loaded {len(self.users)} users from {USERS_FILE}")
            except Exception as e:
                logger.error(f"Failed to load users file: {e}")
                self.users = {}
        else:
            self._create_default_admin()

    def _save(self):
        try:
            with open(USERS_FILE, "w") as f:
                json.dump(list(self.users.values()), f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save users file: {e}")

    def _create_default_admin(self):
        admin_user = os.getenv("OPTIMUS_ADMIN_USER", "admin")
        admin_pass = os.getenv("OPTIMUS_ADMIN_PASSWORD", "optimus-admin-change-me")

        self.create_user(admin_user, admin_pass, "admin")
        logger.info(f"Created default admin user: '{admin_user}' (change password immediately!)")

    def create_user(self, username: str, password: str, role: str = "analyst") -> User:
        if role not in VALID_ROLES:
            raise ValueError(f"Invalid role: {role}. Must be one of: {VALID_ROLES}")

        if username in self.users:
            raise ValueError(f"User '{username}' already exists")

        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters")

        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        now = datetime.now(timezone.utc).isoformat()

        user_data = {
            "id": str(uuid.uuid4()),
            "username": username,
            "hashed_password": hashed,
            "role": role,
            "created_at": now,
        }

        self.users[username] = user_data
        self._save()

        return User(
            id=user_data["id"],
            username=username,
            role=role,
            created_at=now,
        )

    def authenticate(self, username: str, password: str) -> Optional[UserInDB]:
        user_data = self.users.get(username)
        if not user_data:
            return None

        stored_hash = user_data["hashed_password"].encode("utf-8")
        if bcrypt.checkpw(password.encode("utf-8"), stored_hash):
            return UserInDB(**user_data)

        return None

    def get_user(self, username: str) -> Optional[User]:
        user_data = self.users.get(username)
        if not user_data:
            return None
        return User(
            id=user_data["id"],
            username=user_data["username"],
            role=user_data["role"],
            created_at=user_data["created_at"],
        )

    def list_users(self) -> list[User]:
        return [
            User(
                id=u["id"],
                username=u["username"],
                role=u["role"],
                created_at=u["created_at"],
            )
            for u in self.users.values()
        ]

    def delete_user(self, username: str) -> bool:
        if username in self.users:
            del self.users[username]
            self._save()
            return True
        return False


# Singleton
user_store = UserStore()

# ─────────────────────────────────────────────
# Token Management
# ─────────────────────────────────────────────

def create_access_token(user: User) -> tuple[str, int]:
    """Creates a JWT token for the given user. Returns (token, expires_in_seconds)."""
    expires_delta = timedelta(hours=JWT_EXPIRY_HOURS)
    expire = datetime.now(timezone.utc) + expires_delta

    payload = {
        "sub": user.username,
        "role": user.role,
        "user_id": user.id,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }

    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return token, int(expires_delta.total_seconds())


def decode_token(token: str) -> dict:
    """Decodes and validates a JWT token. Raises on failure."""
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {str(e)}",
            headers={"WWW-Authenticate": "Bearer"},
        )


# ─────────────────────────────────────────────
# FastAPI Dependencies
# ─────────────────────────────────────────────

async def get_current_user(token: Optional[str] = Depends(oauth2_scheme)) -> User:
    """FastAPI dependency: extracts and validates user from JWT bearer token."""
    if token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please provide a Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_token(token)
    username = payload.get("sub")
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload: missing 'sub' claim.",
        )

    user = user_store.get_user(username)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User no longer exists.",
        )

    return user


def require_role(minimum_role: str):
    """FastAPI dependency factory: enforces minimum role level."""
    min_level = ROLE_HIERARCHY.get(minimum_role, 0)

    async def role_checker(current_user: User = Depends(get_current_user)) -> User:
        user_level = ROLE_HIERARCHY.get(current_user.role, 0)
        if user_level < min_level:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {minimum_role} or higher. Your role: {current_user.role}",
            )
        return current_user

    return role_checker


# Convenience dependencies
require_viewer = require_role("viewer")
require_analyst = require_role("analyst")
require_admin = require_role("admin")
