"""
TwinGuard Authentication
========================
JWT-based authentication with role-based access control.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.models import User, UserRole

logger = logging.getLogger("twinguard")

security = HTTPBearer(auto_error=False)


class AuthManager:
    """
    JWT authentication manager with role-based access.

    Supports:
    - Password hashing with bcrypt
    - JWT token generation and validation
    - Role-based access control (admin/viewer)
    """

    def __init__(
        self,
        secret_key: str = "changeme",
        algorithm: str = "HS256",
        expiry_minutes: int = 60,
    ):
        self.secret_key = secret_key
        self.algorithm = algorithm
        self.expiry_minutes = expiry_minutes

    def hash_password(self, password: str) -> str:
        """Hash a password using bcrypt."""
        try:
            import bcrypt
            return bcrypt.hashpw(
                password.encode("utf-8"),
                bcrypt.gensalt(),
            ).decode("utf-8")
        except ImportError:
            # Fallback: simple hash (NOT production-safe)
            import hashlib
            logger.warning("bcrypt not available, using SHA-256 fallback")
            return hashlib.sha256(password.encode()).hexdigest()

    def verify_password(self, password: str, hashed: str) -> bool:
        """Verify a password against its hash."""
        try:
            import bcrypt
            return bcrypt.checkpw(
                password.encode("utf-8"),
                hashed.encode("utf-8"),
            )
        except ImportError:
            import hashlib
            return hashlib.sha256(password.encode()).hexdigest() == hashed

    def create_token(self, username: str, role: str) -> tuple[str, int]:
        """
        Create a JWT access token.

        Args:
            username: User's username
            role: User's role

        Returns:
            Tuple of (token_string, expiry_seconds)
        """
        try:
            from jose import jwt
        except ImportError:
            from jose import jwt

        expiry = timedelta(minutes=self.expiry_minutes)
        payload = {
            "sub": username,
            "role": role,
            "exp": datetime.utcnow() + expiry,
            "iat": datetime.utcnow(),
        }
        token = jwt.encode(payload, self.secret_key, algorithm=self.algorithm)
        return token, int(expiry.total_seconds())

    def decode_token(self, token: str) -> Optional[dict]:
        """
        Decode and validate a JWT token.

        Returns:
            Token payload dict or None if invalid
        """
        try:
            from jose import jwt, JWTError
            payload = jwt.decode(
                token, self.secret_key, algorithms=[self.algorithm]
            )
            return payload
        except Exception as e:
            logger.debug(f"Token decode failed: {e}")
            return None

    def get_current_user(
        self, credentials: Optional[HTTPAuthorizationCredentials]
    ) -> dict:
        """
        Extract and validate the current user from bearer token.

        Args:
            credentials: HTTP Bearer credentials

        Returns:
            Dict with 'username' and 'role'

        Raises:
            HTTPException: If authentication fails
        """
        if credentials is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )

        payload = self.decode_token(credentials.credentials)
        if payload is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
                headers={"WWW-Authenticate": "Bearer"},
            )

        return {
            "username": payload.get("sub"),
            "role": payload.get("role", "viewer"),
        }

    def require_admin(self, user: dict) -> dict:
        """
        Verify that the user has admin role.

        Args:
            user: Current user dict

        Returns:
            The user dict if admin

        Raises:
            HTTPException: If not admin
        """
        if user.get("role") != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin access required",
            )
        return user
