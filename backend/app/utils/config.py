"""
TwinGuard Configuration Loader
==============================
Loads settings from config.yaml with environment variable overrides.
Provides a singleton Config object used throughout the application.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

import yaml


class Config:
    """
    Application configuration loaded from YAML file with
    environment variable overrides.

    Environment variables follow the pattern:
        TWINGUARD_<SECTION>_<KEY> (uppercase, underscores)
    Example:
        TWINGUARD_SCANNER_SCAN_INTERVAL=10
    """

    _instance: Optional[Config] = None
    _data: dict = {}

    def __init__(self, config_path: str = "config.yaml"):
        self._load(config_path)

    def _load(self, config_path: str) -> None:
        """Load YAML config and apply env overrides."""
        path = Path(config_path)
        if path.exists():
            with open(path, "r") as f:
                self._data = yaml.safe_load(f) or {}
        else:
            self._data = {}

        # Apply environment variable overrides
        self._apply_env_overrides()

    def _apply_env_overrides(self) -> None:
        """Override config values with TWINGUARD_ prefixed env vars."""
        env_mappings = {
            "TWINGUARD_DEBUG": ("general", "debug", bool),
            "TWINGUARD_LOG_LEVEL": ("general", "log_level", str),
            "TWINGUARD_INTERFACE": ("scanner", "interface", str),
            "TWINGUARD_DEMO_MODE": ("scanner", "demo_mode", bool),
            "TWINGUARD_SCAN_INTERVAL": ("scanner", "scan_interval", int),
            "TWINGUARD_DB_PATH": ("database", "path", str),
            "TWINGUARD_API_HOST": ("api", "host", str),
            "TWINGUARD_API_PORT": ("api", "port", int),
            "TWINGUARD_JWT_SECRET": ("api", "jwt_secret", str),
            "TWINGUARD_ADMIN_USER": ("api", "default_admin_user", str),
            "TWINGUARD_ADMIN_PASSWORD": ("api", "default_admin_password", str),
            "TWINGUARD_EMAIL_ENABLED": ("notifications", "email", "enabled", bool),
            "TWINGUARD_SMTP_HOST": ("notifications", "email", "smtp_host", str),
            "TWINGUARD_SMTP_PORT": ("notifications", "email", "smtp_port", int),
            "TWINGUARD_SMTP_USER": ("notifications", "email", "smtp_user", str),
            "TWINGUARD_SMTP_PASSWORD": ("notifications", "email", "smtp_password", str),
        }

        for env_key, mapping in env_mappings.items():
            value = os.environ.get(env_key)
            if value is not None:
                *sections, key, type_fn = mapping
                # Navigate to the right section
                target = self._data
                for section in sections:
                    if section not in target:
                        target[section] = {}
                    target = target[section]
                # Convert and set
                if type_fn == bool:
                    target[key] = value.lower() in ("true", "1", "yes")
                else:
                    target[key] = type_fn(value)

    def get(self, *keys: str, default: Any = None) -> Any:
        """
        Get a nested config value using dot-style key path.

        Usage:
            config.get("scanner", "scan_interval", default=5)
            config.get("anomaly", "rssi", "ema_alpha", default=0.2)
        """
        current = self._data
        for key in keys:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return default
        return current

    def get_section(self, section: str) -> dict:
        """Get an entire config section as a dict."""
        return self._data.get(section, {})

    @property
    def data(self) -> dict:
        """Return the full config dictionary."""
        return self._data

    def update_runtime(self, updates: dict) -> None:
        """Update config values at runtime (does not persist to file)."""
        for key, value in updates.items():
            parts = key.split(".")
            target = self._data
            for part in parts[:-1]:
                if part not in target:
                    target[part] = {}
                target = target[part]
            target[parts[-1]] = value

    @classmethod
    def get_instance(cls, config_path: str = "config.yaml") -> Config:
        """Get or create singleton config instance."""
        if cls._instance is None:
            cls._instance = Config(config_path)
        return cls._instance

    @classmethod
    def reset(cls):
        """Reset the singleton (for testing)."""
        cls._instance = None


def get_config(config_path: str = "config.yaml") -> Config:
    """Convenience function to get the Config singleton."""
    return Config.get_instance(config_path)
