"""
TwinGuard Data Models
=====================
Pydantic models for all data structures used across the system.
Covers scanned networks, trusted profiles, risk assessments,
alerts, TLS results, behavioral events, and auth.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class RiskLevel(str, Enum):
    """Risk classification levels based on computed score."""
    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


class AlertSeverity(str, Enum):
    """Alert severity levels."""
    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class CipherSuite(str, Enum):
    """Known Wi-Fi cipher suites for encryption classification."""
    OPEN = "OPEN"
    WEP = "WEP"
    WPA = "WPA"
    WPA2 = "WPA2"
    WPA3 = "WPA3"
    UNKNOWN = "UNKNOWN"


# Ordered from weakest to strongest for downgrade detection
CIPHER_STRENGTH_ORDER = {
    CipherSuite.OPEN: 0,
    CipherSuite.WEP: 1,
    CipherSuite.WPA: 2,
    CipherSuite.WPA2: 3,
    CipherSuite.WPA3: 4,
    CipherSuite.UNKNOWN: -1,
}


# ---------------------------------------------------------------------------
# Scanned Network
# ---------------------------------------------------------------------------

class ScannedNetwork(BaseModel):
    """Represents a single Wi-Fi network observed during a scan."""
    ssid: str = Field(..., description="Service Set Identifier")
    bssid: str = Field(..., description="Basic Service Set Identifier (MAC)")
    rssi: float = Field(..., description="Received Signal Strength Indicator (dBm)")
    channel: int = Field(..., description="Operating channel number")
    cipher: CipherSuite = Field(default=CipherSuite.UNKNOWN, description="Cipher suite")
    beacon_interval: int = Field(default=100, description="Beacon interval in TU (1024 μs)")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    raw_info: Optional[dict] = Field(default=None, description="Additional raw frame data")

    def profile_hash(self) -> str:
        """SHA-256 hash of the core profile fields for fingerprinting."""
        payload = json.dumps({
            "ssid": self.ssid,
            "bssid": self.bssid,
            "channel": self.channel,
            "cipher": self.cipher.value,
            "beacon_interval": self.beacon_interval,
        }, sort_keys=True)
        return hashlib.sha256(payload.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Trusted Network Profile
# ---------------------------------------------------------------------------

class TrustedProfile(BaseModel):
    """A network profile that has been learned and marked as trusted."""
    id: Optional[int] = None
    ssid: str
    known_bssids: list[str] = Field(default_factory=list)
    channel: int
    cipher: CipherSuite
    baseline_rssi: float = Field(description="Mean RSSI from learning period")
    rssi_std_dev: float = Field(default=5.0, description="RSSI standard deviation")
    beacon_interval: int = Field(default=100)
    profile_hash: str = Field(default="")
    observation_count: int = Field(default=0)
    is_trusted: bool = Field(default=False)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)

    def compute_hash(self) -> str:
        """Recompute SHA-256 hash of profile fields."""
        payload = json.dumps({
            "ssid": self.ssid,
            "known_bssids": sorted(self.known_bssids),
            "channel": self.channel,
            "cipher": self.cipher.value,
            "beacon_interval": self.beacon_interval,
        }, sort_keys=True)
        self.profile_hash = hashlib.sha256(payload.encode()).hexdigest()
        return self.profile_hash


# ---------------------------------------------------------------------------
# Anomaly Scores (per-layer)
# ---------------------------------------------------------------------------

class FingerprintAnomaly(BaseModel):
    """Anomaly scores from the fingerprint/network parameter layer."""
    bssid_mismatch: int = 0
    rssi_anomaly: int = 0
    rssi_persistent_bonus: int = 0
    encryption_downgrade: int = 0
    channel_mismatch: int = 0
    details: list[str] = Field(default_factory=list)

    @property
    def total(self) -> int:
        return (
            self.bssid_mismatch
            + self.rssi_anomaly
            + self.rssi_persistent_bonus
            + self.encryption_downgrade
            + self.channel_mismatch
        )


class CertificateAnomaly(BaseModel):
    """Anomaly scores from TLS certificate validation."""
    chain_valid: bool = True
    hostname_valid: bool = True
    ocsp_valid: bool = True
    pin_valid: bool = True
    ct_valid: bool = True
    score: int = 0
    details: list[str] = Field(default_factory=list)


class BehavioralAnomaly(BaseModel):
    """Anomaly scores from behavioral analysis."""
    temporal_anomaly: int = 0
    geo_deviation: int = 0
    velocity_anomaly: int = 0
    details: list[str] = Field(default_factory=list)

    @property
    def total(self) -> int:
        return self.temporal_anomaly + self.geo_deviation + self.velocity_anomaly


# ---------------------------------------------------------------------------
# Risk Assessment
# ---------------------------------------------------------------------------

class RiskAssessment(BaseModel):
    """Unified risk assessment combining all detection layers."""
    network: ScannedNetwork
    fingerprint_score: float = 0.0
    rssi_score: float = 0.0
    certificate_score: float = 0.0
    behavioral_score: float = 0.0
    weighted_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.ALLOW
    explanations: list[str] = Field(default_factory=list)
    fingerprint_detail: Optional[FingerprintAnomaly] = None
    certificate_detail: Optional[CertificateAnomaly] = None
    behavioral_detail: Optional[BehavioralAnomaly] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


# ---------------------------------------------------------------------------
# Alert
# ---------------------------------------------------------------------------

class Alert(BaseModel):
    """An alert generated by the risk scoring engine."""
    id: Optional[int] = None
    ssid: str
    bssid: str
    risk_level: RiskLevel
    score: float
    message: str
    details: list[str] = Field(default_factory=list)
    dismissed: bool = False
    created_at: datetime = Field(default_factory=datetime.utcnow)


# ---------------------------------------------------------------------------
# Behavioral Event
# ---------------------------------------------------------------------------

class BehavioralEvent(BaseModel):
    """A user connection event for behavioral tracking."""
    id: Optional[int] = None
    user_id: str = Field(default="default")
    ssid: str
    bssid: str
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    connected_at: datetime = Field(default_factory=datetime.utcnow)


# ---------------------------------------------------------------------------
# TLS Certificate Result
# ---------------------------------------------------------------------------

class CertificateResult(BaseModel):
    """Result of TLS certificate validation for a host."""
    host: str
    port: int = 443
    chain_valid: bool = True
    hostname_match: bool = True
    ocsp_status: str = "unknown"
    pin_match: bool = True
    ct_valid: bool = True
    issuer: str = ""
    subject: str = ""
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    serial_number: str = ""
    sha256_fingerprint: str = ""
    spki_hash: str = ""
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

class UserRole(str, Enum):
    ADMIN = "admin"
    VIEWER = "viewer"


class User(BaseModel):
    """User model for dashboard authentication."""
    id: Optional[int] = None
    username: str
    hashed_password: str
    role: UserRole = UserRole.VIEWER
    created_at: datetime = Field(default_factory=datetime.utcnow)


class TokenResponse(BaseModel):
    """JWT token response."""
    access_token: str
    token_type: str = "bearer"
    role: str
    expires_in: int


class LoginRequest(BaseModel):
    """Login credentials."""
    username: str
    password: str


# ---------------------------------------------------------------------------
# API Response Wrappers
# ---------------------------------------------------------------------------

class DashboardStats(BaseModel):
    """Aggregated statistics for the dashboard."""
    total_networks: int = 0
    trusted_networks: int = 0
    suspicious_networks: int = 0
    blocked_networks: int = 0
    active_alerts: int = 0
    total_scans: int = 0
    last_scan_time: Optional[datetime] = None
    threat_level: RiskLevel = RiskLevel.ALLOW


class ConfigUpdate(BaseModel):
    """Runtime configuration update payload."""
    scan_interval: Optional[int] = None
    demo_mode: Optional[bool] = None
    rssi_ema_alpha: Optional[float] = None
    z_score_low: Optional[float] = None
    z_score_high: Optional[float] = None
    allow_max: Optional[int] = None
    warn_max: Optional[int] = None
