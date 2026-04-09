"""
TwinGuard Fingerprint Database
==============================
Module 2: Manages trusted network profiles with learning mode.
Requires at least N observations before marking a network as trusted.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
from datetime import datetime
from typing import Optional

from app.database import Database
from app.models import CipherSuite, ScannedNetwork, TrustedProfile

logger = logging.getLogger("twinguard")


class FingerprintDB:
    """
    Manages trusted Wi-Fi network profiles.

    Key features:
    - Learning mode: requires `learning_threshold` observations before trusting
    - Multiple BSSIDs per SSID
    - Running RSSI statistics (mean + std dev)
    - SHA-256 profile hashing for change detection
    """

    def __init__(
        self,
        db: Database,
        learning_threshold: int = 3,
        max_bssids: int = 10,
    ):
        """
        Args:
            db: Database instance
            learning_threshold: Minimum observations before trusting a network
            max_bssids: Maximum BSSIDs to store per SSID
        """
        self.db = db
        self.learning_threshold = learning_threshold
        self.max_bssids = max_bssids

        # In-memory cache for fast lookups
        self._cache: dict[str, TrustedProfile] = {}
        self._load_cache()

    def _load_cache(self) -> None:
        """Load all profiles into the in-memory cache."""
        profiles = self.db.get_all_trusted_profiles()
        for p in profiles:
            self._cache[p.ssid] = p
        logger.info(f"FingerprintDB loaded {len(self._cache)} profiles into cache")

    def observe(self, network: ScannedNetwork) -> TrustedProfile:
        """
        Record an observation of a network. Updates or creates a profile,
        incrementing the observation count and updating RSSI statistics.

        The network is automatically marked as trusted once the
        observation count meets the learning threshold.

        Args:
            network: Scanned network observation

        Returns:
            Updated or newly created TrustedProfile
        """
        existing = self._cache.get(network.ssid)

        if existing:
            profile = self._update_profile(existing, network)
        else:
            profile = self._create_profile(network)

        # Check if learning threshold is met
        if (
            profile.observation_count >= self.learning_threshold
            and not profile.is_trusted
        ):
            profile.is_trusted = True
            logger.info(
                f"Network '{profile.ssid}' promoted to TRUSTED "
                f"after {profile.observation_count} observations"
            )

        # Persist to database and update cache
        self.db.upsert_trusted_profile(profile)
        self._cache[profile.ssid] = profile

        return profile

    def _create_profile(self, network: ScannedNetwork) -> TrustedProfile:
        """Create a new profile from a first observation."""
        logger.info(f"New network observed: '{network.ssid}' @ {network.bssid}")

        profile = TrustedProfile(
            ssid=network.ssid,
            known_bssids=[network.bssid],
            channel=network.channel,
            cipher=network.cipher,
            baseline_rssi=network.rssi,
            rssi_std_dev=0.0,
            beacon_interval=network.beacon_interval,
            observation_count=1,
            is_trusted=False,
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
        )
        profile.compute_hash()
        return profile

    def _update_profile(
        self, profile: TrustedProfile, network: ScannedNetwork
    ) -> TrustedProfile:
        """
        Update an existing profile with a new observation.

        Uses Welford's online algorithm for updating mean and std dev
        of RSSI without storing all past values.
        """
        profile.observation_count += 1
        n = profile.observation_count

        # Add BSSID if not already known
        if (
            network.bssid not in profile.known_bssids
            and len(profile.known_bssids) < self.max_bssids
        ):
            profile.known_bssids.append(network.bssid)
            logger.info(
                f"New BSSID {network.bssid} added for '{profile.ssid}' "
                f"(total: {len(profile.known_bssids)})"
            )

        # Update running RSSI statistics using Welford's algorithm
        old_mean = profile.baseline_rssi
        new_mean = old_mean + (network.rssi - old_mean) / n
        # Update variance estimate
        if n > 1:
            old_var = profile.rssi_std_dev ** 2
            new_var = (
                old_var * (n - 2) / (n - 1)
                + (network.rssi - old_mean) ** 2 / n
            )
            profile.rssi_std_dev = math.sqrt(max(new_var, 0.0))
        profile.baseline_rssi = new_mean

        profile.updated_at = datetime.utcnow()
        profile.compute_hash()

        return profile

    def get_profile(self, ssid: str) -> Optional[TrustedProfile]:
        """
        Get the trusted profile for an SSID from cache.

        Args:
            ssid: Network SSID

        Returns:
            TrustedProfile if found, None otherwise
        """
        return self._cache.get(ssid)

    def get_all_profiles(self) -> list[TrustedProfile]:
        """Get all profiles from cache."""
        return list(self._cache.values())

    def is_trusted(self, ssid: str) -> bool:
        """Check if an SSID is trusted."""
        profile = self._cache.get(ssid)
        return profile is not None and profile.is_trusted

    def is_known_bssid(self, ssid: str, bssid: str) -> bool:
        """Check if a BSSID is known for a given SSID."""
        profile = self._cache.get(ssid)
        if profile is None:
            return False
        return bssid in profile.known_bssids

    def add_trusted_profile(self, profile: TrustedProfile) -> TrustedProfile:
        """
        Manually add a trusted profile (bypass learning mode).

        Args:
            profile: Profile to add

        Returns:
            Persisted profile
        """
        profile.is_trusted = True
        profile.compute_hash()
        self.db.upsert_trusted_profile(profile)
        self._cache[profile.ssid] = profile
        logger.info(f"Manually added trusted profile: '{profile.ssid}'")
        return profile

    def remove_profile(self, ssid: str) -> bool:
        """
        Remove a profile by SSID.

        Args:
            ssid: Network SSID to remove

        Returns:
            True if removed
        """
        if ssid in self._cache:
            del self._cache[ssid]
        return self.db.delete_trusted_profile(ssid)

    def get_profile_hash(self, ssid: str) -> Optional[str]:
        """Get the current profile hash for change detection."""
        profile = self._cache.get(ssid)
        return profile.profile_hash if profile else None

    def refresh_cache(self) -> None:
        """Reload all profiles from the database into the cache."""
        self._cache.clear()
        self._load_cache()
