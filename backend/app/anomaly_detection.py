"""
TwinGuard Multi-Parameter Anomaly Detection
============================================
Module 3: Detects anomalies by comparing scanned networks against
trusted profiles using BSSID, RSSI (EMA + Z-score), encryption,
and channel parameters.
"""

from __future__ import annotations

import logging
import math
from collections import defaultdict
from typing import Optional

from app.fingerprint_db import FingerprintDB
from app.models import (
    CIPHER_STRENGTH_ORDER,
    CipherSuite,
    FingerprintAnomaly,
    ScannedNetwork,
    TrustedProfile,
)

logger = logging.getLogger("twinguard")


class AnomalyDetector:
    """
    Multi-parameter anomaly detection engine.

    Compares each scanned network against its trusted profile and
    produces a FingerprintAnomaly score combining:
    - BSSID mismatch (+50)
    - RSSI anomaly via EMA + Z-score (0 / +20 / +40)
    - Persistent RSSI anomaly bonus (+15 after 3+ scans)
    - Encryption downgrade (+40)
    - Channel mismatch (+15)
    """

    def __init__(
        self,
        fingerprint_db: FingerprintDB,
        # BSSID
        bssid_mismatch_score: int = 50,
        # RSSI
        ema_alpha: float = 0.2,
        z_score_low: float = 1.5,
        z_score_high: float = 3.0,
        rssi_score_low: int = 20,
        rssi_score_high: int = 40,
        persistent_scans: int = 3,
        persistent_bonus: int = 15,
        # Encryption
        encryption_downgrade_score: int = 40,
        # Channel
        channel_mismatch_score: int = 15,
    ):
        self.fdb = fingerprint_db

        # Score parameters
        self.bssid_mismatch_score = bssid_mismatch_score
        self.ema_alpha = ema_alpha
        self.z_score_low = z_score_low
        self.z_score_high = z_score_high
        self.rssi_score_low = rssi_score_low
        self.rssi_score_high = rssi_score_high
        self.persistent_scans = persistent_scans
        self.persistent_bonus = persistent_bonus
        self.encryption_downgrade_score = encryption_downgrade_score
        self.channel_mismatch_score = channel_mismatch_score

        # EMA state: (ssid, bssid) → current EMA value
        self._ema_state: dict[str, float] = {}

        # Persistent anomaly counter: (ssid, bssid) → consecutive anomaly count
        self._anomaly_streak: dict[str, int] = defaultdict(int)

    def analyze(self, network: ScannedNetwork) -> FingerprintAnomaly:
        """
        Analyze a scanned network against its trusted profile.

        Args:
            network: Scanned network to analyze

        Returns:
            FingerprintAnomaly with itemized scores and explanations
        """
        anomaly = FingerprintAnomaly()
        profile = self.fdb.get_profile(network.ssid)

        # If no profile exists or it's not yet trusted, skip analysis
        if profile is None or not profile.is_trusted:
            return anomaly

        # 1. BSSID Mismatch
        self._check_bssid(network, profile, anomaly)

        # 2. RSSI Anomaly (EMA + Z-score)
        self._check_rssi(network, profile, anomaly)

        # 3. Encryption Downgrade
        self._check_encryption(network, profile, anomaly)

        # 4. Channel Mismatch
        self._check_channel(network, profile, anomaly)

        if anomaly.total > 0:
            logger.warning(
                f"Anomaly detected for '{network.ssid}' @ {network.bssid}: "
                f"total={anomaly.total} | {anomaly.details}"
            )

        return anomaly

    # -------------------------------------------------------------------
    # Detection sub-routines
    # -------------------------------------------------------------------

    def _check_bssid(
        self,
        network: ScannedNetwork,
        profile: TrustedProfile,
        anomaly: FingerprintAnomaly,
    ) -> None:
        """Check for unknown BSSID on a trusted SSID."""
        if network.bssid not in profile.known_bssids:
            anomaly.bssid_mismatch = self.bssid_mismatch_score
            anomaly.details.append(
                f"BSSID MISMATCH: {network.bssid} not in known list "
                f"{profile.known_bssids} (+{self.bssid_mismatch_score})"
            )

    def _check_rssi(
        self,
        network: ScannedNetwork,
        profile: TrustedProfile,
        anomaly: FingerprintAnomaly,
    ) -> None:
        """
        RSSI anomaly detection using Exponential Moving Average and Z-scores.

        EMA smooths out momentary fluctuations:
            EMA_new = α * RSSI_current + (1 - α) * EMA_previous

        Z-score measures deviation from baseline:
            Z = |EMA - baseline_rssi| / std_dev
        """
        key = f"{network.ssid}_{network.bssid}"

        # Update EMA
        if key in self._ema_state:
            self._ema_state[key] = (
                self.ema_alpha * network.rssi
                + (1 - self.ema_alpha) * self._ema_state[key]
            )
        else:
            self._ema_state[key] = network.rssi

        ema_value = self._ema_state[key]

        # Compute Z-score (guard against zero std dev)
        std_dev = max(profile.rssi_std_dev, 1.0)
        z_score = abs(ema_value - profile.baseline_rssi) / std_dev

        # Assign score based on Z-score bands
        rssi_points = 0
        if z_score >= self.z_score_high:
            rssi_points = self.rssi_score_high
            anomaly.details.append(
                f"RSSI HIGH ANOMALY: Z={z_score:.2f} "
                f"(EMA={ema_value:.1f} vs baseline={profile.baseline_rssi:.1f}) "
                f"(+{rssi_points})"
            )
        elif z_score >= self.z_score_low:
            rssi_points = self.rssi_score_low
            anomaly.details.append(
                f"RSSI LOW ANOMALY: Z={z_score:.2f} "
                f"(EMA={ema_value:.1f} vs baseline={profile.baseline_rssi:.1f}) "
                f"(+{rssi_points})"
            )

        anomaly.rssi_anomaly = rssi_points

        # Track persistent anomaly streak
        if rssi_points > 0:
            self._anomaly_streak[key] += 1
            if self._anomaly_streak[key] > self.persistent_scans:
                anomaly.rssi_persistent_bonus = self.persistent_bonus
                anomaly.details.append(
                    f"PERSISTENT RSSI ANOMALY: {self._anomaly_streak[key]} "
                    f"consecutive scans (+{self.persistent_bonus})"
                )
        else:
            self._anomaly_streak[key] = 0

    def _check_encryption(
        self,
        network: ScannedNetwork,
        profile: TrustedProfile,
        anomaly: FingerprintAnomaly,
    ) -> None:
        """Check for encryption downgrade (weaker cipher than profile)."""
        scanned_strength = CIPHER_STRENGTH_ORDER.get(network.cipher, -1)
        profile_strength = CIPHER_STRENGTH_ORDER.get(profile.cipher, -1)

        if scanned_strength >= 0 and profile_strength >= 0:
            if scanned_strength < profile_strength:
                anomaly.encryption_downgrade = self.encryption_downgrade_score
                anomaly.details.append(
                    f"ENCRYPTION DOWNGRADE: {network.cipher.value} < "
                    f"{profile.cipher.value} "
                    f"(+{self.encryption_downgrade_score})"
                )

    def _check_channel(
        self,
        network: ScannedNetwork,
        profile: TrustedProfile,
        anomaly: FingerprintAnomaly,
    ) -> None:
        """Check for channel mismatch."""
        if network.channel != profile.channel:
            anomaly.channel_mismatch = self.channel_mismatch_score
            anomaly.details.append(
                f"CHANNEL MISMATCH: ch{network.channel} vs "
                f"expected ch{profile.channel} "
                f"(+{self.channel_mismatch_score})"
            )

    # -------------------------------------------------------------------
    # State management
    # -------------------------------------------------------------------

    def reset_ema(self, ssid: str = None) -> None:
        """Reset EMA state for a specific SSID or all."""
        if ssid:
            keys_to_remove = [k for k in self._ema_state if k.startswith(ssid)]
            for k in keys_to_remove:
                del self._ema_state[k]
                self._anomaly_streak.pop(k, None)
        else:
            self._ema_state.clear()
            self._anomaly_streak.clear()

    def get_ema_value(self, ssid: str, bssid: str) -> Optional[float]:
        """Get current EMA value for a network."""
        return self._ema_state.get(f"{ssid}_{bssid}")
