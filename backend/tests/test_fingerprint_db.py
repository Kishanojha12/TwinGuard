"""
Tests for TwinGuard Fingerprint Database
========================================
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.models import CipherSuite, ScannedNetwork, TrustedProfile
from app.database import Database
from app.fingerprint_db import FingerprintDB


def _make_db() -> Database:
    return Database(":memory:")


def _make_network(**overrides) -> ScannedNetwork:
    defaults = {
        "ssid": "TestNet",
        "bssid": "AA:BB:CC:DD:EE:01",
        "rssi": -50.0,
        "channel": 6,
        "cipher": CipherSuite.WPA2,
        "beacon_interval": 100,
    }
    defaults.update(overrides)
    return ScannedNetwork(**defaults)


class TestLearningMode:
    """Test the learning mode functionality."""

    def test_single_observation_not_trusted(self):
        """One observation should not trust the network."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=3)

        network = _make_network()
        profile = fdb.observe(network)

        assert profile.observation_count == 1
        assert not profile.is_trusted

    def test_threshold_observations_trusted(self):
        """Meeting the threshold should trust the network."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=3)

        for i in range(3):
            network = _make_network(rssi=-50.0 + i)
            profile = fdb.observe(network)

        assert profile.observation_count == 3
        assert profile.is_trusted

    def test_exceeding_threshold(self):
        """More than threshold should remain trusted."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=2)

        for i in range(5):
            profile = fdb.observe(_make_network())

        assert profile.is_trusted
        assert profile.observation_count == 5


class TestRSSIStatistics:
    """Test running RSSI statistics with Welford's algorithm."""

    def test_baseline_updates(self):
        """Baseline RSSI should update as the running mean."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=1)

        fdb.observe(_make_network(rssi=-50.0))
        fdb.observe(_make_network(rssi=-60.0))

        profile = fdb.get_profile("TestNet")
        # Mean of -50 and -60 = -55
        assert abs(profile.baseline_rssi - (-55.0)) < 0.1

    def test_std_dev_increases(self):
        """Std dev should increase with varying RSSI values."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=1)

        # Use widely varying values
        for rssi in [-40, -70, -40, -70]:
            fdb.observe(_make_network(rssi=rssi))

        profile = fdb.get_profile("TestNet")
        assert profile.rssi_std_dev > 0


class TestMultipleBSSIDs:
    """Test multiple BSSID support."""

    def test_second_bssid_added(self):
        """A new BSSID for the same SSID should be added."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=1)

        fdb.observe(_make_network(bssid="AA:BB:CC:DD:EE:01"))
        fdb.observe(_make_network(bssid="AA:BB:CC:DD:EE:02"))

        profile = fdb.get_profile("TestNet")
        assert len(profile.known_bssids) == 2
        assert "AA:BB:CC:DD:EE:01" in profile.known_bssids
        assert "AA:BB:CC:DD:EE:02" in profile.known_bssids

    def test_max_bssids_enforced(self):
        """Should not exceed max BSSIDs limit."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=1, max_bssids=2)

        for i in range(5):
            fdb.observe(_make_network(bssid=f"AA:BB:CC:DD:EE:{i:02d}"))

        profile = fdb.get_profile("TestNet")
        assert len(profile.known_bssids) == 2


class TestProfileManagement:
    """Test profile CRUD operations."""

    def test_get_nonexistent_profile(self):
        """Getting a nonexistent profile should return None."""
        db = _make_db()
        fdb = FingerprintDB(db=db)

        assert fdb.get_profile("NonExistent") is None

    def test_manual_add_trusted(self):
        """Manually added profiles should be immediately trusted."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=10)

        profile = TrustedProfile(
            ssid="ManualNet",
            known_bssids=["11:22:33:44:55:66"],
            channel=11,
            cipher=CipherSuite.WPA3,
            baseline_rssi=-45.0,
        )
        result = fdb.add_trusted_profile(profile)

        assert result.is_trusted
        assert fdb.is_trusted("ManualNet")

    def test_remove_profile(self):
        """Removing a profile should work and clear cache."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=1)

        fdb.observe(_make_network())
        assert fdb.get_profile("TestNet") is not None

        fdb.remove_profile("TestNet")
        assert fdb.get_profile("TestNet") is None

    def test_is_known_bssid(self):
        """Known BSSID check should work after observation."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=1)

        fdb.observe(_make_network(bssid="AA:BB:CC:DD:EE:01"))

        assert fdb.is_known_bssid("TestNet", "AA:BB:CC:DD:EE:01")
        assert not fdb.is_known_bssid("TestNet", "FF:FF:FF:FF:FF:FF")

    def test_profile_hash(self):
        """Profile hash should be computed and consistent."""
        db = _make_db()
        fdb = FingerprintDB(db=db, learning_threshold=1)

        fdb.observe(_make_network())
        hash1 = fdb.get_profile_hash("TestNet")

        assert hash1 is not None
        assert len(hash1) == 64  # SHA-256 hex digest length
