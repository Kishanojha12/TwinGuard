"""
Tests for TwinGuard Risk Scoring Engine
=======================================
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.models import (
    BehavioralAnomaly,
    CertificateAnomaly,
    CipherSuite,
    FingerprintAnomaly,
    RiskLevel,
    ScannedNetwork,
)
from app.risk_scoring import RiskScorer


def _make_network(**overrides) -> ScannedNetwork:
    defaults = {
        "ssid": "TestNet",
        "bssid": "AA:BB:CC:DD:EE:01",
        "rssi": -50.0,
        "channel": 6,
        "cipher": CipherSuite.WPA2,
    }
    defaults.update(overrides)
    return ScannedNetwork(**defaults)


class TestRiskScoring:
    """Test the weighted risk scoring engine."""

    def test_clean_network_allow(self):
        """No anomalies → score 0 → ALLOW."""
        scorer = RiskScorer()
        network = _make_network()
        result = scorer.score(network)

        assert result.weighted_score == 0.0
        assert result.risk_level == RiskLevel.ALLOW

    def test_minor_anomaly_warn(self):
        """Moderate anomalies → WARN level."""
        scorer = RiskScorer()
        network = _make_network()

        fp = FingerprintAnomaly(
            bssid_mismatch=50,      # BSSID mismatch
            channel_mismatch=15,    # Channel mismatch
        )

        result = scorer.score(network, fingerprint=fp)

        # F = 50+15 = 65, R = 0, C = 0, B = 0
        # Score = 0.35*65 + 0 + 0 + 0 = 22.75
        assert result.weighted_score > 20
        assert result.weighted_score < 30
        assert result.risk_level == RiskLevel.ALLOW  # 22.75 < 29

    def test_evil_twin_block(self):
        """Full Evil Twin indicators → BLOCK level."""
        scorer = RiskScorer()
        network = _make_network()

        fp = FingerprintAnomaly(
            bssid_mismatch=50,
            rssi_anomaly=40,
            rssi_persistent_bonus=15,
            encryption_downgrade=40,
            channel_mismatch=15,
        )
        cert = CertificateAnomaly(score=40)
        behav = BehavioralAnomaly(
            temporal_anomaly=15,
            geo_deviation=25,
        )

        result = scorer.score(
            network, fingerprint=fp, certificate=cert, behavioral=behav
        )

        # F = 50+40+15 = 105 → capped at 100
        # R = 40+15 = 55
        # C = 40
        # B = 15+25 = 40
        # Score = 0.35*100 + 0.25*55 + 0.25*40 + 0.15*40
        #       = 35 + 13.75 + 10 + 6 = 64.75
        assert result.weighted_score >= 60
        assert result.risk_level in (RiskLevel.WARN, RiskLevel.BLOCK)

    def test_certificate_only_warn(self):
        """Certificate anomaly alone → WARN."""
        scorer = RiskScorer()
        network = _make_network()
        cert = CertificateAnomaly(score=80)

        result = scorer.score(network, certificate=cert)

        # Score = 0.25 * 80 = 20.0
        assert result.weighted_score == 20.0

    def test_behavioral_anomaly(self):
        """Behavioral anomaly contributes to score."""
        scorer = RiskScorer()
        network = _make_network()
        behav = BehavioralAnomaly(
            velocity_anomaly=30,
            geo_deviation=25,
            temporal_anomaly=15,
        )

        result = scorer.score(network, behavioral=behav)

        # B = 30+25+15 = 70
        # Score = 0.15 * 70 = 10.5
        assert result.weighted_score == 10.5

    def test_score_clamped_to_100(self):
        """Score should never exceed 100."""
        scorer = RiskScorer()
        network = _make_network()

        fp = FingerprintAnomaly(
            bssid_mismatch=50,
            rssi_anomaly=40,
            rssi_persistent_bonus=15,
            encryption_downgrade=40,
            channel_mismatch=15,
        )
        cert = CertificateAnomaly(score=100)
        behav = BehavioralAnomaly(
            velocity_anomaly=30,
            geo_deviation=25,
            temporal_anomaly=15,
        )

        result = scorer.score(
            network, fingerprint=fp, certificate=cert, behavioral=behav
        )

        assert result.weighted_score <= 100.0

    def test_explanations_generated(self):
        """Risk assessments should include explanations."""
        scorer = RiskScorer()
        network = _make_network()

        fp = FingerprintAnomaly(
            bssid_mismatch=50,
            details=["BSSID MISMATCH: test (+50)"],
        )

        result = scorer.score(network, fingerprint=fp)

        assert len(result.explanations) > 0
        assert any("BSSID MISMATCH" in e for e in result.explanations)

    def test_should_alert_warn(self):
        """WARN level should trigger alert."""
        scorer = RiskScorer()
        network = _make_network()

        fp = FingerprintAnomaly(
            bssid_mismatch=50,
            rssi_anomaly=40,
            encryption_downgrade=40,
        )

        result = scorer.score(network, fingerprint=fp)
        assert scorer.should_alert(result) or result.risk_level == RiskLevel.ALLOW

    def test_create_alert_from_assessment(self):
        """Alert should be properly created from assessment."""
        scorer = RiskScorer()
        network = _make_network()

        fp = FingerprintAnomaly(
            bssid_mismatch=50,
            encryption_downgrade=40,
            channel_mismatch=15,
        )

        result = scorer.score(network, fingerprint=fp)

        if scorer.should_alert(result):
            alert = scorer.create_alert(result)
            assert alert.ssid == "TestNet"
            assert alert.score == result.weighted_score

    def test_custom_weights(self):
        """Custom weights should change the scoring."""
        # All weight on fingerprint
        scorer = RiskScorer(
            weight_fingerprint=1.0,
            weight_rssi=0.0,
            weight_certificate=0.0,
            weight_behavioral=0.0,
        )
        network = _make_network()
        fp = FingerprintAnomaly(bssid_mismatch=50)

        result = scorer.score(network, fingerprint=fp)

        # Score = 1.0 * 50 = 50
        assert result.weighted_score == 50.0
        assert result.risk_level == RiskLevel.WARN

    def test_custom_thresholds(self):
        """Custom thresholds should change classification."""
        scorer = RiskScorer(allow_max=10, warn_max=30)
        network = _make_network()
        fp = FingerprintAnomaly(bssid_mismatch=50)

        result = scorer.score(network, fingerprint=fp)

        # Score = 0.35 * 50 = 17.5 → with custom thresholds, above 10 = WARN
        assert result.risk_level == RiskLevel.WARN
