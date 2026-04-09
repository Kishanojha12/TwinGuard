"""
Tests for TwinGuard TLS Validation Module
==========================================
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from datetime import datetime, timedelta

from app.models import CertificateAnomaly, CertificateResult
from app.tls_validation import TLSValidator


class TestHostnameValidation:
    """Test hostname matching logic."""

    def test_exact_match(self):
        validator = TLSValidator()
        assert validator._match_hostname("example.com", "example.com")

    def test_case_insensitive(self):
        validator = TLSValidator()
        assert validator._match_hostname("Example.COM", "example.com")

    def test_wildcard_match(self):
        validator = TLSValidator()
        assert validator._match_hostname("*.example.com", "sub.example.com")

    def test_wildcard_no_match_bare(self):
        validator = TLSValidator()
        assert not validator._match_hostname("*.example.com", "example.com")

    def test_no_match(self):
        validator = TLSValidator()
        assert not validator._match_hostname("other.com", "example.com")


class TestPinValidation:
    """Test HPKP pin validation."""

    def test_no_pins_always_valid(self):
        """No configured pins → always valid."""
        validator = TLSValidator(known_pins={})
        assert validator._validate_pin("example.com", "abc123")

    def test_matching_pin(self):
        validator = TLSValidator(
            known_pins={"example.com": ["abc123", "def456"]}
        )
        assert validator._validate_pin("example.com", "abc123")

    def test_non_matching_pin(self):
        validator = TLSValidator(
            known_pins={"example.com": ["abc123"]}
        )
        assert not validator._validate_pin("example.com", "wrong_hash")

    def test_unconfigured_host(self):
        """Host without pins configured → valid."""
        validator = TLSValidator(
            known_pins={"other.com": ["abc123"]}
        )
        assert validator._validate_pin("example.com", "anything")

    def test_add_pin(self):
        validator = TLSValidator()
        validator.add_pin("example.com", "new_pin_hash")
        assert validator._validate_pin("example.com", "new_pin_hash")


class TestAnomalyScoring:
    """Test certificate anomaly score computation."""

    def test_valid_certificate_zero_score(self):
        """Valid certificate → 0 anomaly score."""
        validator = TLSValidator()
        result = CertificateResult(
            host="example.com",
            chain_valid=True,
            hostname_match=True,
            ocsp_status="good",
            pin_match=True,
            ct_valid=True,
        )
        anomaly = validator.compute_anomaly_score(result)
        assert anomaly.score == 0

    def test_invalid_chain(self):
        """Invalid chain → +40."""
        validator = TLSValidator()
        result = CertificateResult(
            host="example.com",
            chain_valid=False,
            error="self-signed certificate",
        )
        anomaly = validator.compute_anomaly_score(result)
        assert anomaly.score >= 40
        assert not anomaly.chain_valid

    def test_hostname_mismatch(self):
        """Hostname mismatch → +30."""
        validator = TLSValidator()
        result = CertificateResult(
            host="example.com",
            hostname_match=False,
        )
        anomaly = validator.compute_anomaly_score(result)
        assert anomaly.score >= 30

    def test_revoked_certificate(self):
        """Revoked via OCSP → +30."""
        validator = TLSValidator()
        result = CertificateResult(
            host="example.com",
            ocsp_status="revoked",
        )
        anomaly = validator.compute_anomaly_score(result)
        assert anomaly.score >= 30

    def test_pin_mismatch(self):
        """Pin mismatch → +20."""
        validator = TLSValidator()
        result = CertificateResult(
            host="example.com",
            pin_match=False,
        )
        anomaly = validator.compute_anomaly_score(result)
        assert anomaly.score >= 20

    def test_expired_certificate(self):
        """Expired cert → +20."""
        validator = TLSValidator()
        result = CertificateResult(
            host="example.com",
            not_after=datetime.utcnow() - timedelta(days=30),
        )
        anomaly = validator.compute_anomaly_score(result)
        assert anomaly.score >= 20

    def test_multiple_issues_combined(self):
        """Multiple issues should stack up."""
        validator = TLSValidator()
        result = CertificateResult(
            host="example.com",
            chain_valid=False,
            error="bad chain",
            hostname_match=False,
            pin_match=False,
            ocsp_status="revoked",
        )
        anomaly = validator.compute_anomaly_score(result)
        # 40 + 30 + 30 + 20 = 120 → capped at 100
        assert anomaly.score == 100

    def test_score_capped_at_100(self):
        """Anomaly score should never exceed 100."""
        validator = TLSValidator(verify_ct=True)
        result = CertificateResult(
            host="example.com",
            chain_valid=False,
            error="bad",
            hostname_match=False,
            pin_match=False,
            ocsp_status="revoked",
            ct_valid=False,
            not_after=datetime.utcnow() - timedelta(days=1),
        )
        anomaly = validator.compute_anomaly_score(result)
        assert anomaly.score <= 100
