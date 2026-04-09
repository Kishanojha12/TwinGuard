"""
TwinGuard Weighted Risk Scoring Engine
=======================================
Module 6: Combines all detection layers into a unified risk score
with configurable weights and risk-based action classification.
"""

from __future__ import annotations

import logging
from typing import Optional

from app.models import (
    Alert,
    BehavioralAnomaly,
    CertificateAnomaly,
    FingerprintAnomaly,
    RiskAssessment,
    RiskLevel,
    ScannedNetwork,
)

logger = logging.getLogger("twinguard")


class RiskScorer:
    """
    Weighted risk scoring engine.

    Computes a unified risk score from multiple detection layers:
        Score = w_f * F + w_r * R_rssi + w_c * C + w_b * B

    Where:
        F      = Fingerprint anomaly score (BSSID, encryption, channel)
        R_rssi = RSSI anomaly score
        C      = Certificate anomaly score
        B      = Behavioral anomaly score

    Risk actions:
        0–29  → ALLOW  (no action)
        30–69 → WARN   (alert user)
        70–100 → BLOCK (disconnect / block)
    """

    def __init__(
        self,
        weight_fingerprint: float = 0.35,
        weight_rssi: float = 0.25,
        weight_certificate: float = 0.25,
        weight_behavioral: float = 0.15,
        allow_max: int = 29,
        warn_max: int = 69,
    ):
        """
        Args:
            weight_fingerprint: Weight for fingerprint layer (F)
            weight_rssi: Weight for RSSI layer (R)
            weight_certificate: Weight for certificate layer (C)
            weight_behavioral: Weight for behavioral layer (B)
            allow_max: Max score for ALLOW classification
            warn_max: Max score for WARN classification (above = BLOCK)
        """
        self.w_f = weight_fingerprint
        self.w_r = weight_rssi
        self.w_c = weight_certificate
        self.w_b = weight_behavioral
        self.allow_max = allow_max
        self.warn_max = warn_max

    def score(
        self,
        network: ScannedNetwork,
        fingerprint: Optional[FingerprintAnomaly] = None,
        certificate: Optional[CertificateAnomaly] = None,
        behavioral: Optional[BehavioralAnomaly] = None,
    ) -> RiskAssessment:
        """
        Compute the unified risk score for a scanned network.

        Args:
            network: The scanned network
            fingerprint: Fingerprint anomaly results (Module 3)
            certificate: TLS certificate anomaly results (Module 4)
            behavioral: Behavioral anomaly results (Module 5)

        Returns:
            RiskAssessment with complete scoring breakdown
        """
        # Default empty anomalies
        fp = fingerprint or FingerprintAnomaly()
        cert = certificate or CertificateAnomaly()
        behav = behavioral or BehavioralAnomaly()

        # --- Compute per-layer scores ---

        # Fingerprint score: BSSID mismatch + encryption downgrade + channel mismatch
        # (RSSI is separate layer)
        f_score = fp.bssid_mismatch + fp.encryption_downgrade + fp.channel_mismatch

        # RSSI score (including persistent bonus)
        r_score = fp.rssi_anomaly + fp.rssi_persistent_bonus

        # Certificate score
        c_score = cert.score

        # Behavioral score
        b_score = behav.total

        # --- Weighted combination ---
        # Normalize each component to 0-100 range before weighting
        f_norm = min(f_score, 100)
        r_norm = min(r_score, 100)
        c_norm = min(c_score, 100)
        b_norm = min(b_score, 100)

        weighted = (
            self.w_f * f_norm
            + self.w_r * r_norm
            + self.w_c * c_norm
            + self.w_b * b_norm
        )

        # Clamp to 0-100
        weighted = max(0.0, min(100.0, weighted))

        # --- Classify risk level ---
        if weighted <= self.allow_max:
            risk_level = RiskLevel.ALLOW
        elif weighted <= self.warn_max:
            risk_level = RiskLevel.WARN
        else:
            risk_level = RiskLevel.BLOCK

        # --- Generate explanations ---
        explanations = self._generate_explanations(
            network, fp, cert, behav,
            f_norm, r_norm, c_norm, b_norm,
            weighted, risk_level,
        )

        assessment = RiskAssessment(
            network=network,
            fingerprint_score=f_norm,
            rssi_score=r_norm,
            certificate_score=c_norm,
            behavioral_score=b_norm,
            weighted_score=round(weighted, 2),
            risk_level=risk_level,
            explanations=explanations,
            fingerprint_detail=fp,
            certificate_detail=cert,
            behavioral_detail=behav,
        )

        logger.info(
            f"Risk score for '{network.ssid}' @ {network.bssid}: "
            f"{weighted:.1f} -> {risk_level.value} "
            f"[F={f_norm}, R={r_norm}, C={c_norm}, B={b_norm}]"
        )

        return assessment

    def should_alert(self, assessment: RiskAssessment) -> bool:
        """Check if the assessment should trigger an alert."""
        return assessment.risk_level in (RiskLevel.WARN, RiskLevel.BLOCK)

    def create_alert(self, assessment: RiskAssessment) -> Alert:
        """
        Create an Alert from a RiskAssessment.

        Args:
            assessment: The risk assessment

        Returns:
            Alert object ready for persistence
        """
        severity_messages = {
            RiskLevel.WARN: "⚠️ Suspicious network detected",
            RiskLevel.BLOCK: "🚨 Potential Evil Twin attack detected",
        }

        return Alert(
            ssid=assessment.network.ssid,
            bssid=assessment.network.bssid,
            risk_level=assessment.risk_level,
            score=assessment.weighted_score,
            message=(
                f"{severity_messages.get(assessment.risk_level, 'Alert')}: "
                f"'{assessment.network.ssid}' scored {assessment.weighted_score:.1f}/100"
            ),
            details=assessment.explanations,
        )

    def _generate_explanations(
        self,
        network: ScannedNetwork,
        fp: FingerprintAnomaly,
        cert: CertificateAnomaly,
        behav: BehavioralAnomaly,
        f_norm: float,
        r_norm: float,
        c_norm: float,
        b_norm: float,
        weighted: float,
        risk_level: RiskLevel,
    ) -> list[str]:
        """Generate human-readable explanations for the risk decision."""
        explanations = []

        # Header
        explanations.append(
            f"Network '{network.ssid}' ({network.bssid}) — "
            f"Risk Score: {weighted:.1f}/100 → {risk_level.value}"
        )

        # Score breakdown
        explanations.append(
            f"Score breakdown: "
            f"Fingerprint={f_norm:.0f}×{self.w_f} + "
            f"RSSI={r_norm:.0f}×{self.w_r} + "
            f"Certificate={c_norm:.0f}×{self.w_c} + "
            f"Behavioral={b_norm:.0f}×{self.w_b}"
        )

        # Fingerprint details
        if fp.total > 0:
            explanations.extend(fp.details)

        # Certificate details
        if cert.score > 0:
            explanations.extend(cert.details)

        # Behavioral details
        if behav.total > 0:
            explanations.extend(behav.details)

        # Action recommendation
        action_map = {
            RiskLevel.ALLOW: "✅ No action required — network appears legitimate.",
            RiskLevel.WARN: (
                "⚠️ Exercise caution — network shows suspicious indicators. "
                "Avoid sensitive transactions on this network."
            ),
            RiskLevel.BLOCK: (
                "🚨 RECOMMENDED ACTION: Disconnect immediately. "
                "This network exhibits strong indicators of an Evil Twin attack. "
                "Do not transmit sensitive data."
            ),
        }
        explanations.append(action_map.get(risk_level, ""))

        return explanations
