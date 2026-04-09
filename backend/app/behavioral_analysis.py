"""
TwinGuard Behavioral Analysis Engine
=====================================
Module 5: Tracks per-user connection history and detects
temporal, geolocation, and velocity anomalies.
"""

from __future__ import annotations

import logging
import math
from datetime import datetime, timedelta
from typing import Optional

from app.database import Database
from app.models import BehavioralAnomaly, BehavioralEvent

logger = logging.getLogger("twinguard")


class BehavioralAnalyzer:
    """
    Behavioral analysis engine for detecting abnormal connection patterns.

    Detects:
    - Temporal anomalies: connections at unusual hours (+15)
    - Geolocation deviations: >500m from last known position (+25)
    - Velocity anomalies: impossible travel speed >900 km/h (+30)
    """

    def __init__(
        self,
        db: Database,
        geo_deviation_threshold: float = 500.0,     # meters
        velocity_threshold: float = 900.0,            # km/h
        temporal_anomaly_score: int = 15,
        geo_deviation_score: int = 25,
        velocity_anomaly_score: int = 30,
        # "Normal" hours for temporal analysis (default: 6 AM - 11 PM)
        normal_hours: tuple[int, int] = (6, 23),
    ):
        """
        Args:
            db: Database instance for event persistence
            geo_deviation_threshold: Max distance (m) before flagging
            velocity_threshold: Max speed (km/h) before flagging
            temporal_anomaly_score: Points for unusual time
            geo_deviation_score: Points for large geo deviation
            velocity_anomaly_score: Points for impossible speed
            normal_hours: Tuple of (start_hour, end_hour) for "normal" hours
        """
        self.db = db
        self.geo_threshold = geo_deviation_threshold
        self.velocity_threshold = velocity_threshold
        self.temporal_score = temporal_anomaly_score
        self.geo_score = geo_deviation_score
        self.velocity_score = velocity_anomaly_score
        self.normal_hours = normal_hours

        # In-memory cache of last events per user
        self._last_events: dict[str, BehavioralEvent] = {}

    def record_and_analyze(
        self,
        ssid: str,
        bssid: str,
        user_id: str = "default",
        latitude: Optional[float] = None,
        longitude: Optional[float] = None,
    ) -> BehavioralAnomaly:
        """
        Record a connection event and analyze for anomalies.

        Args:
            ssid: Connected network SSID
            bssid: Connected network BSSID
            user_id: User identifier
            latitude: Current latitude (optional)
            longitude: Current longitude (optional)

        Returns:
            BehavioralAnomaly with itemized scores
        """
        event = BehavioralEvent(
            user_id=user_id,
            ssid=ssid,
            bssid=bssid,
            latitude=latitude,
            longitude=longitude,
            connected_at=datetime.utcnow(),
        )

        # Analyze before recording
        anomaly = self.analyze(event)

        # Persist event
        self.db.add_behavioral_event(event)
        self._last_events[user_id] = event

        return anomaly

    def analyze(self, event: BehavioralEvent) -> BehavioralAnomaly:
        """
        Analyze a behavioral event for anomalies.

        Args:
            event: The current connection event

        Returns:
            BehavioralAnomaly with scores and explanations
        """
        anomaly = BehavioralAnomaly()

        # 1. Temporal anomaly — connection at unusual hours
        self._check_temporal(event, anomaly)

        # Get previous event for geo/velocity checks
        prev_event = self._get_last_event(event.user_id)

        if prev_event and event.latitude is not None and event.longitude is not None:
            if prev_event.latitude is not None and prev_event.longitude is not None:
                # 2. Geolocation deviation
                self._check_geo_deviation(event, prev_event, anomaly)

                # 3. Velocity anomaly (impossible travel)
                self._check_velocity(event, prev_event, anomaly)

        if anomaly.total > 0:
            logger.warning(
                f"Behavioral anomaly for user '{event.user_id}' "
                f"on '{event.ssid}': total={anomaly.total} | {anomaly.details}"
            )

        return anomaly

    # -------------------------------------------------------------------
    # Detection sub-routines
    # -------------------------------------------------------------------

    def _check_temporal(
        self, event: BehavioralEvent, anomaly: BehavioralAnomaly
    ) -> None:
        """
        Detect connections at unusual hours.

        "Unusual" = outside the configurable normal_hours window.
        This is a simple heuristic; a production system would learn
        per-user patterns.
        """
        hour = event.connected_at.hour
        start, end = self.normal_hours

        if start <= end:
            is_normal = start <= hour <= end
        else:
            # Handle wrap-around (e.g., 22 to 6)
            is_normal = hour >= start or hour <= end

        if not is_normal:
            anomaly.temporal_anomaly = self.temporal_score
            anomaly.details.append(
                f"TEMPORAL ANOMALY: Connection at {hour}:00 "
                f"(normal hours: {start}:00-{end}:00) "
                f"(+{self.temporal_score})"
            )

    def _check_geo_deviation(
        self,
        event: BehavioralEvent,
        prev_event: BehavioralEvent,
        anomaly: BehavioralAnomaly,
    ) -> None:
        """
        Detect large geolocation deviations between consecutive events.

        Uses the Haversine formula to compute distance.
        """
        distance = self._haversine(
            prev_event.latitude, prev_event.longitude,
            event.latitude, event.longitude,
        )

        if distance > self.geo_threshold:
            anomaly.geo_deviation = self.geo_score
            anomaly.details.append(
                f"GEO DEVIATION: {distance:.0f}m from last position "
                f"(threshold: {self.geo_threshold}m) "
                f"(+{self.geo_score})"
            )

    def _check_velocity(
        self,
        event: BehavioralEvent,
        prev_event: BehavioralEvent,
        anomaly: BehavioralAnomaly,
    ) -> None:
        """
        Detect impossible travel speed between consecutive events.

        If the user appears to have traveled faster than the threshold
        (default 900 km/h — roughly jet speed), it's flagged.
        """
        distance_m = self._haversine(
            prev_event.latitude, prev_event.longitude,
            event.latitude, event.longitude,
        )

        time_diff = (event.connected_at - prev_event.connected_at).total_seconds()
        if time_diff <= 0:
            return

        # Convert to km/h
        speed_kmh = (distance_m / 1000) / (time_diff / 3600)

        if speed_kmh > self.velocity_threshold:
            anomaly.velocity_anomaly = self.velocity_score
            anomaly.details.append(
                f"VELOCITY ANOMALY: {speed_kmh:.0f} km/h "
                f"(threshold: {self.velocity_threshold} km/h) "
                f"(+{self.velocity_score})"
            )

    # -------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------

    def _get_last_event(self, user_id: str) -> Optional[BehavioralEvent]:
        """Get the most recent event for a user from cache or DB."""
        if user_id in self._last_events:
            return self._last_events[user_id]

        events = self.db.get_behavioral_events(user_id=user_id, limit=1)
        if events:
            self._last_events[user_id] = events[0]
            return events[0]

        return None

    @staticmethod
    def _haversine(
        lat1: float, lon1: float,
        lat2: float, lon2: float,
    ) -> float:
        """
        Calculate the great-circle distance between two points
        on Earth using the Haversine formula.

        Args:
            lat1, lon1: First point coordinates (degrees)
            lat2, lon2: Second point coordinates (degrees)

        Returns:
            Distance in meters
        """
        R = 6371000  # Earth's mean radius in meters

        phi1 = math.radians(lat1)
        phi2 = math.radians(lat2)
        delta_phi = math.radians(lat2 - lat1)
        delta_lambda = math.radians(lon2 - lon1)

        a = (
            math.sin(delta_phi / 2) ** 2
            + math.cos(phi1) * math.cos(phi2)
            * math.sin(delta_lambda / 2) ** 2
        )
        c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

        return R * c

    def mark_trusted(self, user_id: str, ssid: str) -> None:
        """
        Mark a network as user-trusted to suppress future alerts.

        Args:
            user_id: User identifier
            ssid: Network SSID to trust
        """
        self.db.add_user_trusted_ssid(user_id, ssid)
        logger.info(f"User '{user_id}' marked '{ssid}' as trusted")

    def is_user_trusted(self, user_id: str, ssid: str) -> bool:
        """Check if a user has trusted a specific SSID."""
        return self.db.is_user_trusted_ssid(user_id, ssid)
