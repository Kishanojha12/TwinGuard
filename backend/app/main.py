"""
TwinGuard Main Application
===========================
FastAPI application factory with startup/shutdown lifecycle,
background scanning task, and WebSocket integration.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

from fastapi import FastAPI, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

# ---------------------------------------------------------------------------
# Application state (module-level, accessible from routes)
# ---------------------------------------------------------------------------
app_state: dict[str, Any] = {}


def create_app(config_path: str = "config.yaml") -> FastAPI:
    """
    Create and configure the FastAPI application.

    Args:
        config_path: Path to the YAML config file

    Returns:
        Configured FastAPI application
    """
    from app.utils.config import get_config
    config = get_config(config_path)

    # Setup logging
    from app.utils.logger import setup_logger
    logger = setup_logger(
        level=config.get("general", "log_level", default="INFO"),
        log_file=config.get("general", "log_file", default="logs/twinguard.log"),
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        """Application startup and shutdown lifecycle."""
        logger.info("=" * 60)
        logger.info("  TwinGuard — Evil Twin Wi-Fi Detection System")
        logger.info("  Starting up...")
        logger.info("=" * 60)

        # --- Initialize components ---
        from app.database import Database
        from app.fingerprint_db import FingerprintDB
        from app.anomaly_detection import AnomalyDetector
        from app.tls_validation import TLSValidator
        from app.behavioral_analysis import BehavioralAnalyzer
        from app.risk_scoring import RiskScorer
        from app.scanner import create_scanner
        from app.api.auth import AuthManager
        from app.api.websocket import ConnectionManager
        from app.utils.notifications import NotificationManager
        from app.models import User, UserRole

        # Database
        db_path = config.get("database", "path", default="data/twinguard.db")
        db = Database(db_path)
        logger.info(f"Database initialized: {db_path}")

        # Fingerprint DB
        fp_db = FingerprintDB(
            db=db,
            learning_threshold=config.get(
                "fingerprint", "learning_threshold", default=3
            ),
            max_bssids=config.get(
                "fingerprint", "max_bssids_per_ssid", default=10
            ),
        )

        # Anomaly Detector
        anomaly_cfg = config.get_section("anomaly") or {}
        rssi_cfg = anomaly_cfg.get("rssi", {})
        anomaly_detector = AnomalyDetector(
            fingerprint_db=fp_db,
            bssid_mismatch_score=anomaly_cfg.get("bssid_mismatch_score", 50),
            ema_alpha=rssi_cfg.get("ema_alpha", 0.2),
            z_score_low=rssi_cfg.get("z_score_low", 1.5),
            z_score_high=rssi_cfg.get("z_score_high", 3.0),
            rssi_score_low=rssi_cfg.get("score_low", 20),
            rssi_score_high=rssi_cfg.get("score_high", 40),
            persistent_scans=rssi_cfg.get("persistent_scans", 3),
            persistent_bonus=rssi_cfg.get("persistent_bonus", 15),
            encryption_downgrade_score=anomaly_cfg.get(
                "encryption_downgrade_score", 40
            ),
            channel_mismatch_score=anomaly_cfg.get(
                "channel_mismatch_score", 15
            ),
        )

        # TLS Validator
        tls_cfg = config.get_section("tls") or {}
        tls_validator = TLSValidator(
            timeout=tls_cfg.get("timeout", 10),
            verify_ocsp=tls_cfg.get("verify_ocsp", True),
            verify_ct=tls_cfg.get("verify_ct", False),
        )

        # Behavioral Analyzer
        behav_cfg = config.get_section("behavioral") or {}
        behavioral_analyzer = BehavioralAnalyzer(
            db=db,
            geo_deviation_threshold=behav_cfg.get(
                "geo_deviation_threshold", 500
            ),
            velocity_threshold=behav_cfg.get("velocity_threshold", 900),
            temporal_anomaly_score=behav_cfg.get("temporal_anomaly_score", 15),
            geo_deviation_score=behav_cfg.get("geo_deviation_score", 25),
            velocity_anomaly_score=behav_cfg.get("velocity_anomaly_score", 30),
        )

        # Risk Scorer
        risk_cfg = config.get_section("risk_scoring") or {}
        weights = risk_cfg.get("weights", {})
        thresholds = risk_cfg.get("thresholds", {})
        risk_scorer = RiskScorer(
            weight_fingerprint=weights.get("fingerprint", 0.35),
            weight_rssi=weights.get("rssi", 0.25),
            weight_certificate=weights.get("certificate", 0.25),
            weight_behavioral=weights.get("behavioral", 0.15),
            allow_max=thresholds.get("allow_max", 29),
            warn_max=thresholds.get("warn_max", 69),
        )

        # Scanner
        scanner_cfg = config.get_section("scanner") or {}
        scanner = create_scanner(
            demo_mode=scanner_cfg.get("demo_mode", True),
            interface=scanner_cfg.get("interface", "wlan0mon"),
        )

        # Auth
        api_cfg = config.get_section("api") or {}
        auth_manager = AuthManager(
            secret_key=api_cfg.get("jwt_secret", "changeme"),
            algorithm=api_cfg.get("jwt_algorithm", "HS256"),
            expiry_minutes=api_cfg.get("jwt_expiry_minutes", 60),
        )

        # Create default admin user
        admin_user = api_cfg.get("default_admin_user", "admin")
        admin_pass = api_cfg.get("default_admin_password", "twinguard_admin")
        existing_admin = db.get_user(admin_user)
        if not existing_admin:
            db.create_user(User(
                username=admin_user,
                hashed_password=auth_manager.hash_password(admin_pass),
                role=UserRole.ADMIN,
            ))
            logger.info(f"Default admin user '{admin_user}' created")

        # WebSocket Manager
        ws_manager = ConnectionManager()

        # Notification Manager
        notif_cfg = config.get_section("notifications") or {}
        notifier = NotificationManager(notif_cfg)

        # --- Store in app state ---
        app_state.update({
            "config": config,
            "db": db,
            "fingerprint_db": fp_db,
            "anomaly_detector": anomaly_detector,
            "tls_validator": tls_validator,
            "behavioral_analyzer": behavioral_analyzer,
            "risk_scorer": risk_scorer,
            "scanner": scanner,
            "auth": auth_manager,
            "ws_manager": ws_manager,
            "notifier": notifier,
            "latest_assessments": [],
            "last_scan_time": None,
            "scanning": True,
        })

        # --- Start background scanner ---
        scan_task = asyncio.create_task(
            _scan_background(
                app_state,
                interval=scanner_cfg.get("scan_interval", 5),
            )
        )
        app_state["scan_task"] = scan_task

        logger.info("All components initialized. TwinGuard is running!")
        logger.info(f"API: http://{api_cfg.get('host', '0.0.0.0')}:{api_cfg.get('port', 8000)}")
        logger.info(f"Docs: http://{api_cfg.get('host', '0.0.0.0')}:{api_cfg.get('port', 8000)}/docs")
        logger.info(f"Scanner mode: {'DEMO' if scanner_cfg.get('demo_mode', True) else 'LIVE'}")

        yield

        # --- Shutdown ---
        logger.info("Shutting down TwinGuard...")
        app_state["scanning"] = False
        scan_task.cancel()
        try:
            await scan_task
        except asyncio.CancelledError:
            pass
        logger.info("Goodbye!")

    # --- Create FastAPI app ---
    app = FastAPI(
        title="TwinGuard API",
        description=(
            "Real-time Evil Twin Wi-Fi Detection System. "
            "Multi-layer detection pipeline with network fingerprinting, "
            "RSSI anomaly detection, TLS certificate validation, "
            "behavioral profiling, and weighted risk scoring."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    # CORS
    cors_origins = config.get("api", "cors_origins", default=[
        "http://localhost:3000",
        "http://localhost:5173",
    ])
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # --- Register routes ---
    from app.api.routes import router
    app.include_router(router, prefix="/api")

    # --- WebSocket endpoint ---
    @app.websocket("/ws")
    async def websocket_handler(websocket: WebSocket):
        from app.api.websocket import websocket_endpoint
        await websocket_endpoint(websocket, app_state["ws_manager"])

    return app


# ---------------------------------------------------------------------------
# Background Scanner
# ---------------------------------------------------------------------------

async def _scan_background(state: dict, interval: float = 5.0) -> None:
    """
    Background task that continuously scans for Wi-Fi networks,
    runs them through the detection pipeline, and broadcasts results.
    """
    logger = logging.getLogger("twinguard")
    logger.info(f"Background scanner started (interval: {interval}s)")

    while state.get("scanning", False):
        try:
            # 1. Scan
            loop = asyncio.get_event_loop()
            networks = await loop.run_in_executor(
                None, state["scanner"].scan
            )

            assessments = []

            for network in networks:
                # 2. Observe in fingerprint DB (learning mode)
                state["fingerprint_db"].observe(network)

                # 3. Anomaly detection
                fp_anomaly = state["anomaly_detector"].analyze(network)

                # 4. Risk scoring (TLS and behavioral are supplementary)
                assessment = state["risk_scorer"].score(
                    network=network,
                    fingerprint=fp_anomaly,
                )

                # 5. Store scan record
                state["db"].add_scan_record(
                    ssid=network.ssid,
                    bssid=network.bssid,
                    rssi=network.rssi,
                    channel=network.channel,
                    cipher=network.cipher.value,
                    beacon_interval=network.beacon_interval,
                    risk_score=assessment.weighted_score,
                    risk_level=assessment.risk_level.value,
                )

                # 6. Generate alerts
                if state["risk_scorer"].should_alert(assessment):
                    alert = state["risk_scorer"].create_alert(assessment)
                    state["db"].add_alert(alert)

                    # Notify
                    state["notifier"].notify(
                        title=f"TwinGuard: {assessment.risk_level.value}",
                        message=alert.message,
                        severity=assessment.risk_level.value,
                    )

                    # Broadcast alert via WebSocket
                    await state["ws_manager"].broadcast_alert(
                        alert.model_dump()
                    )

                assessments.append(assessment.model_dump())

            # Update state
            state["latest_assessments"] = assessments
            state["last_scan_time"] = datetime.utcnow().isoformat()

            # Broadcast scan results
            await state["ws_manager"].broadcast_scan_results(
                networks=[n.model_dump() for n in networks],
                assessments=assessments,
            )

        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"Background scan error: {e}", exc_info=True)

        await asyncio.sleep(interval)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

app = create_app()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=os.environ.get("TWINGUARD_API_HOST", "0.0.0.0"),
        port=int(os.environ.get("TWINGUARD_API_PORT", "8000")),
        reload=True,
        log_level="info",
    )
