"""
TwinGuard REST API Routes
=========================
FastAPI router with endpoints for networks, trusted profiles,
alerts, scan history, export, configuration, and authentication.
"""

from __future__ import annotations

import csv
import io
import json
import logging
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.models import (
    Alert,
    CipherSuite,
    ConfigUpdate,
    DashboardStats,
    LoginRequest,
    RiskLevel,
    TokenResponse,
    TrustedProfile,
)

logger = logging.getLogger("twinguard")
security = HTTPBearer(auto_error=False)

router = APIRouter()


def get_app_state():
    """Dependency to get the application state (set in main.py)."""
    from app.main import app_state
    return app_state


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

@router.post("/auth/login", response_model=TokenResponse, tags=["auth"])
async def login(request: LoginRequest, state=Depends(get_app_state)):
    """Authenticate and receive a JWT token."""
    user = state["db"].get_user(request.username)
    if not user or not state["auth"].verify_password(
        request.password, user.hashed_password
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token, expiry = state["auth"].create_token(user.username, user.role.value)
    return TokenResponse(
        access_token=token,
        role=user.role.value,
        expires_in=expiry,
    )


# ---------------------------------------------------------------------------
# Networks — Current scan results
# ---------------------------------------------------------------------------

@router.get("/networks", tags=["networks"])
async def get_networks(state=Depends(get_app_state)):
    """Get all networks from the most recent scan with risk assessments."""
    return {
        "networks": state.get("latest_assessments", []),
        "scan_time": state.get("last_scan_time"),
        "count": len(state.get("latest_assessments", [])),
    }


@router.get("/networks/{bssid}", tags=["networks"])
async def get_network_detail(bssid: str, state=Depends(get_app_state)):
    """Get detailed information for a specific network by BSSID."""
    assessments = state.get("latest_assessments", [])
    for a in assessments:
        if a.get("network", {}).get("bssid") == bssid:
            return a

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Network with BSSID {bssid} not found in latest scan",
    )


# ---------------------------------------------------------------------------
# Trusted Profiles
# ---------------------------------------------------------------------------

@router.get("/trusted", tags=["trusted"])
async def get_trusted_profiles(state=Depends(get_app_state)):
    """List all trusted network profiles."""
    profiles = state["fingerprint_db"].get_all_profiles()
    return {
        "profiles": [p.model_dump() for p in profiles],
        "count": len(profiles),
    }


@router.post("/trusted", tags=["trusted"])
async def add_trusted_profile(
    profile_data: dict,
    state=Depends(get_app_state),
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    """Add or update a trusted network profile (requires auth)."""
    user = state["auth"].get_current_user(credentials)

    try:
        profile = TrustedProfile(
            ssid=profile_data["ssid"],
            known_bssids=profile_data.get("known_bssids", []),
            channel=profile_data.get("channel", 0),
            cipher=CipherSuite(profile_data.get("cipher", "UNKNOWN")),
            baseline_rssi=profile_data.get("baseline_rssi", -60.0),
            rssi_std_dev=profile_data.get("rssi_std_dev", 5.0),
            beacon_interval=profile_data.get("beacon_interval", 100),
            is_trusted=True,
            observation_count=profile_data.get("observation_count", 3),
        )
        result = state["fingerprint_db"].add_trusted_profile(profile)
        return {"status": "success", "profile": result.model_dump()}
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )


@router.delete("/trusted/{ssid}", tags=["trusted"])
async def delete_trusted_profile(
    ssid: str,
    state=Depends(get_app_state),
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    """Remove a trusted profile by SSID (requires auth)."""
    user = state["auth"].get_current_user(credentials)

    if state["fingerprint_db"].remove_profile(ssid):
        return {"status": "success", "message": f"Profile '{ssid}' removed"}

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Profile '{ssid}' not found",
    )


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------

@router.get("/alerts", tags=["alerts"])
async def get_alerts(
    limit: int = Query(50, ge=1, le=500),
    dismissed: Optional[bool] = None,
    state=Depends(get_app_state),
):
    """List alerts with optional filtering."""
    alerts = state["db"].get_alerts(limit=limit, dismissed=dismissed)
    return {
        "alerts": [a.model_dump() for a in alerts],
        "count": len(alerts),
    }


@router.post("/alerts/{alert_id}/dismiss", tags=["alerts"])
async def dismiss_alert(
    alert_id: int,
    state=Depends(get_app_state),
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    """Dismiss an alert by ID (requires auth)."""
    user = state["auth"].get_current_user(credentials)

    if state["db"].dismiss_alert(alert_id):
        return {"status": "success", "message": f"Alert {alert_id} dismissed"}

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Alert {alert_id} not found",
    )


# ---------------------------------------------------------------------------
# History & Statistics
# ---------------------------------------------------------------------------

@router.get("/history", tags=["history"])
async def get_scan_history(
    limit: int = Query(100, ge=1, le=1000),
    ssid: Optional[str] = None,
    state=Depends(get_app_state),
):
    """Get scan history records."""
    history = state["db"].get_scan_history(limit=limit, ssid=ssid)
    return {
        "history": history,
        "count": len(history),
    }


@router.get("/stats", response_model=DashboardStats, tags=["stats"])
async def get_dashboard_stats(state=Depends(get_app_state)):
    """Get aggregated dashboard statistics."""
    assessments = state.get("latest_assessments", [])

    total = len(assessments)
    trusted = sum(
        1 for a in assessments
        if a.get("risk_level") == RiskLevel.ALLOW.value
    )
    suspicious = sum(
        1 for a in assessments
        if a.get("risk_level") == RiskLevel.WARN.value
    )
    blocked = sum(
        1 for a in assessments
        if a.get("risk_level") == RiskLevel.BLOCK.value
    )
    active_alerts = state["db"].get_active_alert_count()
    total_scans = state["db"].get_scan_count()

    # Determine overall threat level
    if blocked > 0:
        threat_level = RiskLevel.BLOCK
    elif suspicious > 0:
        threat_level = RiskLevel.WARN
    else:
        threat_level = RiskLevel.ALLOW

    return DashboardStats(
        total_networks=total,
        trusted_networks=trusted,
        suspicious_networks=suspicious,
        blocked_networks=blocked,
        active_alerts=active_alerts,
        total_scans=total_scans,
        last_scan_time=state.get("last_scan_time"),
        threat_level=threat_level,
    )


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

@router.get("/export/{format}", tags=["export"])
async def export_data(
    format: str,
    data_type: str = Query("scans", regex="^(scans|alerts)$"),
    state=Depends(get_app_state),
):
    """
    Export scan history or alerts as JSON or CSV.

    Args:
        format: 'json' or 'csv'
        data_type: 'scans' or 'alerts'
    """
    if data_type == "scans":
        data = state["db"].export_scan_history()
        filename = f"twinguard_scans_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
    else:
        data = [a.model_dump() if hasattr(a, 'model_dump') else a
                for a in state["db"].export_alerts()]
        filename = f"twinguard_alerts_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"

    if format == "json":
        return StreamingResponse(
            io.StringIO(json.dumps(data, indent=2, default=str)),
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename={filename}.json"
            },
        )
    elif format == "csv":
        if not data:
            return StreamingResponse(
                io.StringIO(""),
                media_type="text/csv",
                headers={
                    "Content-Disposition": f"attachment; filename={filename}.csv"
                },
            )

        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=data[0].keys())
        writer.writeheader()
        for row in data:
            # Flatten any nested structures
            flat_row = {
                k: json.dumps(v) if isinstance(v, (list, dict)) else v
                for k, v in row.items()
            }
            writer.writerow(flat_row)

        output.seek(0)
        return StreamingResponse(
            output,
            media_type="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename={filename}.csv"
            },
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Format must be 'json' or 'csv'",
        )


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@router.post("/config", tags=["config"])
async def update_config(
    update: ConfigUpdate,
    state=Depends(get_app_state),
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    """Update runtime configuration (admin only)."""
    user = state["auth"].get_current_user(credentials)
    state["auth"].require_admin(user)

    updates = {}
    if update.scan_interval is not None:
        updates["scanner.scan_interval"] = update.scan_interval
    if update.demo_mode is not None:
        updates["scanner.demo_mode"] = update.demo_mode
    if update.rssi_ema_alpha is not None:
        updates["anomaly.rssi.ema_alpha"] = update.rssi_ema_alpha
    if update.z_score_low is not None:
        updates["anomaly.rssi.z_score_low"] = update.z_score_low
    if update.z_score_high is not None:
        updates["anomaly.rssi.z_score_high"] = update.z_score_high
    if update.allow_max is not None:
        updates["risk_scoring.thresholds.allow_max"] = update.allow_max
    if update.warn_max is not None:
        updates["risk_scoring.thresholds.warn_max"] = update.warn_max

    state["config"].update_runtime(updates)

    return {"status": "success", "updated_fields": list(updates.keys())}


# ---------------------------------------------------------------------------
# TLS Validation
# ---------------------------------------------------------------------------

@router.get("/tls/validate", tags=["tls"])
async def validate_tls(
    host: str = Query(..., description="Hostname to validate"),
    port: int = Query(443),
    state=Depends(get_app_state),
):
    """
    Trigger TLS certificate validation for a specific host.

    Returns certificate details and anomaly score.
    """
    result = state["tls_validator"].validate(host, port)
    anomaly = state["tls_validator"].compute_anomaly_score(result)

    return {
        "certificate": result.model_dump(),
        "anomaly": anomaly.model_dump(),
    }
