"""
TwinGuard WebSocket Manager
============================
Real-time WebSocket communication for live dashboard updates.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect
from starlette.websockets import WebSocketState

logger = logging.getLogger("twinguard")


class ConnectionManager:
    """
    Manages active WebSocket connections and broadcasts updates.

    Features:
    - Multiple concurrent client support
    - JSON message broadcasting
    - Automatic cleanup of dead connections
    - Heartbeat support
    """

    def __init__(self):
        self.active_connections: list[WebSocket] = []
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        """Accept a new WebSocket connection."""
        await websocket.accept()
        async with self._lock:
            self.active_connections.append(websocket)
        logger.info(
            f"WebSocket client connected. "
            f"Total connections: {len(self.active_connections)}"
        )

    async def disconnect(self, websocket: WebSocket) -> None:
        """Remove a WebSocket connection."""
        async with self._lock:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)
        logger.info(
            f"WebSocket client disconnected. "
            f"Total connections: {len(self.active_connections)}"
        )

    async def broadcast(self, message: dict) -> None:
        """
        Broadcast a JSON message to all connected clients.

        Automatically removes dead connections.
        """
        if not self.active_connections:
            return

        # Add timestamp if not present
        if "timestamp" not in message:
            message["timestamp"] = datetime.utcnow().isoformat()

        payload = json.dumps(message, default=str)
        dead_connections = []

        for connection in self.active_connections:
            try:
                if connection.client_state == WebSocketState.CONNECTED:
                    await connection.send_text(payload)
                else:
                    dead_connections.append(connection)
            except Exception as e:
                logger.debug(f"Failed to send to WebSocket client: {e}")
                dead_connections.append(connection)

        # Cleanup dead connections
        if dead_connections:
            async with self._lock:
                for conn in dead_connections:
                    if conn in self.active_connections:
                        self.active_connections.remove(conn)

    async def send_personal(self, websocket: WebSocket, message: dict) -> None:
        """Send a message to a specific client."""
        try:
            if websocket.client_state == WebSocketState.CONNECTED:
                payload = json.dumps(message, default=str)
                await websocket.send_text(payload)
        except Exception as e:
            logger.error(f"Failed to send personal message: {e}")

    @property
    def client_count(self) -> int:
        """Number of active connections."""
        return len(self.active_connections)

    async def broadcast_scan_results(
        self, networks: list[dict], assessments: list[dict]
    ) -> None:
        """
        Broadcast scan results and risk assessments to all clients.

        Args:
            networks: List of scanned network dicts
            assessments: List of risk assessment dicts
        """
        await self.broadcast({
            "type": "scan_update",
            "data": {
                "networks": networks,
                "assessments": assessments,
                "count": len(networks),
            },
        })

    async def broadcast_alert(self, alert: dict) -> None:
        """Broadcast a new alert to all clients."""
        await self.broadcast({
            "type": "alert",
            "data": alert,
        })

    async def broadcast_stats(self, stats: dict) -> None:
        """Broadcast dashboard statistics update."""
        await self.broadcast({
            "type": "stats_update",
            "data": stats,
        })


async def websocket_endpoint(websocket: WebSocket, manager: ConnectionManager):
    """
    WebSocket endpoint handler.

    Handles:
    - Connection lifecycle
    - Heartbeat (ping/pong)
    - Client messages (future: user actions)
    """
    await manager.connect(websocket)
    try:
        while True:
            try:
                # Wait for client messages (keepalive / commands)
                data = await asyncio.wait_for(
                    websocket.receive_text(),
                    timeout=60.0,
                )

                # Handle ping
                if data == "ping":
                    await manager.send_personal(websocket, {"type": "pong"})
                    continue

                # Handle other messages
                try:
                    msg = json.loads(data)
                    msg_type = msg.get("type", "")
                    logger.debug(f"WebSocket message: {msg_type}")
                except json.JSONDecodeError:
                    pass

            except asyncio.TimeoutError:
                # Send heartbeat
                try:
                    await manager.send_personal(websocket, {"type": "heartbeat"})
                except Exception:
                    break

    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
    finally:
        await manager.disconnect(websocket)
