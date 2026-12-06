import asyncio
from collections import defaultdict
from typing import Any, Dict, Set

from fastapi import WebSocket


class TenantWebSocketManager:
    """Manages real-time security event streams isolated strictly per organization_id."""

    def __init__(self) -> None:
        self._connections: Dict[str, Set[WebSocket]] = defaultdict(set)

    async def connect(self, organization_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections[organization_id].add(websocket)

    def disconnect(self, organization_id: str, websocket: WebSocket) -> None:
        conns = self._connections.get(organization_id)
        if conns and websocket in conns:
            conns.remove(websocket)

    async def broadcast_to_org(self, organization_id: str, event_payload: Dict[str, Any]) -> None:
        conns = list(self._connections.get(organization_id, set()))
        stale: list[WebSocket] = []
        for ws in conns:
            try:
                await ws.send_json(event_payload)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(organization_id, ws)

    def broadcast_sync(self, organization_id: str, event_payload: Dict[str, Any]) -> None:
        """Best-effort broadcast from synchronous FastAPI endpoints."""
        conns = self._connections.get(organization_id)
        if not conns:
            return
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.broadcast_to_org(organization_id, event_payload))
        except RuntimeError:
            pass


ws_manager = TenantWebSocketManager()
