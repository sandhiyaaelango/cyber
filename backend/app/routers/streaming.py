# backend/app/routers/streaming.py
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
import json, asyncio
from typing import Dict, List

class ConnectionManager:
    def __init__(self):
        self.active: Dict[int, List[WebSocket]] = {}

    async def connect(self, websocket: WebSocket, user_id: int):
        await websocket.accept()
        self.active.setdefault(user_id, []).append(websocket)

    def disconnect(self, websocket: WebSocket, user_id: int):
        if user_id in self.active:
            self.active[user_id] = [ws for ws in self.active[user_id] if ws != websocket]

    async def broadcast_to_user(self, user_id: int, data: dict):
        if user_id not in self.active:
            return
        dead = []
        for ws in self.active[user_id]:
            try:
                await ws.send_json(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.active[user_id].remove(ws)

    async def broadcast_all(self, data: dict):
        for user_id in list(self.active.keys()):
            await self.broadcast_to_user(user_id, data)

manager = ConnectionManager()
router = APIRouter()

@router.websocket("/threats/{user_id}")
async def websocket_threats(websocket: WebSocket, user_id: int):
    await manager.connect(websocket, user_id)
    try:
        await websocket.send_json({"event": "connected", "user_id": user_id, "status": "listening"})
        while True:
            # Keep connection open, client doesn't need to send anything
            try:
                await asyncio.wait_for(websocket.receive_text(), timeout=30)
            except asyncio.TimeoutError:
                pass 
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(websocket, user_id)
