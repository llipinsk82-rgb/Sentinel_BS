from __future__ import annotations

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from pydantic import ValidationError

from sentinel_bs_shared.protocol import Envelope, HelloPayload, MessageType, PROTOCOL_VERSION

from .sessions import AgentSessionRegistry


def create_app() -> FastAPI:
    app = FastAPI(title="Sentinel_BS Hub", version="0.1.0")
    app.state.sessions = AgentSessionRegistry()

    @app.get("/healthz")
    async def healthz() -> dict[str, object]:
        return {
            "ok": True,
            "service": "sentinel-bs-hub",
            "protocol_version": PROTOCOL_VERSION,
        }

    @app.websocket("/agent/ws")
    async def agent_ws(websocket: WebSocket) -> None:
        await websocket.accept()
        connected_host_id: str | None = None
        try:
            while True:
                try:
                    message = Envelope.model_validate_json(await websocket.receive_text())
                except ValidationError:
                    await websocket.close(code=1008)
                    return

                if connected_host_id is None:
                    if message.message_type is not MessageType.HELLO:
                        await websocket.close(code=1008)
                        return
                    try:
                        HelloPayload.model_validate(message.payload)
                    except ValidationError:
                        await websocket.close(code=1008)
                        return
                    connected_host_id = message.host_id
                    app.state.sessions.connect(connected_host_id, websocket)
                    await websocket.send_text(
                        Envelope.new(MessageType.PONG, host_id=connected_host_id).model_dump_json()
                    )
                    continue

                if message.host_id != connected_host_id:
                    await websocket.close(code=1008)
                    return

                if message.message_type is MessageType.PING:
                    await websocket.send_text(
                        Envelope.new(MessageType.PONG, host_id=connected_host_id).model_dump_json()
                    )
                    continue

                await websocket.close(code=1008)
                return
        except WebSocketDisconnect:
            pass
        finally:
            if connected_host_id is not None:
                app.state.sessions.disconnect(connected_host_id)

    return app
