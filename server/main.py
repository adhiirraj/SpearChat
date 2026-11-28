import asyncio
import websockets
import json
import auth
import router
import db
import init_db
import os
import mimetypes
from pathlib import Path
from http import HTTPStatus
from urllib.parse import urlparse
from websockets.legacy.server import serve

init_db.init_db()

connected = {}

PORT = int(os.environ.get("PORT", "10000"))
HOST = "0.0.0.0"
CLIENT_DIR = Path(__file__).resolve().parent.parent / "client"


async def process_http_request(path, request_headers):
    # WebSocket upgrades are handled by the WebSocket protocol handler.
    if request_headers.get("Upgrade", "").lower() == "websocket":
        return None

    route = urlparse(path).path
    if route in ("/health", "/healthz"):
        body = b"SpearChat is running"
        return (
            HTTPStatus.OK,
            [("Content-Type", "text/plain; charset=utf-8"),
             ("Content-Length", str(len(body)))],
            body,
        )

    relative = "index.html" if route in ("", "/") else route.lstrip("/")
    target = (CLIENT_DIR / relative).resolve()
    if target != CLIENT_DIR and CLIENT_DIR not in target.parents:
        body = b"Not found"
        return (HTTPStatus.NOT_FOUND, [("Content-Length", str(len(body)))], body)

    if not target.is_file():
        body = b"Not found"
        return (HTTPStatus.NOT_FOUND, [("Content-Length", str(len(body)))], body)

    body = target.read_bytes()
    content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
    return (
        HTTPStatus.OK,
        [("Content-Type", content_type),
         ("Content-Length", str(len(body))),
         ("Cache-Control", "no-cache" if target.name == "index.html" else "public, max-age=3600")],
        body,
    )


async def handler(websocket):
    user_id = None
    try:
        async for message in websocket:
            data = json.loads(message)
            msg_type = data.get("type")
            
            if msg_type == "register":
                res = auth.register(data.get("username"), data.get("password"))
                if "error" in res:
                    await websocket.send(json.dumps({"error": res["error"]}))
                else:
                    await websocket.send(json.dumps({"type": "register_success"}))
                    
            elif msg_type == "login":
                res = auth.login(data.get("username"), data.get("password"))
                if "error" in res:
                    await websocket.send(json.dumps({"error": res["error"]}))
                else:
                    await websocket.send(json.dumps({
                        "type": "login_success", 
                        "token": res["token"]
                    }))
                    
            elif msg_type == "auth":
                uid = auth.verify_token(data.get("token"))
                if not uid:
                    await websocket.send(json.dumps({"error": "Invalid token"}))
                    await websocket.close()
                    return
                user_id = uid
                connected[uid] = websocket
                await websocket.send(json.dumps({"type": "auth_success"}))
                
            elif user_id is not None:
                if msg_type == "register_pk":
                    db.update_public_key(user_id, data.get("public_key"))
                elif msg_type == "get_pk":
                    await router.handle_get_pk(connected, user_id, data.get("username"))
                elif msg_type == "fetch_sidebar":
                    users = db.fetch_all_users(user_id)
                    rooms = db.fetch_user_rooms(user_id)
                    await websocket.send(json.dumps({
                        "type": "sidebar_data",
                        "dms": [{"username": u["username"]} for u in users],
                        "rooms": rooms
                    }))
                elif msg_type == "typing":
                    await router.route_typing(connected, user_id, data)
                elif msg_type == "dm":
                    await router.route_dm(connected, user_id, data.get("to"), data)
                elif msg_type == "room":
                    await router.route_room(connected, user_id, data.get("room_id"), data)
                    
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        if user_id in connected:
            del connected[user_id]

async def main():
    start_health_server()
    async with serve(handler, HOST, PORT, process_request=process_http_request, ping_interval=20, ping_timeout=20, max_size=2**20):
        await asyncio.Future()

if __name__ == "__main__":
    asyncio.run(main())