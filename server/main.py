import asyncio
import base64
import json
import mimetypes
import os
from http import HTTPStatus
from pathlib import Path
from urllib.parse import urlparse

import websockets
from websockets.legacy.server import serve

from env_loader import load_project_env

# Load Neon CLI's .env / .env.local before importing the database backend.
# Render-provided environment variables take precedence over local files.
load_project_env(Path(__file__).resolve().parent.parent)


import auth
import db
import init_db
import router

init_db.init_db()

connected = {}
HOST = "0.0.0.0"
PORT = int(os.environ.get("PORT", "10000"))
CLIENT_DIR = Path(__file__).resolve().parent.parent / "client"
MAX_MESSAGE_SIZE = 1024 * 1024


async def process_http_request(path, request_headers):
    if request_headers.get("Upgrade", "").lower() == "websocket":
        if urlparse(path).path == "/ws":
            return None
        body = b"WebSocket endpoint not found"
        return (HTTPStatus.NOT_FOUND, [("Content-Length", str(len(body)))], body)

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
    # This app ships frequently changing HTML, CSS, and JavaScript together.
    # Avoid stale cached client modules after a deploy (especially crypto.bundle.js).
    return (
        HTTPStatus.OK,
        [
            ("Content-Type", content_type),
            ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0"),
            ("Pragma", "no-cache"),
            ("Expires", "0"),
        ],
        body,
    )


def _decode_b64_length(value, expected_length):
    if not isinstance(value, str) or len(value) > 10000:
        return False
    try:
        return len(base64.b64decode(value, validate=True)) == expected_length
    except (ValueError, TypeError):
        return False


def _validate_envelopes(envelopes, expected_user_ids):
    if not isinstance(envelopes, dict) or set(envelopes) != {str(x) for x in expected_user_ids}:
        return False
    for envelope in envelopes.values():
        if not isinstance(envelope, dict):
            return False
        if not _decode_b64_length(envelope.get("kemCiphertext"), 1088):
            return False
        if not _decode_b64_length(envelope.get("salt"), 32):
            return False
        if not _decode_b64_length(envelope.get("wrapNonce"), 12):
            return False
        wrapped = envelope.get("wrappedKey")
        if not isinstance(wrapped, str) or len(wrapped) > 256:
            return False
        try:
            if len(base64.b64decode(wrapped, validate=True)) != 48:
                return False
        except (ValueError, TypeError):
            return False
    return True


def _validate_message_fields(data):
    ciphertext = data.get("ciphertext")
    nonce = data.get("nonce")
    signature = data.get("signature")
    if not isinstance(ciphertext, str) or len(ciphertext) > 50000:
        raise ValueError("Invalid ciphertext")
    if not _decode_b64_length(nonce, 12):
        raise ValueError("Invalid AES-GCM nonce")
    # ML-DSA-65 signatures are 3,309 bytes before base64 encoding.
    if not _decode_b64_length(signature, 3309):
        raise ValueError("Invalid ML-DSA-65 signature")
    timestamp = data.get("timestamp")
    if not isinstance(timestamp, str) or len(timestamp) > 40:
        raise ValueError("Invalid message timestamp")


async def _send_room_info(websocket, room_id):
    if not db.is_room_member(websocket.user_id, room_id):
        raise PermissionError("You are not a member of this room")
    await websocket.send(json.dumps({
        "type": "room_members",
        "roomId": room_id,
        "members": db.fetch_room_members(room_id),
    }))


async def handler(websocket):
    if getattr(websocket, "path", "/ws").split("?", 1)[0] != "/ws":
        await websocket.close(code=1008, reason="Unknown WebSocket endpoint")
        return

    user_id = None
    try:
        async for raw_message in websocket:
            if len(raw_message) > MAX_MESSAGE_SIZE:
                await websocket.close(code=1009, reason="Message too large")
                return
            try:
                data = json.loads(raw_message)
            except (json.JSONDecodeError, TypeError):
                await websocket.send(json.dumps({"type": "error", "error": "Invalid JSON"}))
                continue
            if not isinstance(data, dict):
                await websocket.send(json.dumps({"type": "error", "error": "Invalid message"}))
                continue
            msg_type = data.get("type")

            if msg_type == "register" and user_id is None:
                result = auth.register(data.get("username"), data.get("password"))
                await websocket.send(json.dumps(
                    {"type": "register_success"} if "success" in result else
                    {"type": "error", "error": result["error"]}
                ))
                continue

            if msg_type == "login" and user_id is None:
                result = auth.login(data.get("username"), data.get("password"))
                if "error" in result:
                    await websocket.send(json.dumps({"type": "error", "error": result["error"]}))
                else:
                    await websocket.send(json.dumps({
                        "type": "login_success",
                        "token": result["token"],
                        "userId": result["user_id"],
                        "username": result["username"],
                    }))
                continue

            if msg_type == "auth" and user_id is None:
                verified_id = auth.verify_token(data.get("token"))
                user = db.fetch_user_by_id(verified_id) if verified_id else None
                if not user:
                    await websocket.send(json.dumps({"type": "error", "error": "Invalid or expired session"}))
                    await websocket.close(code=1008, reason="Authentication required")
                    return
                user_id = user["id"]
                websocket.user_id = user_id
                connected[user_id] = websocket
                await websocket.send(json.dumps({
                    "type": "auth_success",
                    "userId": user_id,
                    "username": user["username"],
                    "publicKey": user["public_key"] or "",
                    "signaturePublicKey": user["signature_public_key"] or "",
                    "kemPublicKeySignature": user["public_key_signature"] or "",
                }))
                continue

            if user_id is None:
                await websocket.send(json.dumps({"type": "error", "error": "Authenticate before using this action"}))
                continue

            if msg_type == "register_keys":
                kem_key = data.get("publicKey")
                signature_key = data.get("signaturePublicKey")
                kem_key_signature = data.get("kemPublicKeySignature")
                if (not _decode_b64_length(kem_key, 1184) or
                    not _decode_b64_length(signature_key, 1952) or
                    not _decode_b64_length(kem_key_signature, 3309)):
                    await websocket.send(json.dumps({"type": "error", "error": "Invalid ML-KEM-768 key, ML-DSA-65 key, or KEM identity certificate"}))
                    continue
                db.update_public_keys(user_id, kem_key, signature_key, kem_key_signature)
                await websocket.send(json.dumps({"type": "keys_registered"}))
                continue

            if msg_type == "get_pk":
                await router.handle_get_pk(connected, user_id, data.get("username"))
                continue

            if msg_type == "fetch_sidebar":
                users = db.fetch_all_users(user_id)
                rooms = db.fetch_user_rooms(user_id)
                await websocket.send(json.dumps({
                    "type": "sidebar_data",
                    "dms": users,
                    "rooms": rooms,
                }))
                continue

            if msg_type == "create_room":
                name = data.get("name")
                usernames = data.get("members", [])
                if not isinstance(name, str) or not 1 <= len(name.strip()) <= 64:
                    raise ValueError("Room name must be 1–64 characters")
                if not isinstance(usernames, list) or len(usernames) > 49:
                    raise ValueError("A room can include up to 50 people")
                member_ids = []
                for username in usernames:
                    if not isinstance(username, str):
                        raise ValueError("Invalid room member")
                    member = db.fetch_user_by_username(username.strip().lower())
                    if (not member or not member["public_key"] or
                        not member["signature_public_key"] or not member["public_key_signature"]):
                        raise ValueError("Every room member must have an ML-KEM and ML-DSA key registered")
                    member_ids.append(member["id"])
                room_id = db.create_room(name.strip(), user_id, member_ids)
                members = db.fetch_room_members(room_id)
                for member in members:
                    target = connected.get(member["id"])
                    if target:
                        await target.send(json.dumps({
                            "type": "room_added",
                            "room": {"id": room_id, "name": name.strip()},
                        }))
                await websocket.send(json.dumps({
                    "type": "room_created",
                    "room": {"id": room_id, "name": name.strip()},
                    "members": members,
                }))
                continue

            if msg_type == "get_room_members":
                await _send_room_info(websocket, int(data.get("roomId")))
                continue

            if msg_type == "fetch_room":
                room_id = int(data.get("roomId"))
                if not db.is_room_member(user_id, room_id):
                    raise PermissionError("You are not a member of this room")
                history = db.fetch_room_messages(room_id)
                await websocket.send(json.dumps({
                    "type": "message_history",
                    "roomId": room_id,
                    "messages": [_serialize_message(row, "room") for row in history],
                }))
                continue

            if msg_type == "fetch_dm":
                target = db.fetch_user_by_username(str(data.get("username", "")).strip().lower())
                if not target or target["id"] == user_id:
                    raise ValueError("Invalid DM user")
                history = db.fetch_dm_messages(user_id, target["id"])
                await websocket.send(json.dumps({
                    "type": "message_history",
                    "username": target["username"],
                    "messages": [_serialize_message(row, "dm") for row in history],
                }))
                continue

            if msg_type == "dm":
                _validate_message_fields(data)
                recipient_id = int(data.get("recipientId"))
                if not _validate_envelopes(data.get("envelopes"), [user_id, recipient_id]):
                    raise ValueError("DM message has invalid recipient key envelopes")
                message_id = await router.route_dm(connected, user_id, data)
                await websocket.send(json.dumps({"type": "message_sent", "id": message_id}))
                continue

            if msg_type == "room":
                _validate_message_fields(data)
                room_id = int(data.get("roomId"))
                if not db.is_room_member(user_id, room_id):
                    raise PermissionError("You are not a member of this room")
                members = db.fetch_room_members(room_id)
                member_ids = [member["id"] for member in members]
                if not _validate_envelopes(data.get("envelopes"), member_ids):
                    raise ValueError("Room message has invalid member key envelopes")
                message_id = await router.route_room(connected, user_id, room_id, data)
                await websocket.send(json.dumps({"type": "message_sent", "id": message_id}))
                continue

            if msg_type == "typing":
                await router.route_typing(connected, user_id, data.get("to"))
                continue

            await websocket.send(json.dumps({"type": "error", "error": "Unknown message type"}))

    except PermissionError as error:
        try:
            await websocket.send(json.dumps({"type": "error", "error": str(error)}))
        except websockets.exceptions.ConnectionClosed:
            pass
    except (ValueError, TypeError, KeyError) as error:
        try:
            await websocket.send(json.dumps({"type": "error", "error": str(error)}))
        except websockets.exceptions.ConnectionClosed:
            pass
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        if user_id is not None and connected.get(user_id) is websocket:
            del connected[user_id]


def _serialize_message(row, message_type):
    return {
        "type": message_type,
        "id": row["id"],
        "sender": row["sender"],
        "senderId": row["senderId"],
        "senderSignaturePublicKey": row["sender_signature_public_key"],
        "senderPublicKey": row["sender_public_key"],
        "senderKemPublicKeySignature": row["sender_public_key_signature"],
        "recipientId": row["recipientId"],
        "roomId": row["roomId"],
        "timestamp": row["timestamp"],
        "ciphertext": row["ciphertext"],
        "nonce": row["nonce"],
        "envelopes": row["envelopes"],
        "signature": row["signature"],
        "version": 1,
    }


async def main():
    async with serve(
        handler,
        HOST,
        PORT,
        process_request=process_http_request,
        ping_interval=20,
        ping_timeout=20,
        max_size=MAX_MESSAGE_SIZE,
    ):
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
