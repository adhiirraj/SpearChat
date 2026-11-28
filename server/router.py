import json

import db


def _message_for_client(record):
    return {
        "type": "dm" if record["roomId"] is None else "room",
        "id": record["id"],
        "sender": record["sender"],
        "senderId": record["senderId"],
        "senderSignaturePublicKey": record["sender_signature_public_key"],
        "recipientId": record["recipientId"],
        "roomId": record["roomId"],
        "timestamp": record["timestamp"],
        "ciphertext": record["ciphertext"],
        "nonce": record["nonce"],
        "envelopes": record["envelopes"],
        "signature": record["signature"],
        "version": 1,
    }


async def handle_get_pk(connected, sender_id, target_username):
    record = db.fetch_public_keys(target_username)
    websocket = connected.get(sender_id)
    if websocket is None:
        return
    if not record or not record["public_key"] or not record["signature_public_key"]:
        await websocket.send(json.dumps({
            "type": "pk_response",
            "username": target_username,
            "error": "User has not registered an ML-KEM identity key",
        }))
        return
    await websocket.send(json.dumps({
        "type": "pk_response",
        "username": record["username"],
        "userId": record["id"],
        "publicKey": record["public_key"],
        "signaturePublicKey": record["signature_public_key"],
        "kemPublicKeySignature": record["public_key_signature"],
    }))


async def route_dm(connected, sender_id, payload):
    try:
        recipient_id = int(payload["recipientId"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("Invalid DM recipient")

    recipient = db.fetch_user_by_id(recipient_id)
    sender = db.fetch_user_by_id(sender_id)
    if not recipient or not sender or recipient_id == sender_id:
        raise ValueError("Invalid DM recipient")
    envelopes = payload.get("envelopes")
    required = {str(sender_id), str(recipient_id)}
    if not isinstance(envelopes, dict) or set(envelopes) != required:
        raise ValueError("A DM must contain exactly one encrypted key envelope for each participant")

    message_id = db.add_message(
        sender_id=sender_id,
        ciphertext=payload.get("ciphertext"),
        nonce=payload.get("nonce"),
        timestamp=payload.get("timestamp"),
        envelopes=envelopes,
        recipient_id=recipient_id,
        signature=payload.get("signature", ""),
    )
    outgoing = {
        "type": "dm",
        "id": message_id,
        "sender": sender["username"],
        "senderId": sender_id,
        "senderSignaturePublicKey": sender["signature_public_key"],
        "senderPublicKey": sender["public_key"],
        "senderKemPublicKeySignature": sender["public_key_signature"],
        "recipientId": recipient_id,
        "roomId": None,
        "timestamp": payload["timestamp"],
        "ciphertext": payload["ciphertext"],
        "nonce": payload["nonce"],
        "envelopes": envelopes,
        "signature": payload["signature"],
        "version": 1,
    }
    target = connected.get(recipient_id)
    if target:
        await target.send(json.dumps(outgoing))
    return message_id


async def route_room(connected, sender_id, room_id, payload):
    try:
        room_id = int(room_id)
    except (TypeError, ValueError):
        raise ValueError("Invalid room")
    if not db.is_room_member(sender_id, room_id):
        raise PermissionError("You are not a member of this room")

    members = db.fetch_room_members(room_id)
    member_ids = {str(member["id"]) for member in members}
    envelopes = payload.get("envelopes")
    if not isinstance(envelopes, dict) or set(envelopes) != member_ids:
        raise ValueError("A room message must contain an encrypted key envelope for every room member")

    sender = db.fetch_user_by_id(sender_id)
    message_id = db.add_message(
        sender_id=sender_id,
        ciphertext=payload.get("ciphertext"),
        nonce=payload.get("nonce"),
        timestamp=payload.get("timestamp"),
        envelopes=envelopes,
        room_id=room_id,
        signature=payload.get("signature", ""),
    )
    outgoing = {
        "type": "room",
        "id": message_id,
        "sender": sender["username"],
        "senderId": sender_id,
        "senderSignaturePublicKey": sender["signature_public_key"],
        "senderPublicKey": sender["public_key"],
        "senderKemPublicKeySignature": sender["public_key_signature"],
        "recipientId": None,
        "roomId": room_id,
        "timestamp": payload["timestamp"],
        "ciphertext": payload["ciphertext"],
        "nonce": payload["nonce"],
        "envelopes": envelopes,
        "signature": payload["signature"],
        "version": 1,
    }
    encoded = json.dumps(outgoing)
    for member in members:
        target = connected.get(member["id"])
        if target and member["id"] != sender_id:
            await target.send(encoded)
    return message_id


async def route_typing(connected, sender_id, target_username):
    if not isinstance(target_username, str):
        return
    target_user = db.fetch_user_by_username(target_username.strip().lower())
    sender = db.fetch_user_by_id(sender_id)
    if not target_user or not sender:
        return
    target = connected.get(target_user["id"])
    if target:
        await target.send(json.dumps({
            "type": "typing",
            "sender": sender["username"],
        }))
