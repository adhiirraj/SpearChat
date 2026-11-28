import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
import uuid

TEST_DB = os.path.join(tempfile.gettempdir(), "spearchat-security-tests.db")
try:
    os.remove(TEST_DB)
except FileNotFoundError:
    pass
os.environ["SPEARCHAT_DB_PATH"] = TEST_DB
sys.path.insert(0, os.path.abspath("server"))

import auth
import db
import main
import router


class FakeWebSocket:
    def __init__(self):
        self.messages = []

    async def send(self, payload):
        self.messages.append(payload)


class SpearChatBackendTests(unittest.IsolatedAsyncioTestCase):
    def create_user(self, suffix):
        username = "u_" + suffix[:5] + "_" + uuid.uuid4().hex[:6]
        password = "a long test password " + uuid.uuid4().hex
        result = auth.register(username, password)
        self.assertIn("success", result)
        user = db.fetch_user_by_username(username)
        self.assertIsNotNone(user)
        return user, password

    def test_argon2_registration_and_hashed_sessions(self):
        user, password = self.create_user("argon")
        self.assertTrue(user["argon2_hash"].startswith("$argon2id$"))
        self.assertTrue(auth.verify_password(user["argon2_hash"], password))
        self.assertFalse(auth.verify_password(user["argon2_hash"], "not the password"))

        result = auth.login(user["username"], password)
        self.assertIn("token", result)
        self.assertEqual(auth.verify_token(result["token"]), user["id"])
        session = db.fetch_session_by_token(result["token"])
        self.assertNotEqual(session["token"], result["token"])
        self.assertEqual(len(session["token"]), 64)

    def test_legacy_password_hash_upgrades_on_login(self):
        username = "legacy_" + uuid.uuid4().hex[:10]
        password = "legacy-compatible password"
        salt = os.urandom(16)
        derived = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000)
        legacy = base64.b64encode(salt).decode() + "$" + base64.b64encode(derived).decode()
        db.add_user(username, legacy, "")
        self.assertTrue(auth.verify_password(legacy, password))

        result = auth.login(username, password)
        self.assertIn("token", result)
        upgraded = db.fetch_user_by_username(username)["argon2_hash"]
        self.assertTrue(upgraded.startswith("$argon2id$"))
        self.assertTrue(auth.verify_password(upgraded, password))

    def test_http_health_and_static_page(self):
        import asyncio

        status, headers, body = asyncio.run(main.process_http_request("/healthz", {}))
        self.assertEqual(int(status), 200)
        self.assertIn(b"SpearChat is running", body)

        status, headers, body = asyncio.run(main.process_http_request("/", {}))
        self.assertEqual(int(status), 200)
        self.assertIn(b"SPEARCHAT", body)
        header_map = {key.lower(): value for key, value in headers}
        self.assertIn("no-store", header_map.get("cache-control", ""))

        status, headers, body = asyncio.run(main.process_http_request("/chat.js", {}))
        self.assertEqual(int(status), 200)
        header_map = {key.lower(): value for key, value in headers}
        self.assertIn("no-store", header_map.get("cache-control", ""))

    async def test_dm_is_persisted_and_routed_to_online_recipient(self):
        sender, _ = self.create_user("sender")
        recipient, _ = self.create_user("recipient")
        db.update_public_keys(sender["id"], "sender-kem-public", "sender-sign-public", "sender-kem-certificate")
        db.update_public_keys(recipient["id"], "recipient-kem-public", "recipient-sign-public", "recipient-kem-certificate")

        target = FakeWebSocket()
        connected = {recipient["id"]: target}
        envelope = {
            "kemCiphertext": "opaque",
            "salt": "opaque",
            "wrapNonce": "opaque",
            "wrappedKey": "opaque",
        }
        payload = {
            "recipientId": recipient["id"],
            "ciphertext": "ciphertext-only",
            "nonce": "nonce",
            "timestamp": "2026-11-28T00:00:00.000Z",
            "envelopes": {
                str(sender["id"]): envelope,
                str(recipient["id"]): envelope,
            },
            "signature": "signature",
        }
        message_id = await router.route_dm(connected, sender["id"], payload)
        self.assertGreater(message_id, 0)
        self.assertEqual(len(target.messages), 1)
        live_message = json.loads(target.messages[0])
        self.assertEqual(live_message["senderPublicKey"], "sender-kem-public")
        self.assertEqual(live_message["senderKemPublicKeySignature"], "sender-kem-certificate")

        history = db.fetch_dm_messages(sender["id"], recipient["id"])
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["ciphertext"], "ciphertext-only")
        self.assertEqual(history[0]["sender_public_key"], "sender-kem-public")
        self.assertEqual(history[0]["sender_public_key_signature"], "sender-kem-certificate")
        self.assertEqual(set(history[0]["envelopes"]), {str(sender["id"]), str(recipient["id"])})

        # Fetching the same thread again (as after a reload/reconnect) returns the stored message.
        reloaded_history = db.fetch_dm_messages(recipient["id"], sender["id"])
        self.assertEqual([row["id"] for row in reloaded_history], [message_id])
        self.assertEqual(reloaded_history[0]["ciphertext"], "ciphertext-only")

    async def test_room_membership_is_required_and_messages_are_persisted(self):
        owner, _ = self.create_user("owner")
        member, _ = self.create_user("member")
        outsider, _ = self.create_user("outsider")
        room_id = db.create_room("Test Room", owner["id"], [member["id"]])
        members = db.fetch_room_members(room_id)
        self.assertEqual({m["id"] for m in members}, {owner["id"], member["id"]})
        self.assertFalse(db.is_room_member(outsider["id"], room_id))

        # The room-members WebSocket response must include the room's members
        # and must not disclose membership to a non-member.
        membership_socket = FakeWebSocket()
        membership_socket.user_id = owner["id"]
        await main._send_room_info(membership_socket, room_id)
        response = json.loads(membership_socket.messages[0])
        self.assertEqual(response["type"], "room_members")
        self.assertEqual(response["roomId"], room_id)
        self.assertEqual(
            {person["id"] for person in response["members"]},
            {owner["id"], member["id"]},
        )

        outsider_socket = FakeWebSocket()
        outsider_socket.user_id = outsider["id"]
        with self.assertRaises(PermissionError):
            await main._send_room_info(outsider_socket, room_id)

        envelope = {
            "kemCiphertext": "opaque",
            "salt": "opaque",
            "wrapNonce": "opaque",
            "wrappedKey": "opaque",
        }
        connected_member = FakeWebSocket()
        payload = {
            "ciphertext": "room-ciphertext",
            "nonce": "nonce",
            "timestamp": "2026-11-28T00:00:00.000Z",
            "envelopes": {
                str(owner["id"]): envelope,
                str(member["id"]): envelope,
            },
            "signature": "signature",
        }
        message_id = await router.route_room({member["id"]: connected_member}, owner["id"], room_id, payload)
        self.assertGreater(message_id, 0)
        self.assertEqual(len(connected_member.messages), 1)
        history = db.fetch_room_messages(room_id)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["ciphertext"], "room-ciphertext")


if __name__ == "__main__":
    unittest.main()
