"""In-process sliding-window limits for public authentication requests."""

import ipaddress
import math
import time
from collections import OrderedDict, deque


class AuthRateLimiter:
    """Limit authentication work per client address with bounded memory."""

    def __init__(
        self,
        attempts_per_minute=10,
        registrations_per_hour=5,
        max_clients=10000,
    ):
        self.attempts_per_minute = attempts_per_minute
        self.registrations_per_hour = registrations_per_hour
        self.attempt_window_seconds = 60
        self.registration_window_seconds = 3600
        self.max_clients = max_clients
        self._attempts = OrderedDict()

    def check(self, client_key, action):
        now = time.monotonic()
        attempts = self._attempts.get(client_key)
        if attempts is None:
            attempts = (deque(), deque())
            self._attempts[client_key] = attempts

        auth_attempts, registration_attempts = attempts
        self._discard_expired(auth_attempts, now - self.attempt_window_seconds)
        self._discard_expired(registration_attempts, now - self.registration_window_seconds)

        retry_after = self._retry_after(
            auth_attempts,
            self.attempts_per_minute,
            self.attempt_window_seconds,
            now,
        )
        if action == "register":
            retry_after = max(
                retry_after,
                self._retry_after(
                    registration_attempts,
                    self.registrations_per_hour,
                    self.registration_window_seconds,
                    now,
                ),
            )

        self._attempts.move_to_end(client_key)
        if retry_after:
            return retry_after

        auth_attempts.append(now)
        if action == "register":
            registration_attempts.append(now)

        while len(self._attempts) > self.max_clients:
            self._attempts.popitem(last=False)
        return 0

    @staticmethod
    def _discard_expired(attempts, cutoff):
        while attempts and attempts[0] <= cutoff:
            attempts.popleft()

    @staticmethod
    def _retry_after(attempts, limit, window, now):
        if len(attempts) < limit:
            return 0
        return max(1, math.ceil(window - (now - attempts[0])))


def client_rate_limit_key(websocket):
    """Use the forwarded visitor IP on Render, then the socket peer as fallback."""
    headers = getattr(websocket, "request_headers", {})

    # Render routes public traffic through Cloudflare, which sets this header
    # to the visitor IP. Avoid X-Forwarded-For because clients can supply it.
    candidates = [headers.get("CF-Connecting-IP", "")]

    remote_address = getattr(websocket, "remote_address", None)
    if remote_address:
        candidates.append(remote_address[0] if isinstance(remote_address, tuple) else remote_address)

    for candidate in candidates:
        try:
            address = ipaddress.ip_address(str(candidate).strip())
        except ValueError:
            continue
        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped:
                return str(address.ipv4_mapped)
            # Group IPv6 privacy addresses from the same local network.
            return str(ipaddress.ip_network(f"{address}/64", strict=False))
        return str(address)

    return "unknown"
