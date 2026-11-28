# SpearChat

SpearChat is a browser-based encrypted messaging prototype with direct messages and multi-user rooms.

## Security design

- **Key encapsulation:** ML-KEM-768 (FIPS 203) creates a separate encrypted content-key envelope for each conversation member.
- **KEM identity binding:** each ML-KEM public key is signed by that user's ML-DSA-65 identity key. Clients verify the certificate before encapsulating a message key, preventing a server from silently substituting a recipient's KEM key while keeping the signing key unchanged.
- **Message encryption:** AES-256-GCM encrypts each message with a fresh random content key and nonce. HKDF-SHA-256 derives recipient-specific wrapping keys from each ML-KEM shared secret.
- **Message signatures:** ML-DSA-65 (FIPS 204) signs message metadata, ciphertext, nonce, and recipient envelopes.
- **Identity checking:** message signatures are verified automatically with ML-DSA-65. On first use, a valid contact signing key is pinned locally using trust-on-first-use (TOFU); subsequent messages are checked against that pin, and a changed key is blocked. The UI displays the fingerprint so users can compare it out of band for stronger first-contact assurance. TOFU does not prevent an attacker who substitutes a key during the very first contact.
- **Private-key storage:** ML-KEM and ML-DSA secret keys are encrypted in browser local storage with AES-256-GCM. The storage key is derived from the account password using PBKDF2-HMAC-SHA-256 with 600,000 iterations. Export the encrypted key-backup file and keep it private. The server never receives private keys or the backup password.
- **Password storage:** Argon2id is used for new account password hashes. Existing PBKDF2 password hashes are verified and upgraded after a successful login.
- **Sessions:** session tokens are stored as SHA-256 digests in the database.
- **Messages:** the server stores ciphertext, signatures, timestamps, and per-user key envelopes only. DM and room membership is checked server-side; conversation history is fetched from the database when a conversation opens. The last-opened conversation is remembered locally and restored after the user signs in again.

The pinned @noble/post-quantum 0.7.1 package is bundled into the served browser module during the build; the app does not load executable cryptography code from a runtime CDN.

## Important limitations

This is **not a security-audited messenger**. First-use identity keys are delivered by the server and pinned automatically after a valid signature/certificate check. Trust-on-first-use can be vulnerable to a man-in-the-middle attack on the first contact; compare the displayed fingerprint through a separate trusted channel when stronger identity assurance is required. Browser local storage is only as safe as the user's browser profile and device. Anyone who obtains the encrypted backup can attempt offline password guessing. The current static-KEM design does **not provide forward secrecy**: compromise of a user's long-term ML-KEM private key can expose previously stored message envelopes for that key.

The previous client used ECDH P-256 while labelling it Kyber. Existing legacy public keys are rotated to ML-KEM-768 on the first successful upgrade login. A prior browser-only private key from that old version was not persisted, so old live-session messages cannot be recovered. New ML-KEM accounts require their encrypted backup to restore keys on another browser or after local storage is cleared.

File, image, and video transfer is not implemented in this repository version. Room creation, authenticated room membership, encrypted text messages, and offline message history are implemented.

The old `database.db` file has been removed from the current branch and database files are ignored by Git. Its historical Git blob is not erased by that deletion. If that file ever contained real users or sessions, treat its contents as potentially exposed and rotate affected credentials/sessions.

## Database backends

- **Local development:** SQLite is used by default. The local database path is `SPEARCHAT_DB_PATH`, or `database.db` in the repository root when unset.
- **Deployment:** setting `DATABASE_URL` selects the PostgreSQL backend. The deployed configuration uses Neon PostgreSQL. Database credentials must be provided as an environment secret and must never be committed.

To run locally with the default SQLite backend:

    python -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    npm install
    npm run build
    python server/main.py

Open http://localhost:10000 (or the `PORT` you configured). WebSocket traffic uses `/ws`.

To run locally against PostgreSQL, set `DATABASE_URL` to a PostgreSQL connection string before starting the server. TLS is required by the PostgreSQL backend.

## Free deployment: Render + Neon

The included `render.yaml` provisions a Render Free web service in Singapore. Neon supplies the persistent PostgreSQL database.

1. Create a Neon project in the Singapore region (if available for your account) at https://console.neon.tech/.
2. In the Neon dashboard, open **Connect** and copy the pooled connection string for the project. Keep it private.
3. In Render, create or open the SpearChat Blueprint for this repository and branch.
4. Set the environment variable `DATABASE_URL` on the SpearChat service to the Neon connection string. The Blueprint deliberately marks this variable as unsynchronized so that the secret is not stored in the repository.
5. Apply the Blueprint and wait for the first deployment. Check that `/healthz` returns HTTP 200.
6. Render supports custom domains on Free web services. Confirm `spearchat.adhiirraj.me` appears in the service's domain settings, then create the exact DNS record shown by Render. Do not guess the CNAME target.
7. Wait for Render to verify DNS and provision HTTPS. The browser then connects over `wss://`.

The service serves static files from `client/`, accepts WebSocket upgrades at `/ws`, exposes `/healthz`, and binds to Render's assigned `PORT` on `0.0.0.0`.

### Free-tier behavior

Render Free web services spin down after 15 minutes without inbound HTTP requests or WebSocket messages. The next request or WebSocket connection wakes the service, with a cold start that can take about a minute. Free services have an ephemeral filesystem, so SQLite must not be used for deployed data. Render's free instance hours are shared across the workspace and can suspend free services when exhausted.

Neon Free currently includes 1 GB of storage per project, subject to its compute and other plan limits. Monitor both Render and Neon usage in their dashboards. This configuration is suitable for a hobby project or demo, not an always-on production messaging service.

The Neon database starts empty. The application does not automatically copy records from any existing local SQLite database.
