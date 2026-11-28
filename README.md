# SpearChat

SpearChat is a browser-based encrypted messaging prototype with direct messages and multi-user rooms.

## Security design

- **Key encapsulation:** ML-KEM-768 (FIPS 203) creates a separate encrypted content-key envelope for each conversation member.
- **KEM identity binding:** each ML-KEM public key is signed by that user's ML-DSA-65 identity key. Clients verify the certificate before encapsulating a message key, preventing a server from silently substituting a recipient's KEM key while keeping the signing key unchanged.
- **Message encryption:** AES-256-GCM encrypts each message with a fresh random content key and nonce. HKDF-SHA-256 derives recipient-specific wrapping keys from each ML-KEM shared secret.
- **Message signatures:** ML-DSA-65 (FIPS 204) signs message metadata, ciphertext, nonce, and recipient envelopes.
- **Identity checking:** signing public keys are not pinned automatically. The UI displays each new contact's fingerprint; compare it with the contact through a separate trusted channel and explicitly approve the key. Changed pinned keys are rejected.
- **Private-key storage:** ML-KEM and ML-DSA secret keys are encrypted in browser local storage with AES-256-GCM. The storage key is derived from the account password using PBKDF2-HMAC-SHA-256 with 600,000 iterations. Export the encrypted key-backup file and keep it private. The server never receives private keys or the backup password.
- **Password storage:** Argon2id is used for new account password hashes. Existing PBKDF2 password hashes are verified and upgraded after a successful login.
- **Sessions:** session tokens are stored as SHA-256 digests in SQLite.
- **Messages:** the server stores ciphertext and per-user key envelopes only. DM and room membership is checked server-side; offline messages can be fetched later.

The pinned @noble/post-quantum 0.7.1 package is bundled into the served browser module during the Render build; the app does not load executable cryptography code from a runtime CDN.

## Important limitations

This is **not a security-audited messenger**. First-use identity keys are delivered by the server; compare a first-contact fingerprint through a separate trusted channel before explicitly pinning it. Browser local storage is only as safe as the user's browser profile and device. Anyone who obtains the encrypted backup can attempt offline password guessing. The current static-KEM design does **not provide forward secrecy**: compromise of a user's long-term ML-KEM private key can expose previously stored message envelopes for that key.

The previous client used ECDH P-256 while labelling it Kyber. Existing legacy public keys are rotated to ML-KEM-768 on the first successful upgrade login. A prior browser-only private key from that old version was not persisted, so old live-session messages cannot be recovered. New ML-KEM accounts require their encrypted backup to restore keys on another browser or after local storage is cleared.

File, image, and video transfer is not implemented in this repository version. Room creation, authenticated room membership, encrypted text messages, and offline message history are implemented.

The old `database.db` file has been removed from the current branch and database files are now ignored by Git. Its historical Git blob is not erased by that deletion. If that file ever contained real users or sessions, treat its contents as potentially exposed and rotate affected credentials/sessions.

## Run locally

Create a virtual environment, then install:

    python -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    npm install
    npm run build
    python server/main.py

Open http://localhost:10000 (or the PORT you configured). WebSocket traffic uses /ws.

The local SQLite database defaults to database.db in the repository root. Set SPEARCHAT_DB_PATH to override it. Database files must not be committed.

## Deploy on Render

The repository includes a Render Blueprint in render.yaml.

1. In Render, choose **New → Blueprint**.
2. Connect adhiirraj/SpearChat and select the main branch.
3. Review the Blueprint; it provisions the spearchat Python web service and persistent disk.
4. Apply the Blueprint and wait for the first deployment.
5. Add spearchat.adhiirraj.me under the service's **Settings → Custom Domains** if the Blueprint has not already added it.
6. Create the exact DNS record Render displays for the custom domain. Do not guess the CNAME target.
7. Wait for Render to verify DNS and provision HTTPS. The app then connects over wss://.

The web service serves static files from client/, accepts WebSocket upgrades at /ws, and exposes /healthz for health checks. It binds to Render's assigned PORT on 0.0.0.0. SQLite uses /var/data/database.db on the persistent disk. The Blueprint currently uses the paid starter plan because persistent disks are not available on Render Free web services.
