# SpearChat
End to End Encrypted Chat Application with CRYSTALS-Kyber(ML-KEM), AES-256-GCM, Per-message Nonces, 1-on-1 DMs and multi-user rooms, File / image / video transfer (chunked, encrypted), User accounts with session management, server holds no keys, no plaintext.


## Deploying on Render

A Render Blueprint is provided in `render.yaml`.

1. Open Render and choose **New → Blueprint**.
2. Connect the GitHub repository `adhiirraj/SpearChat` and select the `main` branch.
3. Review the Blueprint. It creates a Python web service named `spearchat`, a 1 GB persistent disk, the `spearchat.adhiirraj.me` custom domain, and the SQLite data path.
4. Apply the Blueprint and wait for the first deployment to finish.
5. In the Render service's **Settings → Custom Domains**, follow the exact DNS record target shown for `spearchat.adhiirraj.me`. Add that CNAME record at your DNS provider, then return to Render and verify the domain.
6. Render issues and renews HTTPS for the custom domain. The browser automatically uses `wss://` for its WebSocket connection.

The service serves the files in `client/`, accepts WebSocket upgrades on `/ws`, and exposes `/healthz` for Render health checks. The process binds to Render's assigned `PORT` on `0.0.0.0`.

The SQLite database is stored at `/var/data/database.db` on the persistent disk. The Blueprint uses Render's paid `starter` web-service plan because persistent disks are not available to Free web services. Render's Free web services also spin down after 15 minutes without inbound traffic.

### Cryptography warning

The current `client/crypto.js` code uses WebCrypto ECDH P-256 and AES-GCM. It does not implement ML-KEM / CRYSTALS-Kyber, despite existing project wording. It also generates the browser private key in memory after authentication rather than persisting it. Treat this as a development prototype, not a production-verified post-quantum E2EE messenger, until the cryptographic implementation and key lifecycle are corrected and independently reviewed.
