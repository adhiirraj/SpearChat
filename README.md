# SpearChat

Browser-based encrypted text chat with direct messages and rooms. It uses ML-KEM-768, ML-DSA-65, and AES-GCM. This prototype is unaudited and does not provide forward secrecy. Verify contact fingerprints and export an encrypted key backup. The browser client is hosted separately; its host and release path must be trusted.

## Run locally

Requires Python 3.12+ and Node.js 20.19+.

```sh
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
npm install
npm run build
python server/main.py
```

In a second terminal:

```sh
python -m http.server 8000 --directory client
```

Open http://localhost:8000. SQLite is used by default. Set `DATABASE_URL` to use PostgreSQL.

## Deploy

The Render Blueprint in `render.yaml` creates the API Web Service and client Static Site. Set `DATABASE_URL` as a secret on the API service. The Blueprint assigns `spearchat.adhiirraj.me` to the Static Site; follow Render's DNS instructions. Update `client/config.js` if the API WebSocket URL changes.
