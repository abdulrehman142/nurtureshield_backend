# NurtureShield backend

Standalone URL-only inference service for the NurtureShield browser extension
and NurtureNet frontend.

## Run

From the standalone `nurtureshield_backend` repository root:

```sh
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app:app --host 127.0.0.1 --port 8010
```

The service exposes `POST /api/v1/nurtureshield/analyze` and `GET /health`.
Export settings in the shell before starting Uvicorn, or enter them in your
hosting provider's environment settings. [`.env.example`](.env.example) lists
the available settings.
The same file documents the request-body and per-process rate-limit settings.
These limits reduce ordinary application abuse; infrastructure or edge
protection is still required for volumetric DDoS attacks.

## Connect the clients

- Chrome extension. Set `NURTURESHIELD_EXTENSION_IDS` on the backend to the ID
  shown for the unpacked extension in `chrome://extensions`. Restart the
  backend after changing its environment.
- NurtureNet. Set `NURTURESHIELD_API_URL=http://127.0.0.1:8010` on the Next.js
  server when both servers run on the same machine. Open `/nurtureshield` from
  the guardian dashboard. If the API requires an internal key, set the same
  `NURTURESHIELD_INTERNAL_API_KEY` on both servers.

The predictor only parses submitted text locally. It never resolves, requests,
opens, scrapes, downloads, or executes the submitted target URL.

## Tests

```sh
python -m pytest -q
```
