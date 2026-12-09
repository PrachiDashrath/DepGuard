# DepGuard Python Analyzer

This folder is an independently deployable HTTP service. It accepts a DepGuard
assessment and curated npm/OSV context, returns a versioned JSON result, and
optionally uses Gemini to produce the explanation and recommendations. The
deterministic verdict, score, and findings are preserved; Gemini cannot change
the decision that DepGuard uses.

## Run locally with `.env`

Python 3.9 or newer; the service uses only the standard library.

```powershell
Copy-Item agent\.env.example agent\.env
# Edit agent\.env with a real Gemini key and a long random token.
python agent\server.py
```

The service loads `agent/.env` when running locally. Values already present in
the process environment take precedence. `DEPGUARD_ENV_FILE` can point to a
different env file. The loader supports basic `KEY=VALUE`, single/double quotes,
and comments; it does not expand variables. `.env` files are ignored by git.
By default the service listens on `0.0.0.0:8787`; use `DEPGUARD_ANALYZER_HOST`
and `DEPGUARD_ANALYZER_PORT` to change that. Gemini calls use a 45-second
timeout by default before returning a local explanation; set
`GEMINI_TIMEOUT_SECONDS` to adjust this limit. The request is bounded to
12,000 characters of evidence and asks Gemini for a short response, with a
4,096-token ceiling to avoid truncating its JSON output. The
DepGuard client waits up to 55 seconds for the analyzer response.

## Deploy on Render

The repository-root `render.yaml` defines the Python web service, health check,
and configures `DEPGUARD_ENV_FILE=/etc/secrets/depguard.env`. To deploy:

1. Push this repository to a Git provider connected to Render.
2. In Render, choose **New → Blueprint**, select the repository, and apply the
   Blueprint from `render.yaml`.
3. Open the service's **Environment → Secret Files** and add a file named
   `depguard.env` with contents like:

   ```dotenv
   GEMINI_API_KEY=your-real-gemini-key
   DEPGUARD_ANALYZER_TOKEN=use-a-long-random-secret
   GEMINI_MODEL=gemini-3.6-flash
   GEMINI_TIMEOUT_SECONDS=45
   ```

   Gemini is optional; the analyzer token should be set. Save and redeploy.
4. Wait for the service to deploy, then copy its `https://...onrender.com` URL.
   Render's `PORT` environment variable is used automatically, and
   `GET /health` is configured as the health check.

The deployed server reads the uploaded secret file because the Blueprint sets
`DEPGUARD_ENV_FILE` to its Render path. Render does not automatically upload
your local `agent/.env`; add the file contents to **Secret Files** yourself.
Never commit a real `.env` file or paste a Gemini key into `render.yaml`.
Use `GEMINI_MODEL=gemini-3.6-flash`; older `gemini-2.0-flash` was shut down.

## Client configuration

The Node client reads `DEPGUARD_ANALYZER_URL` and `DEPGUARD_ANALYZER_TOKEN`
from `agent/.env` (existing shell environment values take precedence). For a
local analyzer, use `http://localhost:8787`; for Render, replace it with your
deployed service URL:

Add these lines to `agent\.env` (for local testing, use `http://localhost:8787`):

```dotenv
DEPGUARD_ANALYZER_URL=http://localhost:8787
DEPGUARD_ANALYZER_TOKEN=the-same-long-random-token
```

The client sends `POST /analyze` with the package name, user intent, curated
registry metadata, download count, OSV vulnerability summaries, and DepGuard's
local assessment. The server also provides `GET /health`. If it is unavailable,
DepGuard continues with its local checks.

## Tests

```powershell
python -m unittest discover -s agent -p "test_*.py"
```
