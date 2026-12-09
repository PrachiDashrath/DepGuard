# DepGuard Analyzer service

The analyzer is a separate Python service in `agent/`. DepGuard collects the
local deterministic assessment and curated npm/OSV context, then sends them to
`POST /analyze`. The service returns a structured JSON explanation and
recommendations while preserving the original verdict, score, and findings.
DepGuard continues to make install decisions from that returned verdict.

## Run the service

```powershell
$env:GEMINI_API_KEY = "your-key" # optional; set only on the analyzer host
$env:DEPGUARD_ANALYZER_TOKEN = "a-long-random-token"
python agent\server.py
```

Default address: `0.0.0.0:8787`. `GET /health` reports service readiness and
whether Gemini is configured. Set `DEPGUARD_ANALYZER_HOST` and
`DEPGUARD_ANALYZER_PORT` to customize the bind address and port.

For production, deploy behind HTTPS and configure the same
`DEPGUARD_ANALYZER_TOKEN` on both the analyzer and the DepGuard client. Keep
`GEMINI_API_KEY` on the analyzer host only.

## Point DepGuard at the service

```powershell
$env:DEPGUARD_ANALYZER_URL = "https://your-analyzer.example"
$env:DEPGUARD_ANALYZER_TOKEN = "the-same-long-random-token"
node bin/depguard.js analyze express
```

Guard mode sends package metadata, registry/download context, OSV summaries,
and the local assessment with the package name. When the service is unreachable,
DepGuard falls back to local checks. The local verdict remains authoritative;
Gemini supplies only the structured explanation, risk summary, and
recommendations.

To run the service and client on one machine during development:

```powershell
python agent\server.py
# In a second terminal:
$env:DEPGUARD_ANALYZER_URL = "http://localhost:8787"
node bin/depguard.js analyze express
```

Run the Python service tests with:

```powershell
python -m unittest discover -s agent -p "test_*.py"
```
