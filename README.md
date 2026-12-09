# DepGuard

**Trust every dependency before it runs.**

Pre-install intelligence for npm, built for the AI-coding era. Socket/Phylum-style
tools ask *"is this package safe?"* — DepGuard also asks the question they don't:

> **Is this the right package to install in the first place?**

AI assistants hallucinate package names (slopsquatting), developers typo real
names (typosquatting), and maintainers get phished (takeovers). DepGuard sits
between you and the registry and returns an explainable **ALLOW / WARN / BLOCK**
verdict *before* any package code can run on your machine.

Zero dependencies. Node >= 18. Package code is **never executed** by DepGuard.

## Demo

<video src="https://raw.githubusercontent.com/darshanC07/DepGuard/main/demo/Depguard%20prototype.mp4" controls width="100%"></video>

[Open the demo video](demo/Depguard%20prototype.mp4)

## Install / run

```bash
# from this folder
npm link          # makes `depguard` available globally
# or run directly:
node bin/depguard.js check express
```

`npm link` only installs the `depguard` CLI; it does **not** intercept plain
`npm install`. To guard plain npm commands, enable the Windows shim in the
Guard mode section below. To check and install through DepGuard directly, use
`depguard install <pkg>`.

## Commands

| Command | What it does |
|---|---|
| `depguard check <pkg>[@ver] [--for "<intent>"] [--deep] [--json]` | Full pre-install verdict with reasons and risk score |
| `depguard install <pkg...>` | Checks first; installs only if cleared (BLOCK stops everything, WARN needs `--force`, `--dry-run` checks only) |
| `depguard scan [--sbom sbom.json]` | Verdicts for every dependency in `package.json` + optional CycloneDX SBOM |
| `depguard suggest --for "<what you need>"` | **Right-package finder**: known-good packages + live registry search for a stated need |
| `depguard init` | Writes a `depguard.config.json` policy (thresholds, allow/block lists, deny-install-scripts) |
| `depguard audit` | Recent verdicts (every verdict is logged to `~/.depguard/audit.log.jsonl`) |
| `depguard cache clear\|stats` | Verdict cache (24 h, `~/.depguard/cache.json`) — repeat checks are instant |

Exit codes: `0` ALLOW · `1` BLOCK · `2` WARN — so it drops straight into CI as a gate.

## Guard mode — plain `npm install` checked automatically (Windows)

You don't have to remember a special command. Guard mode puts a tiny DepGuard
shim in front of the real npm, so even a copy-pasted `npm install <pkg>` from an
AI chat is checked first. BLOCK means the real npm never runs.

```powershell
# one time, in PowerShell, from the depguard folder:
# use an Administrator PowerShell so the shim can take priority over machine npm
powershell -ExecutionPolicy Bypass -File scripts\enable-npm-guard.ps1
# fully exit and reopen VS Code first if using its integrated terminal
npm install reqeusts   # BLOCKED - npm never runs, nothing installs
npm install is-odd     # checked, then installs normally
npm --version          # not an install: passes straight through, untouched
```

Bare `npm install` (no package names) is guarded too: every dependency in
`package.json` is checked first. Turn it off any time with
`scripts\disable-npm-guard.ps1` (same one-line style), then reopen the terminal.

How it works: the enable script finds your real npm, writes `npm.cmd`/`npm.ps1`
shims into `~/.depguard-shim` that call `src/guard.js`, and puts that folder
first on your user PATH. `guard.js` runs the normal check chain, logs to the
audit log, and only then hands over to the real npm with your original arguments.

## Separate Python Analyzer service

The optional analyzer runs independently from the DepGuard client. It accepts
the package name, curated npm registry metadata, download/OSV context, and
DepGuard's deterministic assessment. It returns structured JSON containing the
same verdict, score, and findings plus an explanation and recommendations.
Gemini is optional and its API key belongs only on the analyzer host.

```powershell
# For local development:
Copy-Item agent\.env.example agent\.env
# Edit agent\.env, then run:
python agent\server.py
```

For Render, push this repository to a Git provider, then create a Blueprint in
Render from the repository. The root [render.yaml](render.yaml) configures the
Python web service, its `/health` check, and the secret-file path. In the
service's **Environment → Secret Files**, upload a file named `depguard.env`
containing `GEMINI_API_KEY=...` (optional) and
`DEPGUARD_ANALYZER_TOKEN=...` (recommended). The deployed server reads that
file. Render does not automatically upload your local `.env`; do not commit a
real `.env` file or put the Gemini key in the client.

After deployment, configure the DepGuard client with the Render service URL and
the same analyzer token:

Set these in `agent\.env`:

```dotenv
DEPGUARD_ANALYZER_URL=https://your-service.onrender.com
DEPGUARD_ANALYZER_TOKEN=the-same-long-random-token
```

Then run:

```powershell
node bin\depguard.js analyze express
```

The service honors Render's `PORT` variable and uses port 8787 locally. See
[agent/README.md](agent/README.md) for deployment details and env-file setup.
If the service cannot be reached, DepGuard uses its local checks.

## The check chain (cheapest first, can short-circuit)

1. **Existence** — a name that isn't on npm is the hallucination/slopsquat pattern → BLOCK, with the closest real names suggested
2. **Typosquat** — Levenshtein distance 1–2 from a popular package → BLOCK/WARN + "did you mean…?"
3. **Age** — first published <7 days ago is high risk; a *fresh version on an old package* flags possible maintainer takeover
4. **Adoption** — weekly downloads from the npm downloads API
5. **Trust signals** — maintainers (bus factor), linked repository, licence, deprecation, Sigstore provenance attestation
6. **Install scripts** — `preinstall/install/postinstall/prepare` are the install-time attack surface; scripts touching credentials, `curl|wget`, `eval`, shells → BLOCK
7. **Known vulns & malware** — live OSV query (includes `MAL-` malware advisories), not just CVEs
8. **Intent match** *(the differentiator)* — with `--for "validate emails"`, the package's description/keywords are matched against what you actually asked for; a safe-but-wrong package is flagged, and better-known alternatives are suggested
9. **Deep scan** *(`--deep`, opt-in)* — downloads the tarball and **statically** scans the real source (never runs it) for credential access, secret env vars, `eval`, shell spawning, raw-IP calls, base64-to-exec

Scores are explainable: every finding prints with its points, and the verdict is
`score >= blockScore (60)` → BLOCK, `>= warnScore (30)` → WARN, else ALLOW —
all tunable in `depguard.config.json`. Allow-listing can never override a
known-malware or non-existent package.

## Verified examples (live, 8 Dec 2026)

```text
$ depguard check reqeusts
  [BLOCK] 'reqeusts' does not exist on npm… (+100)   Verdict: BLOCK 100/100
  Safer alternative(s): requests, request

$ depguard check expresss
  [BLOCK] 1 edit away from popular 'express' — possible typosquat (+50)
  Verdict: BLOCK 75/100

$ depguard check express
  Verdict: ALLOW 0/100 — established 2010, 222M downloads/week, provenance ✓

$ depguard check left-pad --for "validate email addresses"
  [warn] Deprecated (+30)  [warn] Does not match your intent (+30)
  Verdict: WARN 50/100, alternatives: zod, joi, yup, validator, nodemailer

$ depguard install reqeusts   →  Blocked: nothing was installed. (exit 1)
$ depguard install is-odd     →  Cleared. Running: npm install is-odd ✓
```

## How this maps to the Round 1 deck

Implemented in this prototype: CLI install wrapper, the check chain
(Chain of Responsibility), verdict cache (Decorator), registry layer behind one
interface (Strategy-ready), policy-as-code (JSON today, OPA/Rego on the roadmap),
CycloneDX SBOM, audit log (Observer-ready event record), deep sandbox-style
static scan. Still roadmap, as in the deck: GitHub Action/CI gate wrapper,
PyPI/Maven strategies, VS Code/MCP guard, dashboard, Slack/PR observers,
gVisor dynamic sandbox.

## Tests

```bash
npm test   # 8 unit tests: typosquat distance, intent match/mismatch,
           # scoring/verdict rules, allowlist-vs-malware, tar parser
```

## Layout

```
bin/depguard.js       CLI: check / install / scan / suggest / init / audit / cache
src/checks.js         the local check chain + deterministic scoring/verdict
src/analyzer.js       gathers context and coordinates the remote analyzer
src/analyzer-client.js HTTP client for the standalone Python service
src/registry.js       npm registry, downloads API, OSV
src/deep.js           tarball static scanner (no execution, ever)
agent/server.py       standalone HTTP analyzer with optional Gemini integration
agent/test_server.py  Python service contract tests
test/checks.test.js   Node tests
```
