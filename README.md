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



https://github.com/user-attachments/assets/5ed37c93-4315-4d70-93aa-f871cc788cb1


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

## Features

- **Pre-install safety & right-package checks**: Catches non-existent/slopsquatted names, typosquats (Levenshtein + scope-confusion & affix variants), OSV CVEs & `MAL-` malware advisories, dangerous install scripts, maintainer-takeover version diffs, and intent mismatches (`--for`).
- **Transitive install-script & malware check**: Resolves direct and transitive dependencies (`dependencies` + `optionalDependencies`, up to depth 3 / 40 packages) during `check`, `install`, `guard`, and `mcp` — catching `preinstall`/`install`/`postinstall` scripts, missing sub-dependencies, and batch OSV `MAL-` malware or CVEs before `npm` runs (`--no-transitive` to skip; automatically skipped during lockfile `scan` since lockfiles already expand transitive deps).
- **24-hour local verdict caching**: `check`, `install`, `scan`, and `mcp` share a local 24-hour verdict cache at `~/.depguard/cache.json` (Windows: `%USERPROFILE%\.depguard\cache.json`), keyed by package, `--for` intent, and `--deep` mode — making repeat checks instant (`--no-cache` forces a fresh lookup; manage with `depguard cache stats|clear`).
- **Adaptive & opt-in static deep scan**: Statically scans tarball contents without ever executing package code (`--deep` to force, automatic on risky/WARN packages in `install`/`scan`, `--no-deep` to disable).
- **Windows Guard mode**: Intercepts plain `npm install` / `npm ci` commands before npm runs, blocking `BLOCK` (and `WARN` without `--force`).
- **MCP server for AI agents**: Zero-dependency stdio MCP server (`depguard mcp`) so AI coding tools verify packages before suggesting them.
- **CI gate & compliance outputs**: Diff-aware GitHub Action (`action.yml`) with sticky PR comments, GitLab CI template (`ci/gitlab-depguard.yml`), CycloneDX 1.5 SBOMs, HTML reports, and local JSONL audit logs (`~/.depguard/audit.log.jsonl`).

## Commands

| Command | What it does |
|---|---|
| `depguard check <pkg>[@ver] [--for "<intent>"] [--deep] [--no-transitive] [--no-cache] [--json]` | Full pre-install verdict with reasons and risk score |
| `depguard install <pkg...> [--no-transitive] [--no-cache]` | Checks first; installs only if cleared (BLOCK stops everything, WARN needs `--force`, `--dry-run` checks only) |
| `depguard scan [--lockfile package-lock.json] [--base <git-ref>] [--deep\|--no-deep] [--no-cache] [--sbom sbom.json] [--html report.html]` | Verdicts for every dependency (or only added/updated ones with `--base`) in parallel — reads `package-lock.json` + `optionalDependencies` and runs adaptive deep scan on risky packages |
| `depguard suggest --for "<what you need>"` | **Right-package finder**: known-good packages + live registry search for a stated need |
| `depguard init` | Writes a `depguard.config.json` policy (thresholds, allow/block lists, deny-install-scripts) |
| `depguard audit` | Recent verdicts (every verdict is logged to `~/.depguard/audit.log.jsonl`) |
| `depguard cache clear\|stats` | Verdict cache (24 h, `~/.depguard/cache.json` / `%USERPROFILE%\.depguard\cache.json`) — repeat checks are instant |
| `depguard mcp` | MCP server for AI agents: `check_package` + `suggest_package` tools over stdio |

Exit codes: `0` ALLOW · `1` BLOCK · `2` WARN — so it drops straight into CI as a gate.
`check`, `install`, `scan`, and `mcp` share the 24-hour local verdict cache (keyed by package, `--for` intent, and `--deep` mode); pass `--no-cache` on CLI commands to force a fresh lookup.

## Guard mode — plain `npm install` / `npm ci` checked automatically (Windows)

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

`npm ci` is guarded the same way as `npm install`. Bare `npm install` or
`npm ci` (no package names) checks every dependency in `package.json` first.
BLOCK always stops npm; WARN also stops npm unless you explicitly add `--force`
(for example, `npm install some-package --force`). Turn it off any time with
`scripts\disable-npm-guard.ps1` (same one-line style), then reopen the terminal.

How it works: the enable script finds your real npm, writes `npm.cmd`/`npm.ps1`
shims into `~/.depguard-shim` that call `src/guard.js`, and puts that folder
first on your user PATH. `guard.js` runs the normal check chain, logs to the
audit log, and only then hands over to the real npm with your original arguments.

## The check chain (cheapest first, can short-circuit)

1. **Existence** — a name that isn't on npm is the hallucination/slopsquat pattern → BLOCK, with the closest real names suggested
2. **Typosquat** — Levenshtein distance 1–2 from a popular package, plus scope-confusion (`@evil/express`) and affix (`express-official`, `node-express`) variants → BLOCK/WARN + "did you mean…?"
3. **Age** — first published <7 days ago is high risk; a *fresh version on an old package* flags possible maintainer takeover
4. **Adoption** — weekly downloads from the npm downloads API
5. **Trust signals** — maintainers (bus factor), linked repository, licence, deprecation, Sigstore provenance attestation
6. **Install scripts** — `preinstall/install/postinstall/prepare` are the install-time attack surface; scripts touching credentials, `curl|wget`, `eval`, shells → BLOCK
7. **Known vulns & malware** — live OSV query (includes `MAL-` malware advisories), not just CVEs
8. **Transitive dependencies** — resolves `dependencies` + `optionalDependencies` from the registry (BFS up to depth 3 / 40 packages) and checks for `preinstall`/`install`/`postinstall` scripts, missing sub-dependencies, and batch OSV malware/CVEs before install (`--no-transitive` to skip)
9. **Intent match** *(the differentiator)* — with `--for "validate emails"`, the package's description/keywords are matched against what you actually asked for; a safe-but-wrong package is flagged, and better-known alternatives are suggested
10. **Version diff** — the version being installed is compared with the previously published one: publisher changed, an install script newly added, or the repository moved are account-takeover signals
11. **Deep scan** *(`--deep` or automatic on risky/WARN packages in `install`/`scan`)* — downloads the tarball and **statically** scans the real source (never runs it) for credential access, secret env vars, `eval`, shell spawning, raw-IP calls, base64-to-exec (disable with `--no-deep`)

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
npm test        # 27 unit tests: typosquat distance, intent match/mismatch,
                # scoring/verdict rules, allowlist-vs-malware, tar parser,
                # version diff, lockfile parsing, HTML report, guard parsing,
                # MCP tools + 24h cache reuse
npm run benchmark   # measured latency + flag-rate over 30 well-known packages
```



## MCP server for AI agents

AI coding agents hallucinate package names. DepGuard ships an MCP server so an
agent can ask before it suggests an install:

```bash
depguard mcp   # stdio MCP server, zero dependencies
```

Tools exposed: `check_package` (name + optional intent -> verdict, score,
findings, alternatives, `safeToSuggestInstall`, `cached`) and `suggest_package`
(intent -> known-good packages). `check_package` shares the local 24-hour
verdict cache (`~/.depguard/cache.json`) so repeated agent checks are instant,
and logs verdicts to `~/.depguard/audit.log.jsonl`. Example: an agent about to
suggest `reqeusts` gets back BLOCK 100, `safeToSuggestInstall: false`, and the
real alternatives `requests` / `request` — the fake name never reaches a
terminal. Point any MCP client (Claude, Cursor, VS Code) at `node bin/depguard.js mcp`.

## CI gate (GitHub Action & GitLab CI)

### GitHub Actions
DepGuard ships as a composite GitHub Action ([`action.yml`](action.yml)) plus an example workflow ([`.github/workflows/depguard-example.yml`](.github/workflows/depguard-example.yml)). On every PR it diffs `package.json` / `package-lock.json` against the PR base commit (`diff-only: "true"`), posts or updates a sticky PR summary comment, writes to the GitHub Step Summary, uploads `depguard-report.html` and `depguard-sbom.json`, and fails the build on `BLOCK` (or `WARN` when `fail-on: "warn"`).

Inputs: `path` (`.`), `fail-on` (`block` | `warn`), `diff-only` (`true`), `base-ref` (`""`), `deep` (`false`), `upload-report` (`true`), `comment-pr` (`true`). Outputs: `verdict`, `blocked-count`, `warn-count`, `report-path`, `sbom-path`.

### GitLab CI
Include [`ci/gitlab-depguard.yml`](ci/gitlab-depguard.yml) in your `.gitlab-ci.yml`:

```yaml
include:
  - local: "ci/gitlab-depguard.yml"
variables:
  DEPGUARD_FAIL_ON: "block"   # or "warn"
```

The `depguard_gate` job runs on `merge_request_event` pipelines when `package.json` or `package-lock.json` changes, diffs against `$CI_MERGE_REQUEST_DIFF_BASE_SHA`, uploads `depguard-report.html` and `depguard-sbom.json` as artifacts, and fails the MR on risky dependencies. Exit codes: `0` ALLOW, `1` BLOCK, `2` WARN.

## Round 2 documents

- `ARCHITECTURE.md` — system architecture, security and privacy design, patterns, limitations
- `TESTING.md` — testing and measured benchmarking evidence (honest numbers, not targets)
- `ROUND2_PLAN.md` — ActTrident Round 2 plan and progress

## AI disclosure

Built with AI assistance (Muse) for ActTrident AI Hackathon 2026, with the
team reviewing, testing and verifying every behaviour live. The verdict is
fully deterministic — no LLM is in the decision path and no API key is needed.

## Layout

```
bin/depguard.js       CLI: check / install / scan / suggest / init / audit / cache
src/checks.js         the local check chain + deterministic scoring/verdict
src/transitive.js     transitive semver resolver, BFS walker, batch OSV check
src/registry.js       npm registry, downloads API, OSV & OSV batch
src/deep.js           tarball static scanner (no execution, ever)
test/checks.test.js   Node tests
```
