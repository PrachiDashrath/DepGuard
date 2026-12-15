# DepGuard — System Architecture

**Team Visionary · ActTrident AI Hackathon 2026 · Round 2 (Engineer & Secure)**

## 1. The idea in one paragraph

DepGuard is a pre-install security gate for npm. Existing tools ask *"is this
package safe?"* DepGuard also asks *"is it the **right** package?"* — because in
the AI-coding era the common failures are hallucinated package names
(slopsquatting), typosquatted names, phished maintainers, and safe-but-wrong
packages suggested by an AI assistant. DepGuard intercepts an install *before
any package code runs*, checks the package, explains the verdict in plain
words, and only then lets npm proceed.

## 2. Components

```
 Developer / AI suggestion
          |
          v
  +------------------+        package name only        +------------------+
  |  GUARD / CLI /   | --------------------------------> |   CHECK CHAIN    |
  |  MCP server      | <-------------------------------- |   (local brain)  |
  +------------------+     ALLOW / WARN / BLOCK + why    +------------------+
          |                                                        |
          | ALLOW only                                             | fetches
          v                                                        v
      real npm                              npm registry · downloads API ·
                                            OSV (CVE + malware)

  Local state (never leaves the laptop): verdict cache, audit log, policy file
```

- **Guard** (`src/guard.js`, `shim/`): a thin interceptor. It recognises install
  commands, runs the same local check chain, and obeys the verdict.
  Non-install npm commands pass through untouched.
- **CLI** (`bin/depguard.js`): `check / install / scan / suggest / init / audit / cache / mcp`.
- **MCP server** (`src/mcp-server.js`): stdio MCP tools `check_package` and
  `suggest_package` so AI agents verify a name before suggesting an install
  (shares the 24 h verdict cache at `~/.depguard/cache.json` and logs to `~/.depguard/audit.log.jsonl`).
- **Check chain** (`src/checks.js`): the scoring engine, shared by CLI, guard
  fallback so every path gives the same verdict.

An earlier Analyzer-service design (separate Python service with optional
Gemini explanation) was dropped on 13 Dec 2026 in favour of a fully local,
deterministic, zero-dependency tool: no server, no API key, nothing to deploy.

## 3. Request flow

`npm install <pkg>` → guard intercepts → metadata +
downloads + OSV fetched → 11 checks run cheapest-first → score + verdict +
verdict returned → guard blocks on BLOCK, or on WARN unless `--force` was
provided, otherwise hands over to real npm. `npm ci` is guarded as well.
Bare `npm install` / `npm ci` guards every dependency in `package.json`;
`depguard scan` additionally reads `package-lock.json` so transitive
dependencies are checked too, and can emit a CycloneDX SBOM and HTML report.

## 4. The checks (cheapest first)

1. **Existence & reachability** — a name not on npm (404) is the hallucination pattern → BLOCK; transient registry/network failures retry and fall back to a `REGISTRY_UNAVAILABLE` WARN instead of a false BLOCK.
2. **Typosquat** — Levenshtein distance 1–2 from a popular package, plus scope-confusion (`@fake/express`) and affix (`express-official`, `node-express`) variants (old, widely-downloaded packages are exempt: short names collide by chance).
3. **Age / fresh version** — brand-new packages, and new versions of old
   packages (takeover signal).
4. **Adoption** — weekly downloads.
5. **Trust signals** — maintainers, repository, licence, deprecation,
   Sigstore provenance.
6. **Install scripts** — `preinstall/install/postinstall/prepare` run with the
   developer's credentials; dangerous contents (credential paths, `curl`,
   `eval`, shells) are BLOCK-level.
7. **Version diff** — vs the previously published version: publisher changed,
   new install script added, repository changed (account-takeover detector).
8. **Known vulnerabilities & malware** — live OSV query; `MAL-` advisories are
   automatic BLOCK, not just CVEs.
9. **Transitive dependencies** — resolves `dependencies` and `optionalDependencies`
   (BFS up to depth 3 / 40 packages) and checks them for `preinstall`/`install`/`postinstall`
   scripts, missing packages, and batch OSV `MAL-` malware/CVEs (`--no-transitive` to skip;
   automatically skipped when `scan` already expands a lockfile).
10. **Intent match** — with `--for "validate emails"`, the package's description
   and keywords are matched against the stated need; a safe-but-wrong package
   is flagged with better-known alternatives. *This is the differentiator.*
11. **Deep scan (opt-in or adaptive)** — the tarball is downloaded and statically scanned
    for credential access, secret env vars, `eval`, shell spawning, raw-IP
    calls (`--deep` always runs it; `install`/`scan` also run it adaptively on
    WARN or install-script packages unless `--no-deep` is passed). **Package code is never executed, in any mode.**

## 5. Scoring and verdicts

Every finding carries points; the total is clamped to 0–100.
Score ≥ 60 → **BLOCK**, ≥ 30 → **WARN**, otherwise **ALLOW** (thresholds are
policy-configurable). Hard rules above the score: a non-existent package or a
known-malware advisory always blocks, and an allow-list can never override
those two. Exit codes mirror verdicts (0/1/2), which is what makes the same
engine usable as a CI gate (`action.yml`).

## 6. Security of DepGuard itself

- Package code is never executed; deep scan reads bytes only.
- No API keys anywhere: the tool needs no credentials and stores none.
  environment variable at runtime — never in the package, never in git
  (`.env` is git-ignored), never sent to a developer laptop.
- Only the package name and version leave the laptop (to the registry, OSV,
  .
- Verdicts are explainable: every point is printed with its reason, so a
  developer — or a judge — can audit any decision.
- Audit log (`~/.depguard/audit.log.jsonl`) records every verdict locally.

## 7. Privacy

Cache, audit log and policy stay on the developer's machine. No source code,
file paths, usernames or project contents are sent anywhere — only package
names go to the public npm/OSV APIs.

## 8. Design patterns (only what the code actually does)

- **Chain of Responsibility** — the ordered check chain with early BLOCK exits.
- **Decorator** — verdict cache wrapping the check engine.
- **Strategy-ready registry layer** — npm today; a PyPI strategy plugs into the
  same interface (roadmap).
- **Observer-ready events** — audit log entries are the event record a Slack /
  PR-comment observer would subscribe to (roadmap).

## 9. Scalability

Verdicts cache for 24 h; cheapest checks run first
and most requests never reach the expensive ones. At larger scale the same
design adds a shared verdict cache —
no client change. Measured performance is in `TESTING.md`.

## 10. Known limitations (honest scope)

- npm only in this prototype; the popular-package baseline is curated (~130
  names), not the full registry.
- Static-scan patterns are heuristics; there is no dynamic sandbox yet
  (gVisor is roadmap, as in the Round 1 deck).
- Explanations are built-in plain language; no LLM is in the decision path.
  plain-language explanation is used.
- Guard mode is Windows-tested; the CLI is cross-platform Node.
