# DepGuard — Testing & Benchmarking Evidence

All numbers below are **measured**, with the command that produced them.
Deck targets are labelled as targets and never copied into results.

## Unit tests

```
npm test
# 16 tests, 16 pass, 0 fail  (12 Dec 2026)
```

Coverage: typosquat distance/ranking, intent match + mismatch + suggestions,
scoring/verdict rules, allow-list cannot override known malware, policy block
list + deny-install-scripts, version-diff takeover signals (new install script,
publisher change, clean diff, previous-version selection by publish time),
lockfile parsing (transitive + scoped, deduped), HTML report escaping, guard
argument parsing (install detection, flag-value skipping), Analyzer plain
explanation, tar parser (deep scan reads without executing).

## Benchmark (measured 12 Dec 2026)

Command: `node scripts/benchmark.js --packages 30`
Environment: Node v24.22.1, Linux (cloud VM). Re-run on the demo laptop before
the video and replace this table with those numbers.

| Measurement | Deck target | Measured |
|---|---|---|
| Cached verdict lookup (avg of 100) | < 200 ms | **< 1 ms** |
| Full uncached check, median of 30 well-known packages | < 5 s | **1,062 ms** |
| Full uncached check, slowest of the 30 | < 5 s | 5,341 ms (one package; registry/OSV latency) |
| Known-bad `reqeusts` (does not exist) | BLOCK | **BLOCK 100/100 in 119 ms** |
| Known-bad `expresss` (typosquat) | BLOCK | **BLOCK 75/100 in 885 ms** |
| WARN/BLOCK rate on 30 well-known packages | < 2% false positives | 4/30 flagged (13.3%) — see note |

**Honest note on the 4/30:** none of the four is a nonsense verdict; each is a
true finding on a famous package — `angular` is the deprecated, end-of-life
AngularJS with known vulnerabilities (BLOCK 100); `nuxt`'s current version has
a known GHSA vulnerability (BLOCK 70); `request` is deprecated with a known
SSRF vulnerability (WARN 40); `sequelize` has a `prepare` install script and a
publisher change vs its previous version (WARN 40). We report this as
"flagged with explainable true findings", not as a <2% false-positive rate,
and the benchmark script prints every flagged package with its reasons so
anyone can re-check.

## Live verification (real registry, real installs)

| Command | Result |
|---|---|
| `depguard check express` | ALLOW 0/100 |
| `depguard check reqeusts` | BLOCK 100/100 (does not exist; suggests requests) |
| `depguard check expresss` | BLOCK 75/100 (1 edit from express) |
| `depguard check left-pad --for "validate emails"` | WARN 50/100 (deprecated + intent mismatch) |
| `depguard analyze expresss` | BLOCK 75/100 + plain-language Analyzer explanation |
| `npm install reqeusts` (guard mode, Prachi's laptop) | BLOCK 100/100 — npm never ran, nothing installed |
| `npm install is-odd` (guard mode, Prachi's laptop) | ALLOW 0/100 → "added 2 packages" |
| `depguard scan --html report.html --sbom sbom.json` (sample project) | Lockfile read: 2 packages incl. transitive `is-number`; both ALLOW; HTML + CycloneDX SBOM written |

## Failure-mode behaviour

- Analyzer unreachable → guard falls back to local checks (same engine).
- No Gemini key → built-in plain-language explanation; verdict unchanged.
- Blocked install → real npm is never started; `node_modules` untouched.
- WARN verdict in guard mode → real npm is not started unless `--force` is provided.
- `npm ci` is recognized as an install command and receives the same guard checks.
- Non-install npm commands → passed through untouched by the guard.
