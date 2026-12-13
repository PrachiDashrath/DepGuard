# DepGuard — ActTrident Round 2 Plan (Engineer & Secure)

**Round:** 12 Dec 05:30 IST → **17 Dec 05:29 IST** (live now, ~4.5 days left)
**Team:** Visionary (2/3)
**Rule for this round:** judges score a *working prototype + evidence*, not slides.
Submit on the night of **16 Dec** — never trust a 05:29 AM deadline morning.

---

> **Progress update (12 Dec, evening):** P0-3 README, P0-4 ARCHITECTURE.md and
> P0-5 testing/benchmarking are done (16/16 tests, measured benchmark in
> TESTING.md). P1-7 GitHub Action, P1-9 lockfile scan, P1-10 version-diff check
> and P1-11 HTML report are built and verified; P1-8 Gemini explainer was
> already wired in the Analyzer (key from environment only). Still open:
> P0-1 accept invitation + push, P0-2 Analyzer confirmed on Prachi's laptop,
> P0-6 demo video. Updated zip delivered 12 Dec.

## 1. Where DepGuard stands today (honest status, 12 Dec)

### Already done and verified
- [x] Zero-dependency Node CLI `depguard`: `check / install / scan / suggest / init / audit / cache`
- [x] 9-check chain: existence (hallucinated names), typosquat, age/fresh-version,
      downloads, maintainers/repo/licence/deprecation/provenance, install-script
      analysis, OSV vulnerabilities + malware advisories, intent match (`--for`),
      opt-in `--deep` tarball static scan (code is never executed)
- [x] **Guard mode**: plain `npm install` is intercepted and checked first;
      BLOCK = npm never runs. Confirmed working both ways on Prachi's laptop
      (`reqeusts` BLOCK 100, `is-odd` ALLOW 0 → installed)
- [x] **Analyzer**: guard sends only the package name; Analyzer fetches metadata +
      CVE records, runs checks, explains in plain words, returns ALLOW/WARN/BLOCK.
      Gemini optional; its key lives only on the Analyzer side, never in the
      package or git. Guard falls back to local checks if Analyzer is unreachable.
      Live-verified: express ALLOW 0, reqeusts BLOCK 100, expresss BLOCK 75,
      left-pad WARN 50. *(Not yet confirmed running on Prachi's laptop — see P0.)*
- [x] Explainable 0–100 score, policy file, verdict cache, audit log, CycloneDX
      SBOM, exit codes 0/1/2 for CI
- [x] 16/16 unit tests pass (re-verified 13 Dec); judge demo script written (`DEMO_SCRIPT.md`)

### Not done yet — this is the Round 2 work
- [ ] **GitHub repo exists but Prachi has not accepted the invitation yet**
      (confirmed by her 12 Dec; it is not under her own account, which is why
      `github.com/PrachiDashrath/depguard` shows 404). Accepting it and pushing
      the code is **item #1** — Round 2 *requires* the repository link.
- [x] Architecture documentation — `ARCHITECTURE.md` written 12 Dec evening
- [x] README with full installation instructions (upgraded 12 Dec evening)
- [x] Testing + **benchmarking evidence** — `TESTING.md` + `scripts/benchmark.js`, measured 12 Dec evening (median uncached check 1,062 ms over 30 well-known packages, cached <1 ms, 4/30 flagged with true findings — reported honestly in TESTING.md, not as <2% false positives)
- [ ] Demo video (max 5 minutes)
- [ ] AI-tools disclosure statement in the submission

---

## 2. What Round 2 requires → what we submit

| Requirement | Our deliverable |
|---|---|
| Working prototype | DepGuard CLI + guard mode + Analyzer, runnable from the repo |
| GitHub repository | Team repo (Visionary; invitation pending acceptance by Prachi), clean history, no keys, no `node_modules` |
| System architecture documentation | `ARCHITECTURE.md` (see §4) |
| README with installation instructions | Upgraded `README.md` (see §4) |
| Testing & benchmarking evidence | `TESTING.md` + benchmark script + results table (see §5) |
| Demo video ≤ 5 min | Script in §7, recorded from real runs |
| AI disclosure | Statement in README + submission form (draft in §9) |

Judging lenses: functionality, technical excellence, innovation, security,
privacy, performance, scalability, real-world applicability. §8 maps each lens
to the evidence that proves it.

---

## 3. Build list, in priority order

### P0 — submission-critical (do these first, in this order)
1. **Accept the GitHub invitation and push.** Accept the pending invitation
   (email / github.com/notifications), open the team repo, and confirm:
   (a) the exact repo URL for the submission form, (b) you have push access,
   (c) whether any code is already there. Then point your local remote at that
   URL (`git remote set-url origin <team-repo-url>`) and `git push -u origin main`
   from the project folder. Verify the repo page shows the code. Every later
   improvement is then just `git add . && git commit && git push`.
2. **Confirm the Analyzer version runs on Prachi's laptop** (it was built after her
   last download). Test: `depguard analyze express` and `depguard analyzer start`.
3. **Upgrade README.md** — installation (Node 18+, `npm link`, guard-mode enable
   script incl. the Administrator PATH step), every command with real example
   output, Analyzer + Gemini-key setup (key from environment only), AI disclosure.
4. **Write ARCHITECTURE.md** (§4 outline).
5. **Testing + benchmarking evidence** (§5) — expand tests, run benchmarks, record
   *measured* numbers in `TESTING.md`.
6. **Record the demo video** (§7) — record it early (15 Dec), re-record only if
   something big changes. A finished video beats a perfect last-day one.

### P1 — score-boosting builds (after P0, pick in this order)
7. **GitHub Action CI gate** ✅ done 12 Dec evening (`.github/workflows/depguard.yml`) — — `action.yml` + example workflow that fails a PR
   when a new dependency scores BLOCK. Directly proves "real-world applicability"
   and reuses the existing exit codes. Small, high value.
8. **Gemini explainer end-to-end** — with a key set on the Analyzer, show the
   plain-language explanation in the verdict; without a key, show the built-in
   explanation. Proves the AI integration Darshan asked about, safely.
9. **Lockfile scan** — `depguard scan` also reads `package-lock.json` so
   transitive dependencies are checked, not only direct ones. Real projects
   need this; judges will ask.
10. **Version-diff check** — compare the requested version against the previous
    one: new install script? maintainer changed? That is the account-takeover
    detector from the Round 1 deck, in a small honest form.
11. **HTML report** — one static page generated from `scan` + audit log (verdicts,
    scores, reasons). Gives judges something visual without building a dashboard
    server. Optional; only if 7–10 are done.

### P2 — only if time remains
12. Basic PyPI existence/typosquat check (second ecosystem, Strategy pattern proof).
13. Slack/webhook observer on BLOCK verdicts (Observer pattern proof).
14. MCP/VS Code guard stub.

### Explicitly NOT in this round
gVisor dynamic sandbox, Kafka, Kubernetes, OPA/Rego, multi-ecosystem everything.
These stay on the roadmap slide. Claiming them without building them loses more
marks than honestly scoping them out.

---

## 4. ARCHITECTURE.md — outline to write

1. **One-paragraph idea** — pre-install gate; differentiator: "is it the *right*
   package?" (intent match), not only "is it safe?"
2. **Component diagram** (text/ASCII is fine): Developer/AI suggestion →
   Guard (interceptor, thin) → Analyzer (brain) → npm registry / downloads API /
   OSV / Gemini → verdict → guard obeys (install or block). Plus CLI, cache,
   audit log, SBOM.
3. **Request flow**, step by step, for `npm install`, `depguard check`, `scan`.
4. **The 9 checks** — what each catches, points, and why cheapest-first.
5. **Scoring & verdict rules** — thresholds, hard rules (non-existent / known
   malware always BLOCK; allow-list can never override them), policy file.
6. **Security of DepGuard itself** — package code never executed; deep scan is
   static-only; API keys only on the Analyzer side / environment, never in
   code or git; only package name+version leaves the laptop; fallback behaviour
   when the Analyzer is unreachable (local checks, never silently unguarded).
7. **Privacy** — what data is sent where (registry, OSV, optional Gemini), what
   stays local (cache, audit log).
8. **Design patterns, honestly** — Chain of Responsibility (check chain),
   Strategy-ready registry layer, Decorator (cache), Observer-ready audit events,
   Facade (Analyzer API). Only claim what the code actually does.
9. **Scalability story** — stateless Analyzer, verdict cache, cheapest-first
   checks; what would change at 1000× load (shared cache, queue) as future work.
10. **Known limitations** — npm only, popular-list baseline is curated, static
    scan patterns are heuristic, Gemini optional. Honesty here builds judge trust.

## 5. Testing & benchmarking — evidence to produce

- **Unit tests**: keep 16/16 green; tests cover Analyzer verdict path, guard
  argument parsing (install vs non-install passthrough), policy allow/block
  rules. Target: every P1 feature ships with at least one test.
- **Benchmark script** (`scripts/benchmark.js`): measure and print
  - cached verdict time (deck target <200 ms — report the *measured* value)
  - full uncached check time per package (deck target <5 s)
  - scan time for a sample `package.json` (e.g. 20 dependencies)
  - false-positive check: run `check` on a list of ~50 well-known packages,
    count WARN/BLOCK verdicts, report the rate honestly (deck target <2%)
- **Results table in TESTING.md**: date, machine, command, measured value.
  Never copy deck targets into the results column.
- **Failure-mode tests**: Analyzer down → local fallback; no internet → clear
  error, no crash; blocked install leaves `node_modules` untouched.

## 6. Day-by-day plan (12 → 17 Dec)

| Day | Focus | Done when |
|---|---|---|
| **12 Dec (today)** | P0-1 invitation accepted + code pushed; P0-2 Analyzer confirmed on laptop | Team repo link opens and shows code |
| **13 Dec** | README upgrade + ARCHITECTURE.md; start GitHub Action | A stranger could install from the README alone |
| **14 Dec** | Benchmark script + run it; expand tests; lockfile scan if time | TESTING.md has measured numbers |
| **15 Dec** | Record demo video (first full take); Gemini explainer end-to-end | Video file ≤5 min exists |
| **16 Dec** | Polish: fix what the video exposed, final README pass, AI disclosure, submit | **Submission done tonight** |
| **17 Dec 05:29** | Deadline | Already submitted; only verify the confirmation |

Suggested split (adjust together): Prachi — code, benchmarks, demo recording;
Darshan — architecture doc review, video script/slides, submission form fields.
Both: watch the final video once before submitting.

## 7. Demo video (≤5 min) — structure

- 0:00–0:30 — Problem: AI suggests a package name; one install runs attacker code.
  One line: "Socket/Phylum ask *is it safe?* DepGuard also asks *is it the
  right package?*"
- 0:30–2:00 — Live guard mode: `npm install reqeusts` → BLOCK, npm never runs.
  `npm install expresss` → BLOCK 75 (typosquat). `npm install is-odd` → ALLOW,
  installs normally.
- 2:00–3:00 — Intent match: `depguard check left-pad --for "validate emails"`
  → WARN + better alternatives. This is the differentiator; slow down here.
- 3:00–4:00 — Analyzer view: package name in, metadata + CVE + plain-language
  (Gemini) explanation out; key stays on Analyzer side. Show `scan` + SBOM.
- 4:00–5:00 — Architecture in one diagram, measured benchmark numbers,
  limitations + roadmap (CI gate, PyPI, MCP), closing line.

Record the terminal big and readable; pre-run once so the cached-verdict moment
is visible; keep a backup recording in case live network fails during judging.

## 8. How each judging lens is answered

- **Functionality** — guard mode + CLI + Analyzer, all demoed live.
- **Innovation** — intent match / right-package check; guard-by-default for
  AI copy-paste installs.
- **Technical excellence** — zero dependencies, check chain, tests, clean repo.
- **Security** — never executes package code; keys off-client; hard BLOCK rules.
- **Privacy** — only package name/version leaves the machine; local cache/audit.
- **Performance** — measured cached/full-check times from §5.
- **Scalability** — stateless Analyzer + cache + cheapest-first design (§4.9).
- **Real-world applicability** — works on plain `npm install` today; CI gate
  (P1-7) and lockfile scan (P1-9) extend it to teams.

## 9. Submission checklist + AI disclosure draft

- [ ] GitHub repo public, README renders correctly, no secrets in history
- [ ] Fresh-clone test: clone the repo into a new folder, follow only the README,
      get a working `depguard check express`
- [ ] ARCHITECTURE.md, TESTING.md in repo; benchmark numbers are measured
- [ ] Demo video ≤5 min, link works in an incognito window
- [ ] Submission form: repo link, video link, team details correct
- [ ] Submitted on 16 Dec night; confirmation screenshot saved

**AI disclosure (adapt, keep honest):** "AI tools were used during development
for code generation, debugging and documentation drafting, and DepGuard
optionally uses the Gemini API on the Analyzer side to explain verdicts in
plain language. All code was reviewed, tested and is understood by the team;
the security checks and scoring run locally/in the Analyzer without depending
on an LLM for the verdict itself."

## 10. Risks & fallbacks

- **Repo push blocked** → check the invitation is accepted and you have write
  access (ask Darshan to re-send / raise permission if not); confirm the remote
  URL is the team repo, not your own account; if git auth fails, use the
  browser upload for the first commit and fix git after.
- **Network/registry slow during demo** → cached verdicts + pre-recorded video.
- **Gemini key/quota issue** → built-in explainer is the default; Gemini is an
  enhancement, never a single point of failure.
- **Guard setup on a judge's machine** → demo shows it on our laptop; README
  documents the Windows PATH step honestly.
- **Scope creep** → P2 list is cut first; P0 is never traded for P1/P2.
