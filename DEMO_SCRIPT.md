# DepGuard — Judge Demo Script

Live demo, ~3 minutes. Every command below was already run and verified
on Prachi's laptop on 8 Dec 2026, so these are real outputs, not mock data.

## Before you start (30 seconds)

- Terminal open, internet on. Check Node: `node -v` (needs 18+).
- `depguard` is already globally linked (`npm link` done on 8 Dec).
  If the command is not found, run it from the unzipped folder as
  `node bin/depguard.js ...` — identical output.
- Do the run in a throwaway folder, not a real project — `depguard install`
  really does run `npm install` after clearing a package.
- Tip: run the sequence once before the judges arrive. The second run of
  `reqeusts` comes back as a **cached verdict** — that is the <200 ms
  repeat-check story from the deck, live.

## The 4-command core (90 seconds)

Say this first, one line: *"Socket and Phylum ask: is this package safe?
DepGuard also asks: is it the right package? Watch all three verdicts."*

### 1. The safe one — ALLOW

```
depguard check express
```

Say: *"Express, the real one. Established 2010, 22 crore downloads a week,
Sigstore provenance — ALLOW, 0 out of 100."*

Expected: `Verdict: ALLOW   Risk score: 0/100`

### 2. The typo — BLOCK

```
depguard check expresss
```

Say: *"One extra s. That's a real package on npm, published 2016, but it is
one edit away from express, one maintainer, no repo linked — BLOCK, 75."*

Expected: `Verdict: BLOCK   Risk score: 75/100`
`[BLOCK] Name is 1 edit(s) away from popular package 'express'`

### 3. The hallucinated name — BLOCK

```
depguard check reqeusts
```

Say: *"This is the AI-assistant failure mode: an assistant invents
'reqeusts'. It doesn't exist on npm at all — BLOCK, 100, and it suggests
the real 'requests' instead. Run it again and it comes back cached."*

Expected: `Verdict: BLOCK   Risk score: 100/100`
`[BLOCK] 'reqeusts' does not exist on npm.`

### 4. The safe-but-wrong one — WARN (the differentiator)

```
depguard check left-pad --for "validate emails"
```

Say: *"Left-pad is safe — no vulns, no install scripts. But I asked for
email validation and left-pad pads strings. DepGuard flags the intent
mismatch and suggests zod, joi, yup, validator instead. No competitor
leads with this."*

Expected: `Verdict: WARN    Risk score: 50/100`
`[warn] Deprecated (+30)` + `[warn] does not match what you asked for (+30)`

Close with: *"Three verdicts, one command each — ALLOW, BLOCK, WARN —
and the last one is the point: safe is not the same as right."*

## If you have another minute — the install proof

```
depguard install reqeusts
```

Say: *"The gate, not just a report — a blocked install installs nothing."*

Expected: `Blocked: reqeusts — nothing was installed.`

Optional extras, only if asked:
- `depguard suggest --for "validate emails"` — known-good picks first
  (zod, joi, yup, validator), then live registry results.
- `depguard check express --deep` — static tarball scan; code is never executed.
- `depguard scan --sbom sbom.json` — whole `package.json` + CycloneDX SBOM.
- `depguard audit` — every verdict is logged, so a decision can be replayed.

## If something goes wrong live

- **No internet / registry slow:** say so plainly and show the cached
  verdict — run `depguard check reqeusts` a second time; it returns
  instantly from cache. Do not pretend a stalled call is a verdict.
- **A score differs by a few points:** downloads and provenance change
  daily; the verdict band (ALLOW / WARN / BLOCK) is what matters, and
  `expresss` / `reqeusts` block on hard rules, not on the exact total.
- **`depguard: command not found`:** fall back to
  `node bin/depguard.js check express` from the `depguard` folder.

## Tough questions — answer honestly

- **"Socket / Phylum already do this?"** — "They do pre-install safety.
  DepGuard's lead feature is intent match: safe-but-wrong packages, and
  hallucinated names from AI assistants. That is the gap in my analysis."
- **"There's already a depguard.dev?"** — "Yes — flagged in my own
  competitor analysis. The name collides; the differentiator is the
  intent-match check, not the name."
- **"Does it run the code to check it?"** — "Never. `--deep` statically
  reads the tarball. There is no dynamic sandbox yet — that is roadmap,
  not built."
- **"PyPI / Maven?"** — "npm only in this prototype. The registry layer
  is behind one interface so other ecosystems are a new strategy, not a
  rewrite."
- **"Can an allow-list override a BLOCK?"** — "Not for the two hard rules:
  a non-existent package or a known-malware (MAL-) advisory always blocks."

## One-line version (if they cut you to 60 seconds)

> "DepGuard checks a package before it installs: express allows at 0,
> expresss blocks at 75 as a typosquat, reqeusts blocks at 100 because it
> doesn't exist, and left-pad warns at 50 because it's safe but the wrong
> package for validating emails — safe is not the same as right."
