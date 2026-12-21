# Changelog

## v16.13.0 (Dec 21, 2026) — Juice Shop matrix legs B/C + ownership-transfer adjudication (round 11)

- Three-build differential matrix DONE locally (file-quota headroom
  recovered, lean extraction, fresh DB per leg): leg B flips only
  basket-read confirmed->clean; leg C flips only address-read
  clean->confirmed; matrix.py --check exit 0. Stock rerun under
  the current three-account engine: 3 confirmed, 1 public-exposure,
  2 clean, 1 not-tested of 7.
- Deviation found by the matrix and fixed: leg C initially flipped
  address-write too. Mechanism verified in Juice Shop source —
  PUT /api/Addresss/:id stamps the writer as owner
  (appendUserId + generic update), so the owner-scoped re-read
  denied the real owner and stock read suspected. Engine now
  checks the writer's re-read for the unique attempt canary when
  the owner re-read is denied (reason
  two-nonowners-agree-ownership-transfer); denied writes and
  canary-absent transfers never confirm (sabotage tests).
- Claude round 11 review applied same session: transfer
  confirmation now requires the owner session provably alive
  (whoami canary; dead-session sabotage test), restore evidence
  already owner-read-verified. Claude's top move (surface the
  bounded AI planner step up front; orchestrator model adapter
  exists since v16.9) queued as next session's lever before the
  Dec 25 SLAY edit close; multi-agent theatre rejected.
- 6 new tests. Fixture patches remain hand-applied test fixtures,
  never generated fixes. Dec 13 counts stay historical.

## v16.12.0 (Dec 20, 2026) — renamed AegisOps → BolaProof

- Name collision with an unrelated AegisOps project; renamed across
  package (`bolaproof/`), pyproject, README, docs, CI, GitHub Action,
  class `BolaProofAgent` (compat alias `AegisAgent` kept), env vars.
  Entries below and historical docs keep the old name where they
  record past runs. Clearance re-verified Dec 20 (GitHub/PyPI/npm
  name free). Added Juice Shop matrix GitHub Actions workflow
  (legs B/C + stock rerun), refusal-demo script, readiness checklist
  (docs/READINESS.md).

## v16.11.0 (Dec 20, 2026) — redirect-hop adjudication (round 10)

- Profile engine no longer follows redirects blindly. The default
  transport returns 3xx and the runner adjudicates every hop:
  same-origin only, at most 5 hops, loop-detected, browser
  method-rewrite semantics (301/302/303 drop the body, 307/308
  preserve it), hop Set-Cookie captured into the role jar.
  Cross-origin, looping or over-long chains are blocked —
  credentials never leave the origin — and the cell reads
  not-tested with reason code `redirect-blocked`, never guessed.
  A same-origin 302 -> /login with no owner marker is a denial
  (previously the login page's 200 read as success-without-marker,
  and as clean on isolation cells); a leak reached via a hop
  confirms with the chain in the evidence log.
- Why: backlog item 2 (engine hardening). Blind following was a
  false-verdict and credential-leak shape on real apps with
  session redirects — exactly the apps the profile engine targets.
- Claude round 10 review applied same session (verified in code
  first): login-hop denial now requires a live-session whoami
  canary immediately before the attempt, else not-tested with
  reason `session-state-ambiguous` (expired session != denial);
  marker scanned in intermediate 3xx bodies and Location headers
  (a leak at the hop itself); write cells crossing any redirect
  hop abort to not-tested (307/308 replay outside the registered
  resource); distinct reason codes redirect-cross-origin / -loop /
  -hop-limit; origin-trick tests (//evil, userinfo@evil,
  localhost-vs-127.0.0.1); method x status rewrite matrix pinned;
  real-loopback honeypot test proving cross-origin hops receive
  zero requests. Deferred with reasons: Juice Shop legs B/C via
  GitHub Actions (Claude's #1 — next session, needs workflow +
  pre-registered expectations committed before the run), refusal
  demo clip (media gate: ashly preview approval), rename decision
  (ashly's call, backlog item 3).
- 14 new tests. No benchmark number
  changes: Juice Shop legs B/C of the three-build matrix remain
  NOT RUN (VM file quota / Mac unreachable, unchanged Dec 20) and
  the Dec 13 counts predate both the bystander rule and this one.

## v16.10.0 (Dec 18, 2026) — bystander third account (round 9)

- Profile confirmation engine now registers THREE accounts (owner,
  attacker, bystander) and requires the two unrelated non-owners to
  agree before any read/write cell reads confirmed or clean.
  Attacker-only leak = suspected (possible explicit share/grant);
  bystander-only leak = suspected (possible attacker-specific
  block); clean = both non-owners denied. Identity-collision check
  covers all role pairs; per-role cookie jars isolated x3.
- Why: a single attacker account cannot distinguish BOLA from a
  legitimate share to that account — the classic false-confirmation
  shape on real apps with collaboration features. Backlog item 2
  (engine hardening) first item, ahead of the Dec 19 freeze.
- 6 new tests (read/write disagreement both directions, both-agree
  confirmed/clean evidence, bystander identity collision, state
  restored after write disagreement). No benchmark number changes:
  Dec 13 Juice Shop counts were produced by the two-account engine
  and are not retro-claimed under the stricter rule; legs B/C of
  the three-build matrix remain NOT RUN (Mac unreachable Dec 18,
  VM file quota) and will be the first bystander-rule real-app run.

## v16.9.0 (Dec 16, 2026) — agent orchestration layer (Dec 14 five-point plan, point 1)

- `aegisops/orchestrator.py` + `python3 -m aegisops agent-demo [--json]`:
  a planner (deterministic by default, optional model adapter) orders
  deterministic tools — discover/confirm, generate fix, sandbox proof —
  and explains each step from tool evidence only. Plan validation
  rejects unknown tools, illegal order, and any verdict field smuggled
  into a plan; rejected/crashed model plans fall back to the
  deterministic plan with the rejection logged. Verdict source is
  always the deterministic tool; success only when the 5-step proof
  all-passes. No target parameter: seeded loopback demo app only.
- MCP `run_agent_demo` tool (same no-target shape); README leads with
  the pitch sentence; `docs/ARCHITECTURE.md` + `docs/DEMO-3MIN.md`.
- Juice Shop three-build matrix: fixture patches for legs B/C written
  and ready (`benchmarks/juice-shop/fixtures/`), `run_juice.py` takes
  an evidence filename so B/C never overwrite stock evidence. Legs
  B/C NOT RUN Dec 16: measured VM file-quota headroom ~6,400 files
  vs ~10,011 for a lean tree; Mac unreachable. Matrix claims wait
  for evidence-fixed/broken.json + `matrix.py --check`.
- Tests: +12 orchestrator tests (plan validation, verdict-smuggling,
  model fallback, explanation validator, end-to-end proof).

## v16.8.0 (Dec 13, 2026) — round 8: app-profile confirmation engine

- Declarative app profiles (`aegisops/app_profile.py`,
  `aegisops profile <profile.json> --sandbox`): confirmation as data,
  not code — register/login templates, token JSON path, whoami
  capture, seed steps creating owner objects, pre-registered cells
  repeated x2. Built for real Express apps whose auth/object shapes
  differ from our seeded lab (Juice Shop: email login, nested
  `authentication.token`, basket ids at login, `data` envelopes).
- Claude round 8 hardening applied (verified in code first):
  anonymous third client (marker visible unauthenticated =
  public-exposure, not BOLA), attacker positive control (denial
  without it = not-tested, never clean), identity-collision refusal,
  hostile-profile path-only validation, sabotage tests (garbage
  token / broken control / shared identity never read as clean).
  Rejected: renaming `clean` (product-wide state vocabulary; docs
  now state clean = not confirmed under these mutations, never
  secure). Deferred to next round: three-build differential matrix
  (stock / fixed fork / broken fork) after the stock run.
- Juice Shop: profile (7 cells: basket, address read/write,
  complaint list, recycle, wallet + order-history isolation) and
  EXPECTED.md verdicts committed BEFORE first run (1c7fbfd);
  packaged v20.5.0 release md5 verified against official asset.
  Authenticated run DONE same day (run 3 of 3, deviations logged
  with both earlier runs kept): 2 confirmed (basket read, complaint
  list), 1 public-exposure (recycle — anonymous guard caught it),
  2 clean, 1 suspected (address write), 1 not-tested, of 7 cells
  x2. First confirmation on a real third-party app; confirmation
  rate on arbitrary real repos remains unmeasured.
- 19 new tests (weak/fixed fake real-shaped app + sabotage suite +
  per-role cookie jar).

## v16.7.0 (Dec 12, 2026) — round 7: seeded recall n=40 + BolaProof clearance

- Seeded-recall generator with pre-registered operators (40 plants,
  10 safe controls): 32/40 surfaced, misses only in the two
  expected-miss auth idioms (validate, ensureSession), controls
  0/10 false candidates. Synthetic seeded recall, not real-world.
- BolaProof rename clearance: npm/PyPI free, domains NXDOMAIN,
  no exact trademark/product hit; dry-run rename script (230
  files). Rename itself pending hackathon-entry check.
- Juice Shop pre-registration + prep: v20.5.0 clone OK, static
  253 endpoints / 1 candidate; authenticated run next.
- Outreach prep for indie Express devs (honest claims, pay probe).

## v16.6.0 (Dec 12, 2026) — round 6: state-verified write-class BOLA

- Write-class confirmation (`confirm_write_idor`): status codes never
  confirm a write. Snapshot -> owner control canary (state change
  verified by re-read, restored) -> attacker canary -> owner re-read
  decides confirmed/clean/suspected -> restore verified, outcome in
  evidence either way. DELETE variant: object gone on owner re-read =
  confirmed (sandbox disposable, no restore, stated). Sandbox-only:
  refused before any request against a live target (tested: zero
  requests sent). Wired into `discover_and_confirm(sandbox=...)`.
- Lab gained weak PUT /api/orders/:id + DELETE /api/invoices/:id and
  clean PUT /api/notes/:id; sibling sweep now catches write siblings.
- 11 new tests (fake-pool unit + lab integration): weak write
  confirmed + state restored, clean write silent, lying-200 never
  confirmed. Lab is ours/seeded — proves pipeline, not recall; no
  benchmark number changes.
- Claude round 6 applied (verified in code first): sandbox enforced
  not asserted (loopback-only host check; public host refused/raises
  pre-request), no-op snapshot stability control (background mutation
  = inconclusive), restore failure reports DIRTY + no blind retry.
  Rejected/deferred: second framework (dilutes Express claim),
  more write variants (stop extending). Next per Claude: Juice Shop
  authed run (1-day cap), seeded recall n>=30, claims ledger.
- Claims ledger (`python3 -m aegisops verify`, aegisops/verify.py):
  every headline claim -> local PASS/FAIL check or NOT-RERUN frozen
  artifact with sha256; losses are rows. README: "confirmed" defined
  once; 85.5% row moved below held-out, labeled self-selected/not
  held out; seeded 3/4 labeled n=4 not a rate. +6 tests (17 round).

## v16.5.0 (Dec 12, 2026) — Claude-loop round 5 (ship rule)

- Suppression rule fix (safety): role restriction demotes ONLY when
  plainly singleton/privileged (admin/internal); user-level role +
  object-ID stays a visible candidate with conflict recorded —
  a role check is not ownership evidence. Reason code
  `privileged-role-restricted`. 11 new tests (role + auth-name).
- Suppression re-audit of the frozen 14 (post-freeze, documented):
  13 verified safe, 0 unverified, **1 real false negative** —
  corrected from "0 confirmed FN". Addendum in
  benchmarks/held-out/RESULTS.md; original tagged result kept.
- Seeded-mutation recall (benchmarks/seeded-recall/): ownership-
  removal plants 0/12 plantable; idiom-injection plants repo-idiom
  auth 0/4 vs canonical 4/4; auth-name recognition broadened
  (verifyJWT/*Checker/validateUser/isLoggedIn; generic `validate`
  deliberately not auth) → 3/4 on same plants (dev set).
- Hand-verified 6 suspected-real + 1 re-audit finding; individual
  private disclosure drafts prepared (gitignored), nothing sent.
- Packaging: docs/SUBMISSION.md (real/measured/not), docs/
  RECORDING.md (90s static-frame script), clean-room timing ~23s
  venv+install+demo (same VM). Hard code freeze Dec 19.

## v16.4.0 (Dec 12, 2026) — Claude-loop round 4

- Public-by-design suppression: demote, never delete. Positive
  evidence only (optional-auth middleware, @public marker,
  public:true config) AND no sensitive-field references in the
  handler; route name alone never suppresses; adversarial fixture
  (public-looking route returning email/password stays a candidate,
  conflict recorded). Suppressed items stay in static reports and in
  SARIF as suppression entries with reason + evidence
  (`aegisops static <repo> --sarif`). 7 new tests.
- Held-out run: criteria/rubric/query pre-registered and committed
  before selection (benchmarks/held-out/PREREGISTRATION.md), frozen
  tag heldout-freeze-v16.4.0, 30 repos static-only. Losses first:
  15 candidates, 6/15 labeled real (suspected, unconfirmed; review
  rate 40%, Wilson CI 20-64%), 6 FP, 3 public-by-design, 24/30 repos
  zero candidates, suppression audit 0 confirmed FN / 13 unverified
  intra-role. Deviations logged in RESULTS.md; no recall claim.
- README first screen: 30-second demo with output, held-out +
  real-repo rows in honest-numbers table, SAFETY/limits links,
  sample proof bundle + static SARIF in docs/examples/ (synthetic,
  redacted).

## v16.3.0 (Dec 12, 2026) — Claude-loop round 3

- Zero-setup demo (`python3 -m aegisops demo`, aegisops/demo.py): one
  command boots a seeded app we wrote (loopback, random port,
  node:http only, no npm install), two users per role, one real BOLA
  plus decoys in the reader's blind-spot styles. Full loop candidate
  -> control -> attacker -> confirmed -> fix diff -> 5-step sandbox
  proof. Measured on our VM: time-to-first-confirmed 0.96s, decoy
  false-confirmations 0, total 4.08s. Labeled in its first output
  line as our own demo; never in benchmark tables; no target
  parameter exists, so it cannot be pointed at another host.
- Reader blind spots fixed in FP-frequency order: role middleware
  (roleAuthorization(['admin'])), ownership checks in named
  controllers (loggedUser/author shapes, frontend/backend same-name
  collision resolved toward controllers), verifyAccessToken/
  VerifyToken auth names, config-object route tables. Paired
  vulnerable/safe fixtures per blind spot; every dismissal carries an
  auditable suppressed_reason code.
- Same-20 re-run (dev set, tuned on it — no held-out claim):
  candidates 20 -> 11, false positives 17/20 -> 8/20 (remaining 8 are
  public-by-design conduit routes), 3 suspected-genuine retained.
- Static-only tier (`python3 -m aegisops static <repo>`, Action
  repo-path input): "static candidates with reasons, not confirmed",
  visibly separate section in Action summary; confirmed list always
  empty in this tier.
- 13 new tests (tests/test_round3_demo_reader.py).

## v16.2.0 (Dec 12, 2026) — Claude-loop round 2

- Credential config (aegisops/credentials.py): pre-seeded owner/attacker
  pair or bearer tokens via dict/JSON file/env; replaces registration
  guessing; secrets redacted in repr/errors. 12 new tests with bootstrap.
- Bootstrap helpers (aegisops/bootstrap.py): docker-compose / npm start /
  entry-file detection, wait-for-ready, scrubbed env (no inherited
  secrets), clear "couldn't run because X" errors.
- Action dry-run/report-only is now the default (dry-run: true); SARIF
  upload + PR comment only with dry-run: false. docs/SAFETY.md one page:
  what it sends, never does, minimal token scopes, clean-room install
  timing (venv 5.9s + pip install . 14.3s on our VM).
- Real-repo measurement (benchmarks/real-repos/RESULTS.md): 10 small
  public Express auth repos, selection fixed before analysis. Losses
  first: booted 1/10, authenticated 0/10, 20 static candidates,
  0 confirmations run, 0 confirmed. Manual audit (single reviewer):
  ~3/20 candidates look genuine (details withheld pending coordinated
  disclosure; private CANDIDATES.md is gitignored, never committed).
  Blockers: npm install timeouts via egress proxy, no MongoDB/MySQL in
  VM, reader blind spots measured and listed. Confirmation rate remains
  unmeasured — no claim made.

## v16.1.0 (Dec 12, 2026) — Claude-loop round 1

- SARIF-in verifier (aegisops/importers.py): ingest SARIF
  (Semgrep/CodeQL/Snyk), Nuclei JSONL, ZAP JSON; confirm access-control
  candidates against staging (owner control + attacker); metric with
  denominators ("% confirmed vs triaged away").
- Root action.yml: per-PR verifier/scan, SARIF upload, proof-bundle
  PR comment.
- Proof bundle hardening: victim/attacker/control + before/after +
  diff, redacted before hashing; explicit redaction leak test.
- README claim narrowing: Express end-to-end scope first sentence,
  "sandbox-verified", denominators, design-partners line, ownership
  proof = technical evidence of control, not legal authorization.
- Safety: read-only default for live targets (write-class confirmation
  sandbox-only, enforced + tested); private/metadata IP deny tested
  (metadata never lifted by lab opt-in).
- Benchmark harness: benchmarks/independent/run_all.py one command,
  raw counts + dev vs held-out split. Authenticated WebGoat rerun
  attempted, blocked at registration — documented, not claimed.
- Rejected/deferred per review: dashboard/SaaS expansion, new probes,
  MCP expansion, test-count marketing.

## v16.0.0 (Dec 12, 2026) — friend's-review release

- Root cleanup: versioned folders, old reports, self-scoring files moved to
  docs/history/ (git history preserved).
- Badges/links fixed to sableproof/aegisops (account renamed from 2t2ot).
- README slimmed to one page; wedge (finding -> PR -> retest -> proof) first.
- docs/THREAT-MODEL.md + docs/CASE-STUDY.md added.
- Safety-layer bypass + parser fuzz tests (tests/test_safety_fuzz.py).
- Packaging: pyproject [project] (pip-installable, console entry point),
  Dockerfile, release workflow (sigstore signing + CycloneDX SBOM).
  PyPI publish pending trusted-publisher registration.

## v15 (Dec 10, 2026)

- Framework-aware DOM-XSS dataflow: the `dom-xss` check now runs a
  flow-sensitive taint engine — multi-hop assignments with
  clean-reassignment kill, destructuring, template literals,
  interprocedural helper summaries (sink-param / return-taint /
  sanitizing-return), sanitizer aliases and numeric-coercion
  recognition, framework sources (router params) and sinks (React
  `dangerouslySetInnerHTML`, Vue `v-html`, Angular trust bypass +
  `[innerHTML]`, Svelte `{@html}`, jQuery HTML insertion), and
  postMessage origin-check modeling. Findings carry the full taint
  path. Eval: 18/18 weak/fixed pairs, 4/0 HTTP bundles
  (`evaluation-v15/domxss.json`); +49 tests (1391 green). Check
  count unchanged (52) — the existing check deepened. Also: demo
  benchmark harness now authorizes its loopback lab targets
  explicitly (v14 gate had silently degraded it to passive), and
  both demo twins no longer crash on operator-object credentials.
  See V15-NOTES.md.

## v14 (Dec 8, 2026)

Hardening release driven by an external security review. Every item
below was verified in code before and after the change; v14 entries
list only work actually built in this cycle.

### Cryptography (`aegisops/safety.py`)

- Credential storage upgraded from the v10 custom HMAC-XOR keystream
  (same key for encryption and MAC) to authenticated encryption:
  AES-256-GCM via the `cryptography` package (new `requirements.txt`),
  with a vendored ChaCha20-Poly1305 fallback verified against the
  RFC 8439 AEAD test vector for zero-dependency runs. Versioned v2
  envelope records the algorithm.
- HKDF-SHA256 key separation: credential-encryption key and
  audit-checkpoint key derive independently from the master keyfile.
- Legacy v1 credential blobs still decrypt and migrate to v2 on read;
  `rotate_credentials()` re-encrypts a store under a new keyfile.
- Audit log gains HMAC-signed checkpoints (head + count + timestamp,
  separate checkpoint file). A file owner who rewrites history and
  recomputes the hash chain — undetectable in v13 — now fails
  checkpoint verification; truncation is detected too.

### Authorization & network policy (PR-1 / PR-2)

- Centralized authorization engine (`aegisops/authz.py`): one
  `AuthorizationContext` gate for CLI, HTTP API, scheduler, retest,
  webhooks, and MCP. Deep probing requires in-scope context plus
  satisfied ownership; caller-supplied ownership flags are never
  trusted without stored/live verification.
- SSRF destination policy (`aegisops/netpolicy.py`): strict URL
  canonicalization, obfuscated-IP decoding, destination
  classification (metadata/loopback/private/link-local/CGNAT/…),
  DNS-rebinding defense via resolve-once + IP pinning, per-redirect
  revalidation, optional per-tenant allowlists.

### GitHub Action (`integrations/github-action/`)

- Fixed shell injection: inputs no longer interpolate into `run:`
  blocks. They pass via `env:` to a validated `run-scan.sh` (URL
  scheme allowlist, mode/fail-on allowlists, token/path format
  checks, bash arrays, every expansion quoted). Hostile-input tests
  assert no injection executes.
- Third-party actions pinned to full commit SHAs.

### Server reliability (`aegisops/server.py`)

- Scheduler no longer swallows exceptions: structured JSON logging,
  per-schedule error isolation, and an error counter surfaced on the
  new unauthenticated `/healthz` endpoint.
- `/api/run` honors `Idempotency-Key` (duplicate key replays the
  original run), enforces a per-tenant concurrency cap (default 2,
  `AEGISOPS_MAX_CONCURRENT_PER_TENANT`; excess → HTTP 429), and
  supports cancellation (`POST /api/runs/<run_id>/cancel`, honored
  between probes).

### Confidence & finding lifecycle (`aegisops/lifecycle.py`)

- Deterministic per-finding confidence (High/Medium/Low) from
  evidence signals — differential confirmation, reproducibility,
  independent signal count, bundle completeness, known
  false-positive patterns. Never LLM-derived; rubric documented in
  code.
- Stable finding fingerprints (detector + normalized target +
  normalized evidence anchor) with a per-tenant lifecycle store:
  first/last seen, seen count, `verification_state`
  (Confirmed/Unconfirmed/Inconclusive/AcceptedRisk/Resolved/Reopened),
  and regression detection (Resolved → Reopened).

### Evidence redaction (`aegisops/evidence.py`)

- Bundles redact Authorization/Cookie/Set-Cookie/X-Api-Key headers,
  Bearer/Basic credentials, JWT-shaped strings, AWS key shapes, URL
  userinfo passwords, and `api_key=`/`password=`-style assignments
  before hashing, storage, or export, using
  `<redacted:sha256:xxxxxxxx>` correlation markers.

### Docs & CI

- `SECURITY.md`, this changelog, `docs/THREAT-MODEL.md`, and ADRs
  001–003 (authorization engine, cryptography, tenant isolation).
- CI workflows: lint/type/test/pip-audit, CodeQL, gitleaks secret
  scan, Syft SBOM — all actions SHA-pinned. (Workflow files are
  written locally; pushing them requires a token with workflow
  scope, so they are not claimed as live until pushed.)

### Not in v14 (roadmap, honestly)

- Real GitHub PR creation: `prloop.py` still produces a PR *package*
  (patch + PR body + retest plan) only. A GitHub App integration is
  roadmap (see `SAAS-ROADMAP.md`), not built.
- Postgres/queue/worker hosting, dashboard redesign, billing.

## v13 (2026-12-08)

- Fixed empty-token ownership bypass: an empty/short ownership token
  no longer satisfies the well-known-file check (`token in body` was
  vacuously true). Tokens must carry the `aegisops-verify=` prefix
  plus ≥16 chars of entropy on both DNS-TXT and well-known paths.
- Replay determinism: volatile error text moved out of finding
  `evidence` into `detail`, so live and replayed runs hash
  identically.
- 1,170 tests green at tag.

## v12 (2026-12-08)

- POST/JSON injection suite (`sqli-post`, `nosqli`), 52 checks,
  environment-labeled finding counts, 1,166 tests.

## v11 (2026-12-07)

- Route discovery, SQLi/XXE/DOM-XSS/prototype-pollution probes,
  honest-claims benchmark pass (85.5% headline on weak apps), MIT
  license.

## v10 and earlier

- See `V10-NOTES.md`, `V11-NOTES.md`, `V12-NOTES.md`, `V13-NOTES.md`
  and the versioned reports in the repo root.
