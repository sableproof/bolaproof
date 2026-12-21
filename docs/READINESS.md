# Readiness checklist — BolaProof (Dec 20, 2026)

Deadlines: SLAY Dec 26 (edit close Dec 25), Zyrelyx Dec 31.
Owner for all remaining items: Muse unless marked ashly.

## Missing audit (Dec 20) → status
- [x] Name collision (AegisOps) — renamed to **BolaProof** Dec 20:
  package dir, pyproject, README, docs, CI, Action, badges/links,
  class `BolaProofAgent` (compat alias kept), env vars, Dockerfile.
  Historical docs/CHANGELOG/raw evidence keep the old name where they
  record past runs. Clearance re-verified Dec 20: GitHub
  sableproof/bolaproof 404, PyPI bolaproof 404, npm bolaproof 404
  (Dec 12 check also: domains NXDOMAIN, no exact trademark hit,
  nearest BolaWrap unrelated; not legal advice).
- [x] Version bump 16.11.0 → 16.12.0 for the rename release.
- [x] GitHub repo renamed sableproof/aegisops → sableproof/bolaproof
  Dec 20 (old URL redirects; Pages URL sableproof.github.io/bolaproof/).
- [ ] CI workflow files still reference old package name: push token
  lacks `workflow` scope, so workflow edits are rejected. A minimal
  `aegisops/` shim package keeps old CI green. Fix: ashly re-auths gh
  with workflow scope (or edits workflows in GitHub UI), then apply
  bolaproof names in ci/codeql/sbom, add juice-matrix workflow from
  docs/juice-matrix-workflow.yml, delete shim.
- [x] Juice Shop legs B/C + stock rerun on current build — DONE Dec 21 locally (round 11), matrix --check exit 0; workflow route no longer needed for this. Was: — workflow
  `docs/juice-matrix-workflow.yml` prepared Dec 20 (move to
  .github/workflows/ once workflow scope available) (hosted runner,
  md5-verified 20.5.0, pre-registered flips in matrix.py). Run it,
  read evidence, commit evidence-fixed/broken/stock-current JSON,
  update MATRIX.md/RESULTS.md/README counts only with proven numbers.
  Dec 13 counts remain labelled v16.8 two-account until then.
- [x] Refusal demo script/assets prepared: docs/REFUSAL-DEMO.md
  (commands verified Dec 20; ownership lines caveated there).
- [ ] Refusal demo clip record + ashly preview/approval (media gate)
  before any upload. Owner: ashly approval.
- [x] ≤3-min demo script current: docs/DEMO-3MIN.md (renamed,
  `python3 -m bolaproof agent-demo`).
- [ ] Devpost pages (SLAY/Zyrelyx) still titled AegisOps — update
  title/text/links to BolaProof + new repo/Pages URLs. Text prep:
  docs/SUBMISSION.md and submissions/SLAY-v11.md / ZYRELYX-v11.md
  already renamed in-repo; paste from those. Browser update needs
  Devpost login session.
- [ ] Full test suite green on rename build + CI green on push.
- [ ] SLAY final sync Dec 24; Zyrelyx final sync Dec 30.
- [ ] PyPI trusted-publisher registration (hands item, ashly) —
  only if publishing to PyPI; name verified free Dec 20.

## Honest-claims guardrails (unchanged)
Seeded demo proves pipeline, not recall. Juice Shop is a dev set,
counts not rates. No real-world recall/confirmation-rate claim.
Fixture patches are hand-applied test fixtures, never generated fixes.
