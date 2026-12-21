# BolaProof

> Hackathon project by sableproof (Express IDOR/BOLA confirmation).
> Renamed from AegisOps on Dec 20, 2026 (name collision with an
> unrelated project); historical docs/CHANGELOG keep the old name
> where they record past runs. Judge this repo on its evidence.

**BolaProof is an AI-powered security engineer that finds vulnerabilities, generates fixes, and proves they are fixed.**

That sentence is the whole pitch; the demo below is the proof. Scope
today, stated plainly: Express-first IDOR/BOLA end-to-end (code map →
confirmation → root-cause fix → 5-step sandbox proof → PR package),
plus a declarative profile engine that confirmed BOLA cells on a real
third-party app (Juice Shop, see benchmarks/juice-shop/RESULTS.md).
Other frameworks are not yet supported end-to-end. It also imports SARIF/Nuclei/ZAP findings and confirms
the access-control candidates against a staging target you control, so scanner
noise is triaged away with evidence instead of argued about. Early,
benchmarked, and looking for design partners.

Every finding ships reproducible evidence: raw request, raw response, a curl
command, and a hash-chained manifest. Read-only is the default for live
targets; write-class confirmation runs sandbox-only and is
state-verified (snapshot → owner control canary → attacker canary →
owner re-read → restore), never status-code-only.

![BolaProof verify loop](screenshots/06-verify-loop.png)

[![CI](https://github.com/sableproof/bolaproof/actions/workflows/ci.yml/badge.svg)](https://github.com/sableproof/bolaproof/actions/workflows/ci.yml)
[![CodeQL](https://github.com/sableproof/bolaproof/actions/workflows/codeql.yml/badge.svg)](https://github.com/sableproof/bolaproof/actions/workflows/codeql.yml)
![Python](https://img.shields.io/badge/Python-stdlib%20only-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

- **Live demo (Judge Mode):** https://sableproof.github.io/bolaproof/
- **Repository:** https://github.com/sableproof/bolaproof

## 30-second demo

```bash
python3 -m bolaproof agent-demo   # agent loop: plan -> investigate -> fix -> prove
python3 -m bolaproof demo         # same loop, plain output
```
```text
BolaProof demo — seeded app written by us, loopback only; proves the pipeline, not real-world recall
[confirmed] IDOR/BOLA: GET /api/orders/:id — owner alice -> 200; attacker bob -> 200 (owner marker leaked)
[suppressed:ownership-check-in-controller] GET /api/notes/:id
[decoy clean] GET /api/docs/:id
sandbox proof: 5/5 steps pass; decoy false-confirmations: 0; total ~4s
```
The demo app is ours and seeded; it proves the loop, not real-world
recall, and its numbers are in no benchmark table. It has no target
parameter, so it cannot be pointed at another host (tested in CI).
Sample outputs: [proof bundle](docs/examples/sample-proof-bundle.md) ·
[static SARIF](docs/examples/sample-static.sarif.json).
Safety/limits first: [docs/SAFETY.md](docs/SAFETY.md) ·
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Quickstart (< 1 minute)

```bash
git clone https://github.com/sableproof/bolaproof && cd bolaproof
python3 -m bolaproof demo                # zero-setup: seeded demo app we wrote, full IDOR loop in seconds (loopback only)
python3 -m bolaproof static <repo>       # static-only tier: candidates with reasons, not confirmed
python3 -m bolaproof profile <profile.json> --sandbox  # declarative BOLA confirmation vs a loopback app you run
python3 demo/run_demo.py                 # full loop on loopback weak/fixed twins
python3 -m bolaproof.agent https://your-own-site --safe        # passive checks only
python3 -m unittest discover tests       # test suite
```

Zero dependencies — Python 3.12 stdlib only. Deep (active) mode requires
ownership verification (`--require-ownership`); run it only against systems
you own or are explicitly authorized to test. Exit codes: `0` clean,
`1` findings at/above `--fail-on <severity>`, `2` usage error.
Formats: `json|md|html|sarif`.

## The wedge: finding → PR → retest → proof

Scanners stop at a list. BolaProof is built around the loop after the list:

1. **Finding** — differential/canary evidence, never status codes alone;
   inconclusive checks are labeled inconclusive, never guessed.
2. **PR** — apply-ready `.patch`, hardened configs, SARIF, and a PR package
   with before/after evidence (`bolaproof/prloop.py`).
3. **Retest** — re-probes the fixed deployment; resolved/open/new diff.
4. **Proof** — mutation-tests its own fixes (encoding/case/order siblings)
   and publishes the survival count; evidence bundles are hash-chained.

Everything else — SaaS core, Jira payloads, MCP server, compliance mapping,
estate mode, trust badge — is an extension around that loop, documented in
[docs/](docs/) and [PLUGINS.md](PLUGINS.md), not the main pitch.

## Honest numbers (losses included)

**"Confirmed"** means: reproduced on a running app you or a user
supplied, in a sandbox, with an owner control and a state re-read.
In the profile engine it additionally requires two unrelated
non-owner accounts (attacker + bystander) to agree — an
attacker-only leak may be an explicit share, so it is suspected,
and clean means both non-owners were denied (added Dec 18; Juice Shop rerun under it Dec 21, see table).
Anything else is suspected / clean / not-tested. Full claims ledger:
`python3 -m bolaproof verify` (local checks PASS/FAIL; frozen-artifact
rows marked NOT-RERUN with hashes).

Full methodology and raw hashes: [BENCHMARK.md](BENCHMARK.md),
[COMPARISON.md](COMPARISON.md).

| Measurement | Result |
|---|---|
| Fixed twin (false-positive proof) | **0 findings** |
| 50 real sites (passive checks only; hygiene checks, not the BOLA wedge) | precision 98.23% (333 TP / 6 FP, adjudicated). Recall on real sites is not measurable and is **not claimed** |
| Seeded estate (our own — sanity gate, not evidence) | 62/63 detected (98.4% of our own seeded estate — circular, never a headline) |
| Held-out static run (30 pre-registered Express repos, Dec 12; **spent** — a rule changed after its re-audit, labels are author-only) | 15 candidates, **6/15 labeled real-suspected by the author** (unconfirmed; candidate review rate 40%, Wilson 95% CI 20–64%), 6 FP, 3 public-by-design; 24/30 repos zero candidates. No recall claim. [benchmarks/held-out/RESULTS.md](benchmarks/held-out/RESULTS.md) |
| Seeded recall (12 zero-candidate repos, Dec 12) | idiom auth names **0/4 surfaced before fix, 3/4 after** (dev set), canonical 4/4; ownership-removal plants 0/12 plantable. Seeded, not real-world recall. [benchmarks/seeded-recall/RESULTS.md](benchmarks/seeded-recall/RESULTS.md) |
| Suppression re-audit (14 items, post-freeze) | **1/14 false negative found and rule fixed**: user-level role no longer demotes; only admin/internal-only does |
| Real-repo boot measurement (10 repos, Dec 12) | booted 1/10, authenticated 0/10, 20 candidates, **0 confirmed** — confirmation rate on real apps still unmeasured. [benchmarks/real-repos/RESULTS.md](benchmarks/real-repos/RESULTS.md) |
| Juice Shop authenticated BOLA (Dec 21, dev set, current engine) | **3 confirmed** (basket read, address write via ownership transfer, complaint list), 1 public-exposure (recycle, anonymous-visible), 2 clean, 1 not-tested, of 7 pre-registered cells (each cell run twice, counts never a rate), three accounts (owner/attacker/bystander must agree). Three-build differential matrix DONE Dec 21: basket-fixed fork flips only basket-read confirmed->clean, broken fork flips only address-read clean->confirmed, no other cell moved (`matrix.py --check` exit 0). Dec 13 two-account counts (2 confirmed, 1 suspected) are the historical record; address-write suspected->confirmed is the round-11 ownership-transfer adjudication fix, mechanism in RESULTS.md. Cells chosen by us from Juice Shop's public challenge set — pre-registration proves no post-hoc cell picking, not blindness. [benchmarks/juice-shop/RESULTS.md](benchmarks/juice-shop/RESULTS.md) |
| Weak apps (local, active; self-selected, not held out; **earlier detector era**, not the current confirmation engine) | recall 85.5% (236/276), precision 99.6%, 8 intentionally vulnerable apps we did not build — misses ~1 in 7 seeded issues. Historical detector number; the confirmation engine's real-repo record is the 0-confirmed row above |
| Demo estate | 67 findings with OSV data; 63 without (5 OSV advisories close by upgrading packages, shown open, never hidden) |

Independent head-to-head (Dec 12, 2026; losses first, reproducible script
in [benchmarks/independent/](benchmarks/independent/RESULTS.md)): on
unauthenticated WebGoat 2023.4, BolaProof found 7 (6 header/hygiene + 1
critical unauthenticated `/actuator/env`, manually verified) and **missed
everything behind auth** — 0 injection/auth findings. Nuclei (6,516
templates, low+) found **0**, missing the actuator exposure too. Juice
Shop/DVWA/NodeGoat/crAPI runs were blocked (VM file quota, no
MongoDB/Docker) and are documented as blockers, not results. No recall
claim is made from this run. DOM-XSS analysis is static (no JS execution,
no cross-file module resolution).

## Safety

Safe Mode (passive checks only, zero attack-shaped requests) is the default.
Deep Mode unlocks behind ownership verification — which is technical
evidence of control over the target, not legal authorization; you still need
the right to test. Read-only confirmation is the default for live targets;
write-class (POST/PUT/PATCH/DELETE) confirmation is sandbox-only. Private
and cloud-metadata IPs are denied by default (explicit lab opt-in lifts
private ranges, never metadata). Scope allowlist, per-target rate limiting,
hash-chained audit log, kill switch. Threat model for the tool itself:
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Docs

- [BENCHMARK.md](BENCHMARK.md) — methodology, adjudication, reproducibility
- [COMPARISON.md](COMPARISON.md) — fair comparison with other scanners
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) — security of the tool itself
- [docs/CASE-STUDY.md](docs/CASE-STUDY.md) — real responsible disclosures
- [docs/SAFETY.md](docs/SAFETY.md) — what it sends, what it never does, minimal token scopes
- [benchmarks/held-out/](benchmarks/held-out/RESULTS.md) — pre-registered held-out run, losses first
- [INTEGRATIONS.md](INTEGRATIONS.md) · [PLUGINS.md](PLUGINS.md) · [SECURITY.md](SECURITY.md)
- [docs/history/](docs/history/) — version notes and old reports (v7–v15)

Built solo by ashly for SLAY HACKS and Zyrelyx Global AI. MIT — [LICENSE](LICENSE).
