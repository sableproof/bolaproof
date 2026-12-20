# BolaProof architecture — technical walkthrough

For the Zyrelyx technical video: tools, model, state, error handling.
No marketing claims; every statement below maps to a file in this repo.

**BolaProof is an AI-powered security engineer that finds
vulnerabilities, generates fixes, and proves they are fixed.**

## The one design rule

The model plans and explains. Deterministic tools discover, confirm,
patch, and prove. A model output can never create, upgrade, or soften
a security verdict — that is enforced in code, not in a prompt.

## Components

| layer | file | role |
|---|---|---|
| Planner | `bolaproof/orchestrator.py` | Receives the authorized target, chooses tool sequence + rationale per step. `DeterministicPlanner` is the default (no key needed); `ModelPlanner` adapts any model client `callable(payload) -> plan JSON`. |
| Plan validator | `orchestrator.validate_plan` | Rejects unknown tools, illegal order (fix/proof before confirmation, skipped steps), and any plan step carrying a verdict field (`verdict/state/confirmed/severity/...`). Rejected model plan → deterministic plan, rejection logged. |
| Tools (deterministic) | `bolaproof/idor.py` | `discover_and_confirm`: static route map + two-account differential confirmation (owner control, attacker, marker, decoys). `generate_fix`: root-cause per-object ownership patch + unified diff. `sandbox_proof`: 5 steps — attack succeeds on old build, fails on fixed build incl. mutation siblings, legitimate owner flow works, project tests pass, generated regression test passes. |
| Real-app confirmation | `bolaproof/app_profile.py` | Declarative profile (cells, roles, markers, controls) for apps we did not write; anonymous public-exposure guard, attacker positive controls, state-verified write cells. Juice Shop: 2 confirmed / 1 public-exposure / 2 clean / 1 suspected / 1 not-tested of 7 (benchmarks/juice-shop/RESULTS.md). |
| Explanation | `orchestrator.AgentRun.explain`, `bolaproof/llm.py` | Model sees finding + evidence only. Output validator rejects references (CVE/GHSA/URL) not in the input; rejection → deterministic fallback text. Source (`model`/`fallback`) is recorded. |
| MCP surface | `bolaproof/mcp_server.py` | Stdio JSON-RPC: `scan_target`, `get_findings`, `explain_finding`, `generate_fix`, `retest`, `run_agent_demo`. Deep mode is gated on verified ownership + authorization context; a bare deep request is refused. |
| Safety gates | `bolaproof/authz.py`, `safety.py`, `netpolicy.py` | Scope/ownership checks before active probing; read-only default on live targets; write-class confirmation sandbox-only and state-verified; demo/agent-demo have no target parameter at all (seeded loopback app only, tested). |

## State

One `AgentRun` per run: `{pitch, target, planner, label, events[],
verdict, verdict_source}`. Each event: `{seq, t_s, phase, tool,
rationale, status, evidence}`. `verdict` is set only from tool
results and `verdict_source` is always `"deterministic-tool"`.
`python3 -m bolaproof agent-demo --json` emits the full state log —
that JSON is the replay/audit record and what the video shows.

## Error handling (what failure looks like, honestly)

- Model plan invalid or model crashes → deterministic plan runs,
  rejection recorded as a `fallback` event. The run cannot be biased
  by a bad model.
- Model explanation invents a fact → validator rejects it,
  deterministic fallback explanation is used, rejection recorded.
- No confirmed finding → fix/proof steps are skipped, verdict
  `inconclusive`. Nothing is patched on a suspicion.
- Tool exception mid-run → `error` event with exception type,
  dependent steps not faked, verdict `inconclusive`, exit code 1.
- Proof step fails → verdict `not-proven`, never `fixed`. Success is
  claimed only when all 5 sandbox-proof steps pass and decoy
  false-confirmations are 0.
- Inconclusive confirmation cells stay labelled `suspected` /
  `not-tested` (see Juice Shop address-write and order-history) —
  never rounded up to confirmed or down to clean.

## What is NOT built yet (say this on camera if asked)

- The planner currently drives the seeded loopback demo target;
  wiring it to a general authorized staging target (profile-driven)
  is the next slice. The tool registry is the seam.
- Juice Shop legs B/C of the three-build matrix are not run yet
  (benchmarks/juice-shop/MATRIX.md); no generated fix has been
  applied to a real third-party app yet.
- End-to-end scope is Express IDOR/BOLA. Other frameworks: static
  candidates and profile confirmation only, not the full loop.
