# The ≤3-minute demo — script & runner

Point 2 of the Dec 14 plan. One command, no setup, no network:

```bash
python3 -m bolaproof agent-demo          # narrated agent loop (~2s)
python3 -m bolaproof agent-demo --json   # full structured state log
```

Measured on this VM 14 Dec: full loop 1.63s, proof 5/5, decoy
false-confirmations 0. The app is seeded and written by us (loopback
only) — say so on camera; it proves the loop, not real-world recall.
The real-app evidence is Juice Shop (RESULTS.md), shown after.

## Beat sheet (target 2:30, hard cap 3:00)

| time | on screen | say |
|---|---|---|
| 0:00 | terminal, empty | "BolaProof is an AI-powered security engineer that finds vulnerabilities, generates fixes, and proves they are fixed." |
| 0:10 | run `python3 -m bolaproof agent-demo` | "One command. The agent plans its tools first — investigate, fix, prove — and the plan is validated before anything runs." |
| 0:25 | `[plan]` + `[investigate]` lines | "It maps the routes and confirms with two accounts: owner Alice reads her order, attacker Bob reads it too — marker leaked. That's a confirmed BOLA. The three decoy routes with real ownership checks stay clean; zero false confirmations." |
| 0:55 | `[explain]` line | "The explanation is bound to the evidence. If a model phrases it, a validator rejects anything the evidence doesn't support — the model can never invent a finding." |
| 1:15 | `[fix]` diff | "It generates the root-cause patch — a per-object ownership check — and shows the diff before applying anything." |
| 1:40 | `[prove]` line | "Then it applies the patch in a sandbox and retests: before, Bob got Alice's order; after, he's blocked, Alice still works, project tests and the generated regression test pass. Five of five." |
| 2:05 | `[verdict] fixed-and-proven` | "Verdict comes from the deterministic proof tool, not the model. If any step failed, it would say not-proven." |
| 2:15 | Juice Shop RESULTS.md counts | "Same confirmation engine on a real app we didn't write — OWASP Juice Shop: 2 confirmed, 2 clean, 1 public-exposure correctly not called BOLA, 1 suspected, 1 not-tested, of 7. Counts, not rates." |
| 2:30 | architecture (docs/ARCHITECTURE.md) | "Model plans and explains; deterministic tools decide. That's the whole design." |

## Rules

- Open with exactly the pitch sentence; no 39-probes / SaaS /
  compliance / MCP opener (MCP is a surface, mentioned only if asked).
- Static frames, hard cuts, no motion effects; preview with audio
  approved before any upload (standing media gate).
- Never claim the demo app is a real target, and never quote seeded
  numbers as recall. Juice Shop counts are a dev set, labelled so.
