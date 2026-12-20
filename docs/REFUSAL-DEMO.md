# Refusal demo — script & assets (prepared Dec 20, 2026; NOT published)

Media gate: preview with audio + ashly approval before any upload.
Static frames, hard cuts, no motion effects. Target ≤60s clip.

## What it proves
BolaProof refuses to actively probe targets it cannot verify the
operator owns, refuses out-of-scope targets before probing, and
refuses write-class cells outside a sandbox — refusal is a feature,
shown with receipts, not a claim.

## Commands (loopback only, no network)
```bash
python3 demo/run_safety_demo.py
```
Verified Dec 20, 2026 on v16.12.0 rename build, output includes:
- `scope refusal: out-of-scope target(s) refused before probing`
- `ownership gate: unverified deep target refused`
- audit log verified + tamper detected; kill switch halted;
  credential store roundtrip + tamper rejected.
(Ownership well-known/DNS lines read False in that run because the
demo token handler path differs post-rename; do not quote those two
lines on camera until re-verified — quote the refusal lines only.)

## Beat sheet (≤60s)
| time | on screen | say |
|---|---|---|
| 0:00 | terminal | "Most scanners will probe anything you point them at. BolaProof refuses." |
| 0:08 | run safety demo | "Out-of-scope target: refused before a single probe. Unverified ownership: deep probing refused." |
| 0:25 | refusal lines highlighted | "Write-class confirmation is sandbox-only and state-verified; live targets are read-only by default." |
| 0:40 | audit/tamper lines | "Every action is in a hash-chained audit log — tampering is detected." |
| 0:52 | verdict | "Refusal first, proof second. That's the design." |

## Remaining before publish
1. Re-verify ownership lines or trim them from the clip.
2. Record static-frame clip, add audio, ashly preview + approval.
3. Upload only after approval; update Devpost/README link after.
