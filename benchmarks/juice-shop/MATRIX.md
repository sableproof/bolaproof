# Juice Shop three-build differential matrix — plan & status

Point 3 of the Dec 14 five-point plan. Purpose: prove the confirmation
engine tracks ground truth in both directions — a fix flips a
confirmed cell to clean, and a deliberately introduced flaw flips a
clean cell to confirmed — with no other cell moving. Fork patches are
hand-applied test fixtures, labelled as such; they are not
BolaProof-generated fixes and must never be pitched as such.

## Legs

| leg | build | status |
|---|---|---|
| A | stock Juice Shop 20.5.0 | **DONE 13 Dec** — 2 confirmed, 1 public-exposure, 2 clean, 1 suspected, 1 not-tested of 7, each cell ×2 with controls (RESULTS.md, evidence.json) |
| B | basket-fixed fork: ownership check added to basket fetch-by-id | **DONE 21 Dec** — only basket-read flipped confirmed->clean |
| C | broken-clean-cell fork: owner scoping removed from address read | **DONE 21 Dec** — only address-read flipped clean->confirmed (after round-11 ownership-transfer fix; deviation + mechanism in RESULTS.md) |

Pre-registered expectations (in matrix.py, before B/C run):
B flips only basket-read confirmed→clean; C flips only address-read
clean→confirmed. Any other delta is a logged deviation.

Render/check the table any time, no download, nothing booted:

```bash
python3 benchmarks/juice-shop/matrix.py --check
```

## Running legs B and C (next step, needs a session with headroom)

The packaged release is already on disk: `work/juice.tgz`
(62,722,709 bytes, md5-verified 13 Dec) — **no new download needed**.
The blocker is extraction: ~17,995 files against the VM file quota
(it stopped at 9,933/17,995 on 13 Dec under wave load; the 13 Dec run
completed extraction only by deleting runtime-irrelevant
frontend/src and node_modules *.map/*.md). Do B/C on the Mac
(~/muse-labs) or in a quiet VM window, one build at a time, deleting
each extracted tree before the next:

Fixture patches are ready to apply verbatim (written Dec 16 from the
packaged build/routes sources, labelled test fixtures):
`fixtures/leg-b-basket-fixed.patch`, `fixtures/leg-c-broken-address.patch`.
`run_juice.py` now takes an evidence filename argument so legs B/C
never overwrite the stock evidence.json.

Dec 16 attempt (measured, not assumed): VM file-count quota headroom
was ~6,400 files; even a lean tree (no frontend/, no *.map, no
node_modules docs/types/tests) needs ~10,011 files, so extraction
dies with EDQUOT before build/routes lands. Mac body unreachable that
session (SSH connection closed). Legs B/C therefore remain NOT RUN —
run them on the Mac or after quota headroom recovers; do not claim
the matrix until evidence-fixed.json / evidence-broken.json exist
and `matrix.py --check` passes.

1. Extract, apply the fixture patch above, boot loopback
   (`node build/app`, PORT env), run
   `python3 benchmarks/juice-shop/run_juice.py <port>`, save output
   as `evidence-fixed.json` (leg B) / `evidence-broken.json` (leg C).
2. `python3 benchmarks/juice-shop/matrix.py --check` — deviations
   printed, exit 1. Log deviations in RESULTS.md; do not edit
   EXPECTED.md or the pre-registered flips after seeing results.
3. Only if the matrix is green: generated-fix attempt on the basket
   cell (backlog item 1) — that is the first real-app fix claim, and
   it waits for this matrix.
