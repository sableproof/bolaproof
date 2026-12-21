# Juice Shop prep result (12 Dec 2026)

Losses first: authenticated run NOT yet executed. Prep done same
day: shallow clone v20.5.0 succeeded (55MB, prior EDQUOT blocker
gone), static reader over the tree: 253 endpoints read, 1 static
candidate (DELETE /rest/passkey/credentials/:id), 0 suppressed —
the reader sees routes but Juice Shop auth is JWT middleware
shapes it mostly does not link, so static tier is weak here;
dynamic two-account confirmation per PREREGISTRATION.md is the
real test. Clone deleted after capture. Next step: npm install
+ boot loopback + register two accounts + pre-registered basket/
address/wallet cells ×2 with controls.

## Round 8 update (13 Dec 2026)

Losses first: authenticated run STILL not executed. What changed:
declarative profile engine shipped (bolaproof/app_profile.py, 18
tests incl. sabotage suite), profile.json (7 cells, attacker
positive controls, anonymous public-exposure guard) and EXPECTED.md
expected verdicts committed before first run (1c7fbfd). Packaged
release juice-shop-20.5.0_node24_linux_x64.tgz downloaded
(62,722,709 bytes, md5 a2601b603b820be00f226cc40fcaab28 = official
.md5 asset; sha256 555199de...). Blocker: VM file quota under
parallel bug-bounty wave load stopped extraction at 9,933/17,995
files; resume with `tar xzf juice.tgz --skip-old-files` in work/,
then `node build/app` (PORT env) and
`python3 benchmarks/juice-shop/run_juice.py <port>`.
Route facts verified from source before the run (dev set, not
held-out): basket/recycle fetch by id without ownership; address
read is owner-scoped (400); complaint object route is denyAll so
the cell is the authorized list; wallet balance is token-scoped and
top-up needs a card paymentId; order-history has no seeded order
(checkout PDF side effects out of scope) so that cell is expected
not-tested. Next: stock run, then three-build differential matrix
(Claude round 8) with hand-applied fork patches labelled fixtures.

## Authenticated run — DONE (13 Dec 2026, run 3 of 3)

Losses first: 1 of 7 cells not-tested (order-history, no seeded
order, as expected), 1 suspected (address-write: attacker PUT
returned success but owner state unchanged, restore verified —
needs manual adjudication, not claimed), 1 public-exposure
(recycle-read: anonymous client also sees the object, so the
engine classified it public-by-design exposure, not BOLA — the
round-8 anonymous guard earning its keep).

Counts (dev set, profile written after source inspection; counts
not rates; excluded from weak-apps figures): **2 confirmed,
1 public-exposure, 2 clean, 1 suspected, 1 not-tested, of 7**,
each cell x2 with owner control + attacker positive control.
Confirmed: basket-read (attacker read owner's basket, owner
UserId marker, anonymous 401) and complaint-list (attacker list
contained owner's canary complaint, anonymous 401). Clean:
address-read (attacker 400) and wallet-isolation. Against
EXPECTED.md: 5/7 exact, address-write inside the expected
suspected-or-confirmed range, recycle-read better classified
than expected. Evidence: evidence.json sha256
d1d1742f73937382f9ef8160265820817a893352e4c7721a53895c86a4112858
(70 requests, status/marker/hash only). This is the first
confirmation on a real third-party app; confirmation rate on
arbitrary real repos remains unmeasured (boot bottleneck stands).

Deviations, both earlier runs kept (evidence-run1.json,
evidence-run2.json): run 1 — address seed timed out under wave
load (status 0, cascade not-tested) and whoami capture failed
(Juice Shop whoami reads the `token` cookie, not the Bearer
header; login sets no cookie, the frontend does). Engine gained
per-role isolated cookie jar + profile `cookie_name` synthesis
and 30s transport timeout. Run 2 — recycle marker wrong (POST
ignores addressId, AddressId stays null); marker changed to the
object id with attacker positive control on its own recycle.
Expected verdicts were not changed after any run. Extraction
completed by deleting frontend/src and node_modules *.map/*.md
(runtime-irrelevant) to fit VM file quota; server booted
loopback :3100, stopped after the run.

## Three-build matrix — DONE (21 Dec 2026, round 11)

Legs B/C ran locally (VM file-quota headroom recovered: >=14,000
files probed; lean extraction 11,784 files, md5-verified tgz
unchanged). Same extracted tree sequentially, fresh sqlite per leg,
fixture patches applied verbatim (patch files lack hunk line
numbers, so applied by exact-string insertion, syntax-checked).

Deviation found and fixed first: leg C flipped TWO cells
(address-read clean->confirmed as pre-registered, plus
address-write suspected->confirmed). A/B/A reruns proved the GET
fixture caused the write flip. Mechanism, verified in source:
PUT /api/Addresss/:id runs appendUserId() then a generic finale
update by id, so a non-owner write stamps the writer as owner;
the owner-scoped re-read then denies the real owner, and the
engine read "state unchanged" = suspected on stock. That was an
engine false-suspected, not a fixture side effect. Round 11 fix:
when the owner re-read is denied after a non-owner write, check
the writer's own re-read for the unique attempt canary
(reason two-nonowners-agree-ownership-transfer); sabotage tests
pin denied-write=clean and canary-absent=never-confirmed.

All three legs rerun with the fixed engine (evidence-*.json,
matrix.py --check exit 0): stock 3 confirmed (basket-read,
address-write, complaint-list), 1 public-exposure, 2 clean,
1 not-tested of 7; leg B flips only basket-read confirmed->clean;
leg C flips only address-read clean->confirmed. No other cell
moved in either direction. Dec 13 counts remain the historical
two-account record; address-write suspected->confirmed is the
round-11 adjudication change, not a Juice Shop change.
