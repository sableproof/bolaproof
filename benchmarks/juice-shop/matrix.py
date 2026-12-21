#!/usr/bin/env python3
"""Juice Shop three-build differential matrix (point 3 of Dec 14 plan).

Builds: (A) stock 20.5.0 — DONE 13 Dec, evidence.json in this dir;
(B) basket-fixed fork — hand-applied ownership check on the basket
route, labelled test fixture, NOT an BolaProof-generated fix;
(C) deliberately-broken fork — ownership check removed from a cell
that is clean on stock (address-read), labelled test fixture.

Expected flips (pre-registered here, before B/C run):
- B: basket-read confirmed -> clean; every other cell unchanged.
- C: address-read clean -> confirmed; every other cell unchanged.
Any other delta is a deviation to log, not to explain away.

This script needs no download and boots nothing: it validates the
stock evidence leg and renders the 7x3 table, filling B/C columns
from evidence-fixed.json / evidence-broken.json when those runs exist
(same schema as evidence.json, produced by run_juice.py against the
fork builds). Missing legs render as NOT RUN — never as passes.

Run: python3 benchmarks/juice-shop/matrix.py [--check]
--check exits 1 if the stock leg disagrees with RESULTS.md counts or
a present B/C leg violates its pre-registered flip.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LEGS = [("A stock (current engine, Dec 21)", "evidence-stock-current.json"),
        ("B basket-fixed fork (fixture)", "evidence-fixed.json"),
        ("C broken-clean-cell fork (fixture)", "evidence-broken.json")]
# Dec 21 current-engine stock rerun: 3 confirmed (basket-read,
# address-write via ownership transfer, complaint-list),
# 1 public-exposure, 2 clean, 1 not-tested, of 7. The Dec 13
# two-account evidence.json (2/1/2/1/1) stays as historical record;
# address-write moved suspected->confirmed by the round-11
# ownership-transfer adjudication, mechanism in RESULTS.md.
STOCK_EXPECTED = {"confirmed": 3, "public-exposure": 1, "clean": 2,
                  "not-tested": 1}
FLIPS = {"B": {"basket-read": ("confirmed", "clean")},
         "C": {"address-read": ("clean", "confirmed")}}


def load_leg(fname):
    path = os.path.join(HERE, fname)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return {c["name"]: c["state"] for c in data["cells"]}


def check(legs):
    problems = []
    stock = legs["A"]
    if stock is None:
        return ["stock leg evidence.json missing"]
    counts = {}
    for state in stock.values():
        counts[state] = counts.get(state, 0) + 1
    if counts != STOCK_EXPECTED:
        problems.append(f"stock counts {counts} != RESULTS.md "
                        f"{STOCK_EXPECTED}")
    for leg, flips in FLIPS.items():
        cells = legs.get(leg)
        if cells is None:
            continue  # NOT RUN is honest, not a failure of --check
        for name, stock_state in stock.items():
            want = flips.get(name, (stock_state, stock_state))[1]
            if cells.get(name) != want:
                problems.append(
                    f"leg {leg} cell {name}: got {cells.get(name)}, "
                    f"pre-registered {want}")
    return problems


def main(argv=None):
    argv = list(argv if argv is not None else sys.argv[1:])
    legs = {label.split()[0]: load_leg(fname) for label, fname in LEGS}
    cells = sorted(legs["A"]) if legs["A"] else []
    print("| cell | " + " | ".join(label for label, _ in LEGS) + " |")
    print("|" + "---|" * (len(LEGS) + 1))
    for name in cells:
        row = [name] + [
            (legs[label.split()[0]] or {}).get(name, "NOT RUN")
            for label, _ in LEGS]
        print("| " + " | ".join(row) + " |")
    for label, fname in LEGS:
        state = "present" if legs[label.split()[0]] else "NOT RUN"
        print(f"leg {label}: {state} ({fname})")
    problems = check(legs)
    for p in problems:
        print(f"DEVIATION: {p}")
    if "--check" in argv:
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
