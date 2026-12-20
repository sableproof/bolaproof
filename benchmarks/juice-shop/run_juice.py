"""Juice Shop authenticated BOLA run (pre-registered Dec 12).

Boots nothing itself: expects a loopback Juice Shop the operator
started (packaged release or npm start). Runs profile.json through
bolaproof.app_profile in sandbox mode and writes redacted evidence
(status/marker/hash only) to evidence.json beside this file.

Usage: python3 benchmarks/juice-shop/run_juice.py [port] [evidence-file]
Evidence defaults to evidence.json; matrix legs pass evidence-fixed.json /
evidence-broken.json so the stock leg is never overwritten.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from bolaproof import app_profile, idor  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    port = int(argv[0]) if argv else 3000
    with open(os.path.join(HERE, "profile.json"), encoding="utf-8") as fh:
        profile = json.load(fh)
    profile["base_url"] = f"http://127.0.0.1:{port}"
    ctx = idor.prove_ownership(
        idor.ProjectLink(staging_url=profile["base_url"]),
        allow_loopback_lab=True)
    result = app_profile.run_profile(profile, ctx, sandbox=True)
    out = os.path.join(HERE, argv[1] if len(argv) > 1 else "evidence.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, sort_keys=True)
    for cell in result["cells"]:
        print(f"[{cell['state']}] {cell['name']} "
              f"{cell['method']} {cell['path']}")
    print("summary:", result["summary"])
    print("setup_error:", result["setup_error"] or "none")
    print("seed_errors:", result["seed_errors"] or "none")
    print("evidence:", out, "sha256:", result["evidence_sha256"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
