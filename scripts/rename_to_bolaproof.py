"""Rename BolaProof -> BolaProof. Dry-run by default.

Clearance 12 Dec 2026: npm bolaproof/bola-proof/proofbola 404,
PyPI 404, bolaproof.com/.dev/.io + getbolaproof.com NXDOMAIN,
GitHub 0 repos, web/trademark search no exact BolaProof mark
(nearest: BolaWrap, unrelated law-enforcement device). Not legal
advice. --apply rewrites text files + pyproject name; repo rename
itself is a GitHub settings/API step (redirects old URL) done
separately after hackathon-entry name check. History/credits in
docs/history and CHANGELOG are preserved untouched.
"""
import os, sys

ROOT = os.path.join(os.path.dirname(__file__), "..")
SKIP_DIRS = {".git", "node_modules", "__pycache__", "history",
             "screenshots", "preview"}
SKIP_FILES = {"CHANGELOG.md","demo-data.json","eval-results.json","recording-v12.json","bolaproof-report-v12.sarif.json","benchmark-results.json","drift-report.json"}
REPL = [("BolaProof", "BolaProof"), ("bolaproof", "bolaproof"),
        ("BOLAPROOF", "BOLAPROOF")]


def plan():
    hits = []
    for root, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            if fn in SKIP_FILES or not fn.endswith(
                    (".md", ".py", ".toml", ".yml", ".yaml", ".txt",
                     ".json", ".html")):
                continue
            p = os.path.join(root, fn)
            try:
                t = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            n = sum(t.count(a) for a, _ in REPL)
            if n:
                hits.append((os.path.relpath(p, ROOT), n))
    return hits


def main():
    hits = plan()
    total = sum(n for _, n in hits)
    print("files=%d replacements=%d" % (len(hits), total))
    for p, n in hits[:20]:
        print(" ", p, n)
    if "--apply" not in sys.argv:
        print("dry-run only; pass --apply to rewrite")
        return
    for rel, _ in hits:
        p = os.path.join(ROOT, rel)
        t = open(p, encoding="utf-8").read()
        for a, b in REPL:
            t = t.replace(a, b)
        open(p, "w").write(t)
    print("applied; rename package dir + GitHub repo separately")


if __name__ == "__main__":
    main()
