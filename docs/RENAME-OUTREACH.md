# Rename + outreach plan (Dec 12)

## Collision evidence
"BolaProof" collides: RepoCloud lists an Apache-2.0 AI security operations workbench named BolaProof (227 stars), plus Aegis AI Ops (aegisplatform.ai) and other Aegis security products. Rename is justified.

Candidate check 12 Dec 2026 (PyPI JSON status / GitHub repo-name search count):
- **bolaproof** — PyPI 404 (free), GitHub 0 — cleanest, says exactly what it proves (BOLA, with proof)
- bola-sentry — PyPI 404, GitHub 0
- proofbola — PyPI 404, GitHub 0
- authzproof — PyPI 404, GitHub 1
- ownerproof — PyPI 404, GitHub 1
- accessproof — GitHub 20; scopelock — PyPI taken, GitHub 56 (reject)

Recommendation: **BolaProof**. Not executed yet: rename touches GitHub repo, package name, Action, docs, hackathon submissions (SLAY/Zyrelyx entries under BolaProof) — do it in one commit + repo rename (GitHub redirects old URL) after Claude round confirms, before 19 Dec freeze. Trademark: no formal search done; name is descriptive/coined, low risk, not legal advice.

## Outreach (ashly authorized direct contact)
Ethical rules: opt-in only, one message, no follow-up spam, honest claims (Express BOLA, suspected→confirmed→verified fix; confirmation rate on real apps unmeasured), free trial, ask: (1) trial experience, (2) would you pay, (3) how much/month.
Targets: small Express app owners (GitHub, public contact), indie hackers, beginner dev communities, small bug-bounty program owners. Never contact maintainers of repos with undisclosed suspected findings about the product.
Template: short intro, one-line claim with denominators, demo command `python3 -m bolaproof demo`, ask for 15-min trial feedback + pay question, explicit "no reply = no follow-up".
Status: templates/list criteria ready; no one contacted yet — sending needs a mail/browser route from parent (Gmail on Mac / cloud), report contacts+replies as they happen.

Round 7 clearance: npm 404 x3, domains NXDOMAIN, trademark/web search no exact BolaProof (nearest BolaWrap unrelated). Script: scripts/rename_to_bolaproof.py dry-run 230 files/2303 replacements.
