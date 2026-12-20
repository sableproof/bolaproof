"""Back-compat shim: project renamed AegisOps -> BolaProof Dec 20, 2026.

Kept so CI workflows that still reference the old package name keep
passing until they can be updated (token lacks workflow scope).
New code must import bolaproof.
"""
from bolaproof import *  # noqa: F401,F403
