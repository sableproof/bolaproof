"""Shim: see aegisops/__init__.py. Use bolaproof.agent."""
from bolaproof.agent import *  # noqa: F401,F403
from bolaproof.agent import BolaProofAgent, main  # noqa: F401

if __name__ == "__main__":
    raise SystemExit(main())
