"""Test package marker.

Sets the explicit authorized-lab loopback flag for unittest-discover
runs (pytest runs get the same policy from tests/conftest.py). The
suite's servers are local lab targets on 127.0.0.1; production
defaults block loopback (see bolaproof/netpolicy.py).
"""
import os

os.environ.setdefault("BOLAPROOF_ALLOW_LOOPBACK_LAB", "1")
