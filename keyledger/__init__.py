"""KeyLedger — post-quantum readiness inventory for keys and certificates."""

from __future__ import annotations

__version__ = "0.1.1"
__all__ = ["__version__", "scan", "Inventory"]


def __getattr__(name):
    """Lazy re-exports keep ``import keyledger`` cheap and cycle-free."""
    if name == "scan":
        from .inventory import scan

        return scan
    if name == "Inventory":
        from .model import Inventory

        return Inventory
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
