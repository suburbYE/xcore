"""
Memory layer: L3 semantic index + L4 episodic log.

The database here is **derived** — deleting `memory/state/memory.db` loses nothing that
cannot be rebuilt from `memory/knowledge/` (L1) and `memory/cases.db` (L2), which this
package treats as strictly read-only.
"""

from . import embed, index, recall, store  # noqa: F401

__all__ = ["embed", "index", "recall", "store"]
