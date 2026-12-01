"""Set operations on IP ranges."""

from .core import contains, diff, info, merge, overlaps, parse_networks, split, subtract

__all__ = ["contains", "diff", "info", "merge", "overlaps", "parse_networks", "split", "subtract"]
__version__ = "0.1.0"
