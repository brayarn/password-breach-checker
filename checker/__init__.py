"""Password breach checker: k-anonymity lookup against Pwned Passwords."""

from .core import RangeCache, analyze_strength, check_password, estimate_strength, sha1_hex, split_hash

__all__ = ["RangeCache", "analyze_strength", "check_password", "estimate_strength", "sha1_hex", "split_hash"]
__version__ = "1.0.0"
