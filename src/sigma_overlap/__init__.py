"""Find Sigma rules that are completely inside another rule, with a proof or a counterexample."""

from sigma_overlap.overlap import Overlap, Result, find
from sigma_overlap.proof import proves

__version__ = "0.1.0"
__all__ = ["Overlap", "Result", "find", "proves"]
