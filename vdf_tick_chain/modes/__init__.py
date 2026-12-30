"""Consensus mode strategy definitions."""

from .single_authority import SingleAuthority
from .multi_validator import MultiValidator, leader_for

__all__ = ["SingleAuthority", "MultiValidator", "leader_for"]
