"""Multi-validator consensus mode with deterministic leader election & equivocation ban."""

from __future__ import annotations

import hashlib
from typing import Dict, List, Optional, Tuple


def leader_for(tick: int, prev_vdf: bytes, validators: List[str]) -> str:
    """Deterministically selects the block leader for `tick` from `prev_vdf`."""
    if not validators:
        raise ValueError("Validator set cannot be empty")
    digest = hashlib.sha256(prev_vdf + tick.to_bytes(8, "big")).digest()
    idx = int.from_bytes(digest[:8], "big") % len(validators)
    return validators[idx]


class MultiValidator:
    mode_name = "multi_validator"

    def __init__(self, validators: List[str], max_fork_ahead: int = 5):
        self.validators = list(validators)
        self.max_fork_ahead = max_fork_ahead
        self.banned: set[str] = set()
        self._seen_blocks: Dict[Tuple[str, int], str] = {}

    def is_eligible(self, pubkey: str, tick: int, prev_vdf: bytes, validators: Optional[List[str]] = None) -> bool:
        if pubkey in self.banned:
            return False
        vset = validators if validators is not None else self.validators
        return pubkey == leader_for(tick, prev_vdf, vset)

    def record_and_check_equivocation(self, pubkey: str, tick: int, merkle_root: str) -> bool:
        """
        Records a signed block sighting. Returns True if equivocation is detected
        (same pubkey signed two different merkle_roots at the same tick_height),
        banning the validator for the session.
        """
        key = (pubkey, tick)
        existing = self._seen_blocks.get(key)
        if existing is not None and existing != merkle_root:
            self.on_equivocation(pubkey, tick)
            return True
        self._seen_blocks[key] = merkle_root
        return False

    def choose_fork(self, a, b, prev_vdf: bytes, validators: Optional[List[str]] = None):
        """
        Prefers the block produced by the elected leader for that tick.
        Rejects branches claiming more than `max_fork_ahead` ticks ahead of the other.
        """
        vset = validators if validators is not None else self.validators
        if abs(a.tick_height - b.tick_height) > self.max_fork_ahead:
            return a if a.tick_height < b.tick_height else b

        a_ok = self.is_eligible(a.validator_pubkey, a.tick_height, prev_vdf, vset)
        b_ok = self.is_eligible(b.validator_pubkey, b.tick_height, prev_vdf, vset)

        if a_ok and not b_ok:
            return a
        if b_ok and not a_ok:
            return b
        if not a_ok and not b_ok:
            return None
        return a if a.tick_height >= b.tick_height else b

    def on_equivocation(self, pubkey: str, tick: int) -> None:
        self.banned.add(pubkey)
