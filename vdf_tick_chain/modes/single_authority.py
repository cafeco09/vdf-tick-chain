"""Single-authority consensus mode (matches original reference behavior)."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple


class SingleAuthority:
    mode_name = "single_authority"

    def __init__(self, authority_pubkey: str):
        self.authority_pubkey = authority_pubkey
        self.banned: set[str] = set()
        # (pubkey, tick_height) -> merkle_root seen first
        self._seen_blocks: Dict[Tuple[str, int], str] = {}

    def is_eligible(
        self,
        pubkey: str,
        tick: int,
        prev_vdf: bytes,
        validators: Optional[List[str]] = None,
    ) -> bool:
        return pubkey == self.authority_pubkey and pubkey not in self.banned

    def record_and_check_equivocation(self, pubkey: str, tick: int, merkle_root: str) -> bool:
        """
        Records a signed block sighting. Returns True if the same pubkey signed
        two different merkle_roots at the same tick_height, banning it for the session.
        """
        key = (pubkey, tick)
        existing = self._seen_blocks.get(key)
        if existing is not None and existing != merkle_root:
            self.on_equivocation(pubkey, tick)
            return True
        self._seen_blocks[key] = merkle_root
        return False

    def choose_fork(
        self,
        a,
        b,
        prev_vdf: bytes,
        validators: Optional[List[str]] = None,
    ):
        a_ok = self.is_eligible(a.validator_pubkey, a.tick_height, prev_vdf, validators)
        b_ok = self.is_eligible(b.validator_pubkey, b.tick_height, prev_vdf, validators)
        if a_ok and not b_ok:
            return a
        if b_ok and not a_ok:
            return b
        if a_ok and b_ok:
            return a if a.tick_height >= b.tick_height else b
        return None

    def on_equivocation(self, pubkey: str, tick: int) -> None:
        self.banned.add(pubkey)
