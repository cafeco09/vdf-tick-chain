"""Single-authority consensus mode (matches original reference behavior)."""

from __future__ import annotations

from typing import List


class SingleAuthority:
    mode_name = "single_authority"

    def __init__(self, authority_pubkey: str):
        self.authority_pubkey = authority_pubkey
        self.banned: set[str] = set()

    def is_eligible(self, pubkey: str, tick: int, prev_vdf: bytes, validators: List[str]) -> bool:
        return pubkey == self.authority_pubkey and pubkey not in self.banned

    def choose_fork(self, a, b, prev_vdf: bytes, validators: List[str]):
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
