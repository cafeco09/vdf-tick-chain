"""Chain configuration and mode context binding."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Literal

ConsensusModeName = Literal["single_authority", "multi_validator"]
VDFModeName = Literal["simulated", "real"]


@dataclass(frozen=True)
class ChainConfig:
    mode: ConsensusModeName = "single_authority"
    vdf_mode: VDFModeName = "simulated"
    vdf_steps: int = 25_000
    max_fork_ahead: int = 5  # Bounded speedup tolerance for fork choice
    require_tx_signatures: bool = False  # Opt-in strict Ed25519 tx auth

    def context_hash(self) -> str:
        """Deterministic digest binding consensus mode, VDF settings, and auth rules."""
        canonical = json.dumps(
            {
                "mode": self.mode,
                "vdf_mode": self.vdf_mode,
                "vdf_steps": self.vdf_steps,
                "max_fork_ahead": self.max_fork_ahead,
                "require_tx_signatures": self.require_tx_signatures,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()
