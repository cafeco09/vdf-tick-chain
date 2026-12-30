"""VDF interface with quarantined simulation mode."""

from __future__ import annotations

import hashlib


def compute_vdf_simulated(seed: str, steps: int = 25_000) -> str:
    """
    SIMULATED VDF (iterative SHA-256).
    NOT fork-choice-safe in production: lacks succinct verification and ASIC resistance.
    """
    val = seed.encode("utf-8")
    for _ in range(steps):
        val = hashlib.sha256(val).digest()
    return val.hex()


def _require_chiavdf():
    try:
        import chiavdf  # type: ignore
        return chiavdf
    except ImportError as exc:
        raise RuntimeError(
            "VDF_MODE='real' requires 'chiavdf' to be installed. "
            "Refusing to fall back silently to simulated SHA-256 VDF."
        ) from exc


def compute_vdf(seed: str, steps: int = 25_000, mode: str = "simulated") -> str:
    if mode == "simulated":
        return compute_vdf_simulated(seed, steps)
    if mode == "real":
        _require_chiavdf()
        raise NotImplementedError("chiavdf integration hook ready; wire Wesolowski/Pietrzak prover here.")
    raise ValueError(f"Unknown VDF mode: {mode!r}")


def verify_vdf(seed: str, output: str, steps: int = 25_000, mode: str = "simulated") -> bool:
    if mode == "simulated":
        return output == compute_vdf_simulated(seed, steps)
    if mode == "real":
        _require_chiavdf()
        raise NotImplementedError("chiavdf verification hook ready.")
    raise ValueError(f"Unknown VDF mode: {mode!r}")
