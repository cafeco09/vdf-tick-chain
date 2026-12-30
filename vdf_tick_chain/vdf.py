"""VDF interface with quarantined simulation mode and real chiavdf Wesolowski backend."""

from __future__ import annotations

import hashlib
from typing import Tuple

# Prebuilt chiavdf PyPI wheels compile a fixed 1024-bit discriminant
# (BQFC_MAX_D_BITS in chiavdf/src/bqfc.h -> 100-byte compressed forms).
# Larger discriminants (e.g., 2048-bit+) require rebuilding chiavdf from source.
DEFAULT_DISCRIMINANT_BITS = 1024
SUPPORTED_CHIAVDF_DISCRIMINANT_BITS = (1024,)
CHIAVDF_FORM_SIZE = 100
CHIAVDF_INITIAL_ELEMENT = b"\x08" + b"\x00" * (CHIAVDF_FORM_SIZE - 1)


def compute_vdf_simulated(seed: str, steps: int = 25_000) -> str:
    """
    SIMULATED VDF (iterative SHA-256).
    NOT fork-choice-safe in production: lacks succinct verification and ASIC resistance.
    """
    val = seed.encode("utf-8")
    for _ in range(steps):
        val = hashlib.sha256(val).digest()
    return val.hex()


def challenge_bytes_from_seed(seed: str) -> bytes:
    """Derives a fixed 32-byte challenge digest for class-group discriminant generation."""
    return hashlib.sha256(seed.encode("utf-8")).digest()


def _validate_discriminant_bits(discriminant_bits: int) -> None:
    if discriminant_bits not in SUPPORTED_CHIAVDF_DISCRIMINANT_BITS:
        raise ValueError(
            f"Unsupported discriminant_bits={discriminant_bits} for prebuilt chiavdf wheel "
            f"(supported: {SUPPORTED_CHIAVDF_DISCRIMINANT_BITS}). Larger discriminants require "
            "recompiling chiavdf with an updated BQFC_MAX_D_BITS and matching form size."
        )


def _require_chiavdf():
    try:
        import chiavdf  # type: ignore
        if chiavdf is None:
            raise ImportError("chiavdf disabled")
        return chiavdf
    except ImportError as exc:
        raise RuntimeError(
            "VDF_MODE='real' requires 'chiavdf' to be installed. "
            "Refusing to fall back silently to simulated SHA-256 VDF."
        ) from exc


def compute_vdf_with_proof(
    seed: str,
    steps: int = 25_000,
    mode: str = "simulated",
    discriminant_bits: int = DEFAULT_DISCRIMINANT_BITS,
) -> Tuple[str, str]:
    """
    Computes a VDF output and accompanying proof hex pair: (output_hex, proof_hex).
    In 'simulated' mode, proof_hex is empty. In 'real' mode, uses chiavdf Wesolowski VDF.
    """
    if mode == "simulated":
        return compute_vdf_simulated(seed, steps), ""
    if mode == "real":
        chiavdf = _require_chiavdf()
        _validate_discriminant_bits(discriminant_bits)
        if steps <= 0:
            raise ValueError("steps must be positive")
        challenge = challenge_bytes_from_seed(seed)
        result = chiavdf.prove(
            challenge,
            CHIAVDF_INITIAL_ELEMENT,
            discriminant_bits,
            steps,
            "",
        )
        expected_len = CHIAVDF_FORM_SIZE * 2
        if not isinstance(result, (bytes, bytearray)) or len(result) != expected_len:
            actual = len(result) if isinstance(result, (bytes, bytearray)) else type(result).__name__
            raise RuntimeError(f"Unexpected chiavdf.prove() output (got {actual}, expected {expected_len} bytes)")
        y = bytes(result[:CHIAVDF_FORM_SIZE])
        pi = bytes(result[CHIAVDF_FORM_SIZE:])
        return y.hex(), pi.hex()
    raise ValueError(f"Unknown VDF mode: {mode!r}")


def compute_vdf(
    seed: str,
    steps: int = 25_000,
    mode: str = "simulated",
    discriminant_bits: int = DEFAULT_DISCRIMINANT_BITS,
) -> str:
    output_hex, _ = compute_vdf_with_proof(
        seed,
        steps,
        mode=mode,
        discriminant_bits=discriminant_bits,
    )
    return output_hex


def verify_vdf(
    seed: str,
    output: str,
    steps: int = 25_000,
    mode: str = "simulated",
    proof: str = "",
    discriminant_bits: int = DEFAULT_DISCRIMINANT_BITS,
) -> bool:
    if mode == "simulated":
        return output == compute_vdf_simulated(seed, steps)
    if mode == "real":
        chiavdf = _require_chiavdf()
        _validate_discriminant_bits(discriminant_bits)
        if steps <= 0 or not output or not proof:
            return False
        try:
            y = bytes.fromhex(output)
            pi = bytes.fromhex(proof)
            if len(y) != CHIAVDF_FORM_SIZE or len(pi) != CHIAVDF_FORM_SIZE:
                return False
            challenge = challenge_bytes_from_seed(seed)
            discriminant = chiavdf.create_discriminant(challenge, discriminant_bits)
            return bool(
                chiavdf.verify_wesolowski(
                    discriminant,
                    CHIAVDF_INITIAL_ELEMENT,
                    y,
                    pi,
                    steps,
                )
            )
        except (ValueError, RuntimeError, TypeError):
            return False
    raise ValueError(f"Unknown VDF mode: {mode!r}")
