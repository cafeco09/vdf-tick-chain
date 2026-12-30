"""VDF Tick Chain package."""

from .config import ChainConfig
from .core import (
    HEADER_SIZE,
    MAGIC_BYTES,
    EventAttestation,
    ScheduledRelease,
    TickBlock,
    VDFTickChain,
    compute_merkle_root,
    generate_validator_keypair,
    pubkey_hex_from_private,
    sign_merkle_root,
    sign_transfer,
    transfer_signing_bytes,
    verify_merkle_root_signature,
    verify_signature,
)
from .vdf import compute_vdf, compute_vdf_simulated, compute_vdf_with_proof, verify_vdf

__all__ = [
    "ChainConfig",
    "HEADER_SIZE",
    "MAGIC_BYTES",
    "EventAttestation",
    "ScheduledRelease",
    "TickBlock",
    "VDFTickChain",
    "compute_merkle_root",
    "compute_vdf",
    "compute_vdf_simulated",
    "compute_vdf_with_proof",
    "generate_validator_keypair",
    "pubkey_hex_from_private",
    "sign_merkle_root",
    "sign_transfer",
    "transfer_signing_bytes",
    "verify_merkle_root_signature",
    "verify_signature",
    "verify_vdf",
]
