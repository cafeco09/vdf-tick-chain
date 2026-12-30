"""
inspect_block.py

Inspects a fully populated Ed25519-signed TickBlock serialized into the
24-byte P2P wire format, prints every section (header, state_and_releases,
events, integrity_footer), and verifies that flipping a single byte triggers
rejection.
"""

import hashlib
import json
import struct
from vdf_tick_chain import (
    HEADER_SIZE,
    TickBlock,
    compute_merkle_root,
    compute_vdf,
    generate_validator_keypair,
)


def inspect_packet(packet: bytes, expected_pubkey_hex: str):
    cmd, block = TickBlock.deserialize(packet, expected_pubkey_hex=expected_pubkey_hex)
    header_raw = packet[:HEADER_SIZE]
    magic, _, payload_len, checksum = struct.unpack(">4s12sI4s", header_raw)

    header_info = {
        "magic": magic.decode("ascii"),
        "cmd": cmd,
        "payload_len": payload_len,
        "checksum_hex": checksum.hex(),
        "header_hex": header_raw.hex(),
        "total_wire_bytes": len(packet),
    }
    return header_info, block.to_dict()


def main():
    priv_key, pubkey_hex = generate_validator_keypair()
    prev_root = compute_merkle_root({"tick": 2, "note": "Tick #2 sealed"})
    vdf_out = compute_vdf(prev_root, steps=10_000)

    full_block = TickBlock(
        prev_hash=prev_root,
        tick_height=3,
        vdf_output=vdf_out,
        vdf_steps=10_000,
        unlocked_coins=[
            {"sender": "Alice", "receiver": "Bob", "amount": 40, "release_tick": 3, "status": "UNLOCKED"},
            {"sender": "Treasury", "receiver": "Charlie", "amount": 15, "release_tick": 3, "status": "UNLOCKED"},
        ],
        active_intervals_count=2,
        expired_pruned=1,
        events=[
            {
                "entity_id": "sensor-01",
                "start_tick": 1,
                "end_tick": 3,
                "causal_parent_hash": prev_root[:16] + "...",
                "state_hash": hashlib.sha256(b"temp=22.4C").hexdigest()[:16],
            },
            {
                "entity_id": "escrow-lease-09",
                "start_tick": 0,
                "end_tick": 3,
                "causal_parent_hash": prev_root[:16] + "...",
                "state_hash": hashlib.sha256(b"lease-closed").hexdigest()[:16],
            },
        ],
        balances_snapshot={"Alice": 60, "Bob": 60, "Charlie": 15, "Treasury": 85},
    )
    full_block.seal(priv_key)

    packet = full_block.serialize()
    header_info, decoded = inspect_packet(packet, expected_pubkey_hex=pubkey_hex)

    print(f"=== 1. P2P HEADER ({HEADER_SIZE} bytes, bytes 0..{HEADER_SIZE - 1}) ===")
    print(json.dumps(header_info, indent=2))
    print(f"\n=== 2. FULL DECODED BLOCK PAYLOAD (bytes {HEADER_SIZE}..{len(packet) - 1}) ===")
    print(json.dumps(decoded, indent=2))

    tampered = bytearray(packet)
    tampered[-10] ^= 0xFF
    print("\n=== 3. TAMPER CHECK ===")
    try:
        inspect_packet(bytes(tampered), expected_pubkey_hex=pubkey_hex)
        print("Tamper test: FAILED (should have raised)")
    except ValueError as err:
        print(f"Flipped 1 byte near end point -> REJECTED ({err})")


if __name__ == "__main__":
    main()
