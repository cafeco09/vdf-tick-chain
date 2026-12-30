"""
inspect_block.py

Inspects a fully populated TickBlock serialized into the 24-byte P2P wire format,
prints every section (header, state_and_releases, events, integrity_footer),
and verifies that flipping a single byte triggers rejection.
"""

import hashlib
import json
import struct
from vdf_tick_chain import (
    HEADER_SIZE,
    MAGIC_BYTES,
    TickBlock,
    compute_merkle_root,
    compute_vdf,
)


def inspect_packet(packet: bytes):
    header_raw = packet[:HEADER_SIZE]
    magic, cmd_bytes, payload_len, checksum = struct.unpack(">4s12sI4s", header_raw)
    payload = packet[HEADER_SIZE:]

    if magic != MAGIC_BYTES:
        raise ValueError(f"Invalid magic bytes: {magic!r}")
    if len(payload) != payload_len:
        raise ValueError(f"Payload length mismatch: header={payload_len}, actual={len(payload)}")
    if hashlib.sha256(payload).digest()[:4] != checksum:
        raise ValueError("Checksum mismatch: packet corrupted or tampered in transit")

    header_info = {
        "magic": magic.decode("ascii"),
        "cmd": cmd_bytes.rstrip(b"\x00").decode("ascii"),
        "payload_len": payload_len,
        "checksum_hex": checksum.hex(),
        "header_hex": header_raw.hex(),
        "total_wire_bytes": len(packet),
    }
    return header_info, json.loads(payload.decode("utf-8"))


def main():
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
    full_block.seal("validator-node-01")

    packet = full_block.serialize()
    header_info, decoded = inspect_packet(packet)

    print(f"=== 1. P2P HEADER ({HEADER_SIZE} bytes, bytes 0..{HEADER_SIZE - 1}) ===")
    print(json.dumps(header_info, indent=2))
    print(f"\n=== 2. FULL DECODED BLOCK PAYLOAD (bytes {HEADER_SIZE}..{len(packet) - 1}) ===")
    print(json.dumps(decoded, indent=2))

    tampered = bytearray(packet)
    tampered[-10] ^= 0xFF
    print("\n=== 3. TAMPER CHECK ===")
    try:
        inspect_packet(bytes(tampered))
        print("Tamper test: FAILED (should have raised)")
    except ValueError as err:
        print(f"Flipped 1 byte near end point -> REJECTED ({err})")


if __name__ == "__main__":
    main()
