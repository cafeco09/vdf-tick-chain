"""
p2p_demo.py

Two-node local TCP P2P simulation for VDF Tick Chain using Ed25519 signatures.
- Node A (Producer) holds the Ed25519 private key, mines sequential VDF tick
  blocks, signs them, serializes into the 24-byte VDFT wire format, and sends
  them over a real TCP socket.
- Node B (Verifier) ONLY holds Node A's public key and Genesis block—it never
  possesses the private key—and rejects tampered or rogue-signed blocks.
"""

import json
import socket
import struct
import threading
from vdf_tick_chain import (
    HEADER_SIZE,
    MAGIC_BYTES,
    TickBlock,
    VDFTickChain,
    compute_vdf,
    generate_validator_keypair,
)

HOST = "127.0.0.1"
PORT = 0


def recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Peer closed connection mid-frame")
        buf.extend(chunk)
    return bytes(buf)


def recv_packet(conn: socket.socket) -> bytes:
    header = recv_exact(conn, HEADER_SIZE)
    magic, _, payload_len, _ = struct.unpack(">4s12sI4s", header)
    if magic != MAGIC_BYTES:
        raise ValueError(f"Invalid magic bytes: {magic!r}")
    payload = recv_exact(conn, payload_len)
    return header + payload


def make_ack(status: str, tick_height: int, reason: str = "") -> bytes:
    body = json.dumps({"status": status, "tick": tick_height, "reason": reason}).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def read_ack(conn: socket.socket) -> dict:
    (length,) = struct.unpack(">I", recv_exact(conn, 4))
    return json.loads(recv_exact(conn, length).decode("utf-8"))


class VerifierNode:
    def __init__(
        self,
        vdf_steps: int,
        trusted_pubkey_hex: str,
        genesis_block: TickBlock,
        expected_count: int,
    ):
        self.chain = VDFTickChain(
            vdf_steps_per_tick=vdf_steps,
            validator_pubkey_hex=trusted_pubkey_hex,
            genesis_block=genesis_block,
        )
        self.expected_count = expected_count
        self.accepted = 0
        self.rejected = 0
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind((HOST, PORT))
        self.port = self.server_sock.getsockname()[1]
        self.server_sock.listen(1)

    def serve(self):
        conn, _ = self.server_sock.accept()
        with conn:
            for _ in range(self.expected_count):
                try:
                    raw = recv_packet(conn)
                    cmd, block = TickBlock.deserialize(
                        raw,
                        expected_pubkey_hex=self.chain.validator_pubkey_hex,
                    )
                    if cmd != "tick":
                        raise ValueError(f"Unexpected cmd: {cmd}")
                    prev = self.chain.chain[-1]
                    if block.vdf_steps != self.chain.vdf_steps:
                        raise ValueError(f"VDF difficulty mismatch: {block.vdf_steps} != {self.chain.vdf_steps}")
                    if block.tick_height != prev.tick_height + 1:
                        raise ValueError(f"Tick height jump: {prev.tick_height} -> {block.tick_height}")
                    if block.prev_hash != prev.merkle_root:
                        raise ValueError("prev_hash does not link to tip")
                    if block.vdf_output != compute_vdf(prev.merkle_root, self.chain.vdf_steps):
                        raise ValueError("Invalid VDF output")

                    self.chain.chain.append(block)
                    self.chain.tick_height = block.tick_height
                    self.accepted += 1
                    print(f"[Node B] ACCEPTED Tick #{block.tick_height} ({len(raw)} bytes) | balances={block.balances_snapshot}")
                    conn.sendall(make_ack("ACK", block.tick_height, "verified"))
                except Exception as exc:
                    self.rejected += 1
                    print(f"[Node B] REJECTED packet -> {exc}")
                    conn.sendall(make_ack("REJECT", -1, str(exc)))
        self.server_sock.close()


def main():
    vdf_steps = 500
    node_a = VDFTickChain(vdf_steps_per_tick=vdf_steps)
    rogue_priv, _ = generate_validator_keypair()

    ok, msg = node_a.schedule_transfer("Alice", "Bob", 40, release_tick=2)
    print(f"[Node A] {msg}")
    print(f"[Node A] Ed25519 pubkey: {node_a.validator_pubkey_hex[:16]}...")

    node_b = VerifierNode(
        vdf_steps=vdf_steps,
        trusted_pubkey_hex=node_a.validator_pubkey_hex,
        genesis_block=node_a.chain[0],
        expected_count=5,
    )
    server_thread = threading.Thread(target=node_b.serve, daemon=True)
    server_thread.start()

    print(f"[P2P] Node B (verifier-only) listening on {HOST}:{node_b.port}")
    with socket.create_connection((HOST, node_b.port), timeout=5) as sock:
        for tick_num in (1, 2, 3):
            block = node_a.advance_tick()
            packet = block.serialize()

            if tick_num == 3:
                tampered = bytearray(packet)
                tampered[-10] ^= 0xFF
                print(f"[Node A] Sending TAMPERED Tick #{tick_num} ({len(tampered)} bytes)...")
                sock.sendall(bytes(tampered))
                print(f"[Node A] Peer replied: {read_ack(sock)}")

                rogue_block = TickBlock(
                    prev_hash=block.prev_hash,
                    tick_height=block.tick_height,
                    vdf_output=block.vdf_output,
                    vdf_steps=block.vdf_steps,
                    unlocked_coins=block.unlocked_coins,
                    active_intervals_count=block.active_intervals_count,
                    expired_pruned=block.expired_pruned,
                    events=block.events,
                    balances_snapshot=block.balances_snapshot,
                )
                rogue_block.seal(rogue_priv)
                rogue_pkt = rogue_block.serialize()
                print(f"[Attacker] Sending ROGUE-SIGNED Tick #{tick_num} ({len(rogue_pkt)} bytes)...")
                sock.sendall(rogue_pkt)
                print(f"[Attacker] Peer replied: {read_ack(sock)}")

            print(f"[Node A] Sending Tick #{tick_num} ({len(packet)} bytes)...")
            sock.sendall(packet)
            print(f"[Node A] Peer replied: {read_ack(sock)}")

    server_thread.join(timeout=5)
    print("\n=== P2P SUMMARY ===")
    print(f"Node B accepted: {node_b.accepted} | rejected: {node_b.rejected}")
    print(f"Node B tip tick_height: {node_b.chain.tick_height} | verify_chain(): {node_b.chain.verify_chain()}")
    print(f"State synced: {node_a.chain[-1].merkle_root == node_b.chain.chain[-1].merkle_root}")


if __name__ == "__main__":
    main()
