"""
vdf_tick_chain.py

Reference prototype for a Time-First VDF Tick Blockchain.
Anchors scheduled coin releases directly to a sequential, non-parallelizable
tick counter (simulated via iterative SHA-256) and includes a 24-byte P2P
wire-format serializer/deserializer.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple

MAGIC_BYTES = b"VDFT"  # 4-byte network magic
HEADER_SIZE = 24       # 4 (magic) + 12 (cmd) + 4 (payload_len) + 4 (checksum)


def compute_vdf(seed: str, steps: int = 25_000) -> str:
    """Simulates a sequential, non-parallelizable Verifiable Delay Function."""
    val = seed.encode("utf-8")
    for _ in range(steps):
        val = hashlib.sha256(val).digest()
    return val.hex()


def compute_merkle_root(payload: Dict[str, Any]) -> str:
    """Deterministic SHA-256 digest representing the block's integrity root."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_validator_signature(merkle_root: str, validator_id: str = "local-validator") -> str:
    """Deterministic placeholder signature binding merkle_root to validator_id."""
    sig_input = f"{merkle_root}:{validator_id}".encode("utf-8")
    return hashlib.sha256(sig_input).hexdigest()[:32]


@dataclass
class ScheduledRelease:
    sender: str
    receiver: str
    amount: int
    release_tick: int
    status: str = "LOCKED"


@dataclass
class EventAttestation:
    entity_id: str
    start_tick: int
    end_tick: int
    causal_parent_hash: str
    state_hash: str


@dataclass
class TickBlock:
    prev_hash: str
    tick_height: int
    vdf_output: str
    vdf_steps: int
    unlocked_coins: List[Dict[str, Any]] = field(default_factory=list)
    active_intervals_count: int = 0
    expired_pruned: int = 0
    events: List[Dict[str, Any]] = field(default_factory=list)
    balances_snapshot: Dict[str, int] = field(default_factory=dict)
    merkle_root: str = ""
    validator_signature: str = ""

    def body_dict(self) -> Dict[str, Any]:
        return {
            "header": {
                "prev_hash": self.prev_hash,
                "tick_height": self.tick_height,
                "vdf_output": self.vdf_output,
                "vdf_steps": self.vdf_steps,
            },
            "state_and_releases": {
                "unlocked_coins": self.unlocked_coins,
                "active_intervals_count": self.active_intervals_count,
                "expired_pruned": self.expired_pruned,
                "balances_snapshot": self.balances_snapshot,
            },
            "events": self.events,
        }

    def seal(self, validator_id: str = "local-validator") -> None:
        self.merkle_root = compute_merkle_root(self.body_dict())
        self.validator_signature = compute_validator_signature(self.merkle_root, validator_id)

    def verify_signature(self, validator_id: str = "local-validator") -> bool:
        if not self.merkle_root or not self.validator_signature:
            return False
        expected = compute_validator_signature(self.merkle_root, validator_id)
        return self.validator_signature == expected

    def to_dict(self) -> Dict[str, Any]:
        data = self.body_dict()
        data["integrity_footer"] = {
            "merkle_root": self.merkle_root,
            "validator_signature": self.validator_signature,
        }
        return data

    def serialize(self, cmd: str = "tick") -> bytes:
        payload = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        cmd_bytes = cmd.encode("ascii")[:12].ljust(12, b"\x00")
        payload_len = len(payload)
        checksum = hashlib.sha256(payload).digest()[:4]
        p2p_header = struct.pack(">4s12sI4s", MAGIC_BYTES, cmd_bytes, payload_len, checksum)
        return p2p_header + payload

    @classmethod
    def deserialize(
        cls,
        packet: bytes,
        expected_validator_id: Optional[str] = None,
    ) -> Tuple[str, "TickBlock"]:
        if len(packet) < HEADER_SIZE:
            raise ValueError(f"Packet too short: {len(packet)} bytes (need >= {HEADER_SIZE})")

        magic, cmd_bytes, payload_len, checksum = struct.unpack(">4s12sI4s", packet[:HEADER_SIZE])
        if magic != MAGIC_BYTES:
            raise ValueError(f"Invalid magic bytes: {magic!r}")

        payload = packet[HEADER_SIZE:]
        if len(payload) != payload_len:
            raise ValueError(f"Payload length mismatch: header={payload_len}, actual={len(payload)}")

        actual_checksum = hashlib.sha256(payload).digest()[:4]
        if actual_checksum != checksum:
            raise ValueError("Checksum mismatch: packet corrupted or tampered in transit")

        data = json.loads(payload.decode("utf-8"))
        header = data["header"]
        state = data["state_and_releases"]
        footer = data["integrity_footer"]

        block = cls(
            prev_hash=header["prev_hash"],
            tick_height=header["tick_height"],
            vdf_output=header["vdf_output"],
            vdf_steps=header["vdf_steps"],
            unlocked_coins=state["unlocked_coins"],
            active_intervals_count=state["active_intervals_count"],
            expired_pruned=state["expired_pruned"],
            events=data["events"],
            balances_snapshot=state["balances_snapshot"],
            merkle_root=footer["merkle_root"],
            validator_signature=footer["validator_signature"],
        )

        expected_root = compute_merkle_root(block.body_dict())
        if expected_root != block.merkle_root:
            raise ValueError("Merkle root mismatch: block contents tampered")

        if expected_validator_id is not None and not block.verify_signature(expected_validator_id):
            raise ValueError("Validator signature mismatch: block authenticity failed")

        cmd = cmd_bytes.rstrip(b"\x00").decode("ascii")
        return cmd, block


class VDFTickChain:
    def __init__(
        self,
        initial_balances: Optional[Dict[str, int]] = None,
        vdf_steps_per_tick: int = 25_000,
        validator_id: str = "local-validator",
    ):
        self.vdf_steps = vdf_steps_per_tick
        self.validator_id = validator_id
        self.balances: Dict[str, int] = dict(initial_balances or {"Alice": 100, "Bob": 20, "Charlie": 0})
        self.scheduled_releases: List[ScheduledRelease] = []
        self.pending_events: List[EventAttestation] = []
        self.chain: List[TickBlock] = []
        self.tick_height = 0
        self._mine_genesis()

    def _mine_genesis(self) -> None:
        vdf_out = compute_vdf("GENESIS_SEED", self.vdf_steps)
        genesis = TickBlock(
            prev_hash="0" * 64,
            tick_height=0,
            vdf_output=vdf_out,
            vdf_steps=self.vdf_steps,
            balances_snapshot=dict(self.balances),
        )
        genesis.seal(self.validator_id)
        self.chain.append(genesis)

    def schedule_transfer(self, sender: str, receiver: str, amount: int, release_tick: int) -> Tuple[bool, str]:
        if amount <= 0:
            return False, "REJECTED: amount must be positive"
        if release_tick <= self.tick_height:
            return False, f"REJECTED: release_tick ({release_tick}) must be > current tick ({self.tick_height})"
        available = self.balances.get(sender, 0)
        if available < amount:
            return False, f"REJECTED: {sender} has insufficient available balance ({available} < {amount})"

        self.balances[sender] = available - amount
        self.scheduled_releases.append(
            ScheduledRelease(sender=sender, receiver=receiver, amount=amount, release_tick=release_tick)
        )
        return True, f"LOCKED: {amount} coins from {sender} -> {receiver} (Unlocks at Tick #{release_tick})"

    def record_event(self, entity_id: str, start_tick: int, end_tick: int, state_hash: str) -> EventAttestation:
        if end_tick < start_tick:
            raise ValueError("end_tick cannot precede start_tick")
        event = EventAttestation(
            entity_id=entity_id,
            start_tick=start_tick,
            end_tick=end_tick,
            causal_parent_hash=self.chain[-1].merkle_root,
            state_hash=state_hash,
        )
        self.pending_events.append(event)
        return event

    def advance_tick(self) -> TickBlock:
        prev = self.chain[-1]
        self.tick_height += 1
        vdf_out = compute_vdf(prev.merkle_root, self.vdf_steps)

        unlocked_now: List[Dict[str, Any]] = []
        remaining: List[ScheduledRelease] = []
        expired_pruned = 0

        for item in self.scheduled_releases:
            if item.release_tick == self.tick_height:
                item.status = "UNLOCKED"
                self.balances[item.receiver] = self.balances.get(item.receiver, 0) + item.amount
                unlocked_now.append(asdict(item))
            elif item.release_tick < self.tick_height:
                expired_pruned += 1
            else:
                remaining.append(item)
        self.scheduled_releases = remaining

        events_to_include = [asdict(e) for e in self.pending_events]
        self.pending_events = []

        block = TickBlock(
            prev_hash=prev.merkle_root,
            tick_height=self.tick_height,
            vdf_output=vdf_out,
            vdf_steps=self.vdf_steps,
            unlocked_coins=unlocked_now,
            active_intervals_count=len(self.scheduled_releases),
            expired_pruned=expired_pruned,
            events=events_to_include,
            balances_snapshot=dict(self.balances),
        )
        block.seal(self.validator_id)
        self.chain.append(block)
        return block

    def verify_chain(self) -> bool:
        for i, block in enumerate(self.chain):
            if block.vdf_steps != self.vdf_steps:
                return False
            if compute_merkle_root(block.body_dict()) != block.merkle_root:
                return False
            if not block.verify_signature(self.validator_id):
                return False
            if i == 0:
                if block.tick_height != 0 or block.vdf_output != compute_vdf("GENESIS_SEED", self.vdf_steps):
                    return False
            else:
                prev = self.chain[i - 1]
                if block.prev_hash != prev.merkle_root:
                    return False
                if block.tick_height != prev.tick_height + 1:
                    return False
                if block.vdf_output != compute_vdf(prev.merkle_root, self.vdf_steps):
                    return False
        return True
