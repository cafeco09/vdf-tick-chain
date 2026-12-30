"""Core TickBlock, escrow, wire format, Ed25519 verification, and VDFTickChain."""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .config import ChainConfig
from .vdf import compute_vdf_with_proof, verify_vdf

MAGIC_BYTES = b"VDFT"
HEADER_SIZE = 24


def compute_merkle_root(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def generate_validator_keypair() -> Tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes_raw().hex()
    return priv, pub_hex


def pubkey_hex_from_private(private_key: Ed25519PrivateKey) -> str:
    return private_key.public_key().public_bytes_raw().hex()


def sign_merkle_root(merkle_root: str, private_key: Ed25519PrivateKey) -> str:
    return private_key.sign(bytes.fromhex(merkle_root)).hex()


def transfer_signing_bytes(
    sender: str,
    receiver: str,
    amount: int,
    release_tick: int,
    nonce: int = 0,
) -> bytes:
    """Canonical bytes signed by a sender to authorize a scheduled transfer."""
    return json.dumps(
        {
            "sender": sender,
            "receiver": receiver,
            "amount": amount,
            "release_tick": release_tick,
            "nonce": nonce,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sign_transfer(
    private_key: Ed25519PrivateKey,
    sender: str,
    receiver: str,
    amount: int,
    release_tick: int,
    nonce: int = 0,
) -> str:
    """Signs a scheduled transfer payload using the sender's Ed25519 private key."""
    msg = transfer_signing_bytes(sender, receiver, amount, release_tick, nonce)
    return private_key.sign(msg).hex()


def verify_signature(pubkey_hex: str, msg: bytes, sig_hex: str) -> bool:
    """Single Ed25519 verification gate used by block and transfer paths."""
    if not pubkey_hex or not sig_hex:
        return False
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
        pk.verify(bytes.fromhex(sig_hex), msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_merkle_root_signature(merkle_root: str, signature_hex: str, pubkey_hex: str) -> bool:
    if not merkle_root:
        return False
    try:
        return verify_signature(pubkey_hex, bytes.fromhex(merkle_root), signature_hex)
    except ValueError:
        return False


@dataclass
class ScheduledRelease:
    sender: str
    receiver: str
    amount: int
    release_tick: int
    status: str = "LOCKED"
    nonce: Optional[int] = None
    signature_hex: str = ""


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
    mode: str = "single_authority"
    unlocked_coins: List[Dict[str, Any]] = field(default_factory=list)
    active_intervals_count: int = 0
    expired_pruned: int = 0
    events: List[Dict[str, Any]] = field(default_factory=list)
    balances_snapshot: Dict[str, int] = field(default_factory=dict)
    merkle_root: str = ""
    validator_pubkey: str = ""
    validator_signature: str = ""
    vdf_proof: str = ""

    def body_dict(self) -> Dict[str, Any]:
        return {
            "header": {
                "prev_hash": self.prev_hash,
                "tick_height": self.tick_height,
                "vdf_output": self.vdf_output,
                "vdf_steps": self.vdf_steps,
                "mode": self.mode,
                **({"vdf_proof": self.vdf_proof} if self.vdf_proof else {}),
            },
            "state_and_releases": {
                "unlocked_coins": self.unlocked_coins,
                "active_intervals_count": self.active_intervals_count,
                "expired_pruned": self.expired_pruned,
                "balances_snapshot": self.balances_snapshot,
            },
            "events": self.events,
        }

    def seal(self, private_key: Ed25519PrivateKey) -> None:
        self.merkle_root = compute_merkle_root(self.body_dict())
        self.validator_pubkey = pubkey_hex_from_private(private_key)
        self.validator_signature = sign_merkle_root(self.merkle_root, private_key)

    def verify_signature(self, expected_pubkey_hex: Optional[str] = None) -> bool:
        if expected_pubkey_hex is not None and self.validator_pubkey != expected_pubkey_hex:
            return False
        return verify_merkle_root_signature(
            self.merkle_root,
            self.validator_signature,
            self.validator_pubkey,
        )

    def to_dict(self) -> Dict[str, Any]:
        data = self.body_dict()
        data["integrity_footer"] = {
            "merkle_root": self.merkle_root,
            "validator_pubkey": self.validator_pubkey,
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
        expected_pubkey_hex: Optional[str] = None,
        expected_mode: Optional[str] = None,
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

        block_mode = header.get("mode", "single_authority")
        if expected_mode is not None and block_mode != expected_mode:
            raise ValueError(f"Consensus mode mismatch: block={block_mode!r}, expected={expected_mode!r}")

        block = cls(
            prev_hash=header["prev_hash"],
            tick_height=header["tick_height"],
            vdf_output=header["vdf_output"],
            vdf_steps=header["vdf_steps"],
            mode=block_mode,
            unlocked_coins=state["unlocked_coins"],
            active_intervals_count=state["active_intervals_count"],
            expired_pruned=state["expired_pruned"],
            events=data["events"],
            balances_snapshot=state["balances_snapshot"],
            merkle_root=footer["merkle_root"],
            validator_pubkey=footer["validator_pubkey"],
            validator_signature=footer["validator_signature"],
            vdf_proof=header.get("vdf_proof", ""),
        )

        expected_root = compute_merkle_root(block.body_dict())
        if expected_root != block.merkle_root:
            raise ValueError("Merkle root mismatch: block contents tampered")

        if expected_pubkey_hex is not None and not block.verify_signature(expected_pubkey_hex):
            raise ValueError("Ed25519 signature verification failed")

        cmd = cmd_bytes.rstrip(b"\x00").decode("ascii")
        return cmd, block


class VDFTickChain:
    def __init__(
        self,
        initial_balances: Optional[Dict[str, int]] = None,
        vdf_steps_per_tick: int = 25_000,
        validator_private_key: Optional[Ed25519PrivateKey] = None,
        validator_pubkey_hex: Optional[str] = None,
        genesis_block: Optional[TickBlock] = None,
        config: Optional[ChainConfig] = None,
        account_pubkeys: Optional[Dict[str, str]] = None,
        require_tx_signatures: Optional[bool] = None,
    ):
        self.config = config or ChainConfig(vdf_steps=vdf_steps_per_tick)
        self.vdf_steps = self.config.vdf_steps
        self.vdf_mode = self.config.vdf_mode
        self.mode = self.config.mode
        self.require_tx_signatures = (
            self.config.require_tx_signatures
            if require_tx_signatures is None
            else require_tx_signatures
        )

        if validator_private_key is not None:
            self.validator_private_key: Optional[Ed25519PrivateKey] = validator_private_key
            self.validator_pubkey_hex = pubkey_hex_from_private(validator_private_key)
        elif validator_pubkey_hex is not None:
            self.validator_private_key = None
            self.validator_pubkey_hex = validator_pubkey_hex
        else:
            priv, pub_hex = generate_validator_keypair()
            self.validator_private_key = priv
            self.validator_pubkey_hex = pub_hex

        self.account_pubkeys: Dict[str, str] = {}
        self.account_nonces: Dict[str, int] = {}
        if account_pubkeys:
            for account, pub_hex in account_pubkeys.items():
                self.register_account(account, pub_hex)

        self.balances: Dict[str, int] = dict(initial_balances or {"Alice": 100, "Bob": 20, "Charlie": 0})
        self.scheduled_releases: List[ScheduledRelease] = []
        self.pending_events: List[EventAttestation] = []
        self.chain: List[TickBlock] = []
        self.tick_height = 0

        if genesis_block is not None:
            self.chain.append(genesis_block)
        else:
            self._mine_genesis()

    def register_account(self, account: str, pubkey_hex: str) -> None:
        """Registers and validates an Ed25519 public key for tx-level authorization."""
        if not account:
            raise ValueError("Account name cannot be empty")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
        except ValueError as exc:
            raise ValueError(f"Invalid Ed25519 public key hex for account {account!r}") from exc
        self.account_pubkeys[account] = pubkey_hex
        self.account_nonces.setdefault(account, 0)

    def next_nonce(self, sender: str) -> int:
        return self.account_nonces.get(sender, 0)

    def _require_private_key(self) -> Ed25519PrivateKey:
        if self.validator_private_key is None:
            raise PermissionError("Verifier-only node does not hold a validator private key")
        return self.validator_private_key

    def _mine_genesis(self) -> None:
        priv = self._require_private_key()
        vdf_out, vdf_proof = compute_vdf_with_proof("GENESIS_SEED", self.vdf_steps, mode=self.vdf_mode)
        genesis = TickBlock(
            prev_hash="0" * 64,
            tick_height=0,
            vdf_output=vdf_out,
            vdf_proof=vdf_proof,
            vdf_steps=self.vdf_steps,
            mode=self.mode,
            balances_snapshot=dict(self.balances),
        )
        genesis.seal(priv)
        self.chain.append(genesis)

    def schedule_transfer(
        self,
        sender: str,
        receiver: str,
        amount: int,
        release_tick: int,
        signature_hex: Optional[str] = None,
        nonce: Optional[int] = None,
    ) -> Tuple[bool, str]:
        must_verify = (
            self.require_tx_signatures
            or (sender in self.account_pubkeys)
            or (signature_hex is not None)
        )
        tx_nonce: Optional[int] = None

        if must_verify:
            pubkey_hex = self.account_pubkeys.get(sender)
            if not pubkey_hex:
                return False, f"REJECTED: no registered Ed25519 pubkey for sender {sender!r}"
            if not signature_hex:
                return False, "REJECTED: missing Ed25519 transfer signature"
            expected_nonce = self.account_nonces.get(sender, 0)
            tx_nonce = expected_nonce if nonce is None else nonce
            if tx_nonce != expected_nonce:
                return False, f"REJECTED: invalid nonce ({tx_nonce} != expected {expected_nonce})"
            msg = transfer_signing_bytes(sender, receiver, amount, release_tick, tx_nonce)
            if not verify_signature(pubkey_hex, msg, signature_hex):
                return False, "REJECTED: invalid Ed25519 transfer signature"

        if amount <= 0:
            return False, "REJECTED: amount must be positive"
        if release_tick <= self.tick_height:
            return False, f"REJECTED: release_tick ({release_tick}) must be > current tick ({self.tick_height})"
        available = self.balances.get(sender, 0)
        if available < amount:
            return False, f"REJECTED: {sender} has insufficient available balance ({available} < {amount})"

        self.balances[sender] = available - amount
        if must_verify and tx_nonce is not None:
            self.account_nonces[sender] = tx_nonce + 1

        self.scheduled_releases.append(
            ScheduledRelease(
                sender=sender,
                receiver=receiver,
                amount=amount,
                release_tick=release_tick,
                nonce=tx_nonce,
                signature_hex=signature_hex or "",
            )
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
        priv = self._require_private_key()
        prev = self.chain[-1]
        self.tick_height += 1
        vdf_out, vdf_proof = compute_vdf_with_proof(prev.merkle_root, self.vdf_steps, mode=self.vdf_mode)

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
            vdf_proof=vdf_proof,
            vdf_steps=self.vdf_steps,
            mode=self.mode,
            unlocked_coins=unlocked_now,
            active_intervals_count=len(self.scheduled_releases),
            expired_pruned=expired_pruned,
            events=events_to_include,
            balances_snapshot=dict(self.balances),
        )
        block.seal(priv)
        self.chain.append(block)
        return block

    def verify_chain(self) -> bool:
        for i, block in enumerate(self.chain):
            if block.mode != self.mode:
                return False
            if block.vdf_steps != self.vdf_steps:
                return False
            if compute_merkle_root(block.body_dict()) != block.merkle_root:
                return False
            if not block.verify_signature(self.validator_pubkey_hex):
                return False
            if i == 0:
                if block.tick_height != 0 or not verify_vdf("GENESIS_SEED", block.vdf_output, self.vdf_steps, mode=self.vdf_mode, proof=block.vdf_proof):
                    return False
            else:
                prev = self.chain[i - 1]
                if block.prev_hash != prev.merkle_root:
                    return False
                if block.tick_height != prev.tick_height + 1:
                    return False
                if not verify_vdf(prev.merkle_root, block.vdf_output, self.vdf_steps, mode=self.vdf_mode, proof=block.vdf_proof):
                    return False
        return True
