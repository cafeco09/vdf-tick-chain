import hashlib
import json
import struct
import unittest
from vdf_tick_chain import (
    HEADER_SIZE,
    TickBlock,
    VDFTickChain,
    compute_vdf,
    generate_validator_keypair,
)


class TestVDFTickChain(unittest.TestCase):
    def setUp(self):
        self.chain = VDFTickChain(vdf_steps_per_tick=500)

    def test_genesis_initial_state(self):
        self.assertEqual(self.chain.tick_height, 0)
        self.assertEqual(len(self.chain.chain), 1)
        self.assertTrue(self.chain.verify_chain())

    def test_scheduled_release_and_double_spend_prevention(self):
        ok, msg = self.chain.schedule_transfer("Alice", "Bob", 40, release_tick=3)
        self.assertTrue(ok)
        self.assertIn("LOCKED", msg)
        self.assertEqual(self.chain.balances["Alice"], 60)

        ok_cheat, _ = self.chain.schedule_transfer("Alice", "Charlie", 70, release_tick=2)
        self.assertFalse(ok_cheat)
        self.assertEqual(self.chain.balances["Charlie"], 0)

        b1 = self.chain.advance_tick()
        self.assertEqual(b1.tick_height, 1)
        self.assertEqual(len(b1.unlocked_coins), 0)
        self.assertEqual(self.chain.balances["Bob"], 20)

        b2 = self.chain.advance_tick()
        self.assertEqual(b2.tick_height, 2)
        self.assertEqual(len(b2.unlocked_coins), 0)
        self.assertEqual(self.chain.balances["Bob"], 20)

        b3 = self.chain.advance_tick()
        self.assertEqual(b3.tick_height, 3)
        self.assertEqual(len(b3.unlocked_coins), 1)
        self.assertEqual(self.chain.balances["Bob"], 60)
        self.assertTrue(self.chain.verify_chain())

    def test_reject_past_or_current_release_tick(self):
        ok, _ = self.chain.schedule_transfer("Alice", "Bob", 10, release_tick=0)
        self.assertFalse(ok)

    def test_wire_format_round_trip(self):
        self.chain.schedule_transfer("Alice", "Bob", 25, release_tick=1)
        self.chain.record_event("sensor-01", start_tick=0, end_tick=1, state_hash="abc123")
        block = self.chain.advance_tick()

        packet = block.serialize()
        self.assertGreater(len(packet), HEADER_SIZE)

        cmd, decoded = TickBlock.deserialize(
            packet,
            expected_pubkey_hex=self.chain.validator_pubkey_hex,
        )
        self.assertEqual(cmd, "tick")
        self.assertEqual(decoded.merkle_root, block.merkle_root)
        self.assertEqual(decoded.vdf_output, block.vdf_output)
        self.assertEqual(decoded.balances_snapshot, block.balances_snapshot)
        self.assertEqual(len(decoded.events), 1)

    def test_wire_format_detects_tampering(self):
        block = self.chain.advance_tick()
        tampered = bytearray(block.serialize())
        tampered[-5] ^= 0xFF
        with self.assertRaises(ValueError):
            TickBlock.deserialize(bytes(tampered))

    def test_chain_verification_detects_tampered_block(self):
        self.chain.advance_tick()
        self.chain.chain[1].balances_snapshot["Alice"] = 999999
        self.assertFalse(self.chain.verify_chain())

    def test_reject_zero_and_negative_amounts(self):
        ok0, _ = self.chain.schedule_transfer("Alice", "Bob", 0, 1)
        okn, _ = self.chain.schedule_transfer("Alice", "Bob", -5, 1)
        self.assertFalse(ok0)
        self.assertFalse(okn)

    def test_exact_balance_drain_and_overspend(self):
        ok1, _ = self.chain.schedule_transfer("Alice", "Bob", 60, 2)
        ok2, _ = self.chain.schedule_transfer("Alice", "Charlie", 40, 2)
        ok3, _ = self.chain.schedule_transfer("Alice", "Bob", 1, 2)
        self.assertTrue(ok1)
        self.assertTrue(ok2)
        self.assertFalse(ok3)
        self.assertEqual(self.chain.balances["Alice"], 0)

    def test_self_transfer_escrow_and_supply_conservation(self):
        initial_supply = sum(self.chain.balances.values())
        ok, _ = self.chain.schedule_transfer("Alice", "Alice", 30, 2)
        self.assertTrue(ok)
        self.assertEqual(self.chain.balances["Alice"], 70)
        self.chain.advance_tick()
        locked = sum(r.amount for r in self.chain.scheduled_releases)
        self.assertEqual(sum(self.chain.balances.values()) + locked, initial_supply)
        self.chain.advance_tick()
        self.assertEqual(self.chain.balances["Alice"], 100)
        self.assertEqual(sum(self.chain.balances.values()), initial_supply)

    def test_unknown_sender_and_new_receiver(self):
        ok_send, _ = self.chain.schedule_transfer("Ghost", "Bob", 10, 1)
        ok_recv, _ = self.chain.schedule_transfer("Alice", "Dave", 15, 1)
        self.assertFalse(ok_send)
        self.assertTrue(ok_recv)
        self.chain.advance_tick()
        self.assertEqual(self.chain.balances.get("Dave"), 15)

    def test_multiple_simultaneous_unlocks(self):
        initial_supply = sum(self.chain.balances.values())
        self.chain.schedule_transfer("Alice", "Bob", 25, 2)
        self.chain.schedule_transfer("Alice", "Charlie", 25, 2)
        self.chain.schedule_transfer("Bob", "Charlie", 10, 2)
        self.chain.advance_tick()
        b2 = self.chain.advance_tick()
        self.assertEqual(len(b2.unlocked_coins), 3)
        self.assertEqual(sum(self.chain.balances.values()), initial_supply)

    def test_inverted_event_window_rejected(self):
        with self.assertRaises(ValueError):
            self.chain.record_event("sensor-x", start_tick=5, end_tick=2, state_hash="abc")

    def test_skipped_tick_height_rejected(self):
        block = self.chain.advance_tick()
        block.tick_height = 5
        block.seal(self.chain.validator_private_key)
        self.assertFalse(self.chain.verify_chain())

    def test_wire_format_corruption_vectors(self):
        pkt = self.chain.advance_tick().serialize()
        vectors = [
            pkt[:10],
            b"XXXX" + pkt[4:],
            pkt + b"\x00",
            pkt[:-1],
        ]
        for bad_pkt in vectors:
            with self.assertRaises(ValueError):
                TickBlock.deserialize(bad_pkt)

        magic, cmd, _, _ = struct.unpack(">4s12sI4s", pkt[:HEADER_SIZE])
        data = json.loads(pkt[HEADER_SIZE:].decode("utf-8"))
        data["integrity_footer"]["merkle_root"] = "0" * 64
        new_payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        new_cs = hashlib.sha256(new_payload).digest()[:4]
        repacked = struct.pack(">4s12sI4s", magic, cmd, len(new_payload), new_cs) + new_payload
        with self.assertRaises(ValueError):
            TickBlock.deserialize(repacked)

    def test_reject_vdf_difficulty_downgrade(self):
        prev = self.chain.chain[-1]
        evil_block = TickBlock(
            prev_hash=prev.merkle_root,
            tick_height=1,
            vdf_output=compute_vdf(prev.merkle_root, steps=1),
            vdf_steps=1,
            balances_snapshot=dict(self.chain.balances),
        )
        evil_block.seal(self.chain.validator_private_key)
        self.chain.chain.append(evil_block)
        self.assertFalse(self.chain.verify_chain())

    def test_reject_forged_validator_signature(self):
        block = self.chain.advance_tick()
        block.validator_signature = "00" * 64
        self.assertFalse(self.chain.verify_chain())
        with self.assertRaises(ValueError):
            TickBlock.deserialize(
                block.serialize(),
                expected_pubkey_hex=self.chain.validator_pubkey_hex,
            )

    def test_reject_rogue_ed25519_key(self):
        rogue_priv, _ = generate_validator_keypair()
        prev = self.chain.chain[-1]
        rogue_block = TickBlock(
            prev_hash=prev.merkle_root,
            tick_height=1,
            vdf_output=compute_vdf(prev.merkle_root, steps=500),
            vdf_steps=500,
            balances_snapshot=dict(self.chain.balances),
        )
        rogue_block.seal(rogue_priv)
        self.chain.chain.append(rogue_block)
        self.assertFalse(self.chain.verify_chain())
        with self.assertRaises(ValueError):
            TickBlock.deserialize(
                rogue_block.serialize(),
                expected_pubkey_hex=self.chain.validator_pubkey_hex,
            )

    def test_verifier_only_node_cannot_mint(self):
        verifier = VDFTickChain(
            vdf_steps_per_tick=500,
            validator_pubkey_hex=self.chain.validator_pubkey_hex,
            genesis_block=self.chain.chain[0],
        )
        self.assertTrue(verifier.verify_chain())
        with self.assertRaises(PermissionError):
            verifier.advance_tick()


if __name__ == "__main__":
    unittest.main()
