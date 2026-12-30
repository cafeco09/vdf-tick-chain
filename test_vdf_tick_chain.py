import unittest
from vdf_tick_chain import HEADER_SIZE, TickBlock, VDFTickChain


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

        # Attempt to spend escrowed funds before Tick #3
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

        cmd, decoded = TickBlock.deserialize(packet)
        self.assertEqual(cmd, "tick")
        self.assertEqual(decoded.merkle_root, block.merkle_root)
        self.assertEqual(decoded.vdf_output, block.vdf_output)
        self.assertEqual(decoded.balances_snapshot, block.balances_snapshot)
        self.assertEqual(len(decoded.events), 1)

    def test_wire_format_detects_tampering(self):
        block = self.chain.advance_tick()
        tampered = bytearray(block.serialize())
        tampered[-5] ^= 0xFF  # Flip a byte inside the payload
        with self.assertRaises(ValueError):
            TickBlock.deserialize(bytes(tampered))

    def test_chain_verification_detects_tampered_block(self):
        self.chain.advance_tick()
        self.chain.chain[1].balances_snapshot["Alice"] = 999999
        self.assertFalse(self.chain.verify_chain())


if __name__ == "__main__":
    unittest.main()
