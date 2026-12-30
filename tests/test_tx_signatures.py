import unittest
from vdf_tick_chain import (
    ChainConfig,
    TickBlock,
    VDFTickChain,
    generate_validator_keypair,
    sign_transfer,
)


class TestTransactionSignatures(unittest.TestCase):
    def setUp(self):
        self.alice_priv, self.alice_pub = generate_validator_keypair()
        self.bob_priv, self.bob_pub = generate_validator_keypair()
        self.cfg = ChainConfig(vdf_steps=100, require_tx_signatures=True)
        self.chain = VDFTickChain(
            config=self.cfg,
            account_pubkeys={"Alice": self.alice_pub, "Bob": self.bob_pub},
        )

    def test_signed_transfer_succeeds_and_advances_nonce(self):
        nonce = self.chain.next_nonce("Alice")
        sig = sign_transfer(self.alice_priv, "Alice", "Bob", 40, release_tick=2, nonce=nonce)
        ok, msg = self.chain.schedule_transfer("Alice", "Bob", 40, release_tick=2, signature_hex=sig, nonce=nonce)

        self.assertTrue(ok, msg)
        self.assertEqual(self.chain.balances["Alice"], 60)
        self.assertEqual(self.chain.next_nonce("Alice"), 1)

        self.chain.advance_tick()
        b2 = self.chain.advance_tick()
        self.assertEqual(len(b2.unlocked_coins), 1)
        self.assertEqual(b2.unlocked_coins[0]["nonce"], 0)
        self.assertEqual(b2.unlocked_coins[0]["signature_hex"], sig)
        self.assertEqual(self.chain.balances["Bob"], 60)
        self.assertTrue(self.chain.verify_chain())

        _, decoded = TickBlock.deserialize(
            b2.serialize(),
            expected_pubkey_hex=self.chain.validator_pubkey_hex,
            expected_mode=self.cfg.mode,
        )
        self.assertEqual(decoded.unlocked_coins[0]["signature_hex"], sig)

    def test_reject_missing_and_empty_signature(self):
        ok_none, msg_none = self.chain.schedule_transfer("Alice", "Bob", 10, release_tick=2)
        ok_empty, msg_empty = self.chain.schedule_transfer("Alice", "Bob", 10, release_tick=2, signature_hex="")
        self.assertFalse(ok_none)
        self.assertFalse(ok_empty)
        self.assertIn("missing", msg_none.lower())
        self.assertIn("missing", msg_empty.lower())
        self.assertEqual(self.chain.balances["Alice"], 100)
        self.assertEqual(self.chain.next_nonce("Alice"), 0)

    def test_registered_sender_enforces_sig_even_in_non_strict_mode(self):
        soft_chain = VDFTickChain(vdf_steps_per_tick=100)
        soft_chain.register_account("Alice", self.alice_pub)
        ok_unsigned, _ = soft_chain.schedule_transfer("Alice", "Bob", 10, release_tick=2)
        self.assertFalse(ok_unsigned)
        self.assertEqual(soft_chain.balances["Alice"], 100)

        ok_legacy, _ = soft_chain.schedule_transfer("Bob", "Charlie", 5, release_tick=2)
        self.assertTrue(ok_legacy)
        self.assertEqual(soft_chain.balances["Bob"], 15)

    def test_reject_unregistered_sender_in_strict_mode(self):
        ok, msg = self.chain.schedule_transfer("Charlie", "Bob", 1, release_tick=2, signature_hex="aa" * 64)
        self.assertFalse(ok)
        self.assertIn("registered", msg.lower())

    def test_reject_forged_signature(self):
        ok, msg = self.chain.schedule_transfer("Alice", "Bob", 20, release_tick=2, signature_hex="00" * 64, nonce=0)
        self.assertFalse(ok)
        self.assertIn("invalid ed25519", msg.lower())
        self.assertEqual(self.chain.balances["Alice"], 100)
        self.assertEqual(self.chain.next_nonce("Alice"), 0)

    def test_reject_wrong_pubkey_signature(self):
        bob_sig = sign_transfer(self.bob_priv, "Alice", "Bob", 20, release_tick=2, nonce=0)
        ok, msg = self.chain.schedule_transfer("Alice", "Bob", 20, release_tick=2, signature_hex=bob_sig, nonce=0)
        self.assertFalse(ok)
        self.assertIn("invalid ed25519", msg.lower())
        self.assertEqual(self.chain.balances["Alice"], 100)
        self.assertEqual(self.chain.next_nonce("Alice"), 0)

    def test_reject_tampered_payload_after_signing(self):
        sig = sign_transfer(self.alice_priv, "Alice", "Bob", 10, release_tick=2, nonce=0)
        ok_amt, _ = self.chain.schedule_transfer("Alice", "Bob", 90, release_tick=2, signature_hex=sig, nonce=0)
        ok_recv, _ = self.chain.schedule_transfer("Alice", "Charlie", 10, release_tick=2, signature_hex=sig, nonce=0)
        ok_tick, _ = self.chain.schedule_transfer("Alice", "Bob", 10, release_tick=5, signature_hex=sig, nonce=0)
        self.assertFalse(ok_amt)
        self.assertFalse(ok_recv)
        self.assertFalse(ok_tick)
        self.assertEqual(self.chain.balances["Alice"], 100)
        self.assertEqual(self.chain.next_nonce("Alice"), 0)

    def test_reject_replay_and_wrong_nonce(self):
        sig0 = sign_transfer(self.alice_priv, "Alice", "Bob", 10, release_tick=2, nonce=0)
        ok1, _ = self.chain.schedule_transfer("Alice", "Bob", 10, release_tick=2, signature_hex=sig0, nonce=0)
        self.assertTrue(ok1)

        ok_replay, msg_replay = self.chain.schedule_transfer("Alice", "Bob", 10, release_tick=2, signature_hex=sig0, nonce=0)
        self.assertFalse(ok_replay)
        self.assertIn("nonce", msg_replay.lower())

        ok_omit, _ = self.chain.schedule_transfer("Alice", "Bob", 10, release_tick=2, signature_hex=sig0)
        self.assertFalse(ok_omit)
        self.assertEqual(self.chain.balances["Alice"], 90)
        self.assertEqual(self.chain.next_nonce("Alice"), 1)

    def test_insufficient_balance_does_not_burn_nonce(self):
        sig = sign_transfer(self.alice_priv, "Alice", "Bob", 250, release_tick=2, nonce=0)
        ok, msg = self.chain.schedule_transfer("Alice", "Bob", 250, release_tick=2, signature_hex=sig, nonce=0)
        self.assertFalse(ok)
        self.assertIn("insufficient", msg.lower())
        self.assertEqual(self.chain.balances["Alice"], 100)
        self.assertEqual(self.chain.next_nonce("Alice"), 0)

    def test_reject_invalid_register_account_pubkey(self):
        with self.assertRaises(ValueError):
            self.chain.register_account("Dave", "not-hex")
        with self.assertRaises(ValueError):
            self.chain.register_account("Dave", "aa" * 16)

    def test_config_context_hash_binds_tx_signature_flag(self):
        c_false = ChainConfig(vdf_steps=100, require_tx_signatures=False)
        c_true = ChainConfig(vdf_steps=100, require_tx_signatures=True)
        self.assertNotEqual(c_false.context_hash(), c_true.context_hash())


if __name__ == "__main__":
    unittest.main()
