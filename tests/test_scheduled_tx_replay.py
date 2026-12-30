import unittest

from vdf_tick_chain import (
    ChainConfig,
    TickBlock,
    VDFTickChain,
    generate_validator_keypair,
    sign_transfer,
)


class TestScheduledTxReplay(unittest.TestCase):
    def test_full_node_replay_from_blocks_alone(self):
        alice_priv, alice_pub = generate_validator_keypair()
        _, bob_pub = generate_validator_keypair()
        cfg = ChainConfig(vdf_steps=25, require_tx_signatures=True)

        producer = VDFTickChain(
            config=cfg,
            account_pubkeys={"Alice": alice_pub, "Bob": bob_pub},
        )
        nonce = producer.next_nonce("Alice")
        sig = sign_transfer(alice_priv, "Alice", "Bob", 40, release_tick=2, nonce=nonce)
        ok, msg = producer.schedule_transfer("Alice", "Bob", 40, release_tick=2, signature_hex=sig, nonce=nonce)
        self.assertTrue(ok, msg)

        producer.advance_tick()  # Tick #1 (locked)
        producer.advance_tick()  # Tick #2 (unlocked)

        # Reconstruct a verifier node strictly from serialized blocks + pubkeys
        packets = [b.serialize() for b in producer.chain]
        decoded_blocks = [
            TickBlock.deserialize(pkt, expected_mode=cfg.mode)[1] for pkt in packets
        ]
        verifier = VDFTickChain(
            config=cfg,
            validator_pubkey_hex=producer.validator_pubkey_hex,
            genesis_block=decoded_blocks[0],
            account_pubkeys={"Alice": alice_pub, "Bob": bob_pub},
        )
        for blk in decoded_blocks[1:]:
            ok_b, msg_b = verifier.accept_block(blk)
            self.assertTrue(ok_b, msg_b)

        ok_r, reason = verifier.replay_chain_state()
        self.assertTrue(ok_r, reason)
        self.assertEqual(verifier.balances["Alice"], 60)
        self.assertEqual(verifier.balances["Bob"], 60)

    def test_replay_rejects_tampered_scheduled_tx_signature(self):
        alice_priv, alice_pub = generate_validator_keypair()
        _, bob_pub = generate_validator_keypair()
        cfg = ChainConfig(vdf_steps=25, require_tx_signatures=True)

        chain = VDFTickChain(
            config=cfg,
            account_pubkeys={"Alice": alice_pub, "Bob": bob_pub},
        )
        nonce = chain.next_nonce("Alice")
        sig = sign_transfer(alice_priv, "Alice", "Bob", 25, release_tick=1, nonce=nonce)
        ok, _ = chain.schedule_transfer("Alice", "Bob", 25, release_tick=1, signature_hex=sig, nonce=nonce)
        self.assertTrue(ok)
        b1 = chain.advance_tick()

        # Corrupt tx signature and re-seal block (simulating malicious producer)
        b1.scheduled_txs[0]["signature_hex"] = "ff" * 64
        b1.seal(chain.validator_private_key)

        ok_r, reason = chain.replay_chain_state()
        self.assertFalse(ok_r)
        self.assertIn("INVALID_TX_SIGNATURE", reason)

    def test_replay_rejects_balance_snapshot_mismatch(self):
        alice_priv, alice_pub = generate_validator_keypair()
        _, bob_pub = generate_validator_keypair()
        cfg = ChainConfig(vdf_steps=25, require_tx_signatures=True)

        chain = VDFTickChain(
            config=cfg,
            account_pubkeys={"Alice": alice_pub, "Bob": bob_pub},
        )
        nonce = chain.next_nonce("Alice")
        sig = sign_transfer(alice_priv, "Alice", "Bob", 25, release_tick=2, nonce=nonce)
        ok, _ = chain.schedule_transfer("Alice", "Bob", 25, release_tick=2, signature_hex=sig, nonce=nonce)
        self.assertTrue(ok)
        b1 = chain.advance_tick()

        b1.balances_snapshot["Bob"] += 1000
        b1.seal(chain.validator_private_key)

        ok_r, reason = chain.replay_chain_state()
        self.assertFalse(ok_r)
        self.assertIn("BALANCE_SNAPSHOT_MISMATCH", reason)


if __name__ == "__main__":
    unittest.main()
