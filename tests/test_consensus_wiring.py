import sys
import unittest
from unittest import mock

from vdf_tick_chain import (
    ChainConfig,
    TickBlock,
    VDFTickChain,
    compute_vdf_simulated,
    generate_validator_keypair,
)
from vdf_tick_chain.modes import MultiValidator, SingleAuthority, leader_for
from vdf_tick_chain.vdf import compute_vdf_with_proof, verify_vdf


class TestConsensusWiring(unittest.TestCase):
    def setUp(self):
        self.keys = [generate_validator_keypair() for _ in range(3)]
        self.pubkeys = [pk for _, pk in self.keys]
        self.key_map = {pub: priv for priv, pub in self.keys}
        self.cfg = ChainConfig(mode="multi_validator", vdf_steps=50, max_fork_ahead=2)

    def _produce_next(self, prev: TickBlock, priv, marker_override=None, mode=None) -> TickBlock:
        next_tick = prev.tick_height + 1
        vdf_out = (
            compute_vdf_simulated(marker_override, steps=self.cfg.vdf_steps)
            if marker_override is not None
            else compute_vdf_simulated(prev.merkle_root, steps=self.cfg.vdf_steps)
        )
        b = TickBlock(
            prev_hash=prev.merkle_root,
            tick_height=next_tick,
            vdf_output=vdf_out,
            vdf_steps=self.cfg.vdf_steps,
            mode=mode or self.cfg.mode,
            balances_snapshot=dict(prev.balances_snapshot),
        )
        b.seal(priv)
        return b

    def test_single_authority_uses_strategy_and_blocks_equivocation(self):
        chain = VDFTickChain(vdf_steps_per_tick=50)
        self.assertIsInstance(chain.consensus, SingleAuthority)
        chain.advance_tick()
        self.assertTrue(chain.verify_chain())

        evil_b1 = self._produce_next(
            chain.chain[0],
            chain.validator_private_key,
            marker_override="equivocating-branch",
            mode="single_authority",
        )
        self.assertTrue(chain.record_block_equivocation(evil_b1))
        self.assertIn(chain.validator_pubkey_hex, chain.consensus.banned)
        self.assertFalse(chain.verify_chain())
        with self.assertRaises(PermissionError):
            chain.advance_tick()

    def test_multi_validator_accept_and_verify_across_elected_leaders(self):
        gen_priv, _ = self.keys[0]
        chain = VDFTickChain(
            config=self.cfg,
            validator_private_key=gen_priv,
            validators=self.pubkeys,
        )
        self.assertIsInstance(chain.consensus, MultiValidator)
        for _ in range(4):
            prev = chain.chain[-1]
            elected = leader_for(prev.tick_height + 1, bytes.fromhex(prev.vdf_output), self.pubkeys)
            blk = self._produce_next(prev, self.key_map[elected])
            ok, msg = chain.accept_block(blk)
            self.assertTrue(ok, msg)
        self.assertEqual(chain.tick_height, 4)
        self.assertTrue(chain.verify_chain())

    def test_multi_validator_rejects_non_leader_on_accept_and_advance(self):
        gen_priv, _ = self.keys[0]
        chain = VDFTickChain(
            config=self.cfg,
            validator_private_key=gen_priv,
            validators=self.pubkeys,
        )
        prev = chain.chain[-1]
        elected = leader_for(1, bytes.fromhex(prev.vdf_output), self.pubkeys)
        non_leader = next(pk for pk in self.pubkeys if pk != elected)
        bad_blk = self._produce_next(prev, self.key_map[non_leader])
        ok, msg = chain.accept_block(bad_blk)
        self.assertFalse(ok)
        self.assertIn("not eligible", msg.lower())
        self.assertEqual(chain.tick_height, 0)

        non_chain = VDFTickChain(
            config=self.cfg,
            validator_private_key=self.key_map[non_leader],
            validators=self.pubkeys,
            genesis_block=chain.chain[0],
        )
        with self.assertRaises(PermissionError):
            non_chain.advance_tick()
        self.assertEqual(non_chain.tick_height, 0)

    def test_multi_validator_equivocation_bans_after_sig_check(self):
        gen_priv, _ = self.keys[0]
        chain = VDFTickChain(
            config=self.cfg,
            validator_private_key=gen_priv,
            validators=self.pubkeys,
        )
        prev = chain.chain[-1]
        elected = leader_for(1, bytes.fromhex(prev.vdf_output), self.pubkeys)
        elected_priv = self.key_map[elected]
        b1_a = self._produce_next(prev, elected_priv)
        b1_b = self._produce_next(prev, elected_priv, marker_override="double-sign")

        forged = self._produce_next(prev, elected_priv, marker_override="forged")
        forged.validator_signature = "00" * 64
        self.assertFalse(chain.record_block_equivocation(forged))
        self.assertNotIn(elected, chain.consensus.banned)

        ok_a, _ = chain.accept_block(b1_a)
        self.assertTrue(ok_a)
        self.assertTrue(chain.record_block_equivocation(b1_b))
        self.assertIn(elected, chain.consensus.banned)
        self.assertFalse(chain.verify_chain())

    def test_multi_validator_choose_fork_delegation(self):
        gen_priv, _ = self.keys[0]
        chain = VDFTickChain(
            config=self.cfg,
            validator_private_key=gen_priv,
            validators=self.pubkeys,
        )
        prev = chain.chain[-1]
        elected = leader_for(1, bytes.fromhex(prev.vdf_output), self.pubkeys)
        rogue = next(pk for pk in self.pubkeys if pk != elected)
        good = self._produce_next(prev, self.key_map[elected])
        bad = self._produce_next(prev, self.key_map[rogue])
        self.assertIs(chain.choose_fork(good, bad), good)
        self.assertIs(chain.choose_fork(bad, good), good)

    def test_multi_validator_local_key_must_be_in_validator_set(self):
        outsider_priv, _ = generate_validator_keypair()
        with self.assertRaises(ValueError):
            VDFTickChain(
                config=self.cfg,
                validator_private_key=outsider_priv,
                validators=self.pubkeys,
            )

    def test_multi_validator_verifier_only_from_genesis(self):
        gen_priv, _ = self.keys[0]
        producer = VDFTickChain(
            config=self.cfg,
            validator_private_key=gen_priv,
            validators=self.pubkeys,
        )
        verifier = VDFTickChain(
            config=self.cfg,
            validators=self.pubkeys,
            genesis_block=producer.chain[0],
        )
        prev = producer.chain[-1]
        elected = leader_for(1, bytes.fromhex(prev.vdf_output), self.pubkeys)
        blk = self._produce_next(prev, self.key_map[elected])
        ok, msg = verifier.accept_block(blk)
        self.assertTrue(ok, msg)
        self.assertTrue(verifier.verify_chain())

    def test_discriminant_bits_guard_rejects_unsupported_size(self):
        fake = type("chiavdf", (), {})()
        with mock.patch.dict(sys.modules, {"chiavdf": fake}):
            with self.assertRaises(ValueError):
                compute_vdf_with_proof("seed", steps=10, mode="real", discriminant_bits=2048)
            with self.assertRaises(ValueError):
                verify_vdf("seed", "00" * 100, steps=10, mode="real", proof="00" * 100, discriminant_bits=2048)


if __name__ == "__main__":
    unittest.main()
