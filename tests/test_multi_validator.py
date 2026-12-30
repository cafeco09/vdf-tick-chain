import sys
import unittest
from unittest import mock
from vdf_tick_chain import (
    TickBlock,
    compute_vdf_simulated,
    generate_validator_keypair,
    verify_vdf,
)
from vdf_tick_chain.modes import MultiValidator, leader_for


class TestMultiValidatorAndVDFQuarantine(unittest.TestCase):
    def setUp(self):
        self.keys = [generate_validator_keypair() for _ in range(3)]
        self.pubkeys = [pk for _, pk in self.keys]
        self.prev_vdf = b"\x01" * 32
        self.mv = MultiValidator(validators=self.pubkeys, max_fork_ahead=2)

    def _make_signed_block(self, priv, tick_height: int, mode: str = "multi_validator", marker: str = "ok") -> TickBlock:
        b = TickBlock(
            prev_hash="a" * 64,
            tick_height=tick_height,
            vdf_output=compute_vdf_simulated(marker, steps=10),
            vdf_steps=10,
            mode=mode,
            balances_snapshot={"Alice": 100},
        )
        b.seal(priv)
        return b

    def test_leader_election_is_deterministic(self):
        l1 = leader_for(1, self.prev_vdf, self.pubkeys)
        l2 = leader_for(1, self.prev_vdf, self.pubkeys)
        self.assertEqual(l1, l2)
        self.assertIn(l1, self.pubkeys)

    def test_non_leader_block_rejected(self):
        elected = leader_for(1, self.prev_vdf, self.pubkeys)
        non_leader = next(pk for pk in self.pubkeys if pk != elected)
        self.assertTrue(self.mv.is_eligible(elected, 1, self.prev_vdf))
        self.assertFalse(self.mv.is_eligible(non_leader, 1, self.prev_vdf))

    def test_equivocation_bans_validator(self):
        elected_priv, elected_pub = next((priv, pub) for priv, pub in self.keys if pub == leader_for(1, self.prev_vdf, self.pubkeys))
        b1 = self._make_signed_block(elected_priv, 1, marker="branch-1")
        b2 = self._make_signed_block(elected_priv, 1, marker="branch-2")

        self.assertFalse(self.mv.record_and_check_equivocation(elected_pub, 1, b1.merkle_root))
        self.assertTrue(self.mv.record_and_check_equivocation(elected_pub, 1, b2.merkle_root))
        self.assertIn(elected_pub, self.mv.banned)
        self.assertFalse(self.mv.is_eligible(elected_pub, 1, self.prev_vdf))

    def test_fork_choice_prefers_leader_signed_branch(self):
        elected = leader_for(1, self.prev_vdf, self.pubkeys)
        elected_priv = next(priv for priv, pub in self.keys if pub == elected)
        rogue_priv = next(priv for priv, pub in self.keys if pub != elected)

        good = self._make_signed_block(elected_priv, 1, marker="good")
        bad = self._make_signed_block(rogue_priv, 1, marker="bad")
        self.assertIs(self.mv.choose_fork(good, bad, self.prev_vdf), good)
        self.assertIs(self.mv.choose_fork(bad, good, self.prev_vdf), good)

    def test_fork_choice_rejects_excessive_speedup(self):
        elected = leader_for(1, self.prev_vdf, self.pubkeys)
        elected_priv = next(priv for priv, pub in self.keys if pub == elected)
        normal = self._make_signed_block(elected_priv, 2, marker="normal")
        too_far = self._make_signed_block(elected_priv, 10, marker="fast-asic")
        self.assertIs(self.mv.choose_fork(normal, too_far, self.prev_vdf), normal)

    def test_real_vdf_mode_refuses_without_chiavdf(self):
        with mock.patch.dict(sys.modules, {"chiavdf": None}):
            with self.assertRaises(RuntimeError):
                verify_vdf("seed", "00", steps=10, mode="real")

    def test_mode_mismatch_rejected_on_deserialize(self):
        priv, pub = self.keys[0]
        b = self._make_signed_block(priv, 1, mode="multi_validator")
        with self.assertRaises(ValueError):
            TickBlock.deserialize(
                b.serialize(),
                expected_pubkey_hex=pub,
                expected_mode="single_authority",
            )


if __name__ == "__main__":
    unittest.main()
