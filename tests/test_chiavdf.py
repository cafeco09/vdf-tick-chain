import unittest

from vdf_tick_chain import (
    ChainConfig,
    TickBlock,
    VDFTickChain,
    compute_vdf_with_proof,
    verify_vdf,
)
from vdf_tick_chain.vdf import CHIAVDF_FORM_SIZE

try:
    import chiavdf as _chiavdf  # type: ignore
    HAS_CHIAVDF = _chiavdf is not None
except ImportError:
    HAS_CHIAVDF = False


@unittest.skipUnless(HAS_CHIAVDF, "chiavdf not installed")
class TestRealChiaVDF(unittest.TestCase):
    def test_prove_and_verify_roundtrip(self):
        y_hex, pi_hex = compute_vdf_with_proof("GENESIS_SEED", steps=10_000, mode="real")
        self.assertEqual(len(bytes.fromhex(y_hex)), CHIAVDF_FORM_SIZE)
        self.assertEqual(len(bytes.fromhex(pi_hex)), CHIAVDF_FORM_SIZE)
        self.assertTrue(verify_vdf("GENESIS_SEED", y_hex, steps=10_000, mode="real", proof=pi_hex))

    def test_rejects_missing_malformed_and_corrupted_forms(self):
        y_hex, pi_hex = compute_vdf_with_proof("CORRUPT_TEST", steps=10_000, mode="real")
        self.assertFalse(verify_vdf("CORRUPT_TEST", y_hex, steps=10_000, mode="real", proof=""))
        self.assertFalse(verify_vdf("CORRUPT_TEST", y_hex, steps=10_000, mode="real", proof="aa" * 10))
        self.assertFalse(verify_vdf("CORRUPT_TEST", y_hex, steps=10_000, mode="real", proof="not-hex"))

        bad_y = bytearray.fromhex(y_hex)
        bad_y[-1] ^= 0x01
        self.assertFalse(verify_vdf("CORRUPT_TEST", bytes(bad_y).hex(), steps=10_000, mode="real", proof=pi_hex))

    def test_rejects_wrong_seed_steps_and_swapped_proof(self):
        y_a, pi_a = compute_vdf_with_proof("SEED_A", steps=10_000, mode="real")
        y_b, pi_b = compute_vdf_with_proof("SEED_B", steps=10_000, mode="real")

        self.assertFalse(verify_vdf("SEED_B", y_a, steps=10_000, mode="real", proof=pi_a))
        self.assertFalse(verify_vdf("SEED_A", y_a, steps=10_001, mode="real", proof=pi_a))
        self.assertFalse(verify_vdf("SEED_A", y_a, steps=10_000, mode="real", proof=pi_b))
        self.assertFalse(verify_vdf("SEED_B", y_b, steps=10_000, mode="real", proof=pi_a))

    def test_rejects_non_positive_steps(self):
        with self.assertRaises(ValueError):
            compute_vdf_with_proof("GENESIS_SEED", steps=0, mode="real")
        self.assertFalse(
            verify_vdf(
                "GENESIS_SEED",
                "00" * CHIAVDF_FORM_SIZE,
                steps=0,
                mode="real",
                proof="00" * CHIAVDF_FORM_SIZE,
            )
        )

    def test_chain_roundtrip_and_wire_format(self):
        cfg = ChainConfig(vdf_mode="real", vdf_steps=10_000)
        chain = VDFTickChain(config=cfg)
        ok, msg = chain.schedule_transfer("Alice", "Bob", 25, release_tick=2)
        self.assertTrue(ok, msg)

        b1 = chain.advance_tick()
        b2 = chain.advance_tick()
        self.assertTrue(b1.vdf_proof)
        self.assertTrue(b2.vdf_proof)
        self.assertIn("vdf_proof", b2.body_dict()["header"])
        self.assertEqual(chain.balances["Bob"], 45)
        self.assertTrue(chain.verify_chain())

        _, decoded = TickBlock.deserialize(
            b2.serialize(),
            expected_pubkey_hex=chain.validator_pubkey_hex,
            expected_mode=cfg.mode,
        )
        self.assertEqual(decoded.vdf_proof, b2.vdf_proof)
        self.assertTrue(
            verify_vdf(
                b1.merkle_root,
                decoded.vdf_output,
                cfg.vdf_steps,
                mode="real",
                proof=decoded.vdf_proof,
            )
        )

        orig_proof = b2.vdf_proof
        b2.vdf_proof = "00" * CHIAVDF_FORM_SIZE
        self.assertFalse(chain.verify_chain())
        b2.vdf_proof = orig_proof
        self.assertTrue(chain.verify_chain())

        b2.vdf_proof = b1.vdf_proof
        b2.seal(chain.validator_private_key)
        self.assertFalse(chain.verify_chain())


if __name__ == "__main__":
    unittest.main()
