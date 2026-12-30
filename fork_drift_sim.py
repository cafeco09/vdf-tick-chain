"""
fork_drift_sim.py

Simulates hardware speed-drift and competing forks on a VDF Tick Chain:
- Honest Node A computes sequential ticks at baseline speed (1.0x).
- Faster Hardware Node B (e.g., an ASIC) runs the same VDF work 3x faster
  and forks off from the shared Genesis seed, reaching Tick #3 while Node A
  is only at Tick #2.
"""

from vdf_tick_chain import VDFTickChain, generate_validator_keypair


def main():
    vdf_steps = 500
    priv_a, pub_a = generate_validator_keypair()
    priv_b, pub_b = generate_validator_keypair()

    chain_a = VDFTickChain(
        vdf_steps_per_tick=vdf_steps,
        validator_private_key=priv_a,
    )
    ok_a, msg_a = chain_a.schedule_transfer("Alice", "Bob", 40, release_tick=2)
    print(f"[Node A - Baseline 1x] {msg_a}")

    b1_a = chain_a.advance_tick()
    print(f"[Node A] Mined Tick #{b1_a.tick_height} | tip={b1_a.merkle_root[:12]}...")

    # Node B starts from the same Genesis seed with its own key and 3x faster hardware
    chain_b = VDFTickChain(
        vdf_steps_per_tick=vdf_steps,
        validator_private_key=priv_b,
    )
    ok_b, msg_b = chain_b.schedule_transfer("Alice", "Charlie", 40, release_tick=2)
    print(f"[Node B - Fast ASIC 3x] {msg_b} (competing fork)")

    # Same wall-clock window: Node A mines 1 tick (to #2), Node B mines 3 ticks (to #3)
    b2_a = chain_a.advance_tick()
    print(f"[Node A] Mined Tick #{b2_a.tick_height} | balances={b2_a.balances_snapshot}")

    for _ in range(3):
        b_fast = chain_b.advance_tick()
        print(f"[Node B] Mined Tick #{b_fast.tick_height} | balances={b_fast.balances_snapshot}")

    print("\n=== FORK & SPEED-DRIFT COMPARISON ===")
    print(f"Node A tip: Tick #{chain_a.tick_height} | verify_chain(A): {chain_a.verify_chain()}")
    print(f"Node B tip: Tick #{chain_b.tick_height} | verify_chain(B): {chain_b.verify_chain()}")
    print(f"Fork detected (same height #2, different hash): "
          f"{chain_a.chain[2].merkle_root != chain_b.chain[2].merkle_root}")

    node_b_tip_valid_for_a = chain_b.chain[-1].verify_signature(pub_a)
    print(f"\n[Rule 1: Pinned Validator Key] Accepts Node B's longer fork? {node_b_tip_valid_for_a}")

    winner = "Node B (Fast ASIC)" if chain_b.tick_height > chain_a.tick_height else "Node A (Baseline)"
    print(f"[Rule 2: Naive Longest Valid Chain] Winner -> {winner} "
          f"(Tick #{max(chain_a.tick_height, chain_b.tick_height)})")
    print("  -> Takeaway: VDFs prevent parallelizing, NOT faster sequential silicon.")
    print("     Real protocols need a speedup bound (A_max) and finality/validator consensus.")


if __name__ == "__main__":
    main()
