[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25815838.svg)](https://doi.org/10.5281/zenodo.25815838)

# vdf-tick-chain

A research reference prototype exploring discrete **VDF-driven tick chains** with scheduled-release coin escrow, interval-bounded event attestations, Ed25519 block and transaction authentication, a binary TCP wire format, and pluggable consensus strategies wired directly into `VDFTickChain`.

> **VDF Modes (`vdf_mode`):**
> * `vdf_mode="simulated"` (default for fast local demos/tests) uses **iterative SHA-256** (`compute_vdf_simulated`), which lacks succinct verification and ASIC resistance and is **not fork-choice-safe in production**.
> * `vdf_mode="real"` uses **`chiavdf` class-group Wesolowski proofs** (`compute_vdf_with_proof` / `verify_vdf`), binding `vdf_proof` inside the block header's canonical Merkle root. If `chiavdf` is not installed, `vdf_mode="real"` fails closed with a `RuntimeError` rather than falling back to simulation.

## Repository Layout

```text
vdf-tick-chain/
├── vdf_tick_chain/
│   ├── __init__.py              # Package re-exports for convenient imports
│   ├── config.py                # ChainConfig & deterministic context_hash() binding
│   ├── vdf.py                   # Simulated SHA-256 & real chiavdf Wesolowski VDF backend
│   ├── core.py                  # TickBlock, wire format, Ed25519 gate, VDFTickChain
│   └── modes/
│       ├── __init__.py
│       ├── single_authority.py  # Pinned-validator authority mode (default)
│       └── multi_validator.py   # Leader election, equivocation ban, bounded fork choice
├── tests/
│   ├── __init__.py
│   ├── test_chiavdf.py          # Real chiavdf Wesolowski proof & header-binding tests
│   ├── test_consensus_wiring.py # SingleAuthority/MultiValidator wiring & discriminant guard
│   ├── test_multi_validator.py  # Mode primitives, mode mismatch & real-VDF guard tests
│   └── test_tx_signatures.py    # Ed25519 tx-level signature & replay-protection tests
├── results/                     # CI-captured outputs (test_output, demo, inspect, p2p, fork_drift)
├── test_vdf_tick_chain.py       # 18 core ledger, escrow, wire-format & block-auth tests
├── signed_transfers_example.py  # Runnable signed-transfer escrow example
├── inspect_block.py             # Inspects a serialized VDFT packet & tests 1-byte tamper
├── p2p_demo.py                  # Two-node local TCP producer/verifier simulation
├── fork_drift_sim.py            # Hardware speed-drift (1x vs. 3x) competing-fork demo
└── .github/workflows/main.yml   # GitHub Actions CI running tests & simulations
```

## Limitations & Prototype Boundaries

* **Fixed 1024-bit `chiavdf` discriminant:** `DEFAULT_DISCRIMINANT_BITS = 1024` matches the fixed 1024-bit discriminant (`BQFC_MAX_D_BITS` in `chiavdf/src/bqfc.h`, 100-byte compressed form) compiled into prebuilt `chiavdf` PyPI wheels. `vdf.py` rejects other sizes with `ValueError`.
* **Transaction-signature replay:** Sender signatures are verified when entering `schedule_transfer()`, and `scheduled_txs` are now embedded in each `TickBlock`'s Merkle-bound `state_and_releases` payload so nodes can independently verify history via `replay_chain_state()`.
* **Networking & persistence:** Multi-validator gossip, Sybil resistance, slashable equivocation proofs, and persistent storage are not implemented.