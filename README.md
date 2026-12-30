# vdf-tick-chain

A minimal Python reference prototype for a **Time-First VDF Tick Blockchain** where scheduled coin releases are anchored to a sequential, non-parallelizable tick counter rather than miner-reported timestamps (`Median Time Past` / `nLockTime`).

## Why This Exists
Traditional blockchains bolt time onto a currency ledger using rolling timestamp averages and optional transaction locktimes, creating lag (~1 hour in Bitcoin's MTP) and double-spend loopholes on standalone `nLockTime` drafts.

This prototype flips the model:
- **Sequential Time Backbone:** Each tick requires completing sequential VDF work seeded by the previous block's `merkle_root`.
- **Escrowed Tick-Locked Transfers:** Coins scheduled for a future `release_tick` are debited immediately into state escrow, preventing early double-spends.
- **Explicit End-to-End Wire Format:** Every `TickBlock` packs into a contiguous byte stream:
  `[24-byte P2P Header: magic (4B) | cmd (12B) | payload_len (4B) | checksum (4B)]` + `[JSON payload ending with integrity_footer]`.

## Repository Layout
```text
vdf-tick-chain/
├── vdf_tick_chain.py       # Core TickBlock, VDFTickChain, & wire-format serializer
├── test_vdf_tick_chain.py  # Unit tests (escrow, double-spend, wire round-trip, tamper detection)
├── demo.py                 # Runnable 3-tick walkthrough
└── README.md
```

## Quickstart
No third-party dependencies required (Python 3.9+ stdlib only).

```bash
python3 demo.py
python3 -m unittest -v test_vdf_tick_chain.py
```

## Note
The VDF is simulated with iterative SHA-256 so it runs anywhere with zero native build steps. For production-grade sequential proofs, swap `compute_vdf` for a verifiable construction (such as Wesolowski/Pietrzak VDFs via `chiavdf`).
