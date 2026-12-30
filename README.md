# vdf-tick-chain

A research reference prototype exploring discrete **VDF-driven tick chains** with scheduled-release coin escrow, interval-bounded event attestations, Ed25519 block and transaction authentication, a binary TCP wire format, and pluggable consensus modes.

> **Security Notice — Simulated VDF Quarantine (`vdf_mode="simulated"`):**  
> This prototype currently uses **iterative SHA-256** (`compute_vdf_simulated`) as a stand-in for a Verifiable Delay Function. Iterative SHA-256 provides neither succinct verification nor ASIC resistance and is **not fork-choice-safe in production**. Setting `ChainConfig(vdf_mode="real")` intentionally raises a `RuntimeError` unless `chiavdf` is installed rather than silently falling back to simulation.

## Repository Layout

```text
vdf-tick-chain/
├── vdf_tick_chain/
│   ├── __init__.py              # Package re-exports for convenient imports
│   ├── config.py                # ChainConfig & deterministic context_hash() binding
│   ├── vdf.py                   # VDF interface & quarantined simulated SHA-256 mode
│   ├── core.py                  # TickBlock, wire format, Ed25519 gate, VDFTickChain
│   └── modes/
│       ├── __init__.py
│       ├── single_authority.py  # Pinned-validator authority mode (default)
│       └── multi_validator.py   # Leader election, equivocation ban, bounded fork choice
├── tests/
│   ├── __init__.py
│   ├── test_multi_validator.py  # Multi-validator, mode mismatch & real-VDF guard tests
│   └── test_tx_signatures.py    # Ed25519 tx-level signature & replay-protection tests
├── test_vdf_tick_chain.py       # 18 core ledger, escrow, wire-format & block-auth tests
├── inspect_block.py             # Inspects a serialized VDFT packet & tests 1-byte tamper
├── p2p_demo.py                  # Two-node local TCP producer/verifier simulation
├── fork_drift_sim.py            # Hardware speed-drift (1x vs. 3x) competing-fork demo
└── .github/workflows/main.yml   # GitHub Actions CI running tests & simulations
```

## Key Features Implemented

* **Single Ed25519 verification gate (`core.py`):** Block seals and transaction authorizations share `verify_signature(pubkey_hex, msg, sig_hex)`.
* **Block-level & transaction-level signatures:**
  * Every `TickBlock` is Ed25519-signed and checked inside `verify_chain()` and `TickBlock.deserialize(..., expected_pubkey_hex=...)`.
  * `schedule_transfer()` supports **Ed25519 sender signatures with strictly monotonic per-account nonces** (replay protection). Signatures are enforced whenever `ChainConfig(require_tx_signatures=True)`, whenever a sender pubkey is registered via `register_account()`, or whenever `signature_hex` is supplied. Leaving `require_tx_signatures=False` preserves compatibility with unsigned legacy demos/tests.
* **Strict difficulty binding:** `verify_chain()` and `p2p_demo.py` reject any block whose `vdf_steps` differs from the chain's configured value (no self-reported difficulty downgrades).
* **Consensus-mode context binding:** Every `TickBlock` header carries `mode` inside its hashed body. `verify_chain()` and `TickBlock.deserialize(..., expected_mode=...)` reject cross-mode blocks.
* **Quarantined VDF interface (`vdf.py`):** Iterative SHA-256 lives in `compute_vdf_simulated()`. Selecting `vdf_mode="real"` fails closed without `chiavdf`.
* **Multi-validator strategy (`modes/multi_validator.py`):** Deterministic leader election via `leader_for(tick, prev_vdf, validators)`, session-level equivocation detection & banning (`record_and_check_equivocation`), and bounded fork choice (`max_fork_ahead`) rejecting branches claiming excessive sequential speedup.

## Quickstart

Install the single runtime dependency (`cryptography`):

```bash
pip install cryptography
```

Run the full test suite and verification scripts:

```bash
# 18 core unit tests
python3 -m unittest -v test_vdf_tick_chain.py

# Multi-validator, VDF quarantine & tx-signature unit tests
python3 -m unittest discover -s tests -v

# Wire-format inspection & tamper test
python3 inspect_block.py

# Two-node local TCP P2P verifier demo
python3 p2p_demo.py

# Hardware speed-drift competing-fork simulation (1x vs. 3x)
python3 fork_drift_sim.py
```

## Signed Transfers Example

```python
from vdf_tick_chain import (
    ChainConfig,
    VDFTickChain,
    generate_validator_keypair,
    sign_transfer,
)

alice_priv, alice_pub = generate_validator_keypair()
_, bob_pub = generate_validator_keypair()

config = ChainConfig(
    mode="single_authority",
    vdf_mode="simulated",
    vdf_steps=500,
    require_tx_signatures=True,
)
chain = VDFTickChain(
    config=config,
    account_pubkeys={"Alice": alice_pub, "Bob": bob_pub},
)

nonce = chain.next_nonce("Alice")
sig = sign_transfer(alice_priv, "Alice", "Bob", 40, release_tick=2, nonce=nonce)
ok, msg = chain.schedule_transfer("Alice", "Bob", 40, release_tick=2, signature_hex=sig, nonce=nonce)
print(ok, msg)

chain.advance_tick()  # Tick #1 (locked)
chain.advance_tick()  # Tick #2 (unlocked -> Bob receives 40)
assert chain.verify_chain()
```

## Wire Format (`VDFT`)

Each serialized `TickBlock` packet uses a 24-byte big-endian binary header followed by canonical sorted-key UTF-8 JSON:

| Field | Size | Encoding | Purpose |
| :--- | :--- | :--- | :--- |
| `magic` | 4 bytes | ASCII (`VDFT`) | Protocol frame marker |
| `cmd` | 12 bytes | ASCII, null-padded | Message type (default `tick`) |
| `payload_len` | 4 bytes | `uint32` (`>I`) | Byte length of JSON payload |
| `checksum` | 4 bytes | `SHA-256(payload)[:4]` | Transit integrity check |

Deserialization checks header length, magic bytes, payload length, checksum, canonical Merkle root, optional `expected_mode`, and optional Ed25519 signature.

## Limitations & Roadmap

* **Simulated VDF:** Replace iterative SHA-256 with Wesolowski/Pietrzak VDF proving and verification via `chiavdf` in `vdf_tick_chain/vdf.py`.
* **Hardware speed drift:** VDFs prevent parallelizing sequential steps, *not* faster sequential silicon (`fork_drift_sim.py`). Production deployments require conservative speedup bounds ($A_{\max}$) paired with finality/consensus rules.
* **Networking & persistence:** `p2p_demo.py` uses single-authority pinned keys over localhost TCP. Multi-validator gossip, Sybil resistance, persistent storage, and slashable equivocation proofs are not yet implemented.
* **Note on `scheduled_releases`:** Transaction signatures are verified at `schedule_transfer()` entry and included in the sealed block's `unlocked_coins` payload upon release; independent full-node replay of historical tx signatures from blocks alone is left for future work.
