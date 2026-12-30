"""Runnable example of Ed25519-signed scheduled transfers."""

from vdf_tick_chain import (
    ChainConfig,
    VDFTickChain,
    generate_validator_keypair,
    sign_transfer,
)


def main() -> None:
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
    print("Verified! Balances:", chain.balances)


if __name__ == "__main__":
    main()
