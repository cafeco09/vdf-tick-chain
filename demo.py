from vdf_tick_chain import HEADER_SIZE, TickBlock, VDFTickChain


def main():
    chain = VDFTickChain(vdf_steps_per_tick=10_000)
    print(f"Genesis (Tick #0) | Balances: {chain.balances}")

    _, msg = chain.schedule_transfer("Alice", "Bob", 40, release_tick=3)
    print("[Schedule]", msg)

    _, cheat_msg = chain.schedule_transfer("Alice", "Charlie", 70, release_tick=2)
    print("[Double-Spend Test]", cheat_msg)

    for _ in range(3):
        block = chain.advance_tick()
        packet = block.serialize()
        cmd, _ = TickBlock.deserialize(packet)
        print(
            f"Tick #{block.tick_height} | cmd={cmd} | wire={len(packet)} bytes "
            f"(hdr={HEADER_SIZE}B) | vdf={block.vdf_output[:16]}... | "
            f"unlocked={len(block.unlocked_coins)} | balances={block.balances_snapshot}"
        )

    print(f"Full chain valid: {chain.verify_chain()}")


if __name__ == "__main__":
    main()
