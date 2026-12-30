"""Run the TCP checksum and reliable-transfer demonstrations."""

from .tcp_sim import run_scenario


def main() -> None:
    scenarios = (
        ("valid", "Valid delivery"),
        ("corrupt_first", "Bit-flip corruption and recovery"),
        ("drop_first", "Packet loss and recovery"),
    )
    for scenario, title in scenarios:
        print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")
        if not run_scenario(scenario):
            raise SystemExit(f"Scenario {scenario!r} failed unexpectedly.")


if __name__ == "__main__":
    main()
