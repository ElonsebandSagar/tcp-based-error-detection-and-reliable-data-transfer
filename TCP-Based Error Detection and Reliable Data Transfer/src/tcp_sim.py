"""A small, deterministic simulation of TCP checksum and retransmission behavior."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import Callable

TCP_HEADER_LENGTH = 20
TCP_PROTOCOL_NUMBER = 6
FLAG_ACK = 0x10
FLAG_PSH = 0x08


def _internet_checksum(data: bytes) -> int:
    """Return the 16-bit one's-complement checksum of bytes."""
    if len(data) % 2:
        data += b"\x00"

    total = sum(
        (data[index] << 8) | data[index + 1]
        for index in range(0, len(data), 2)
    )
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def tcp_checksum(source_ip: str, destination_ip: str, tcp_segment: bytes) -> int:
    """Calculate the TCP checksum over the IPv4 pseudo-header and TCP segment."""
    source = ipaddress.IPv4Address(source_ip).packed
    destination = ipaddress.IPv4Address(destination_ip).packed
    pseudo_header = struct.pack(
        "!4s4sBBH",
        source,
        destination,
        0,
        TCP_PROTOCOL_NUMBER,
        len(tcp_segment),
    )
    return _internet_checksum(pseudo_header + tcp_segment)


def verify_tcp_checksum(
    source_ip: str, destination_ip: str, tcp_segment: bytes
) -> bool:
    """Verify a TCP segment whose checksum field is already populated."""
    return tcp_checksum(source_ip, destination_ip, tcp_segment) == 0


@dataclass(frozen=True)
class Segment:
    source_port: int
    destination_port: int
    sequence_number: int
    acknowledgment_number: int
    flags: int
    window_size: int
    payload: bytes = b""

    def to_bytes(self, source_ip: str, destination_ip: str) -> bytes:
        header_without_checksum = struct.pack(
            "!HHIIBBHHH",
            self.source_port,
            self.destination_port,
            self.sequence_number,
            self.acknowledgment_number,
            5 << 4,
            self.flags,
            self.window_size,
            0,
            0,
        )
        segment_without_checksum = header_without_checksum + self.payload
        checksum = tcp_checksum(
            source_ip, destination_ip, segment_without_checksum
        )
        header = bytearray(header_without_checksum)
        struct.pack_into("!H", header, 16, checksum)
        return bytes(header) + self.payload

    @classmethod
    def from_bytes(cls, raw: bytes) -> Segment:
        if len(raw) < TCP_HEADER_LENGTH:
            raise ValueError("TCP segment is shorter than its minimum header")

        (
            source_port,
            destination_port,
            sequence_number,
            acknowledgment_number,
            data_offset_reserved,
            flags,
            window_size,
            _checksum,
            _urgent_pointer,
        ) = struct.unpack("!HHIIBBHHH", raw[:TCP_HEADER_LENGTH])

        header_length = (data_offset_reserved >> 4) * 4
        if header_length < TCP_HEADER_LENGTH or header_length > len(raw):
            raise ValueError("TCP segment has an invalid data offset")

        return cls(
            source_port=source_port,
            destination_port=destination_port,
            sequence_number=sequence_number,
            acknowledgment_number=acknowledgment_number,
            flags=flags,
            window_size=window_size,
            payload=raw[header_length:],
        )


class UnreliableNetwork:
    """Deliver, corrupt, or drop the first segment in a selected scenario."""

    SCENARIOS = {"valid", "corrupt_first", "drop_first"}

    def __init__(self, scenario: str, log: Callable[[str], None]) -> None:
        if scenario not in self.SCENARIOS:
            raise ValueError(f"Unknown network scenario: {scenario}")
        self.scenario = scenario
        self.log = log
        self.transmissions = 0

    def transmit(self, segment: bytes) -> bytes | None:
        self.transmissions += 1
        if self.scenario == "drop_first" and self.transmissions == 1:
            self.log("Network: packet lost; receiver gets nothing.")
            return None

        if self.scenario == "corrupt_first" and self.transmissions == 1:
            if len(segment) <= TCP_HEADER_LENGTH:
                raise ValueError("A payload is required for the corruption scenario")
            damaged = bytearray(segment)
            damaged[-1] ^= 0x01
            self.log("Network: flipped one payload bit; checksum was not updated.")
            return bytes(damaged)

        self.log("Network: packet delivered without modification.")
        return segment


class Receiver:
    def __init__(
        self,
        source_ip: str,
        destination_ip: str,
        source_port: int,
        destination_port: int,
        log: Callable[[str], None],
    ) -> None:
        self.source_ip = source_ip
        self.destination_ip = destination_ip
        self.source_port = source_port
        self.destination_port = destination_port
        self.log = log
        self.expected_sequence = 0
        self.received = bytearray()

    def receive(self, raw_segment: bytes) -> bytes | None:
        valid = verify_tcp_checksum(
            self.source_ip, self.destination_ip, raw_segment
        )
        self.log(
            f"Receiver: checksum verification "
            f"{'PASSED' if valid else 'FAILED'} "
            f"(computed result 0x{tcp_checksum(self.source_ip, self.destination_ip, raw_segment):04X})."
        )
        if not valid:
            self.log("Receiver: corrupted segment discarded; no ACK sent.")
            return None

        segment = Segment.from_bytes(raw_segment)
        self.log(
            f"Receiver: valid segment seq={segment.sequence_number}, "
            f"payload={segment.payload!r}."
        )

        if segment.sequence_number == self.expected_sequence:
            self.received.extend(segment.payload)
            self.expected_sequence += len(segment.payload)
        elif segment.sequence_number > self.expected_sequence:
            self.log(
                f"Receiver: out-of-order data; expected seq={self.expected_sequence}, "
                f"so payload is not accepted."
            )

        acknowledgment = Segment(
            source_port=self.destination_port,
            destination_port=self.source_port,
            sequence_number=0,
            acknowledgment_number=self.expected_sequence,
            flags=FLAG_ACK,
            window_size=4096,
        ).to_bytes(self.destination_ip, self.source_ip)
        ack_checksum = struct.unpack_from("!H", acknowledgment, 16)[0]
        self.log(
            f"Receiver: sending ACK={self.expected_sequence}, "
            f"checksum=0x{ack_checksum:04X}."
        )
        return acknowledgment


class Sender:
    def __init__(
        self,
        source_ip: str,
        destination_ip: str,
        source_port: int,
        destination_port: int,
        network: UnreliableNetwork,
        receiver: Receiver,
        log: Callable[[str], None],
        timeout_ticks: int = 3,
        max_retransmissions: int = 3,
    ) -> None:
        self.source_ip = source_ip
        self.destination_ip = destination_ip
        self.source_port = source_port
        self.destination_port = destination_port
        self.network = network
        self.receiver = receiver
        self.log = log
        self.timeout_ticks = timeout_ticks
        self.max_retransmissions = max_retransmissions

    def send(self, payload: bytes) -> bool:
        if not payload:
            raise ValueError("Payload must not be empty")

        sequence_number = 0
        segment = Segment(
            source_port=self.source_port,
            destination_port=self.destination_port,
            sequence_number=sequence_number,
            acknowledgment_number=0,
            flags=FLAG_PSH | FLAG_ACK,
            window_size=4096,
            payload=payload,
        ).to_bytes(self.source_ip, self.destination_ip)
        checksum = struct.unpack_from("!H", segment, 16)[0]

        for attempt in range(self.max_retransmissions + 1):
            if attempt:
                self.log(f"Sender: retransmission #{attempt}.")
            self.log(
                f"Sender: sending seq={sequence_number}, "
                f"payload={payload!r}, checksum=0x{checksum:04X}."
            )
            delivered = self.network.transmit(segment)
            ack = self.receiver.receive(delivered) if delivered is not None else None
            if ack is not None:
                ack_valid = verify_tcp_checksum(
                    self.destination_ip, self.source_ip, ack
                )
                ack_segment = Segment.from_bytes(ack)
                self.log(
                    f"Sender: received ACK={ack_segment.acknowledgment_number}, "
                    f"checksum=0x{struct.unpack_from('!H', ack, 16)[0]:04X}; "
                    f"verification {'PASSED' if ack_valid else 'FAILED'}."
                )
                if (
                    ack_valid
                    and ack_segment.acknowledgment_number
                    >= sequence_number + len(payload)
                ):
                    self.log("Sender: data acknowledged; transfer complete.")
                    return True

            if attempt < self.max_retransmissions:
                self.log(
                    f"Sender: ACK not received; timer started "
                    f"({self.timeout_ticks} ticks)."
                )
                self.log(
                    f"Sender: timer expired after {self.timeout_ticks} ticks."
                )

        self.log(
            f"Sender: transfer failed after {self.max_retransmissions} retransmissions."
        )
        return False


def run_scenario(scenario: str, log: Callable[[str], None] = print) -> bool:
    """Run one end-to-end transfer for the requested network condition."""
    source_ip = "192.168.1.10"
    destination_ip = "192.168.1.20"
    source_port = 50000
    destination_port = 8080

    receiver = Receiver(
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        log,
    )
    network = UnreliableNetwork(scenario, log)
    sender = Sender(
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        network,
        receiver,
        log,
    )
    success = sender.send(b"TCP reliable data")
    if success:
        log(f"Application at receiver: {bytes(receiver.received)!r}")
    return success
