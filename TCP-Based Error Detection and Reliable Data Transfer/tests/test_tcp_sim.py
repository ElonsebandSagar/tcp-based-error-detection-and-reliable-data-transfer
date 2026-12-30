import unittest

from src.tcp_sim import (
    Receiver,
    Sender,
    Segment,
    UnreliableNetwork,
    tcp_checksum,
    verify_tcp_checksum,
)


class TcpChecksumTests(unittest.TestCase):
    def test_checksum_known_vector_includes_pseudo_header(self):
        source_ip = "192.0.2.1"
        destination_ip = "198.51.100.2"
        segment = Segment(
            source_port=12345,
            destination_port=80,
            sequence_number=1,
            acknowledgment_number=0,
            flags=0x18,
            window_size=4096,
            payload=b"TCP checksum test",
        ).to_bytes(source_ip, destination_ip)

        self.assertEqual(
            0x3B02, int.from_bytes(segment[16:18], byteorder="big")
        )
        self.assertEqual(
            0x0000, tcp_checksum(source_ip, destination_ip, segment)
        )
        self.assertTrue(
            verify_tcp_checksum(source_ip, destination_ip, segment)
        )
        self.assertEqual(len(segment), 20 + len(b"TCP checksum test"))

    def test_payload_bit_flip_fails_verification(self):
        source_ip = "192.0.2.1"
        destination_ip = "198.51.100.2"
        segment = Segment(
            source_port=12345,
            destination_port=80,
            sequence_number=0,
            acknowledgment_number=0,
            flags=0x18,
            window_size=4096,
            payload=b"detect this",
        ).to_bytes(source_ip, destination_ip)
        damaged = bytearray(segment)
        damaged[-1] ^= 0x01

        self.assertFalse(
            verify_tcp_checksum(source_ip, destination_ip, bytes(damaged))
        )

    def test_checksum_handles_odd_length_payload(self):
        source_ip = "192.0.2.1"
        destination_ip = "198.51.100.2"
        segment = Segment(
            source_port=12345,
            destination_port=80,
            sequence_number=0,
            acknowledgment_number=0,
            flags=0x18,
            window_size=4096,
            payload=b"odd",
        ).to_bytes(source_ip, destination_ip)

        self.assertTrue(
            verify_tcp_checksum(source_ip, destination_ip, segment)
        )


class ReliableTransferTests(unittest.TestCase):
    def make_transfer(self, scenario):
        logs = []
        log = logs.append
        receiver = Receiver(
            "192.168.1.10", "192.168.1.20", 50000, 8080, log
        )
        network = UnreliableNetwork(scenario, log)
        sender = Sender(
            "192.168.1.10",
            "192.168.1.20",
            50000,
            8080,
            network,
            receiver,
            log,
        )
        return sender.send(b"reliable payload"), receiver, network, logs

    def test_corruption_is_discarded_then_recovered(self):
        success, receiver, network, logs = self.make_transfer("corrupt_first")

        self.assertTrue(success)
        self.assertEqual(b"reliable payload", bytes(receiver.received))
        self.assertEqual(2, network.transmissions)
        self.assertTrue(any("checksum verification FAILED" in line for line in logs))
        self.assertTrue(any("retransmission #1" in line for line in logs))

    def test_packet_loss_is_recovered_by_timeout_and_retransmission(self):
        success, receiver, network, logs = self.make_transfer("drop_first")

        self.assertTrue(success)
        self.assertEqual(b"reliable payload", bytes(receiver.received))
        self.assertEqual(2, network.transmissions)
        self.assertTrue(any("timer expired" in line for line in logs))
        self.assertTrue(any("ACK=16" in line for line in logs))

    def test_valid_delivery_needs_no_retransmission(self):
        success, receiver, network, logs = self.make_transfer("valid")

        self.assertTrue(success)
        self.assertEqual(b"reliable payload", bytes(receiver.received))
        self.assertEqual(1, network.transmissions)
        self.assertFalse(any("retransmission" in line for line in logs))


if __name__ == "__main__":
    unittest.main()
