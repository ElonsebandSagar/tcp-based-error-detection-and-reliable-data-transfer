# TCP-Based Error Detection and Reliable Data Transfer

## Team Members

| Name | USN |
|---|---|
| Manjunatha | SG24CSE067 |
| Naveen S Jadhav | SG24CSE085 |
| Pavan | SG24CSE094 |
| Sagar B Naindrakar | SG24CSE107 |

## Problem Statement

Data sent between computers can be corrupted by noise or other network problems. TCP must detect damaged segments and avoid accepting incorrect data. Segments can also be lost or arrive out of order. This mini project demonstrates TCP checksum verification and the use of acknowledgements, sequence numbers, timers, and retransmission to support reliable delivery.

## Objective

- Understand the TCP checksum's role in detecting accidental errors.
- Calculate and verify a 16-bit checksum using the IPv4 pseudo-header, TCP header, and payload.
- Demonstrate valid delivery, bit-flip corruption, and packet loss.
- Observe how ACKs, sequence numbers, and timeout-driven retransmission recover missing data.
- Relate the simulation to TCP observations in a network simulator or packet analyzer.

## System Flow

```text
 Sender PC / TCP                    Network                     Receiver PC / TCP
 +------------------+       +-------------------------+       +------------------+
 | Build segment    | ----> | Deliver / corrupt / drop| ----> | Verify checksum  |
 | Add seq + checksum|       +-------------------------+       | Accept valid data|
 +------------------+                                             +--------+---------+
          ^                                                                 |
          |                 ACK with next expected byte                     |
          +-----------------------------------------------------------------+
          |
          +-- No ACK before timer expires: retransmit the segment
              Invalid checksum: discard; do not acknowledge the data
```

The simulation uses a stop-and-wait sender so each scenario's sequence number, cumulative ACK, timeout, and retransmission are easy to follow.

## Analysis

The sender computes the TCP checksum over an IPv4 pseudo-header (source and destination addresses, protocol number, and TCP segment length), the TCP header with its checksum field zeroed, and the payload. The receiver verifies a received segment by calculating the checksum over the same inputs with the transmitted checksum included; a valid segment produces an all-ones sum, represented by a zero checksum result after complementing.

When the checksum fails, the receiver discards the segment and sends no ACK for its data. A lost segment also produces no ACK. The sender's simulated timer then expires and it retransmits. The receiver advances its next expected sequence number only for valid, in-order data and acknowledges that next byte. This is a deterministic educational model, not an implementation of a full TCP stack or its congestion-control and real-time retransmission algorithms.

### Advantages

- Detects many accidental bit errors in a TCP segment.
- ACKs and sequence numbers help the sender track received data and ordering.
- Timer-based retransmission can recover data lost in transit.
- A modular simulation makes the valid, corrupt, and lost paths observable.

### Limitations

- A checksum detects errors; it does not repair corrupted data.
- A checksum is not encryption or authentication and cannot protect against deliberate tampering.
- Retransmissions add traffic and can increase delivery delay.
- A 16-bit checksum is not guaranteed to detect every possible error.
- This teaching simulation simplifies real TCP behavior; it does not model a live IP network, congestion control, delayed ACKs, or all TCP state transitions.

## How to Run

Requires Python 3.10 or later; there are no third-party dependencies.

From the project root:

```console
python -m src.main
```

The CLI runs three scenarios and prints step-by-step sender/network/receiver logs, including hexadecimal checksums, verification status, ACK values, timer expirations, and retransmissions.

Run the unit tests:

```console
python -m unittest discover -s tests -v
```

## Cisco Packet Tracer / Wireshark Observation Notes

### Cisco Packet Tracer

1. Add two PCs and a switch, and connect each PC to the switch with copper straight-through cables.
2. Assign addresses in the same subnet, for example `192.168.1.10/24` and `192.168.1.20/24`.
3. Verify connectivity with a ping.
4. If the Packet Tracer activity supports a TCP-based service such as HTTP, use Simulation mode to inspect the TCP exchange and ACKs in packet details.
5. Packet Tracer can show TCP connections and packet flow, but a normal activity may not provide a control to deliberately corrupt a TCP segment or edit its checksum. Do not claim that Packet Tracer changed a segment unless the activity actually demonstrates it.

### Wireshark

1. Capture traffic on a suitable test network, or use a prepared capture supplied for the lab.
2. Select a TCP packet and expand **Transmission Control Protocol** to locate the checksum field and checksum status.
3. Compare a valid packet with a deliberately corrupted sample only when a controlled sample is available. Checksum offloading on the capture host can affect how an outgoing packet's checksum appears.
4. Inspect sequence numbers, acknowledgements, and retransmission indications where the capture and test conditions allow.

Record only what was actually observed. A controlled simulation can demonstrate the corruption and loss cases when Packet Tracer or a live capture does not expose a way to create them.
