# Wireshark Packet Analysis

**Day 2 · Task 2 · Level 2**: Finds plaintext passwords, ARP spoof indicators and odd DNS traffic in a capture file.

`sample.pcap` is a generated practice capture. All addresses and passwords in it are fake.

## How to Run
Requires Python 3 and Scapy.
```bash
python3 analyze.py sample.pcap
wireshark sample.pcap
```

## Wireshark Filters
| Check | Display filter |
|---|---|
| FTP login | `ftp` |
| HTTP password | `http.request` |
| ARP replies | `arp.opcode == 2` |
| DNS queries | `dns` |

## Input Checks
A clear message is shown for a missing argument, a missing file, a wrong file type, an empty file or an invalid capture.
```bash
python3 analyze.py
python3 analyze.py abc.pcap
python3 analyze.py README.md
```

## Limitations
The rules are simple. A finding is a sign to investigate, not proof of an attack.
