#!/usr/bin/env python3
"""Find plaintext passwords, ARP spoof signs and odd DNS in a capture."""
import os
import sys

from scapy.all import ARP, DNS, DNSQR, IP, TCP, Raw, rdpcap


def fail(message):
    print("Error: " + message)
    sys.exit(1)


def load():
    if len(sys.argv) != 2:
        fail("give exactly one file. Example: python3 analyze.py sample.pcap")
    path = sys.argv[1]
    if not os.path.isfile(path):
        fail("file '" + path + "' not found. Check the name and try again.")
    if not path.lower().endswith((".pcap", ".pcapng")):
        fail("only .pcap and .pcapng files are supported.")
    if os.path.getsize(path) == 0:
        fail("the file is empty.")
    try:
        return rdpcap(path)
    except Exception:
        fail("'" + path + "' is not a valid capture file.")


def main():
    packets = load()
    macs = {}
    found = 0
    for number, p in enumerate(packets, 1):
        notes = []
        if p.haslayer(TCP) and p.haslayer(Raw):
            text = p[Raw].load.decode(errors="ignore")
            for line in text.splitlines():
                low = line.lower()
                if p[TCP].dport == 21 and low.startswith(("user ", "pass ")):
                    notes.append("[Plaintext FTP] " + line)
                elif "password=" in low:
                    notes.append("[Plaintext HTTP form] " + line)
                elif low.startswith("authorization: basic"):
                    notes.append("[HTTP Basic auth] " + line)
        if p.haslayer(ARP) and p[ARP].op == 2:
            ip, mac = p[ARP].psrc, p[ARP].hwsrc
            if ip in macs and macs[ip] != mac:
                notes.append(f"[Possible ARP spoof] {ip} was {macs[ip]}, now {mac}")
            macs.setdefault(ip, mac)
        if p.haslayer(DNS) and p.haslayer(DNSQR) and p[DNS].qr == 0:
            query = p[DNS].qd[0]
            name = query.qname.decode(errors="ignore").rstrip(".")
            if max(len(part) for part in name.split(".")) > 30:
                notes.append("[Odd DNS] very long label: " + name)
            elif query.qtype == 16:
                notes.append("[Odd DNS] TXT query: " + name)
        for note in notes:
            found += 1
            print(f"packet {number}: {note}")
    print(f"\n{len(packets)} packets checked, {found} finding(s)")


if __name__ == "__main__":
    main()
