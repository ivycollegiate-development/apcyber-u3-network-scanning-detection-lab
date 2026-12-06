#!/usr/bin/env python3
"""Regenerate the four lab PCAPs used by pcap_analyzer.py.

The PCAPs ship with the repo, so students never need to run this script. It
exists so the traffic can be rebuilt if a capture is lost, and so the traffic
is documented in code rather than only in prose.

Usage:
    python3 make_pcaps.py

Requires scapy (pip install scapy).
"""

from scapy.all import (
    Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw, wrpcap,
)
from scapy.layers.http import HTTP, HTTPRequest

# --- Topology (must match NETWORK_VARS in pcap_analyzer.py) -----------------
ATTACKER = "198.51.100.23"        # external recon source
EXPLOIT_SRC = "203.0.113.77"      # external exploit source
HISTORIAN = "10.10.10.50"         # DMZ historian server
WEB_DMZ = "10.10.10.50"           # same host, web port 8080
ENG_WS = "10.10.20.100"           # compromised engineering workstation
C2_SERVER = "185.199.108.153"     # attacker-controlled CDN front
C2_ALT = "185.199.108.154"        # second front, port 443
EXFIL_NS = "45.33.32.156"         # attacker authoritative DNS

MAC_A = "00:11:22:33:44:55"
MAC_B = "66:77:88:99:aa:bb"


def tcp_pkt(src, dst, sport, dport, flags, seq=1, ack=0, payload=b"", ts=0.0):
    p = (Ether(src=MAC_A, dst=MAC_B) /
         IP(src=src, dst=dst) /
         TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack))
    if payload:
        p = p / Raw(load=payload)
    p.time = ts
    return p


def http_req(src, dst, sport, dport, host, path, ua, ts, seq=1, method="GET"):
    p = (Ether(src=MAC_A, dst=MAC_B) /
         IP(src=src, dst=dst) /
         TCP(sport=sport, dport=dport, flags="PA", seq=seq, ack=1) /
         HTTP() /
         HTTPRequest(Method=method, Path=path, Http_Version="HTTP/1.1",
                     Host=host, User_Agent=ua))
    p.time = ts
    return p


def dns_query(src, dst, sport, qname, txid, ts, qtype="TXT"):
    p = (Ether(src=MAC_A, dst=MAC_B) /
         IP(src=src, dst=dst) /
         UDP(sport=sport, dport=53) /
         DNS(id=txid, rd=1, qd=DNSQR(qname=qname, qtype=qtype)))
    p.time = ts
    return p


def dns_response(src, dst, dport, qname, txid, ts, qtype="TXT"):
    p = (Ether(src=MAC_B, dst=MAC_A) /
         IP(src=src, dst=dst) /
         UDP(sport=53, dport=dport) /
         DNS(id=txid, qr=1, aa=1, rd=1, ra=1,
             qd=DNSQR(qname=qname, qtype=qtype),
             an=DNSRR(rrname=qname, type="TXT", ttl=60,
                      rdata="k8Jd0Qz2LmXp9RtV4sWb7Yc1NhE5")))
    p.time = ts
    return p


def build_scan():
    """Stage 1: external SYN sweep of the DMZ, then scanner HTTP probes."""
    pkts = []
    t0 = 1776000000.0
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993,
             995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8081,
             8443, 8888, 9000, 9090, 9200, 10000, 11211, 27017, 5000, 7001,
             4848, 8180, 8009, 8082, 9999]
    for i, port in enumerate(ports):
        pkts.append(tcp_pkt(ATTACKER, WEB_DMZ, 41000 + i, port, "S",
                            seq=1000 + i, ts=t0 + i * 0.2))
    # Scanner signature probes: Nikto then OWASP ZAP
    pkts.append(http_req(ATTACKER, WEB_DMZ, 42000, 8080, WEB_DMZ,
                         "/admin/login.php", "Nikto/2.5.0", t0 + 9.2, seq=2001))
    pkts.append(http_req(ATTACKER, WEB_DMZ, 42001, 8080, WEB_DMZ,
                         "/manager/html", "Mozilla/5.0 (compatible; OWASP ZAP/2.14.0)",
                         t0 + 9.6, seq=2002))
    return pkts


def build_exploit():
    """Stage 2: CVE-style RCE against the historian server's web port."""
    pkts = []
    t0 = 1776000100.0
    sport = 43000
    # Handshake
    pkts.append(tcp_pkt(EXPLOIT_SRC, HISTORIAN, sport, 8080, "S", seq=5000, ts=t0))
    pkts.append(tcp_pkt(HISTORIAN, EXPLOIT_SRC, 8080, sport, "SA", seq=9000, ack=5001,
                        ts=t0 + 0.02))
    pkts.append(tcp_pkt(EXPLOIT_SRC, HISTORIAN, sport, 8080, "A", seq=5001, ack=9001,
                        ts=t0 + 0.04))
    # HTTP request carrying the malformed serialized object
    body = (b"\x00\x00\x00\x00" +
            b"\xac\xed\x00\x05sr\x00\x17com.historian.ExecPayload" +
            b"\x00\x00\x00\x00\x00\x00\x00\x01\x02\x00\x01L\x00\x03cmd")
    req = (b"POST /historian/api/import HTTP/1.1\r\n"
           b"Host: 10.10.10.50:8080\r\n"
           b"Content-Type: application/x-java-serialized-object\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    pkts.append(tcp_pkt(EXPLOIT_SRC, HISTORIAN, sport, 8080, "PA", seq=5001,
                        ack=9001, payload=req, ts=t0 + 0.05))
    # Server accepts and acknowledges
    pkts.append(tcp_pkt(HISTORIAN, EXPLOIT_SRC, 8080, sport, "A", seq=9001,
                        ack=5001 + len(req), ts=t0 + 0.30))
    resp = b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n"
    pkts.append(tcp_pkt(HISTORIAN, EXPLOIT_SRC, 8080, sport, "PA", seq=9001,
                        ack=5001 + len(req), payload=resp, ts=t0 + 0.32))
    # Callback shell, then the session is torn down
    pkts.append(tcp_pkt(HISTORIAN, EXPLOIT_SRC, 4444, 4444, "S", seq=7000,
                        ts=t0 + 2.0))
    pkts.append(tcp_pkt(EXPLOIT_SRC, HISTORIAN, sport, 8080, "R", seq=5001 + len(req),
                        ts=t0 + 4.5))
    return pkts


def build_c2():
    """Stage 3: workstation beacons to an external CDN front every 60 seconds."""
    pkts = []
    t0 = 1776003600.0
    for i in range(6):
        t = t0 + i * 60
        sport = 51000 + i
        # Beacons ride plain HTTP on 80 so Scapy re-dissects the HTTPRequest layer.
        dport = 80
        dst = C2_SERVER
        pkts.append(tcp_pkt(ENG_WS, dst, sport, dport, "S", seq=100 + i, ts=t))
        pkts.append(tcp_pkt(dst, ENG_WS, dport, sport, "SA", seq=900 + i,
                            ack=101 + i, ts=t + 0.05))
        pkts.append(tcp_pkt(ENG_WS, dst, sport, dport, "A", seq=101 + i,
                            ack=901 + i, ts=t + 0.06))
        pkts.append(http_req(ENG_WS, dst, sport, dport, dst,
                             "/api/v1/telemetry", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                             t + 0.10, seq=101 + i))
        pkts.append(tcp_pkt(dst, ENG_WS, dport, sport, "A", seq=901 + i,
                            ack=200 + i, ts=t + 0.42))
    return pkts


def build_exfil():
    """Stage 4: DNS tunnelling — long high-entropy TXT queries to an external NS."""
    pkts = []
    t0 = 1776004000.0
    labels = [
        "aGVsbG8td29ybGQtdGhpcy1pcy1leGZpbHRyYXRpb24tc3RhZ2luZzE",
        "dGFpd2FuLXBvd2VyLWN1c3RvbWVyLWRhdGEtY2h1bmstMDItb3V0Ym91bmQ",
        "a3Vvc2hlbmctbnBwLWhpc3Rvcmlhbi1kdW1wLXNlZ21lbnQtMDMtYnl0ZXM",
        "c2NoZW1hdGljcy1zdG9sZW4tcGF5bG9hZC1jaHVuay0wNC1lbmNvZGVkMjA",
        "b3BlcmF0b3ItaW5ib3gtcmVzcG9uc2UtY2h1bmstMDUtY2Fwc3VsYXRlZDk",
    ]
    for i in range(25):
        t = t0 + i * 4
        qname = f"{labels[i % len(labels)]}{i:02d}.data.evil-cdn.net"
        txid = 0x1A00 + i
        sport = 53000 + i
        pkts.append(dns_query(ENG_WS, EXFIL_NS, sport, qname, txid, t))
        pkts.append(dns_response(EXFIL_NS, ENG_WS, sport, qname, txid, t + 0.08))
    return pkts


def main():
    for name, builder in [
        ("scan.pcap", build_scan),
        ("exploit.pcap", build_exploit),
        ("c2.pcap", build_c2),
        ("exfil.pcap", build_exfil),
    ]:
        pkts = builder()
        wrpcap(name, pkts)
        print(f"{name}: {len(pkts)} packets")


if __name__ == "__main__":
    main()
