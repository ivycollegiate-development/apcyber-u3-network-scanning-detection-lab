#!/usr/bin/env python3
"""
PCAP Analyzer / IDS Rule Tester
AP Cybersecurity Unit 3, Lesson 20

DO NOT EDIT THIS SCRIPT. Run it as-is.
The analysis logic is the assignment; your ids_rules.yaml design is the grade.
"""

import yaml
import sys
import csv
import argparse
import ipaddress
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import rdpcap, TCP, UDP, IP, Raw, DNS, DNSQR
    from scapy.layers.http import HTTP, HTTPRequest
except ImportError:
    print("[!] Scapy not installed. Run: pip install scapy")
    sys.exit(1)

# ---- CONFIG ----
RULES_FILE = "ids_rules.yaml"
PCAP_FILES = ["scan.pcap", "exploit.pcap", "c2.pcap", "exfil.pcap"]
OUTPUT_CSV = "detection_results.csv"

# Network variable definitions (match INCIDENT_BRIEF.md)
NETWORK_VARS = {
    "$EXTERNAL_NET": "!10.0.0.0/8",
    "$INTERNAL_NET": "10.10.0.0/16",
    "$DMZ_NET": "10.10.10.0/24",
    "$HISTORIAN_SERVER": "10.10.10.50",
    "$ENGINEERING_WS": "10.10.20.100",
}


def load_rules():
    """Load and validate ids_rules.yaml."""
    try:
        with open(RULES_FILE, 'r') as f:
            data = yaml.safe_load(f)
        print(f"[+] Loaded rules from {RULES_FILE}")
        return data
    except FileNotFoundError:
        print(f"[!] Error: {RULES_FILE} not found.")
        sys.exit(1)
    except yaml.YAMLError as e:
        print(f"[!] Error parsing YAML: {e}")
        sys.exit(1)


def ip_in_network(ip_str, net_str):
    """Check if IP is in network (supports negation with !)."""
    negate = net_str.startswith("!")
    if negate:
        net_str = net_str[1:]

    try:
        ip = ipaddress.ip_address(ip_str)
        net = ipaddress.ip_network(net_str, strict=False)
        result = ip in net
        return not result if negate else result
    except Exception:
        return False


def check_ip_match(pkt_ip, rule_ip):
    """Check if packet IP matches rule IP (with network variables)."""
    # Resolve network variable
    net_str = NETWORK_VARS.get(rule_ip, rule_ip)
    return ip_in_network(pkt_ip, net_str)


def check_port_match(pkt_port, rule_port):
    """Check if packet port matches rule port."""
    if rule_port == "any":
        return True
    if isinstance(rule_port, int):
        return rule_port == pkt_port
    if isinstance(rule_port, str):
        parts = rule_port.split(",")
        for part in parts:
            part = part.strip()
            if "-" in part:
                start, end = map(int, part.split("-"))
                if start <= pkt_port <= end:
                    return True
            else:
                try:
                    if int(part) == pkt_port:
                        return True
                except ValueError:
                    pass
    return False


def payload_views(pkt):
    """Return (raw, body) byte views of a packet's application payload.

    raw  = the full application-layer bytes (request line + headers + body for
           HTTP, because Scapy's HTTP dissector folds Raw into HTTPRequest)
    body = the bytes after the header terminator, so a rule that says "offset 0"
           means "start of the POST body", not "start of the request line"
    """
    raw = b""
    if Raw in pkt:
        load = pkt[Raw].load
        raw = load if isinstance(load, bytes) else str(load).encode()

    if HTTP in pkt:
        try:
            raw = bytes(pkt[HTTP])
        except Exception:
            pass
        head, sep, body = raw.partition(b"\r\n\r\n")
        return raw, (body if sep else b"")

    return raw, raw


def check_content_match(payload, rule, body=None):
    """Check content match (simplified for lab)."""
    content = rule.get("content")
    if not content:
        return True

    # Handle hex notation |00 00 00 00|
    if content.startswith("|") and content.endswith("|"):
        hex_bytes = content[1:-1].replace(" ", "")
        try:
            expected = bytes.fromhex(hex_bytes)
            haystack = payload if body is None else body
            haystack = haystack if isinstance(haystack, bytes) else haystack.encode()
            offset = rule.get("offset", 0)
            depth = rule.get("depth", len(expected))
            return haystack[offset:offset+depth] == expected
        except Exception:
            return False

    # String content
    payload_str = payload if isinstance(payload, str) else payload.decode('utf-8', errors='ignore')
    return content in payload_str


def check_http_uri_match(pkt, rule):
    """Check HTTP URI match."""
    if not rule.get("http_uri"):
        return True
    content = rule.get("content", "")
    if not content:
        return True

    # Check for HTTPRequest layer
    if HTTPRequest in pkt:
        uri = pkt[HTTPRequest].Path.decode('utf-8', errors='ignore') if isinstance(pkt[HTTPRequest].Path, bytes) else pkt[HTTPRequest].Path
        return content in uri
    return False


def check_dns_query(pkt, rule):
    """Check DNS query match (high entropy subdomain > 50 chars)."""
    if not rule.get("dns_query"):
        return True

    if DNS in pkt and DNSQR in pkt:
        qname = pkt[DNSQR].qname.decode('utf-8', errors='ignore') if isinstance(pkt[DNSQR].qname, bytes) else pkt[DNSQR].qname
        # Extract subdomain (before first .)
        parts = qname.rstrip('.').split('.')
        if len(parts) >= 2:
            subdomain = parts[0]
            # Check length > 50 (high entropy indicator)
            return len(subdomain) > 50
    return False


def check_user_agent(pkt, rule):
    """Check HTTP User-Agent header — only when the rule asks for it."""
    if str(rule.get("http_header", "")).lower() != "user-agent":
        return True

    content = rule.get("content", "")
    if not content:
        return True

    if HTTPRequest in pkt:
        ua = pkt[HTTPRequest].User_Agent.decode('utf-8', errors='ignore') if hasattr(pkt[HTTPRequest], 'User_Agent') and pkt[HTTPRequest].User_Agent else ""
        return content in ua
    return False


def check_flags(pkt, rule):
    """Check TCP flags."""
    flags = rule.get("flags", "")
    if not flags or TCP not in pkt:
        return True

    tcp_flags = pkt[TCP].flags
    # S = SYN (0x02)
    if "S" in flags and not (tcp_flags & 0x02):
        return False
    # Add more flag checks as needed
    return True


def evaluate_rule_on_packet(pkt, rule):
    """Evaluate a single rule against a single packet."""
    proto = rule.get("proto", "any")

    # Protocol check
    if proto == "tcp" and TCP not in pkt:
        return False
    if proto == "udp" and UDP not in pkt:
        return False

    if IP not in pkt:
        return False

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst

    # IP checks
    if not check_ip_match(src_ip, rule.get("src_ip", "any")):
        return False
    if not check_ip_match(dst_ip, rule.get("dst_ip", "any")):
        return False

    # Port checks
    if TCP in pkt:
        if not check_port_match(pkt[TCP].sport, rule.get("src_port", "any")):
            return False
        if not check_port_match(pkt[TCP].dport, rule.get("dst_port", "any")):
            return False
    elif UDP in pkt:
        if not check_port_match(pkt[UDP].sport, rule.get("src_port", "any")):
            return False
        if not check_port_match(pkt[UDP].dport, rule.get("dst_port", "any")):
            return False

    # TCP flags
    if not check_flags(pkt, rule):
        return False

    # Content match
    payload, body = payload_views(pkt)
    if not check_content_match(payload, rule, body):
        return False

    # HTTP URI
    if not check_http_uri_match(pkt, rule):
        return False

    # DNS query
    if not check_dns_query(pkt, rule):
        return False

    # User-Agent
    if not check_user_agent(pkt, rule):
        return False

    return True


def evaluate_rule_on_pcap(pcap_file, rule, threshold_state):
    """Evaluate a rule against all packets in a PCAP, respecting threshold."""
    try:
        pkts = rdpcap(pcap_file)
    except Exception as e:
        print(f"[!] Error reading {pcap_file}: {e}")
        return 0

    sid = rule["sid"]
    key = f"{sid}:{pcap_file}"

    # Threshold tracking (simplified: count matches per source IP)
    threshold_str = rule.get("threshold", "")
    track_by_src = "track by_src" in threshold_str
    count_threshold = 1
    seconds_threshold = 0

    if threshold_str:
        import re
        count_match = re.search(r'count (\d+)', threshold_str)
        if count_match:
            count_threshold = int(count_match.group(1))
        seconds_match = re.search(r'seconds (\d+)', threshold_str)
        if seconds_match:
            seconds_threshold = int(seconds_match.group(1))

    matches = 0
    src_counts = defaultdict(int)

    for pkt in pkts:
        if evaluate_rule_on_packet(pkt, rule):
            if track_by_src and IP in pkt:
                src_ip = pkt[IP].src
                src_counts[src_ip] += 1
                if src_counts[src_ip] >= count_threshold:
                    matches += 1
            else:
                matches += 1

    return 1 if matches > 0 else 0  # Return 1 if any alert, 0 if none


def run_summary_mode(rules_data):
    """Print summary of each PCAP."""
    rules = rules_data.get("rules", [])

    print("=" * 60)
    print("PCAP SUMMARY MODE")
    print("=" * 60)

    for pcap_file in PCAP_FILES:
        try:
            pkts = rdpcap(pcap_file)
            print(f"\n{pcap_file}: {len(pkts)} packets")

            # Show first few packets
            for i, pkt in enumerate(pkts[:5]):
                if IP in pkt:
                    proto = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "OTHER"
                    sport = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else "")
                    dport = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else "")
                    print(f"  {pkt[IP].src}:{sport} -> {pkt[IP].dst}:{dport} [{proto}]")
            if len(pkts) > 5:
                print(f"  ... and {len(pkts) - 5} more packets")
        except FileNotFoundError:
            print(f"\n{pcap_file}: NOT FOUND (create synthetic PCAPs for testing)")
        except Exception as e:
            print(f"\n{pcap_file}: Error - {e}")

    print("\n" + "=" * 60)
    print("RULES LOADED:")
    for rule in rules:
        print(f"  SID {rule['sid']}: {rule['msg']} (target: {rule['metadata'].get('pcap', 'N/A')})")
    print("=" * 60)


def run_test_mode(rules_data):
    """Test all rules against all PCAPs."""
    rules = rules_data.get("rules", [])
    test_cases = rules_data.get("test_cases", [])

    if not test_cases:
        print("[!] No test_cases defined in ids_rules.yaml")
        return []

    print(f"[+] Running {len(test_cases)} test cases (5 rules × 4 PCAPs)...")
    results = []

    for tc in test_cases:
        rule_sid = tc["rule_sid"]
        pcap_file = tc["pcap"]
        expected = tc["expected"]

        # Find the rule
        rule = next((r for r in rules if r["sid"] == rule_sid), None)
        if not rule:
            print(f"  ✗ {tc['desc']}: Rule SID {rule_sid} not found")
            results.append({
                "rule_sid": rule_sid,
                "pcap": pcap_file,
                "expected": expected,
                "actual": "error",
                "result": "FAIL",
                "description": tc["desc"]
            })
            continue

        # Evaluate
        alerted = evaluate_rule_on_pcap(pcap_file, rule, {})
        actual = "alert" if alerted else "no_alert"
        match = "PASS" if actual == expected else "FAIL"

        results.append({
            "rule_sid": rule_sid,
            "pcap": pcap_file,
            "expected": expected,
            "actual": actual,
            "result": match,
            "description": tc["desc"]
        })

        status = "✓" if match == "PASS" else "✗"
        print(f"  {status} {tc['desc']}: expected {expected}, got {actual}")

    return results


def write_results(results):
    """Write results to CSV."""
    fieldnames = ["rule_sid", "pcap", "expected", "actual", "result", "description"]

    with open(OUTPUT_CSV, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    print(f"[+] Results written to {OUTPUT_CSV}")


def print_summary(results):
    """Print pass/fail summary."""
    total = len(results)
    passed = sum(1 for r in results if r["result"] == "PASS")
    failed = total - passed

    print("\n" + "=" * 60)
    print("DETECTION TEST SUMMARY")
    print("=" * 60)
    print(f"Total test cases: {total}")
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")

    if failed > 0:
        print("\nFAILED TESTS:")
        for r in results:
            if r["result"] == "FAIL":
                print(f"  SID {r['rule_sid']} on {r['pcap']}: expected {r['expected']}, got {r['actual']}")
    else:
        print("\n🎉 ALL TESTS PASSED! Your IDS rules detect correctly.")

    # Per-rule summary
    print("\nPER-RULE SUMMARY:")
    for sid in [1000001, 1000002, 1000003, 1000004, 1000005]:
        rule_results = [r for r in results if r["rule_sid"] == sid]
        tp = sum(1 for r in rule_results if r["expected"] == "alert" and r["actual"] == "alert")
        fp = sum(1 for r in rule_results if r["expected"] == "no_alert" and r["actual"] == "alert")
        fn = sum(1 for r in rule_results if r["expected"] == "alert" and r["actual"] == "no_alert")
        tn = sum(1 for r in rule_results if r["expected"] == "no_alert" and r["actual"] == "no_alert")
        print(f"  SID {sid}: TP={tp}, FP={fp}, FN={fn}, TN={tn}")

    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="PCAP Analyzer / IDS Rule Tester")
    parser.add_argument("--summary", action="store_true", help="Show PCAP summary and exit")
    parser.add_argument("--test", action="store_true", help="Run detection tests and write results")
    args = parser.parse_args()

    if not args.summary and not args.test:
        parser.print_help()
        sys.exit(1)

    print("=" * 60)
    print("PCAP ANALYZER — Taipower Kuosheng NPP Incident")
    print(f"Run time: {datetime.now().isoformat()}")
    print("=" * 60)

    rules_data = load_rules()

    if args.summary:
        run_summary_mode(rules_data)
        return

    if args.test:
        results = run_test_mode(rules_data)
        write_results(results)
        print_summary(results)

        # Exit code for CI
        failed = sum(1 for r in results if r["result"] == "FAIL")
        sys.exit(1 if failed > 0 else 0)


if __name__ == "__main__":
    import ipaddress
    main()