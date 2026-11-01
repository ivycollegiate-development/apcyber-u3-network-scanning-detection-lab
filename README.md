# apcyber-u3-network-scanning-detection-lab — Network Scanning & Detection Lab

AP Cybersecurity Unit 3, Lesson 20. A PCAP analysis and IDS rule-writing lab.

**You do not write the analyzer.** The PCAP analyzer is provided in `pcap_analyzer.py`. You examine the provided PCAP files, write Suricata/Snort IDS rules in `ids_rules.yaml`, run the analyzer to test your rules against the traffic, then write your detection logic justification.

## The Scenario

You are a SOC analyst for **Taiwan Power Company (Taipower) — Nuclear Safety Division**. The Kuosheng Nuclear Power Plant (新北市石門區) experienced a network anomaly on **2026-10-15**. Your team captured 4 PCAP files from strategic network taps:

1. **`scan.pcap`** — External reconnaissance against the plant's DMZ
2. **`exploit.pcap`** — Attempted exploitation of a known vulnerability in the historian server
3. **`c2.pcap`** — Command & Control traffic from a compromised engineering workstation
4. **`exfil.pcap`** — Data exfiltration attempt via DNS tunneling

**4 PCAPs, 127 packets total, 5 attack stages.** The analyzer is `pcap_analyzer.py`. Your IDS rules go in `ids_rules.yaml`.

## Your Job

1. **Fork** this repo to your account.
2. Open it in VS Code — a Codespace from the repo page, or on the class server at `vscode.ivycollegiate.org` (log in with your school account). `git pull` first, always.
3. Read the **incident brief** (`INCIDENT_BRIEF.md`) — this is your context.
4. Examine the PCAPs using the analyzer's summary mode:

   ```bash
   python3 pcap_analyzer.py --summary
   ```

5. Write Suricata/Snort rules in `ids_rules.yaml` to detect each attack stage.
6. Run the analyzer in **test mode** to validate your rules:

   ```bash
   python3 pcap_analyzer.py --test
   ```

   The environment has Python 3.11 with **scapy** and **pyyaml** preinstalled. Do not edit the analyzer script.
7. The analyzer tests your rules against all 4 PCAPs and writes **`detection_results.csv`** — your graded deliverable.
8. **Read your own output.** For each rule that didn't fire (missed detection) or fired incorrectly (false positive), fix your rules and re-run.
9. Commit `detection_results.csv` and your final `ids_rules.yaml`.
10. Write a **detection logic justification** (`DETECTION_JUSTIFICATION.md`) explaining your rule design.

## The Rule Schema (`ids_rules.yaml`)

```yaml
# Suricata/Snort-compatible rule definitions
# Each rule maps to a specific attack stage from the PCAPs
rules:
  # Stage 1: Reconnaissance — Port Scan (scan.pcap)
  - sid: 1000001
    msg: "RECON TCP SYN Scan — Multiple ports from single source"
    proto: tcp
    src_ip: "$EXTERNAL_NET"
    src_port: "any"
    dst_ip: "$DMZ_NET"
    dst_port: "any"
    flags: "S"  # SYN only
    threshold: "type both, track by_src, count 20, seconds 10"
    classtype: "attempted-recon"
    metadata:
      mitre: "T1595.001"
      stage: "reconnaissance"
      pcap: "scan.pcap"

  # Stage 2: Vulnerability Scan (scan.pcap)
  - sid: 1000002
    msg: "RECON Vulnerability Scanner — Nikto/OWASP ZAP User-Agent"
    proto: tcp
    src_ip: "$EXTERNAL_NET"
    src_port: "any"
    dst_ip: "$DMZ_NET"
    dst_port: "80,443"
    content: "Nikto|20|"
    http_header: "User-Agent"
    classtype: "attempted-recon"
    metadata:
      mitre: "T1590"
      stage: "reconnaissance"
      pcap: "scan.pcap"

  # Stage 3: Exploitation — CVE-2024-XXXXX (exploit.pcap)
  - sid: 1000003
    msg: "EXPLOIT Historian Server RCE — CVE-2024-XXXXX Payload"
    proto: tcp
    src_ip: "$EXTERNAL_NET"
    src_port: "any"
    dst_ip: "$HISTORIAN_SERVER"
    dst_port: 8080
    content: "|00 00 00 00|"  # Specific exploit bytes
    offset: 0
    depth: 4
    classtype: "attempted-admin"
    metadata:
      mitre: "T1190"
      stage: "exploitation"
      pcap: "exploit.pcap"

  # Stage 4: C2 Beaconing (c2.pcap)
  - sid: 1000004
    msg: "C2 HTTP Beacon — Regular interval, specific URI pattern"
    proto: tcp
    src_ip: "$INTERNAL_NET"
    src_port: "any"
    dst_ip: "$EXTERNAL_NET"
    dst_port: "80,443"
    content: "/api/v1/telemetry"
    http_uri: true
    threshold: "type both, track by_src, count 5, seconds 300"
    classtype: "trojan-activity"
    metadata:
      mitre: "T1071.001"
      stage: "command-and-control"
      pcap: "c2.pcap"

  # Stage 5: DNS Tunneling Exfiltration (exfil.pcap)
  - sid: 1000005
    msg: "EXFIL DNS Tunneling — High entropy subdomains, TXT records"
    proto: udp
    src_ip: "$INTERNAL_NET"
    src_port: "any"
    dst_ip: "$EXTERNAL_NET"
    dst_port: 53
    dns_query: true
    # Detect: subdomain length > 50, high entropy, TXT record type
    lua_script: "dns_tunnel_detector.lua"
    classtype: "data-exfiltration"
    metadata:
      mitre: "T1048.003"
      stage: "exfiltration"
      pcap: "exfil.pcap"
```

## Network Variables (Predefined)

| Variable | Value | Description |
|----------|-------|-------------|
| `$EXTERNAL_NET` | `!10.0.0.0/8` | Everything outside plant network |
| `$INTERNAL_NET` | `10.10.0.0/16` | Plant OT/IT network |
| `$DMZ_NET` | `10.10.10.0/24` | DMZ (historian, HMI web) |
| `$HISTORIAN_SERVER` | `10.10.10.50` | OSIsoft PI Historian |
| `$ENGINEERING_WS` | `10.10.20.100` | Compromised engineering workstation |

## The 5 Attack Stages (What to Detect)

| Stage | PCAP | MITRE | Key Indicators |
|-------|------|-------|----------------|
| **1. Reconnaissance** | `scan.pcap` | T1595.001, T1590 | TCP SYN scan (20+ ports in 10s), Nikto User-Agent |
| **2. Exploitation** | `exploit.pcap` | T1190 | CVE-2024-XXXXX payload to historian port 8080 |
| **3. C2 Beaconing** | `c2.pcap` | T1071.001 | HTTP beacon every 60s to `/api/v1/telemetry` |
| **4. Lateral Movement** | `c2.pcap` | T1021.004 | SMB/PSExec from historian to engineering WS |
| **5. Exfiltration** | `exfil.pcap` | T1048.003 | DNS TXT queries with high-entropy subdomains |

## What You Hand In

1. **`ids_rules.yaml`** — your Suricata/Snort rules (committed).
2. **`detection_results.csv`** — analyzer output showing each rule vs each PCAP (committed).
3. **`DETECTION_JUSTIFICATION.md`** — 300-500 words covering:
   - How you balanced detection vs. false positives for each rule
   - Why you chose specific content matches vs. behavioral thresholds
   - One rule you'd tune differently in production and why

## The Gate (Auto-Grading)

The GitHub Action will verify:

- `ids_rules.yaml` exists and is valid YAML with `rules` section.
- `detection_results.csv` exists and has 20 rows (5 rules × 4 PCAPs).
- All 5 rules fire correctly on their target PCAP (true positives ≥ 1 each).
- No rule fires on unrelated PCAPs (false positives = 0 on non-target PCAPs).
- `DETECTION_JUSTIFICATION.md` exists and is 300-500 words.
- Each rule has: `sid`, `msg`, `proto`, `classtype`, `metadata.mitre`, `metadata.stage`, `metadata.pcap`.

---

## Files

| File | What It Is |
|------|------------|
| `scan.pcap` | PCAP: External port scan + vuln scan of DMZ |
| `exploit.pcap` | PCAP: CVE-2024-XXXXX exploit against historian |
| `c2.pcap` | PCAP: C2 beaconing + lateral movement (SMB) |
| `exfil.pcap` | PCAP: DNS tunneling exfiltration |
| `pcap_analyzer.py` | The analyzer engine. Read it. Do not edit it. |
| `ids_rules.yaml` | **Your rules.** Edit this. Template provided. |
| `INCIDENT_BRIEF.md` | The incident context. Read before writing rules. |
| `detection_results.csv` | **Your output.** Created when you run analyzer in test mode. |
| `DETECTION_JUSTIFICATION.md` | **Your write-up.** Create this after test passes. |