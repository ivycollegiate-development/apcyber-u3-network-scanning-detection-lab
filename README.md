# apcyber-u3-network-scanning-detection-lab — Network Scanning & Detection Lab

AP Cybersecurity Unit 3 · TECH DAY lab

You do not write the analyzer. It is provided in `pcap_analyzer.py`. You examine four captured PCAP files, write detection rules in `ids_rules.yaml`, and run the analyzer to prove your rules fire on the attack traffic and stay quiet on everything else.

## The scenario

You are a SOC analyst for **Taiwan Power Company (Taipower) — Nuclear Safety Division**. The Kuosheng Nuclear Power Plant (新北市石門區) logged a network anomaly on 2026-10-15. Your team pulled four captures from the network taps:

| File | What it holds |
|---|---|
| `scan.pcap` | External reconnaissance against the DMZ |
| `exploit.pcap` | Attempted exploitation of the historian server's web service |
| `c2.pcap` | Command-and-control beaconing from a compromised engineering workstation |
| `exfil.pcap` | Data exfiltration over DNS |

**130 packets across 4 captures.** Read `INCIDENT_BRIEF.md` first — it is the context you are writing detections for.

There is also `composite_arp_lesson.pcap` (980 packets) — a separate ARP capture used for the ARP-flood portion of this lesson, not by the five detection rules below.

## Getting the files onto your workspace

1. On this repo's page, click the green **<> Code** button, choose **HTTPS**, and copy the URL.
2. In your code-server terminal, clone it into your home folder and go in:

   ```bash
   git clone <the URL you copied>
   cd apcyber-u3-network-scanning-detection-lab
   ```

3. Confirm Python can see the libraries the analyzer needs:

   ```bash
   python3 -c "import scapy, yaml; print('ok')"
   ```

   If that errors, install them once: `pip install scapy pyyaml`

You have **no write access** to this repository, so `git push` will fail. That is expected — you are not submitting through Git. Your three files go to Google Classroom.

## Your job

1. Summarise the traffic: `python3 pcap_analyzer.py --summary`
2. Read `INCIDENT_BRIEF.md` and the rule skeleton in `ids_rules.yaml`.
3. Write five rules in `ids_rules.yaml` — one per attack stage — using the schema below.
4. Test them: `python3 pcap_analyzer.py --test`

   The analyzer runs your rules against all four captures and writes `detection_results.csv`.
5. Read your own output. Every `FAIL` line is either a missed detection (your rule never fired on its own attack traffic) or a false positive (your rule fired on traffic it should ignore). Fix the rule and re-run. Repeat until all 20 cases pass.
6. Write `DETECTION_JUSTIFICATION.md` — 300–500 words: for each rule, the field you matched on, why that field is the right discriminator, and one rule you would tune differently in production.

## Rule schema

```yaml
rules:
  - sid: 1000001                 # keep the SIDs, they match the test cases
    msg: "..."                   # what the alert says in the console
    proto: tcp                   # tcp | udp
    src_ip: "$EXTERNAL_NET"      # a variable, a single IP, or "any"
    src_port: "any"
    dst_ip: "$DMZ_NET"
    dst_port: "80,443"           # "any", one port, a list, or a range "1-1024"
    flags: "S"                   # TCP flag to match (S = SYN)
    content: "example"           # plain string, or hex as |00 00 00 00|
    offset: 0                    # hex only: byte offset into the body
    depth: 4                     # hex only: how many bytes to compare
    http_uri: true               # match content inside the HTTP request path
    http_header: "User-Agent"    # match content inside this HTTP header
    dns_query: true              # match DNS queries whose first label is > 50 chars
    threshold: "type both, track by_src, count 5, seconds 300"
    classtype: "attempted-recon"
    metadata:
      mitre: "T1595.001"
      stage: "reconnaissance"
      pcap: "scan.pcap"
```

Network variables (defined in `pcap_analyzer.py`, do not edit):

| Variable | Value | What it is |
|---|---|---|
| `$EXTERNAL_NET` | `!10.0.0.0/8` | Everything outside the plant network |
| `$INTERNAL_NET` | `10.10.0.0/16` | Plant OT/IT network |
| `$DMZ_NET` | `10.10.10.0/24` | DMZ (historian, HMI web) |
| `$HISTORIAN_SERVER` | `10.10.10.50` | OSIsoft PI Historian |
| `$ENGINEERING_WS` | `10.10.20.100` | Compromised engineering workstation |

Things that save time:

- `content` in hex (`|00 00 00 00|`) is compared against the **start of the HTTP body** when `offset: 0`.
- `content` as a plain string is searched across the whole application payload, including the request line and headers.
- A rule with `threshold` alerts only once that count is reached from a single source IP.

## The five stages you are detecting

| Rule | Target | Stage | MITRE | What is there to see |
|---|---|---|---|---|
| `1000001` | `scan.pcap` | Reconnaissance | T1595.001 | One external host touching many DMZ ports in a few seconds |
| `1000002` | `scan.pcap` | Reconnaissance | T1590 | The same host switching to an automated web scanner |
| `1000003` | `exploit.pcap` | Exploitation | T1190 | A POST to the historian's web service carrying a serialized object |
| `1000004` | `c2.pcap` | Command and control | T1071.001 | The engineering workstation calling the same external URI at a fixed interval |
| `1000005` | `exfil.pcap` | Exfiltration | T1048.003 | DNS queries with long, high-entropy first labels |

## How you are scored

`test_cases` at the bottom of `ids_rules.yaml` is the spec: 5 rules × 4 captures = 20 cases. Each rule must fire on its own capture (`alert`) and stay silent on the other three (`no_alert`). The analyzer prints `Passed: N` and a TP/FP/FN/TN line per rule.

- 20/20 — all five detections work with no false positives.
- A rule that fires on everything is not a detection, it is noise. False positives cost you exactly what misses cost you.

## Turn-in (Google Classroom)

Attach exactly three files:

1. `ids_rules.yaml` — your final rules
2. `detection_results.csv` — the analyzer's output from your final run
3. `DETECTION_JUSTIFICATION.md` — your reasoning

No repository URL. No `git push`.

## If something fails

Paste the exact error text in a private comment on the Classroom assignment instead of guessing at it. If your workspace or the server is unavailable, use `paper-fallback.md` — same five stages, same questions, no terminal.
