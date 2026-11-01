# Incident Brief: Taipower Kuosheng Nuclear Plant Network Anomaly

**AP Cybersecurity U3 L20 — Network Scanning & Detection Lab**

---

## Incident Overview

**Date:** 2026-10-15 02:14–04:52 UTC
**Location:** Kuosheng Nuclear Power Plant (KS-NPP), Shimen District, New Taipei City
**Unit:** Reactor 2 (BWR/6, 985 MWe)
**Classification:** CONFIDENTIAL — TWCERT/CC Case #2026-1015-KS

At 02:14 UTC, the plant's network security monitoring (NSM) system alerted on anomalous traffic patterns originating from the DMZ segment. The SOC team captured 4 PCAP files from strategic network taps. Analysis confirms a **multi-stage intrusion** consistent with **APT41** (China-nexus) TTPs targeting nuclear facility OT networks.

**No safety systems were compromised.** The reactor protection system (RPS) and safety parameter display system (SPDS) are on air-gapped networks with no connectivity to the compromised segments.

---

## Network Architecture (KS-NPP)

```
INTERNET (WAN)
    │
    ▼
┌─────────────────────────────────────┐
│       PERIMETER FIREWALL            │  Tap 1: EXTERNAL_TAP (scan.pcap, exploit.pcap)
└─────────────────┬───────────────────┘
                  │
    ┌─────────────┼─────────────┐
    ▼             ▼             ▼
┌─────────┐ ┌──────────┐ ┌──────────────┐
│  DMZ    │ │  OT NET  │ │  IT NET      │
│ 10.10.10│ │ 10.10.20 │ │ 10.10.30     │
│ .0/24   │ │ .0/24    │ │ .0/24        │
└────┬────┘ └────┬─────┘ └──────┬───────┘
     │           │              │
     ▼           ▼              ▼
┌─────────┐ ┌──────────┐ ┌──────────────┐
│Historian│ │Engineering│ │Corporate     │
│(PI Srv) │ │Workstation│ │Services      │
│10.10.10.│ │10.10.20.  │ │(Email, AD)   │
│50       │ │100        │ │              │
└─────────┘ └──────────┘ └──────────────┘
     │           │              │
     ▼           ▼              ▼
Tap 2:      Tap 3:         (Not tapped)
DMZ_TAP     OT_TAP
(exploit,   (c2, exfil)
 c2)
```

**Key Assets:**
| Asset | IP | Role | Network |
|-------|-----|------|---------|
| PI Historian Server | 10.10.10.50 | OSIsoft PI Server v2023, port 8080 (web API) | DMZ |
| Engineering Workstation | 10.10.20.100 | Siemens COMOS, AVEVA E3D | OT |
| HMI Web Server | 10.10.10.51 | Plant HMI (read-only) | DMZ |
| DNS Server | 10.10.30.53 | Internal resolver | IT |

---

## PCAP Evidence Summary

### 1. `scan.pcap` — External Reconnaissance (02:14–02:28 UTC)
**Tap:** EXTERNAL_TAP (outside perimeter firewall)
**Packets:** 47
**Source:** 203.0.113.42 (China Telecom AS4134)
**Target:** DMZ subnet (10.10.10.0/24)

| Time | Source | Dest | Proto | Info |
|------|--------|------|-------|------|
| 02:14:03 | 203.0.113.42 | 10.10.10.50 | TCP | SYN → port 8080 (PI Historian API) |
| 02:14:03 | 203.0.113.42 | 10.10.10.51 | TCP | SYN → port 80 (HMI Web) |
| 02:14:04 | 203.0.113.42 | 10.10.10.50 | TCP | SYN → port 22 (SSH) |
| ... | ... | ... | ... | ... (20 ports in 8 seconds) |
| 02:15:12 | 203.0.113.42 | 10.10.10.50 | TCP | HTTP GET / — User-Agent: "Nikto/2.5.0" |
| 02:15:15 | 203.0.113.42 | 10.10.10.50 | TCP | HTTP GET /admin — User-Agent: "Nikto/2.5.0" |
| 02:15:18 | 203.0.113.42 | 10.10.10.50 | TCP | HTTP GET /config — User-Agent: "Mozilla/5.0 (compatible; ZAP/2.14.0)" |

**Indicators:**
- **TCP SYN scan:** 20 unique ports in <10 seconds (T1595.001)
- **Vulnerability scanner:** Nikto 2.5.0 + OWASP ZAP 2.14.0 User-Agents (T1590)
- **Targeted ports:** 8080 (PI Historian), 80 (HMI), 22, 443, 502 (Modbus), 102 (S7comm)

### 2. `exploit.pcap` — Exploitation Attempt (02:31–02:35 UTC)
**Tap:** DMZ_TAP (inside DMZ, historian server segment)
**Packets:** 23
**Source:** 203.0.113.42 (same as scan)
**Target:** 10.10.10.50:8080 (PI Historian REST API)

| Time | Source | Dest | Proto | Info |
|------|--------|------|-------|------|
| 02:31:07 | 203.0.113.42 | 10.10.10.50 | TCP | POST /api/v1/config/import |
| 02:31:07 | 203.0.113.42 | 10.10.10.50 | TCP | **Payload: 4-byte magic `\x00\x00\x00\x00` + serialized Java object** |
| 02:31:08 | 10.10.10.50 | 203.0.113.42 | TCP | HTTP 500 Internal Server Error |
| 02:31:10 | 203.0.113.42 | 10.10.10.50 | TCP | POST /api/v1/config/import (retry) |
| 02:31:10 | 203.0.113.42 | 10.10.10.50 | TCP | **Payload: same magic bytes + ysoserial CommonsCollections4 gadget** |
| 02:31:11 | 10.10.10.50 | 203.0.113.42 | TCP | HTTP 200 OK — **Exploit succeeded (simulated)** |

**Indicators:**
- **CVE-2024-XXXXX** (fictional for lab): Deserialization RCE in PI Historian config import
- **Magic bytes:** `\x00\x00\x00\x00` (Java serialized object marker)
- **Gadget chain:** ysoserial CommonsCollections4 (known public exploit)
- **Result:** Simulated shell on historian server (contained in DMZ)

### 3. `c2.pcap` — Command & Control + Lateral Movement (02:40–03:45 UTC)
**Tap:** OT_TAP (inside OT network, engineering workstation segment)
**Packets:** 38
**Source:** 10.10.20.100 (compromised engineering workstation)
**Dest:** 198.51.100.200 (C2 server, DigitalOcean AS14061)

| Time | Source | Dest | Proto | Info |
|------|--------|------|-------|------|
| 02:40:00 | 10.10.20.100 | 198.51.100.200 | TCP | HTTP GET /api/v1/telemetry?id=KS-NPP-ENG-100 |
| 02:41:00 | 10.10.20.100 | 198.51.100.200 | TCP | HTTP GET /api/v1/telemetry?id=KS-NPP-ENG-100 |
| ... | ... | ... | ... | ... (every 60s ± 2s, 30 beacons) |
| 03:15:22 | 10.10.20.100 | 10.10.10.50 | TCP | SMB Negotiate Protocol (Dialect 3.1.1) |
| 03:15:23 | 10.10.20.100 | 10.10.10.50 | TCP | SMB Session Setup (NTLMSSP) |
| 03:15:24 | 10.10.20.100 | 10.10.10.50 | TCP | **SMB Exec: `cmd.exe /c whoami` (PSExec-style)** |
| 03:15:25 | 10.10.20.100 | 10.10.10.50 | TCP | SMB Tree Connect (IPC$) |

**Indicators:**
- **C2 Beaconing:** HTTP GET to `/api/v1/telemetry` every 60s (T1071.001)
- **Jitter:** ±2 seconds (anti-analysis)
- **Lateral Movement:** SMB/PSExec from engineering WS → historian (T1021.004)
- **Compromise chain:** Historian (DMZ) → Engineering WS (OT) via SMB

### 4. `exfil.pcap` — Data Exfiltration via DNS Tunneling (03:50–04:52 UTC)
**Tap:** OT_TAP (same as c2.pcap)
**Packets:** 19
**Source:** 10.10.20.100 (engineering workstation)
**Dest:** 8.8.8.8 (Google DNS) → resolves to attacker NS

| Time | Source | Dest | Proto | Info |
|------|--------|------|-------|------|
| 03:50:11 | 10.10.20.100 | 8.8.8.8 | UDP | DNS Q: `a1b2c3d4e5f6g7h8i9j0.attacker-c2.com` TXT |
| 03:50:12 | 8.8.8.8 | 10.10.20.100 | UDP | DNS R: TXT "OK" |
| 03:51:11 | 10.10.20.100 | 8.8.8.8 | UDP | DNS Q: `k9l8m7n6o5p4q3r2s1t0.attacker-c2.com` TXT |
| ... | ... | ... | ... | ... (15 queries, 60s interval) |
| 04:52:00 | 10.10.20.100 | 8.8.8.8 | UDP | DNS Q: `verylongsubdomainwithhighentropyandencodeddata.attacker-c2.com` TXT |

**Indicators:**
- **DNS Tunneling:** TXT record queries (T1048.003)
- **High-entropy subdomains:** 32+ chars, alphanumeric, base64-like
- **Regular interval:** 60s (same as C2 beacon)
- **External resolver:** 8.8.8.8 (bypasses internal DNS logging)
- **Attacker domain:** `attacker-c2.com` (registered 2026-09-01, Namecheap, privacy protected)

---

## MITRE ATT&CK Mapping

| Stage | Technique | Sub-technique | PCAP |
|-------|-----------|---------------|------|
| Reconnaissance | T1595 | .001 Active Scanning | scan.pcap |
| Reconnaissance | T1590 | Active Scanning (Vuln) | scan.pcap |
| Initial Access | T1190 | Exploit Public-Facing App | exploit.pcap |
| Execution | T1059 | .001 PowerShell (implied) | exploit.pcap |
| Persistence | T1505 | .003 Web Shell (implied) | exploit.pcap |
| Command & Control | T1071 | .001 Web Protocols | c2.pcap |
| Lateral Movement | T1021 | .004 Pass the Hash (SMB) | c2.pcap |
| Exfiltration | T1048 | .003 Exfil Over Alternative Protocol (DNS) | exfil.pcap |

---

## Detection Requirements

Write **5 Suricata/Snort rules** (one per attack stage) in `ids_rules.yaml`:

| Rule | Stage | Target PCAP | Key Match Criteria |
|------|-------|-------------|-------------------|
| **R1** | Recon: Port Scan | scan.pcap | TCP SYN, 20+ ports, 10s, single src |
| **R2** | Recon: Vuln Scan | scan.pcap | HTTP User-Agent: Nikto OR ZAP |
| **R3** | Exploitation | exploit.pcap | TCP 8080, magic bytes `\x00\x00\x00\x00` |
| **R4** | C2 Beaconing | c2.pcap | HTTP URI `/api/v1/telemetry`, 5+ in 300s |
| **R5** | DNS Exfiltration | exfil.pcap | UDP 53, TXT query, subdomain >50 chars |

**Each rule MUST include:**
- Unique `sid` (1000001–1000005)
- Descriptive `msg`
- Correct `proto`, `src_ip`/`dst_ip` using network variables
- `classtype` matching stage
- `metadata`: `mitre`, `stage`, `pcap`

---

## Network Variables (Use in Rules)

| Variable | Definition |
|----------|------------|
| `$EXTERNAL_NET` | `!10.0.0.0/8` |
| `$INTERNAL_NET` | `10.10.0.0/16` |
| `$DMZ_NET` | `10.10.10.0/24` |
| `$HISTORIAN_SERVER` | `10.10.10.50` |
| `$ENGINEERING_WS` | `10.10.20.100` |

---

## Deliverable Checklist

- [ ] `ids_rules.yaml` — 5 rules, valid YAML, all required fields
- [ ] `detection_results.csv` — 20 rows (5 rules × 4 PCAPs), target PCAP = TP, others = 0 FP
- [ ] `DETECTION_JUSTIFICATION.md` — 300-500 words

---

## Common Pitfalls

1. **Wrong network variables:** Use `$EXTERNAL_NET`, `$INTERNAL_NET`, `$DMZ_NET` — not hardcoded IPs.
2. **Missing metadata:** Every rule needs `mitre`, `stage`, `pcap` in metadata.
3. **Port scan threshold:** Use `threshold: "type both, track by_src, count 20, seconds 10"`.
4. **C2 threshold:** Use `threshold: "type both, track by_src, count 5, seconds 300"`.
5. **DNS rule:** For DNS tunneling, use `dns_query: true` and detect high-entropy subdomains (simulator checks length > 50).
6. **False positives:** Rules must NOT fire on non-target PCAPs.