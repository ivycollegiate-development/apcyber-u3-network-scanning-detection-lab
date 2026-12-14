# Network Scanning & Detection Lab — Paper Version

AP Cybersecurity Unit 3 · use only if the server or your workspace is unavailable

Same five detection problems as the terminal lab, answered in writing. **20 points on the paper scale:** 2 per part (a)–(e), 5 for the short answer (f), 5 for the reasoning (g). Scores convert at ×5 to the 100-point Classroom item, so a paper student and a terminal student land on the same scale.

## What the captures contain

Four captures from the Kuosheng plant taps. All internal addresses are `10.10.0.0/16`; the historian server is `10.10.10.50` in the DMZ (`10.10.10.0/24`); the compromised engineering workstation is `10.10.20.100`.

**Capture 1 — scan.pcap, 42 packets.** `198.51.100.23` sends 40 TCP segments with the SYN flag set to `10.10.10.50`, one every 0.2 seconds, each to a different destination port: 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080, and 15 more. It then sends two HTTP requests from ports 42000 and 42001:

| # | Request line | User-Agent |
|---|---|---|
| 1 | `GET /admin/login.php HTTP/1.1` | `Nikto/2.5.0` |
| 2 | `GET /manager/html HTTP/1.1` | `Mozilla/5.0 (compatible; OWASP ZAP/2.14.0)` |

**Capture 2 — exploit.pcap, 8 packets.** `203.0.113.77:43000` completes a TCP handshake with `10.10.10.50:8080`, then sends:

```
POST /historian/api/import HTTP/1.1
Host: 10.10.10.50:8080
Content-Type: application/x-java-serialized-object
Content-Length: 54

<hex> 00 00 00 00 ac ed 00 05 73 72 00 17 63 6f 6d 2e 68 69 73 74 6f 72 69 61 6e ...</hex>
```

The server replies `202 Accepted`, a connection then opens from the historian to `203.0.113.77` on port 4444, and the session is reset.

**Capture 3 — c2.pcap, 30 packets.** `10.10.20.100` opens a connection to `185.199.108.153:80` every 60 seconds, six times. Each time it requests the same path:

```
GET /api/v1/telemetry HTTP/1.1
Host: 185.199.108.153
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)
```

**Capture 4 — exfil.pcap, 50 packets.** `10.10.20.100` sends 25 UDP queries to `45.33.32.156:53`, one every 4 seconds. Each query asks for a TXT record whose first label is 58–63 characters of base32, for example:

```
aGVsbG8td29ybGQtdGhpcy1pcy1leGZpbHRyYXRpb24tc3RhZ2luZzEw.data.evil-cdn.net
```

## Answer these

For each part, write the rule you would deploy. Every rule needs the source, the destination, the protocol or port, and the field that actually distinguishes the attack traffic from ordinary traffic.

**(a)** Write the rule that fires on the port sweep in capture 1 and does *not* fire on a normal web session. Name your counting threshold and say why you chose that number. 2 pts

**(b)** Write the rule that fires on the scanner traffic in capture 1. Say which field you matched and why a source-IP-only rule would be worse. 2 pts

**(c)** Write the rule that fires on the request in capture 2. State the byte offset and depth you matched at, and explain what happens to that rule if you leave off the destination port. 2 pts

**(d)** Write the rule that fires on the beaconing in capture 3. The browser user agent looks legitimate — say what still gives the traffic away, and what a single request from that host would look like to your rule. 2 pts

**(e)** Write the rule that fires on the queries in capture 4. State what a normal DNS query to the same resolver looks like, and how your rule tells the two apart. 2 pts

**(f)** Capture 2 contains no external reconnaissance and captures 3 and 4 contain no scanning. Which of your five rules would have raised an alert if you had written it with only a source-IP match, and why is that a false positive rather than a detection? 5 pts

**(g)** Pick the rule you are least confident in. Explain how you would tune it after a week of real traffic, and what evidence would make you loosen or tighten it. 5 pts

## Scoring

| Item | Points |
|---|---|
| (a) sweep rule + threshold rationale | 2 |
| (b) scanner rule + field choice | 2 |
| (c) exploit rule + offset/depth + port | 2 |
| (d) beacon rule + interval reasoning | 2 |
| (e) DNS rule + normal-query comparison | 2 |
| (f) false positive analysis | 5 |
| (g) tuning judgement | 5 |
| **Total** | **20** |

A rule that names a field but no value earns half. "It's hacking traffic" earns nothing — a detection is a field, a value, and a reason the attack traffic differs from everything else on that field.
