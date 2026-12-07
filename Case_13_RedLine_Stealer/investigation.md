# Investigation — Case 13 (Crossing the Line — RedLine Stealer)

## Step 1: Protocol Hierarchy Overview

**Result:** Frame total 2,497 packets / ~1.38MB.

| Protocol | % Packets | % Bytes |
|---|---|---|
| TCP (overall) | 94.9% | 3.6% (container) |
| **Unclassified "Data"** | 15.4% | **39.8%** (~549.5KB) |
| **TLS** | 7.7% | **36.5%** (~503KB) |
| HTTP | 0.2% (6 packets) | 0.1% |
| UDP/DNS/DHCP/Kerberos/LDAP/DCE-RPC/SMB/NetBIOS | remainder | remainder |

**Finding:** 🔴 A very large "unclassified Data" byte share — nearly 40% of the entire capture — with no recognized protocol is the standout flag. HTTP is negligible, ruling out a simple cleartext download as the main activity. Internal AD/Kerberos/LDAP/DCE-RPC/SMB/NetBIOS/Azure background traffic ruled out as normal noise.

---

## Step 2: Conversations Check (TCP)

**Result:** Two conversations show a strong upload skew (host sending far more than receiving):
- **`194.26.135.119`** — 592KB total: **563KB A→B (host→server), only 29KB B→A**
- **`92.118.151.9:443`** — 372KB total: **368KB A→B, only 4KB B→A**

Remaining conversations (`204.79.197.x`, `13.107.x.x`, `52.248.x.x`, `23.x.x.x`, `72.21.81.200`) matched known Microsoft/Bing/Azure/Akamai ranges — consistent with legitimate background traffic.

**Finding:** 🔴 Both flagged conversations show the same "send far more than receive" shape, characteristic of data exfiltration rather than normal browsing/downloads.

---

## Step 3: Identify `194.26.135.119` — Custom Raw TCP Channel

**Filter used:**
```
ip.addr == 194.26.135.119
```

**Result:** Plain **TCP protocol** (no HTTP, no TLS handshake) on destination port **12432** — a non-standard, arbitrary-looking port. Traffic shows a structured build-up: initial small PSH/ACK exchanges, followed by sustained full-MTU pushes (`Len=1460`, `Len=1460`, `Len=1460`, `Len=1059`...) — consistent with a bulk data transfer over a custom, non-standard application protocol rather than a simple heartbeat.

**Finding:** 🔴 No recognizable protocol, non-standard port, and a data transfer shape consistent with bulk exfiltration. This matches RedLine Stealer's documented use of a custom TCP protocol for its primary C2/exfil channel (rather than HTTP, which many other stealer families use).

---

## Step 4: Identify `92.118.151.9` — TLS Channel with Suspicious SNI

**Filter used:**
```
ip.addr == 92.118.151.9 and tls.handshake.type == 1
```

**Result:** TLS Client Hello with **SNI = `guiatelefonos.com`** ("phone guide," Spanish-language domain).

**Finding:** 🔴 A domain with no plausible legitimate relevance to a workstation's normal activity, receiving a heavily upload-skewed data transfer (368KB out vs. 4KB back) — consistent with a second exfiltration/C2 channel, likely using a real, DNS-resolvable domain and valid TLS to blend traffic in better than the raw TCP channel.

---

## Step 5: DNS Resolution Check

**Filter used:**
```
dns.a == 194.26.135.119 or dns.a == 92.118.151.9
```

**Result:** Only **one** DNS response found — `guiatelefonos.com` → `92.118.151.9`. **No DNS resolution was found for `194.26.135.119`.**

**Finding:** 🔴 The primary raw-TCP exfil channel (`194.26.135.119`) was reached with no supporting domain lookup — a straight-to-IP connection, the same red-flag pattern observed across nearly every prior case in this series. The secondary TLS channel did resolve through a real (if suspicious) domain.

---

## Summary of Findings

| Check | Result | Risk |
|---|---|---|
| Internal AD/Microsoft/Azure/CDN traffic | Normal, correctly ruled out as noise | 🟢 None |
| `194.26.135.119:12432` | Custom raw TCP protocol, no DNS, heavy upload skew | 🔴 High |
| `92.118.151.9` (`guiatelefonos.com`) | TLS channel, unrelated domain, heavy upload skew | 🔴 High |
| Overall traffic shape | Two independent upload-heavy channels, consistent with dual-channel stealer exfiltration | 🔴 High |
