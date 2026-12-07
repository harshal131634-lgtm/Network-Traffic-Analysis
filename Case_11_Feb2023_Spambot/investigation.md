# Investigation — Case 11 (Spambot with Dual C2 Channels)

## Step 1: Protocol Hierarchy Overview

**Result:** Frame total 55,207 packets / ~31.17MB.

| Protocol | % Packets | % Bytes |
|---|---|---|
| TCP (overall) | 93.1% | 3.4% (container) |
| **TLS** | 13.2% | **62.2%** (~19.4MB) |
| SMTP | 0.1% (37 packets) | negligible |
| UDP/DNS/DHCP/Kerberos/LDAP/DCE-RPC/SMB/NetBIOS | remainder | remainder |

**Finding:** 🟡 TLS dominates byte volume heavily. SMTP traffic, while small in volume, was flagged for direct review given the possibility of a phishing-related initial vector or spam-sending malware.

---

## Step 2: Conversations Check (TCP)

**Result:** Two flagged destinations —
- **`208.187.122.74`** appears in **five separate streams** (~1MB, 911KB, 891KB, 788KB, 211KB — ~3.8MB combined), all port 443.
- **`23.111.114.52:65400`** — 335KB, unusual non-standard high port (65400) rather than 443.

Internal SMB traffic to `10.0.0.6` (4MB+2MB) confirmed as normal domain controller activity (see Step 3).

**Finding:** 🔴 Repeated separate connections to the same external IP is consistent with beaconing; the non-standard port on the second IP is a common evasion tactic.

---

## Step 3: Rule Out Internal SMB Traffic

**Filter used:**
```
ip.addr == 10.0.0.6 and smb2
```

**Result:** Standard SMB2 negotiation/session/tree-connect activity with `work4us-dc.work4us.org` — the domain's own controller.

**Finding:** 🟢 Legitimate internal AD file-server traffic, correctly ruled out.

---

## Step 4: SMTP Traffic — Spambot Confirmed

**Filter used:**
```
smtp
```
```
smtp and ip.src == 10.0.0.149
```

**Result:** `DESKTOP-E7FHJS4.local` (`10.0.0.149`, public IP `71.167.93.52`) directly connects to numerous unrelated external mail servers attempting delivery: `smtp.macnels.co.th`, `smtp.searchlinkasia...`, `mail.new-sahla.com`, `mx.pangia.biz`, `mx2.pangia.biz`, `mail.pjmachinage.com`, `mail.consolidated.n...`, `garagechivilcoy.com.ar`, and others.

One rejection observed:
```
550 IP 71.167.93.52 in combined.mail.abusix.zone : Access Denied, please see www.abusix.ai
```

**Finding:** 🔴 Direct-to-MX delivery attempts against a wide, unrelated set of external domains is the signature of a spambot, not legitimate outbound mail (which would route through the organization's own mail relay). The Abusix blocklist rejection independently corroborates that this host's public IP is already recognized as a spam source.

---

## Step 5: Harvested Credential Relay Attempt

**Result:** SMTP AUTH LOGIN attempted against `wwm171-181.yes-hosting.com`:
```
AUTH LOGIN
User: YXJ0aGl0QG1hY25lbHMuY28udGg=  →  arthit@macnels.co.th
Pass: QXJ0aGl0MTIzNDU2              →  Arthit123456
535 5.7.8 Authentication failed
```

**Finding:** 🔴 A real (harvested/leaked) email account and a weak, guessable password (name + numeric suffix) were used in an attempt to authenticate to a third-party mail relay for spam delivery. The attempt failed at this specific relay, but demonstrates the malware is equipped with multiple spam-delivery techniques (direct-to-MX plus credential-based relay).

---

## Step 6: C2 Channel #1 — SNI-less TLS Beacon

**Filters used:**
```
ip.addr == 208.187.122.74 and tls.handshake.type == 1
ip.addr == 208.187.122.74 and tls.handshake.extensions_server_name
```

**Result:** Reverse-DNS shows `dynamic-208-187-122-...` (a residential/dynamic ISP-assigned IP naming convention). Client Hellos recur at consistent ~190-240 second intervals throughout the capture. The second filter (searching specifically for Client Hellos containing an SNI extension) returned **zero results** across all connections to this IP.

**Finding:** 🔴 Three independent red flags: (1) destination is a residential dynamic IP, not a legitimate business server; (2) complete absence of SNI on every Client Hello, abnormal for standard browsers/libraries and consistent with a minimal/custom TLS client; (3) a strict, clock-like beacon interval consistent with a C2 check-in timer rather than organic traffic.

---

## Step 7: C2 Channel #2 — Custom Raw TCP Channel

**Filter used:**
```
ip.addr == 23.111.114.52
```

**Result:** Plain TCP (not TLS) on destination port 65400 — a long-lived session (duration ~1242s per earlier Conversations data) with small, repeated PSH/ACK exchanges in both directions (e.g., 516, 593, 12, 14, 32, 36 bytes), no recognizable application-layer protocol.

**Finding:** 🔴 A long-lived, structured, unencrypted-looking exchange on a non-standard high port with no identifiable protocol is consistent with a second, independent custom C2/heartbeat channel — separate from the SNI-less TLS beacon.

---

## Summary of Findings

| Check | Result | Risk |
|---|---|---|
| Internal AD/file-server traffic | Normal, correctly ruled out as noise | 🟢 None |
| Outbound SMTP to dozens of unrelated domains | Direct-to-MX spam distribution | 🔴 High |
| Abusix blocklist rejection | Independent confirmation of known spam source | 🔴 High |
| Harvested credential SMTP AUTH attempt | Real (leaked) account + weak password, relay attempt failed | 🔴 High |
| `208.187.122.74` (TLS, residential IP, no SNI, fixed interval) | C2 beacon channel #1 | 🔴 High |
| `23.111.114.52:65400` (raw TCP, non-standard port, long-lived) | C2 channel #2 (custom protocol) | 🔴 High |
