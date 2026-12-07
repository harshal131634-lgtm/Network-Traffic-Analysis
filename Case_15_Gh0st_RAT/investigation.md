# Investigation — Case 15 (Gh0st RAT — Custom Magic Header, DDNS C2)

## Step 1: Protocol Hierarchy Overview

**Result:** Frame total 62 packets / ~3.99KB (very small capture).

| Protocol | % Packets | % Bytes |
|---|---|---|
| TCP (overall) | 93.5% | 33.6% |
| Unclassified "Data" | 41.9% | 6.7% |
| DNS | 6.5% (4 packets) | 3.9% |

**Finding:** 🔴 No HTTP or TLS present anywhere in the capture — all activity is raw TCP with a portion of unclassified data. This absence of any standard application-layer protocol is itself notable; legitimate software overwhelmingly uses HTTP/HTTPS, so pure raw TCP with no recognizable structure is a strong initial indicator of custom/malicious protocol use.

---

## Step 2: Conversations Check (TCP)

**Result:** A single external destination, `98.126.223.218`, across two streams — both on **port 900** (non-standard):
- Stream 0: 51 packets, ~3KB, **bidirectional** (2KB A→B, 1KB B→A), duration ~2093 seconds (~35 minutes)
- Stream 1: 7 packets, ~542 bytes, bidirectional, duration ~75 seconds

**Finding:** 🔴 Bidirectional traffic (not one-way beaconing) on a non-standard port, with one session lasting approximately 35 minutes, is consistent with a live, interactive command-and-control session rather than automated one-off traffic.

---

## Step 3: DNS Resolution

**Filter used:**
```
dns
```

**Result:** `www.etybh.com` resolved to `98.126.223.218`, queried twice (once per session).

**Finding:** 🔴 `etybh` is a short, meaningless, non-dictionary string — consistent with dynamic DNS (DDNS) infrastructure commonly used for RAT C2, allowing the operator to repoint the domain to a new server without modifying the malware itself.

---

## Step 4: Payload Inspection — Custom Magic Header

**Filter used:**
```
tcp.stream eq 0
```

**Result:** The first data-carrying packets in the session both begin with the identical 10-byte ASCII string:
```
aaaaabbbbb
```
followed immediately by dense, non-readable binary data.

**Finding:** 🔴 This is a **magic header / protocol marker**, functioning in the same structural position as the original Gh0st RAT's well-known literal `Gh0st` 5-byte header. The use of a different, custom string (`aaaaabbbbb`) in place of the original signature is a documented evasion technique for rebuilt/repacked Gh0st RAT variants — the original literal string became a widely-known IDS/AV detection signature, so operators substitute an arbitrary marker while preserving the underlying compressed/encrypted protocol structure. The identical string appearing consistently across separate packets in the session (not random noise) confirms this is a fixed, hardcoded marker.

---

## Summary of Findings

| Check | Result | Risk |
|---|---|---|
| No HTTP/TLS present | Pure raw TCP, custom protocol | 🔴 High |
| `98.126.223.218:900` | Non-standard port, bidirectional, ~35-min sustained session | 🔴 High |
| `www.etybh.com` | Meaningless/DDNS-style domain | 🔴 High |
| Payload magic header (`aaaaabbbbb`) | Custom marker replacing Gh0st RAT's known signature — signature evasion | 🔴 High |
