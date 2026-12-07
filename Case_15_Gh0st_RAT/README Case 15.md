# Case 15 — Gh0st RAT (Custom Magic Header, DDNS C2)

**Source:** malware-traffic-analysis.net — "2018-01-04 — PCRat/Gh0st traffic"
**PCAP:** `2018-01-04-PCRat-gh0st-traffic.pcap`
**Status:** 🟢 Closed — TP

---

## 🎫 Alert Summary

> A short capture from internal host `10.1.4.101` shows a sustained connection to an external IP on a non-standard port. Investigate the pcap to determine the nature of the activity.

---

## 🎯 Task

1. Identify the protocol(s) in use, noting any absence of standard web traffic.
2. Determine the destination IP/domain and assess its legitimacy.
3. Inspect the raw payload for any recognizable magic header/protocol signature.
4. Give a final verdict: TP / FP / Ambiguous, with full reasoning.
