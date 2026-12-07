# Case 14 — Locky Ransomware (Malspam → Compromised-Site Payload → Multi-IP C2)

**Source:** malware-traffic-analysis.net — "2016-12-16 — Locky malspam traffic example"
**PCAP:** `2016-12-16-Locky-malspam-traffic-example.pcap`
**Status:** 🟢 Closed — TP

---

## 🎫 Alert Summary

> Traffic captured from an internal host (`10.12.16.101`) shows a large HTTP download followed by repeated POST activity to external IPs. Investigate the pcap to determine the nature of the infection.

---

## 🎯 Task

1. Identify the largest/most unusual data transfers in the capture.
2. Determine the payload delivery mechanism, including any disguise techniques.
3. Identify any C2 check-in activity, including patterns across multiple IPs.
4. Give a final verdict: TP / FP / Ambiguous, with full reasoning.
