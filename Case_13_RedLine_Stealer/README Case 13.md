# Case 13 — Crossing the Line (RedLine Stealer — Dual-Channel Exfiltration)

**Source:** Unit 42 Wireshark Quiz — "Crossing the Line: Unit 42 Wireshark Quiz for RedLine Stealer" (2023-07)
**PCAP:** `2023-07-Unit42-Wireshark-quiz.pcap`
**Status:** 🟢 Closed — TP

---

## 🎫 Alert Summary

> Traffic for this quiz was captured from a single workstation (`DESKTOP-9PEA63H.local`, `10.7.10.47`). Investigate the pcap to determine the nature of any suspicious activity and identify the exfiltration mechanism(s) in use.

---

## 🎯 Task

1. Rule out normal internal AD/Microsoft/Azure/CDN background traffic as noise.
2. Identify any large or heavily upload-skewed conversations.
3. Determine the protocol(s) used for any suspicious outbound traffic, including non-standard/custom protocols.
4. Confirm whether DNS resolution preceded suspicious connections.
5. Give a final verdict: TP / FP / Ambiguous, with full reasoning.
