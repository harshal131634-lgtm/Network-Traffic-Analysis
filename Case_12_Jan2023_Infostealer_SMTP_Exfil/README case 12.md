# Case 12 — Infostealer Credential Exfiltration via Abused SMTP (Unit 42 Wireshark Quiz, January 2023)

**Source:** Unit 42 Wireshark Quiz — "Unit 42 Wireshark Quiz, January 2023"
**PCAP:** `2023-01-Unit42-Wireshark-quiz.pcap`
**Status:** 🟢 Closed — TP

---

## 🎫 Alert Summary

> Traffic for this quiz was captured from a single Windows 11 workstation (`DESKTOP-WIN11PC`, `192.168.1.27`). No malware family was named in advance — investigate the pcap to determine the nature of any suspicious activity from first principles.

---

## 🎯 Task

1. Identify any unusually large or concentrated data transfers.
2. Investigate any outbound SMTP activity and determine its legitimacy.
3. If credentials or sensitive data are found in transit, characterize the scope and source.
4. Determine whether a separate, unrelated download (if any) is part of the same incident.
5. Give a final verdict: TP / FP / Ambiguous, with full reasoning.
