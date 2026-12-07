# Case 11 — Spambot with Dual C2 Channels (Unit 42 Wireshark Quiz, February 2023)

**Source:** Unit 42 Wireshark Quiz — "Unit 42 Wireshark Quiz, February 2023"
**PCAP:** `2023-02-Unit42-Wireshark-quiz.pcap`
**Status:** 🟢 Closed — TP

---

## 🎫 Alert Summary

> Traffic for this quiz occurred in an Active Directory environment (`work4us.org` domain). No malware family was named in advance — investigate the pcap to determine the nature of any suspicious activity from first principles.

---

## 🎯 Task

1. Rule out normal internal AD/file-server traffic as noise.
2. Investigate any outbound mail (SMTP) activity and characterize its legitimacy.
3. Identify any C2-style beaconing or anomalous encrypted/unencrypted channels.
4. Determine whether harvested credentials were used or attempted.
5. Give a final verdict: TP / FP / Ambiguous, with full reasoning.
