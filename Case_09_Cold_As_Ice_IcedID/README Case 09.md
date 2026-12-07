# Case 09 — Cold as Ice (IcedID — Malvertising/TDS → Firebase-Hosted Payload)

**Source:** Unit 42 Wireshark Quiz — "Cold as Ice: Unit 42 Wireshark Quiz for IcedID" (2023-04)
**PCAP:** `2023-04-Unit42-Wireshark-quiz.pcap`
**Status:** 🟢 Closed — TP

---

## 🎫 Alert Summary

> Traffic for this quiz occurred in an Active Directory environment during April 2023. Multiple internal hosts show external activity; investigate to determine which host(s) are compromised and the nature of the infection.

**LAN details (per Unit 42):**
- LAN segment: 10.4.19.0/24
- Domain: (per Unit 42 quiz scenario)

---

## 🎯 Task

1. Rule out normal internal AD/Windows Update/CDN traffic as noise.
2. Identify which of the two active internal hosts is compromised.
3. Trace the delivery mechanism, including any redirect/tracking infrastructure.
4. Identify the final payload and its hosting method.
5. Give a final verdict: TP / FP / Ambiguous, with full reasoning.
