# Case 10 — Finding Gozi (Ursnif/Gozi — Module Staging + External SMB/NTLM Channel)

**Source:** Unit 42 Wireshark Quiz — "Finding Gozi: Unit 42 Wireshark Quiz, March 2023"
**PCAP:** `2023-03-Unit42-Wireshark-quiz.pcap`
**Status:** 🟢 Closed — TP

---

## 🎫 Alert Summary

> Traffic for this quiz occurred in an Active Directory environment (`PCAWORKSHOP` domain). Investigate the pcap for signs of malware infection and any anomalous authentication activity.

---

## 🎯 Task

1. Rule out normal internal AD/Microsoft/Google background traffic as noise.
2. Identify any malicious file downloads and characterize the payload.
3. Investigate any unusual SMB/authentication activity, particularly involving external IPs.
4. Determine whether DNS resolution preceded suspicious connections.
5. Give a final verdict: TP / FP / Ambiguous, with full reasoning.
