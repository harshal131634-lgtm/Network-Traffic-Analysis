# 🕸️ Network-Traffic-Analysis

Packet-level threat analysis using **Wireshark** on real, public malware traffic captures sourced from [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/), Unit 42's public Wireshark Quiz series, and archived MTA pcaps. This repo verifies attacker activity at the actual network-packet level — DNS resolutions, HTTP/TCP streams, TLS metadata, and raw C2 protocol traffic — rather than pre-summarized SIEM alerts.

Every case ends in a documented TP/FP/Ambiguous verdict with full reasoning, not just a description of what was observed in the packets. Where evidence was incomplete or a lead couldn't be chased to a conclusion, that's called out explicitly as an open item rather than smoothed over.

15 cases, spanning loaders, RATs, infostealers, a spambot, a phishing/dropper chain, malvertising, and ransomware — see the index below.

---

## 📂 Repo Structure

```
Network-Traffic-Analysis/
├── Case_01_NetSupport_RAT/
├── Case_02_Lumma_Stealer/
├── Case_03_Its_A_Trap/
├── Case_04_Fake_Software_Site/
├── Case_05_Nemotodes/
├── Case_06_Big_Fish_Little_Pond/
├── Case_07_WarmCookie/
├── Case_08_You_Dirty_Rat/
├── Case_09_Cold_As_Ice_IcedID/
├── Case_10_Finding_Gozi/
├── Case_11_Feb2023_Spambot/
├── Case_12_Jan2023_Infostealer_SMTP_Exfil/
├── Case_13_RedLine_Stealer/
├── Case_14_Locky_Ransomware/
└── Case_15_Gh0st_RAT/
```

Each case folder follows the same internal layout:

```
Case_XX_Name/
├── README.md          → the ticket / exercise scenario
├── investigation.md   → step-by-step Wireshark analysis
├── verdict.md         → final TP/FP/Ambiguous call, MITRE mapping, reasoning
└── screenshots/       → supporting Wireshark screenshots
```

---

## 📋 Case Index

| Case | Source Exercise | Malware / Activity Type | Verdict | MITRE |
|---|---|---|---|---|
| [Case_01](Case_01_NetSupport_RAT/) | 2026-02-28 — "Easy as 123" (malware-traffic-analysis.net) | NetSupport RAT | 🔴 TP | T1219, T1071.001 |
| [Case_02](Case_02_Lumma_Stealer/) | 2026-01-31 — "Lumma in the Room-ah!" (malware-traffic-analysis.net) | Lumma Stealer | 🔴 TP | T1560, T1005, T1041, T1071.001 |
| [Case_03](Case_03_Its_A_Trap/) | 2025-06-13 — "It's a trap!" (malware-traffic-analysis.net) | Data exfiltration / masquerading domain | 🔴 TP | T1041, T1071.001, T1090, T1036.005 |
| [Case_04](Case_04_Fake_Software_Site/) | 2025-01-22 — "Download from fake software site" (malware-traffic-analysis.net) | Fileless PowerShell loader → TeamViewer RAT abuse | 🔴 TP | T1027, T1059.001, T1105, T1071.001, T1219 |
| [Case_05](Case_05_Nemotodes/) | 2024-11-26 — "Nemotodes" (malware-traffic-analysis.net) | Cracked-APK-site malicious download | 🔴 TP | T1105, T1204, T1195 (adjacent) |
| [Case_06](Case_06_Big_Fish_Little_Pond/) | 2024-09-04 — "Big Fish in a Little Pond" (malware-traffic-analysis.net) | PHP-panel loader C2 | 🔴 TP | T1071.001, T1105, T1041, T1036 |
| [Case_07](Case_07_WarmCookie/) | 2024-08-15 — "WarmCookie" (malware-traffic-analysis.net) | Fake-invoice phishing → JS loader | 🔴 TP | T1566, T1204.002, T1036, T1105 |
| [Case_08](Case_08_You_Dirty_Rat/) | 2024-07-30 — "You dirty rat!" (malware-traffic-analysis.net) | RAT with victim-fingerprinting recon | 🔴 TP | T1082, T1590, T1036, T1497 (adjacent) |
| [Case_09](Case_09_Cold_As_Ice_IcedID/) | 2023-04 — "Cold as Ice" (Unit 42 Wireshark Quiz) | IcedID — malvertising/TDS → Firebase-hosted payload | 🔴 TP | T1189 (adjacent), T1036, T1105, T1102, T1204.002 |
| [Case_10](Case_10_Finding_Gozi/) | 2023-03 — "Finding Gozi" (Unit 42 Wireshark Quiz) | Gozi/Ursnif — module staging + external NTLM/SMB | 🔴 TP | T1105, T1036, T1187, T1135 |
| [Case_11](Case_11_Feb2023_Spambot/) | 2023-02 — Unit 42 Wireshark Quiz | Spambot with dual C2 channels | 🔴 TP | T1071.003, T1071.001, T1095, T1078, T1036 |
| [Case_12](Case_12_Jan2023_Infostealer_SMTP_Exfil/) | 2023-01 — Unit 42 Wireshark Quiz | Infostealer — credential exfiltration via abused SMTP | 🔴 TP | T1555, T1048.003, T1584, T1078, T1020 |
| [Case_13](Case_13_RedLine_Stealer/) | 2023-07 — "Crossing the Line" (Unit 42 Wireshark Quiz) | RedLine Stealer — dual-channel exfiltration | 🔴 TP | T1041, T1095, T1071.001, T1005, T1020 |
| [Case_14](Case_14_Locky_Ransomware/) | 2016-12-16 — Locky malspam example (malware-traffic-analysis.net) | Locky ransomware — disguised payload + multi-IP C2 | 🔴 TP | T1105, T1036, T1071.001, T1008, T1486 |
| [Case_15](Case_15_Gh0st_RAT/) | 2018-01-04 — PCRat/Gh0st traffic (malware-traffic-analysis.net) | Gh0st RAT — custom magic header, DDNS C2 | 🔴 TP | T1095, T1568, T1036, T1219 |

---

## 🔍 Methodology

Every case follows the same disciplined workflow:

1. **Broad scan first** — Protocol Hierarchy and Conversations (sorted by Bytes) before drilling into any single stream, to avoid tunnel vision on the first suspicious thing noticed.
2. **Rule out noise explicitly** — internal AD/Kerberos/LDAP/DCE-RPC/SMB traffic, legitimate CDN/cloud provider traffic (Microsoft, Google, Akamai, Cloudflare, GitHub), and OS telemetry are identified and set aside by name, not just ignored.
3. **Follow every lead to a concrete artifact** — SNI values, DNS resolutions (or their absence), HTTP request/response pairs, raw payload bytes — conclusions are grounded in something actually observed in the capture, not inferred from the malware family name alone.
4. **Cross-check against published answer keys** where available (Unit 42 quizzes publish official answers) as a quality-control step.
5. **Document open items honestly** — when a lead couldn't be chased to a conclusion (e.g., an unidentified second host's role, a C2 channel's exact command content), it's recorded as an open item in the verdict rather than papered over to make the write-up look more complete than the evidence supports.
6. **MITRE ATT&CK mapping** and a final TP/FP/Ambiguous verdict close out every case, with explicit reasoning for what would change the verdict to FP.

---

## 👤 Analyst

**Harshal Patel** — SOC L1 Analyst (Fresher)
Google Cybersecurity Analyst · Mastercard Job Simulation · Ministry of Home Affairs "Cyber Smart"
[LinkedIn](https://www.linkedin.com/in/harshal-patel-42002b344)
