# Verdict — Case 15 (Gh0st RAT — Custom Magic Header, DDNS C2)

## 🔴 Verdict: TRUE POSITIVE

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Non-Application Layer Protocol | T1095 | Custom binary protocol on non-standard port 900, no recognized application-layer protocol |
| Dynamic Resolution | T1568 | DDNS-style domain (`www.etybh.com`) used for C2 resolution |
| Masquerading | T1036 | Custom magic header (`aaaaabbbbb`) substituted for Gh0st RAT's known literal signature to evade signature-based detection |
| Remote Access Software (RAT) | T1219 | Sustained, bidirectional, ~35-minute interactive session consistent with live RAT operation |

---

## Justification

1. **No legitimate application protocol in use** — the entire capture consists of raw TCP with no HTTP/TLS whatsoever, on a non-standard port (900). This has no benign explanation for ordinary workstation traffic.
2. **Bidirectional, sustained session** — approximately 35 minutes of two-way data exchange is consistent with an active, human-operated remote-access session, not automated background traffic.
3. **DDNS-style domain** — `www.etybh.com`, a meaningless, non-dictionary hostname, is consistent with dynamic DNS infrastructure commonly used to make RAT C2 servers resilient to IP blocking.
4. **Custom magic header replacing a known malware signature** — the consistent `aaaaabbbbb` marker occupies the exact structural position of Gh0st RAT's well-documented literal header, strongly indicating a rebuilt/repacked Gh0st variant deliberately modified to evade signature-based detection tools that look for the original string.

Consistent with the reasoning applied throughout this case series: independently reinforcing indicators (protocol anomaly, non-standard port, throwaway domain, and a substituted-but-structurally-identical magic header) are sufficient to close as TP with high confidence, even without extracting or decoding the RAT's actual command traffic.

---

## What Would Change This Verdict to FP

- If `98.126.223.218`/`www.etybh.com` were confirmed as authorized internal tooling or a sanctioned red-team/pentest RAT deployment with documented scope — no such context is present, and the combination of a substituted malware-style magic header with DDNS infrastructure makes this implausible.

No such justification applies — verdict stands as TP.

---

## Recommended Response Actions

- Isolate the infected host (`10.1.4.101`) from the network immediately
- Retrieve and sandbox-analyze the host for the Gh0st RAT/PCRat binary to confirm the specific variant and any additional capabilities (keylogging, screen capture, file exfiltration, etc.)
- Block `98.126.223.218` and `www.etybh.com` at firewall/DNS level; monitor for the domain repointing to new IPs given its DDNS nature
- Review the host for the initial delivery/infection vector (not captured in this short pcap segment)
- Check other hosts on the network for similar traffic on port 900 or connections to other DDNS-style domains, in case of broader compromise

---

## Analysis Metadata

| Field | Value |
|---|---|
| Analyst | Harshal Patel |
| Tool | Wireshark |
| Verdict | TP |
| Confidence | High |
| MITRE | T1095, T1568, T1036, T1219 |
| Open Items | Initial infection/delivery vector not captured in this pcap segment; RAT command content not decoded (protocol is compressed/encrypted) |
