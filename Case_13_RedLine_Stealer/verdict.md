# Verdict — Case 13 (Crossing the Line — RedLine Stealer)

## 🔴 Verdict: TRUE POSITIVE

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Exfiltration Over C2 Channel | T1041 | Custom raw-TCP channel used for bulk data transfer to `194.26.135.119` |
| Non-Application Layer Protocol | T1095 | Custom protocol on non-standard port 12432, unrecognized by standard protocol dissectors |
| Application Layer Protocol: Web Protocols | T1071.001 | Secondary TLS-based channel to `guiatelefonos.com`, also heavily upload-skewed |
| Data from Local System / Automated Exfiltration | T1005 / T1020 | Consistent bulk upload pattern across two independent channels |

---

## Justification

1. **Nearly 40% of the entire capture's bytes were unclassified raw TCP data** — an unusually large share for any legitimate protocol not to be identified as such, and consistent with malware using a custom, non-standard protocol specifically to avoid signature-based/dissector-based detection.
2. **Two independent channels, both heavily upload-skewed** — hundreds of KB sent versus single-digit KB received on both `194.26.135.119` and `92.118.151.9`. This "send far more than receive" shape has no legitimate business explanation and is the hallmark of data exfiltration.
3. **No DNS resolution for the primary exfil channel** — `194.26.135.119` was reached with no supporting domain lookup, a straight-to-IP pattern consistent with malicious C2 infrastructure and seen throughout this case series.
4. **Non-standard port and unrecognized protocol** (port 12432, no HTTP/TLS handshake) rules out any standard legitimate service.
5. **Behavior matches RedLine Stealer's documented architecture** — use of a custom TCP protocol for bulk exfiltration, distinct from the HTTP- or SMTP-based approaches seen in other stealer families analyzed in this series (e.g., Case_12's SMTP-based exfiltration).

Consistent with the reasoning applied throughout this series: multiple independent, mutually reinforcing indicators (protocol anomaly, traffic direction, missing DNS, non-standard port) are sufficient to close as TP even without extracting or decoding the actual exfiltrated payload content.

---

## What Would Change This Verdict to FP

- If `194.26.135.119` and `92.118.151.9` were confirmed as authorized internal tooling, telemetry, or backup services with documented business justification for the observed traffic pattern — no such context is present, and the non-standard port, missing DNS, and unrelated foreign domain make this implausible.

No such justification applies — verdict stands as TP.

---

## Recommended Response Actions

- Isolate host `DESKTOP-9PEA63H` (`10.7.10.47`) from the network immediately
- Retrieve and sandbox-analyze the host for the RedLine Stealer binary and confirm the exact data harvested (typically credentials, browser data, cryptocurrency wallet files, and system information)
- Block `194.26.135.119` and `92.118.151.9` / `guiatelefonos.com` at firewall/proxy/DNS level
- Treat any credentials stored on this host (browser-saved passwords, cookies, autofill data, crypto wallets) as compromised and rotate accordingly
- Review the small HTTP traffic (6 packets) for a possible initial delivery/staging mechanism not yet investigated
- Check other hosts on the network for similar raw-TCP traffic on non-standard ports, in case of broader compromise

---

## Analysis Metadata

| Field | Value |
|---|---|
| Analyst | Harshal Patel |
| Tool | Wireshark |
| Verdict | TP |
| Confidence | High |
| MITRE | T1041, T1095, T1071.001, T1005, T1020 |
| Open Items | Exact exfiltrated payload content not decoded; initial delivery/infection vector not investigated this session |
