# Verdict — Case 10 (Finding Gozi — Module Staging + External SMB/NTLM)

## 🔴 Verdict: TRUE POSITIVE

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Ingress Tool Transfer | T1105 | Download of modular stealer/cookie-grabber components as RAR archives |
| Masquerading | T1036 | Spoofed MSIE8 User-Agent inconsistent with the host's actual Windows NT 10.0 x64 platform |
| Forced Authentication | T1187 | Domain machine account NTLM-authenticated to an external, non-internal IP over SMB |
| Network Share Discovery | T1135 | Repeated `NetShareGetInfo` RPC calls against the external SMB host |

---

## Justification

1. **Modular malware component staging confirmed** — four RAR archives (`stilak32/64.rar`, `cook32/64.rar`) downloaded in matched 32-bit/64-bit pairs, named consistently with stealer and cookie-harvesting functionality, is a strong indicator of post-infection module deployment, matching Gozi/Ursnif's documented behavior.
2. **Spoofed User-Agent** on the download requests (claiming IE8 on a modern 64-bit Windows 10 host) indicates non-organic, script-driven traffic rather than genuine browsing.
3. **External NTLM authentication is a serious, independent red flag** — a domain-joined workstation's own machine account should never authenticate to an internet-routable, non-corporate IP over SMB. This exposes NTLM credential material to a remote, untrusted party — a credential-harvesting/relay risk on top of the malware staging activity.
4. **No DNS resolution preceded either key connection** — both the RAR-hosting IP and the external SMB IP were reached with no supporting domain lookup, consistent with the same straight-to-IP pattern seen across multiple prior confirmed-malicious cases.
5. **No legitimate business explanation** exists for a corporate workstation downloading stealer-named RAR archives from an unrecognized IP, nor for that same workstation's machine account authenticating to an external SMB server.

Consistent with the reasoning applied in prior cases (e.g., Case_06's loader C2, Case_08's fingerprinting call): a combination of malicious payload staging plus an independently anomalous authentication event is more than sufficient to close as TP, even though the exact function of the repeated `NetShareGetInfo` calls (pure recon vs. disguised check-in) was not conclusively pinned down.

---

## What Would Change This Verdict to FP

- If `zavtim29.unassigned...` and `46.8.19.32` were confirmed as authorized internal tooling or a sanctioned red-team/pentest exercise with documented scope — no such context is present here.
- If the RAR archive contents were shown to be benign despite the suspicious naming and spoofed UA — implausible given the totality of indicators.

No such justification applies — verdict stands as TP.

---

## Recommended Response Actions

- Isolate host `DESKTOP-3GJL3PV` (`172.16.1.137`) from the network immediately
- Treat the exposed NTLM credential material (`PCAWORKSHOP\DESKTOP-3GJL3PV$`) as compromised — consider forced machine account password reset/rejoin
- Retrieve and sandbox-analyze the four RAR archives to confirm stealer/cookie-grabber functionality and identify any further C2 infrastructure
- Block `62.173.149.243`, `62.173.143.164`, and `46.8.19.32` at firewall/proxy level; disallow outbound SMB (445) to non-corporate IP ranges at the perimeter if not already enforced
- Review AD/domain controller logs for any subsequent use of the exposed machine account credentials (e.g., relay attempts against other internal hosts)
- Confirm the role of `62.173.143.164` and the exact purpose of the repeated `NetShareGetInfo` calls in follow-up analysis

---

## Analysis Metadata

| Field | Value |
|---|---|
| Analyst | Harshal Patel |
| Tool | Wireshark |
| Verdict | TP |
| Confidence | High |
| MITRE | T1105, T1036, T1187, T1135 |
| Open Items | Role of `62.173.143.164` unconfirmed; exact purpose of repeated `NetShareGetInfo` calls (recon vs. disguised C2) not conclusively determined |
