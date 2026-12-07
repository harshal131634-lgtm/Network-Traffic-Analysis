# Verdict — Case 12 (Infostealer Credential Exfiltration via Abused SMTP)

## 🔴 Verdict: TRUE POSITIVE

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Credentials from Password Stores | T1555 | Harvested saved credentials from Thunderbird and Edge Chromium |
| Exfiltration Over Alternative Protocol (SMTP) | T1048.003 | Stolen data emailed out via SMTP rather than a dedicated C2 channel |
| Compromised Infrastructure / Valid Accounts | T1584 / T1078 | Legitimate business email account (`marketing@transgear.in`) credentials abused to send the exfil email |
| Automated Exfiltration | T1020 | Structured, auto-generated report format sent immediately upon collection |

---

## Justification

1. **Direct observation of stolen credentials in transit** — the SMTP session's full body was captured in cleartext, containing a structured victim fingerprint and a pipe-delimited dump of real, working-looking credentials for email (IMAP/SMTP/webmail) and multiple major consumer services (Coca-Cola, LinkedIn, Amazon, Target, NYTimes). This is direct, unambiguous evidence of credential theft and exfiltration — not an inference from indirect indicators.
2. **Abuse of legitimate, compromised infrastructure** — the stealer authenticated with real (stolen) credentials to a genuine SMTP relay for a real business domain, a technique specifically intended to bypass reputation-based email filtering and blend the traffic in as ordinary outbound business email.
3. **Report format matches known infostealer exfiltration structure** — the fingerprint header (username, hostname, OS, CPU, RAM, IP) followed by per-credential blocks is a well-documented pattern used by SMTP-exfiltrating stealer families, not something a legitimate business tool would generate.
4. **Auto-generated subject line for attacker triage** (`PW_windows11user/DESKTOP-WIN11PC`) confirms the email's purpose is exfiltration reporting, not a real business communication between the two mailboxes involved.

This is among the most direct and unambiguous findings across this entire case series — no inference chain is required; the stolen credentials are visible in the traffic itself.

---

## What Would Change This Verdict to FP

- There is no plausible innocent explanation for a workstation authenticating to an unrelated business's email account and sending a structured dump of stolen application credentials to a third-party mailbox. This verdict has no realistic FP path.

---

## Recommended Response Actions

- **Immediate credential rotation** for all accounts listed in the exfiltrated dump: the compromised email account (`admin@windows11users.com` and its IMAP/SMTP/webmail access), and all listed web accounts (Coca-Cola, LinkedIn, Amazon, Target, NYTimes) — treat all as compromised regardless of the site's own security posture
- **Rotate/secure the abused legitimate mailbox** — `marketing@transgear.in`'s credentials are also compromised and were used without authorization; notify the domain owner and force a password reset on that mailbox
- Isolate host `DESKTOP-WIN11PC` (`192.168.1.27`) from the network immediately and initiate full endpoint forensics to identify and remove the stealer
- Block outbound SMTP to `bh-41.webhostbox.net` and the recipient domain `arhitektondizajn.com` at the perimeter pending investigation
- Review the host for the delivery mechanism (how the stealer arrived) — the `savory.com.bd` HTTP transfer should be further analyzed as a possible (but not yet confirmed) related lead
- Notify affected third-party account holders/services if the scope of compromise extends beyond the organization's own control

---

## Analysis Metadata

| Field | Value |
|---|---|
| Analyst | Harshal Patel |
| Tool | Wireshark |
| Verdict | TP |
| Confidence | Very High |
| MITRE | T1555, T1048.003, T1584, T1078, T1020 |
| Open Items | Delivery/infection vector not conclusively identified; `savory.com.bd` HTTP transfer investigated but not definitively linked |
