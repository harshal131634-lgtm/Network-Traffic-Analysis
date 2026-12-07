# Verdict — Case 11 (Spambot with Dual C2 Channels)

## 🔴 Verdict: TRUE POSITIVE

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Application Layer Protocol: Mail Protocols | T1071.003 | Direct-to-MX and credential-relay SMTP abuse for spam distribution |
| Application Layer Protocol: Web Protocols / Non-Application Layer Protocol | T1071.001 / T1095 | Dual C2 channels — SNI-less TLS beacon and a custom raw-TCP channel on a non-standard port |
| Valid Accounts (attempted, harvested credentials) | T1078 | Use of a harvested email account/password to attempt authenticated spam relay |
| Masquerading / Evasion via non-standard configuration | T1036 | SNI-less TLS Client Hello, atypical of legitimate client software |

---

## Justification

1. **Confirmed spam distribution behavior** — the host directly contacted a wide, unrelated set of external mail servers attempting direct delivery, a pattern with no legitimate business explanation (organizations route outbound mail through their own relay, not machine-to-machine to arbitrary recipients).
2. **Independent third-party corroboration** — a spam blocklist (Abusix) actively rejected one connection, confirming the host's public IP is already recognized in the wild as a spam source, external validation beyond our own traffic analysis.
3. **Harvested credential abuse** — a real email account and password were used in an SMTP AUTH attempt against a third-party relay, demonstrating the malware's spam-delivery capability extends beyond direct-to-MX blasting.
4. **Two independently identified C2 channels** — a TLS connection to a residential dynamic IP with no SNI on any Client Hello and a strict beaconing interval, plus a separate long-lived raw-TCP session on a non-standard port with no recognizable protocol. Both patterns are inconsistent with any legitimate application behavior.
5. **No legitimate explanation** covers the combination of mass unsolicited outbound mail, credential-based relay attempts, and two independently anomalous outbound C2-style channels.

Consistent with the reasoning applied in prior cases (e.g., Case_08's fingerprinting call, Case_10's external NTLM authentication): multiple independent, mutually reinforcing red flags — none of which have an innocent explanation — are sufficient to close as TP even without a full family/sample identification.

---

## What Would Change This Verdict to FP

- If the host were confirmed as an authorized outbound mail-testing/security-research tool with documented scope — implausible given the blocklist rejection confirming real-world spam reputation and the presence of harvested (not organizationally-owned) credentials.
- If either C2-like channel could be attributed to legitimate, if unusually configured, software — considered unlikely given the combination of residential IP hosting, missing SNI, and fixed beacon timing on one channel, and the non-standard port/protocol on the other.

No such justification applies — verdict stands as TP.

---

## Recommended Response Actions

- Isolate host `DESKTOP-E7FHJS4` (`10.0.0.149` / public `71.167.93.52`) from the network immediately
- Notify `arthit@macnels.co.th` (or the responsible organization) that this account's credentials have been harvested and used in relay attempts; force a password reset
- Block `208.187.122.74` and `23.111.114.52` at firewall/proxy level
- Report the host's public IP to relevant blocklists/abuse contacts if not already listed, and coordinate with the organization's own outbound mail provider regarding reputation impact
- Retrieve and sandbox-analyze the host for the spambot binary/module and confirm the presence of both C2 mechanisms
- Review other hosts in the `work4us.org` domain for similar outbound SMTP or beaconing patterns, in case of broader compromise

---

## Analysis Metadata

| Field | Value |
|---|---|
| Analyst | Harshal Patel |
| Tool | Wireshark |
| Verdict | TP |
| Confidence | High |
| MITRE | T1071.003, T1071.001, T1095, T1078, T1036 |
| Open Items | Exact malware family/sample not identified; second C2 channel's custom protocol not reverse-engineered |
