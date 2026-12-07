# Verdict — Case 14 (Locky Ransomware)

## 🔴 Verdict: TRUE POSITIVE

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Ingress Tool Transfer | T1105 | Disguised binary payload downloaded from a compromised legitimate site |
| Masquerading | T1036 | Payload content-type falsely labeled `text/plain` to evade content-based filtering |
| Application Layer Protocol: Web Protocols | T1071.001 | Cleartext HTTP C2 check-in via `POST /checkupdate` |
| Fallback Channels | T1008 | Identical check-in behavior against multiple hardcoded IPs, consistent with a C2 fallback list |
| Data Encrypted for Impact (ransomware, per known family behavior) | T1486 | Consistent with Locky's documented post-check-in file encryption behavior |

---

## Justification

1. **Disguised payload delivery** — a large binary response was deliberately mislabeled as `text/plain` and served from a random, meaningless URI on what is almost certainly a compromised legitimate business domain (`servipisos.com.ar`). This combination has no legitimate explanation.
2. **Hardcoded multi-IP C2 fallback confirmed** — the exact same check-in URI (`/checkupdate`) and POST behavior appeared against two unrelated external IPs, a resilience mechanism with no benign equivalent for ordinary business traffic.
3. **Retry-until-acknowledged pattern** — repeated 404 responses followed by an eventual 200 OK on both C2 IPs is consistent with the malware persistently checking in until it received a valid server response, matching documented Locky behavior for this timeframe.
4. **Overall traffic shape** (large disguised download, followed by structured check-in to a fallback IP list) matches the well-documented Locky malspam-to-ransomware infection chain with no plausible alternative explanation.

Consistent with the reasoning applied throughout this case series: independently corroborating indicators (content-type mismatch, disguised URI, multi-IP fallback check-in) are sufficient to close as TP even without directly observing file-encryption activity in this particular capture segment.

---

## What Would Change This Verdict to FP

- If `servipisos.com.ar`, `176.121.14.95`, or `37.235.50.29` were confirmed as authorized internal tooling or a sanctioned security test with documented scope — no such context is present, and the disguised content-type plus multi-IP fallback pattern make this implausible.

No such justification applies — verdict stands as TP.

---

## Recommended Response Actions

- Isolate the infected host (`10.12.16.101`) from the network immediately
- Assume ransomware encryption may be in progress or imminent; prioritize backup verification and incident response procedures
- Block `servipisos.com.ar`/`190.105.238.43`, `176.121.14.95`, and `37.235.50.29` at firewall/DNS/proxy level
- Notify the owner of `servipisos.com.ar` that their site may be compromised and hosting malicious payloads
- Review email gateway logs for the original malspam delivery vector (attachment/macro) to identify other potentially affected users
- Check other hosts on the network for similar `/checkupdate` POST traffic, in case of broader compromise

---

## Analysis Metadata

| Field | Value |
|---|---|
| Analyst | Harshal Patel |
| Tool | Wireshark |
| Verdict | TP |
| Confidence | High |
| MITRE | T1105, T1036, T1071.001, T1008, T1486 |
| Open Items | Initial malspam delivery mechanism (attachment/macro) not directly captured in this pcap segment; file-encryption activity not directly observed |
