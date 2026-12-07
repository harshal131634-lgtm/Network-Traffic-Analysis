# Verdict — Case 09 (Cold as Ice — IcedID)

## 🔴 Verdict: TRUE POSITIVE

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Drive-by Compromise / Malvertising (likely initial vector) | T1189-adjacent | Redirect chain consistent with malicious-ad or search-result-driven traffic distribution |
| Masquerading | T1036 | Payload disguised as `Scan_Inv.zip`, an invoice-themed filename |
| Ingress Tool Transfer via Trusted Service | T1105 / T1102 | Malicious payload hosted on legitimate Firebase Storage (Google Cloud) infrastructure to evade detection |
| User Execution: Malicious File | T1204.002 | Victim expected to download and open the disguised ZIP |

---

## Justification

1. **Traffic Distribution System (TDS) infrastructure confirmed** — the `GET /main.php` request to `80.77.25.175` carried campaign/session-tracking cookies (`_subid`, a JWT-like `34ab8` cookie encoding "streams" and "campaigns") that have no legitimate explanation on a corporate workstation; this is the signature of malvertising/TDS click-tracking and redirect logic.
2. **Abuse of trusted cloud infrastructure for payload hosting** — the TDS redirected to a genuine Firebase Storage URL, confirmed via DNS resolution to legitimate Google IP ranges. Hosting malware on trusted platforms like Google Cloud is a well-documented evasion technique specifically because it bypasses reputation-based blocking of "unknown" or newly-registered domains.
3. **Disguised payload filename** (`Scan_Inv.zip`) — consistent with document/invoice-themed social engineering seen in prior cases, designed to make the victim believe they're opening a legitimate scanned document.
4. **Real browser session** — a current, genuine Chrome/Edge 112 User-Agent confirms a human click-through occurred, consistent with a successful malvertising lure rather than automated/bot traffic.
5. **No legitimate explanation** exists for a corporate workstation hitting a bare, unrecognized-IP `/main.php` endpoint with campaign-tracking cookies immediately before being redirected to a ZIP download.

Consistent with the reasoning applied in Case_07 (WarmCookie) and Case_06 (Big Fish in a Little Pond): a disguised-payload delivery chain via untrusted/abused infrastructure is sufficient to close as TP, even without full identification of the second host's role or independent confirmation of the ZIP's exact runtime behavior.

---

## What Would Change This Verdict to FP

- If `80.77.25.175` and its `/main.php` endpoint were confirmed as an authorized internal analytics/redirect service — implausible given the external IP, generic PHP naming, and TDS-style tracking cookies.
- If `Scan_Inv.zip` could be shown to be a legitimate document erroneously flagged — implausible given the malvertising-style redirect chain that delivered it.

No such justification applies — verdict stands as TP.

---

## Recommended Response Actions

- Isolate host `10.4.19.136` from the network and review EDR/endpoint logs to confirm execution of contents from `Scan_Inv.zip`
- Retrieve and sandbox-analyze the ZIP (if recoverable) to confirm IcedID loader behavior and identify follow-on C2 infrastructure
- Block `80.77.25.175` at firewall/proxy level; report the abused Firebase Storage path (`serene-cathode-377701.appspot.com`) to Google for takedown
- Determine and attribute the traffic on the second active host (`10.4.19.138`) to confirm whether it is a separate infection or unrelated legitimate activity
- Review DNS logs for the straight-to-IP connection pattern to `80.77.25.175` to confirm no legitimate domain was involved
- User awareness follow-up: reinforce caution around search-ad results and downloaded "invoice/scan" documents

---

## Analysis Metadata

| Field | Value |
|---|---|
| Analyst | Harshal Patel |
| Tool | Wireshark |
| Verdict | TP |
| Confidence | High |
| MITRE | T1189 (adjacent), T1036, T1105, T1102, T1204.002 |
| Open Items | Second host (`10.4.19.138`) traffic not fully attributed; straight-to-IP DNS confirmation for `80.77.25.175` not completed this session |
