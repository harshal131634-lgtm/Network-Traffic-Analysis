# Investigation — Case 10 (Finding Gozi — Module Staging + External SMB/NTLM)

## Step 1: Protocol Hierarchy Overview

**Result:** Frame total 9,936 packets / ~5.79MB.

| Protocol | % Packets | % Bytes |
|---|---|---|
| TCP (overall) | 96.0% | 3.4% (container) |
| **TLS** | 18.1% | **38.3%** (~2.22MB) |
| **HTTP** | 0.8% | **28.2%** (~1.63MB), of which **27.7% is "Media Type"** (~1.6MB) |
| UDP/DNS/DHCP/Kerberos/LDAP/DCE-RPC/SMB/NetBIOS | remainder | remainder |

**Finding:** 🟡 A large "Media Type" byte share under HTTP indicates a substantial binary file transfer occurred in cleartext — flagged for direct review. Internal AD/Kerberos/LDAP/DCE-RPC/NetBIOS traffic ruled out as normal domain noise.

---

## Step 2: Conversations Check (TCP)

**Result (sorted by Bytes, descending):**
- `62.173.149.243:80` — 2MB (cleartext HTTP)
- `62.173.143.164:80` — 1MB (cleartext HTTP, same /24 block as above)
- **`46.8.19.32:445`** — 739KB, **external IP over SMB (port 445)**

**Finding:** 🔴 Two flags: (1) large cleartext HTTP transfers from the same `62.173.14x.x` block, consistent with the "Media Type" byte share seen in Protocol Hierarchy; (2) SMB traffic to an external, non-internal IP is anomalous on its own — legitimate SMB should stay within the internal network.

---

## Step 3: HTTP File Downloads — Module Staging

**Filter used:**
```
ip.addr == 62.173.149.243 and http
```

**Result:** Four file downloads to host `DESKTOP-3GJL3PV.local` from `zavtim29.unassigned...`:
```
GET /stilak32.rar → 200 OK (application/x-rar-compressed)
GET /stilak64.rar → 200 OK
GET /cook32.rar → 200 OK
GET /cook64.rar → 200 OK
```
User-Agent on these requests: `Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 10.0; Win64; x64)` — an internally inconsistent, spoofed UA (claims IE8 engine on a Windows NT 10.0 x64 host).

**Finding:** 🔴 Naming convention (`stilak`/steal-adjacent, `cook`/cookie-adjacent, each in matched 32-bit/64-bit builds) is consistent with a modular post-infection toolkit — separate stealer and cookie-harvesting components packaged as RAR archives to evade content inspection. Matches Gozi/Ursnif's documented behavior of downloading additional modules after initial infection. Spoofed User-Agent reinforces non-organic, script-driven request activity (same pattern seen in Cases 06/07/08).

**Note:** The second large cleartext IP (`62.173.143.164`) did not return results when queried for HTTP traffic directly — its 1MB conversation was not independently confirmed as cleartext HTTP in this session and is called out as an open item rather than assumed.

---

## Step 4: External SMB/NTLM Authentication

**Filter used:**
```
ip.addr == 46.8.19.32
```

**Result:** Full SMB2 negotiation and authentication sequence:
```
Negotiate Protocol Request/Response
Session Setup Request, NTLMSSP_NEGOTIATE
Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
Session Setup Request, NTLMSSP_AUTH, User: PCAWORKSHOP\DESKTOP-3GJL3PV$
Tree Connect Request Tree: \\46.8.19.32\IPC$
```

**Finding:** 🔴 The host's own domain machine account (`PCAWORKSHOP\DESKTOP-3GJL3PV$`) completed NTLM authentication to an **external, internet-routable IP address**. This is consistent with forced-authentication/NTLM-relay techniques (T1187), where malware or a malicious file causes the victim to authenticate outward, exposing the NTLM challenge/response for offline cracking or relay.

---

## Step 5: SMB/RPC Follow-up

**Filter used:**
```
ip.addr == 46.8.19.32 and dcerpc
```

**Result:** Multiple bind/session cycles, each calling **`NetShareGetInfo`** over the SRVSVC named pipe (share-enumeration RPC call), repeated across separate SMB sessions rather than a single request.

**Finding:** 🟡 This is share-discovery/enumeration activity (T1135), not remote service creation. The repeated nature across multiple sessions suggests either reconnaissance behavior or a check-in-style mechanism riding on SMB/RPC rather than HTTP/TLS — plausibly to blend in with normal-looking Windows network traffic and evade HTTP/TLS-focused monitoring. The precise intent (pure recon vs. disguised C2 heartbeat) was not conclusively determined this session.

---

## Step 6: DNS Resolution Check

**Filter used:**
```
dns.a == 62.173.149.243 or dns.a == 46.8.19.32
```

**Result:** No matching DNS responses found anywhere in the capture.

**Finding:** 🔴 Both the RAR-download host and the external SMB host were reached with **no DNS resolution captured** — consistent with straight-to-IP connections, the same red-flag pattern observed in multiple prior cases (04, 06, 09).

---

## Summary of Findings

| Check | Result | Risk |
|---|---|---|
| Internal AD/Microsoft/Google traffic | Normal, correctly ruled out as noise | 🟢 None |
| RAR module downloads (`stilak`/`cook`, 32/64-bit) | Modular post-infection toolkit staging, spoofed UA | 🔴 High |
| External SMB/NTLM authentication to `46.8.19.32` | Machine-account credentials exposed to external IP | 🔴 High |
| SRVSVC `NetShareGetInfo` calls | Share enumeration / possible disguised check-in | 🟡 Medium — exact purpose not fully confirmed |
| DNS resolution for both key IPs | None found — straight-to-IP | 🔴 High |
| Second cleartext IP (`62.173.143.164`) role | Not independently confirmed as HTTP this session | ⚠️ Open item |
