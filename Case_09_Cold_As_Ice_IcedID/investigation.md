# Investigation — Case 09 (Cold as Ice — IcedID)

## Step 1: Protocol Hierarchy Overview

**Result:** Frame total 43,747 packets / ~22.78MB.

| Protocol | % Packets | % Bytes |
|---|---|---|
| TCP (overall) | 91.4% | 3.6% (container) |
| **TLS** | 15.4% | **47.7%** (~10.87MB) |
| **HTTP** | 0.4% | **15.6%** (~3.56MB, incl. line-based text data and Media Type sub-entries) |
| UDP/DNS/DHCP/Kerberos/LDAP/DCE-RPC/SMB/NetBIOS/SSDP | remainder | remainder |

**Finding:** 🟡 Both TLS and HTTP carry meaningful byte volume, unlike prior cases where HTTP was negligible. Internal AD/Kerberos/LDAP/DCE-RPC/SMB/SSDP traffic ruled out as normal domain noise.

---

## Step 2: Conversations Check (TCP)

**Result:** Two internal hosts show notable external activity:
- `10.4.19.136` — top talker, `23.47.50.132:80` (3MB), `104.168.53.18:443` (2MB)
- `10.4.19.138` — `209.197.3.8:443` (1MB), `72.21.81.200:443` (809KB), plus several smaller streams

**Finding:** 🟡 Two hosts active externally required identity verification before assuming both were involved — needed to distinguish infected host from coincidental/background traffic.

---

## Step 3: HTTP Traffic Review

**Filter used:**
```
http.request
```

**Result:** Traffic from `10.4.19.136` included:
- `GET /appraiseradl/2023_04_13_04_02_AMD64.cab` to `a1943.g2.akamai.net` — Windows Compatibility Appraiser telemetry. 🟢 Benign.
- Repeated SSDP `M-SEARCH` broadcasts to `239.255.255.250` — local network device discovery. 🟢 Benign.
- Numerous `GET /filestreamingservice/files/...` requests to `cds.d2s7q6s2.hwcdn...` (Highwinds/StackPath CDN) with `Host: adl.windows.com` and `User-Agent: WicaAgent` — Windows Update Delivery Optimization traffic. 🟢 Benign.
- **`GET /main.php` to `80.77.25.175`** — unrecognized IP range, generic PHP endpoint naming. 🔴 Flagged for follow-up.

**Finding:** 🔴 `10.4.19.136` is the host of interest; `/main.php` on an unrecognized IP is the standout lead.

---

## Step 4: Full HTTP Stream — Redirect Chain Identified

**Filter used:**
```
ip.addr == 80.77.25.175 and http
```

**Request:**
```
GET /main.php HTTP/1.1
Host: 80.77.25.175
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) ... Chrome/112.0.0.0 ... Edg/112.0.1722.48
Cookie: _subid=17dk1e9d14f; 34ab8=eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9...
```

**Response:**
```
HTTP/1.1 302 Moved Temporarily
Server: nginx
Set-Cookie: 34ab8=...; Set-Cookie: _subid=...
Location: https://firebasestorage.googleapis.com/v0/b/serene-cathode-377701.appspot.com/o/XSjwp6O0pq%2FScan_Inv.zip?alt=media&token=a716bdce-1373-44ed-ae89-fdabafa31c61
```

**Finding:** 🔴 This is a **Traffic Distribution System (TDS)** handoff, not a normal web request:
- The `_subid` and `34ab8` cookies (the latter a JWT-like structure encoding `"streams"`, `"campaigns"`, and `"time"` fields) are tracking/campaign-management instrumentation characteristic of malvertising TDS infrastructure — not present in legitimate site traffic.
- The `302` redirect routes the victim to **Firebase Storage** (`firebasestorage.googleapis.com`), a legitimate Google Cloud service being abused to host a malicious file — a known evasion technique, since the URL and TLS certificate both appear to belong to trusted Google infrastructure.
- The hosted file, `Scan_Inv.zip` ("Scan Invoice"), uses a disguised, document-themed filename — the same social-engineering pattern seen in Case_07 (WarmCookie's fake FedEx invoice), applied here via a malvertising redirect instead of a typosquat domain.
- A genuine, current (April 2023) Chrome/Edge User-Agent confirms an actual browser session — consistent with a user clicking through a malicious ad or search result.

---

## Step 5: Confirm Firebase Resolution Is Genuine

**Filter used:**
```
dns.qry.name contains "firebasestorage"
```

**Result:** `firebasestorage.googleapis.com` resolved to `142.251.32.234`, `142.251.33.10`, `172.217.14.170` — all legitimate Google/Firebase IP ranges, with `SOA ns1.google.com` confirming authoritative Google DNS infrastructure.

**Finding:** 🟢 The payload hosting is genuinely on Google's infrastructure (abused, not spoofed) — confirms the evasion technique rather than indicating a separate fake/lookalike domain.

---

## Summary of Findings

| Check | Result | Risk |
|---|---|---|
| Internal AD/Windows Update/CDN traffic | Normal, correctly ruled out as noise | 🟢 None |
| Compromised host | `10.4.19.136` | 🔴 High |
| `80.77.25.175 /main.php` | TDS/malvertising tracking-and-redirect infrastructure | 🔴 High |
| Payload hosting | Genuine Firebase Storage (Google), abused to host malicious ZIP | 🔴 High |
| Payload disguise | `Scan_Inv.zip` — invoice-themed filename | 🔴 High |
| Second active host (`10.4.19.138`) | Traffic not fully attributed this session | ⚠️ Open item |
| DNS resolution check for `80.77.25.175` (straight-to-IP?) | Not completed this session | ⚠️ Open item |
