# Investigation — Case 14 (Locky Ransomware)

## Step 1: Protocol Hierarchy Overview

**Result:** Frame total 353 packets / ~263KB (small capture).

| Protocol | % Packets | % Bytes |
|---|---|---|
| TCP (overall) | 100.0% | 2.7% (container) |
| HTTP | 6.2% | 2.7% |
| **Line-based text data** | 2.0% | **107.7%** (reassembled-segment overcount; largest single content type, ~283.6KB) |
| HTML Form URL Encoded | 2.8% | 3.6% |
| Data | 1.1% | 4.3% |

**Finding:** 🔴 A disproportionately large "line-based text data" byte count (the largest content type in the capture) flagged an oversized HTTP response as the top priority for direct inspection. Only HTTP is present — no TLS/SMTP visible — consistent with 2016-era Locky's cleartext delivery and C2 mechanism.

---

## Step 2: Conversations Check (TCP)

**Result:**
- **`190.105.238.43`** — 230KB total: **224KB B→A (server→host), only 6KB A→B** — heavy download skew.
- `37.235.50.29` — 24KB, multiple smaller exchanges.
- `176.121.14.95` — two separate streams (5KB + 4KB) — repeated connections to the same IP.

**Finding:** 🔴 One clear payload-download-shaped conversation, plus two IPs showing repeated connection patterns consistent with C2 check-in behavior.

---

## Step 3: Payload Delivery — Disguised Binary via Compromised Legitimate Site

**Filter used:**
```
ip.addr == 190.105.238.43 and http
```

**Result:**
```
GET /hjg766 HTTP/1.1
User-Agent: "Mozilla/5.2 (Windows NT 6.2; rv:50.2) Gecko/20200103 Firefox/50.2"
Host: www.servipisos.com.ar

HTTP/1.1 200 OK
Content-Encoding: gzip
Content-Type: text/plain
```

The response body, despite being labeled `text/plain`, consists of gzip-compressed, non-readable binary content — not actual text.

**Finding:** 🔴 The payload is disguised as an innocuous text response to evade basic content-type-based filtering. `servipisos.com.ar` (a legitimate Argentinian business domain) is almost certainly a compromised legitimate website being abused to host the payload — the same "borrow trusted infrastructure" pattern seen throughout this case series (e.g., WarmCookie's Cloudflare fronting, IcedID's Firebase Storage abuse). The random, meaningless URI (`/hjg766`) further confirms this is not a genuine file path served by the business's actual website.

---

## Step 4: C2 Check-in — Hardcoded Multi-IP Fallback List

**Filters used:**
```
ip.addr == 176.121.14.95 and http
ip.addr == 37.235.50.29 and http
```

**Result:** Both IPs show an **identical pattern**:
```
POST /checkupdate HTTP/1.1
Content-Type: application/x-www-form-urlencoded
```
Each IP received multiple repeated POST attempts, with a run of `404 Not Found` responses eventually followed by `200 OK`.

**Finding:** 🔴 The exact same URI and POST behavior repeated against two separate, unrelated external IPs is consistent with a hardcoded C2 fallback/round-robin list — if one server fails to respond correctly, the malware proceeds to try the next. The 404-then-200 pattern on both IPs suggests the malware retried until receiving a valid acknowledgment, consistent with reporting infection status and/or requesting configuration/encryption key material — well-documented behavior for Locky during this period.

---

## Summary of Findings

| Check | Result | Risk |
|---|---|---|
| Large oversized HTTP response | Disguised gzip binary payload mislabeled as `text/plain` | 🔴 High |
| `190.105.238.43` / `servipisos.com.ar` | Payload hosted on likely-compromised legitimate site | 🔴 High |
| `176.121.14.95` and `37.235.50.29` | Identical `/checkupdate` POST pattern — C2 fallback list | 🔴 High |
| Response pattern (404s then 200) | Consistent with retry-until-acknowledged C2 check-in | 🔴 High |
