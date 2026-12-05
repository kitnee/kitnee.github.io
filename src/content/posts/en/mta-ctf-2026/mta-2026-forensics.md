---
title: "MTA 2026 — Forensics & Threat Intelligence Writeups"
description: "MTA CTF 2026 Threat Intelligence & Forensics Write-ups: DDoS and Hunt."
pubDate: 2026-08-15
lang: en
category: writeup
ctf: "MTA 2026"
tags:
  - "Writeup"
  - "Forensics"
  - "MTA2026"
  - "ThreatIntelligence"
cover: "/images/covers/mta-2026.jpg"
---

## Intro

Here are the challenges that helped me grab my very first CTF achievement. A big round of applause for my mentors, teammates, and supporters as well for carrying me to glory.

## Hunt

### 1. Scenario

During our Threat Hunting operation, we discovered a C&C address connected by multiple computers within the organization, exhibiting suspicious network traffic. Simultaneously, we recovered several documents believed to have been collected and misused by malware associated with this C&C address. Can you find the username that created these documents and their SHA256 hash? C&C: dalerocks.com

Format flag: MTA60{username_hash SHA256}

Hint: Have you found the list of IOCs yet?

### 2. Investigate `dalerocks.com` domain

The starting point is the domain `dalerocks.com`. Searching this domain on the internet reveals the report [Thông tin các mối đe dọa bảo mật tháng 05/2026 của NCS Group](https://ncsgroup.vn/thong-tin-cac-moi-de-doa-bao-mat-thang-05-2026/). The report describes a PlugX distribution campaign targeting Vietnam, using `LNK` and `PowerShell` files and `DLL side-loading` techniques. At the end of the chain, the malware connects to C2 `dalerocks.com`.

Section **4.2.1 – The PlugX Malware Distribution Campaign Targeting Vietnam** provides an IoC list containing 8 SHA-256 hashes and the domain name itself:

![](/images/posts/mta-2026-hunt/pic1.png)

There are 8 IoCs in total, after trying some of them, this is the IoC we need to analyze:

![](/images/posts/mta-2026-hunt/pic10.png)

```text
504fbe8ad953e5ba270fe0e25fbb494c3360dde794451ae241b52aa9a62f80bb
```

This sample can be browsed and installed on [MalwareBazaar](https://bazaar.abuse.ch/sample/504fbe8ad953e5ba270fe0e25fbb494c3360dde794451ae241b52aa9a62f80bb/) with the name of `Giấy mời.docx.zip`. There's likely that it associates with the lure document we need to find out.

![](/images/posts/mta-2026-hunt/pic2.png)

### 3. Investigate of `Giấy mời.docx.zip`

After downloading the sample, I first checked its hash for intergration:

```bash
sha256sum 'Giấy mời.docx.zip'
504fbe8ad953e5ba270fe0e25fbb494c3360dde794451ae241b52aa9a62f80bb  Giấy mời.docx.zip
```

I unzipped this file and got another zip:

```bash
7z x Giấy\ mời.docx.zip -pinfected
# Result: 504fbe8ad953e5ba270fe0e25fbb494c3360dde794451ae241b52aa9a62f80bb.zip
```

This new `.zip` size is around 654KB, however, if you extract the file like a normal zip, only one small `.lnk` file will appear:

![](/images/posts/mta-2026-hunt/pic3.png)

```text
Giấy mời.docx.lnk
```

This is a Windows shortcut. Using `strings -el` to check its content, I saw that it has a Powershell command with these main operations:

![](/images/posts/mta-2026-hunt/pic4.png)

1. Read the first `.zip` again.
2. Take `668160` bytes starting from offset `1090`.
3. Save these data to `%LocalAppData%\ifyfdaoj.qc`.
4. Use `tar.exe` to extract the saved file to `%LocalAppData%`.
5. Run `%LocalAppData%\DHJ0I9RK-42ZJ-5KYX-95QA-5C53J2XWRKGE\CNMNSST.exe`.

```bash
dd if=504fbe8ad953e5ba270fe0e25fbb494c3360dde794451ae241b52aa9a62f80bb.zip of=payload.tar bs=1M iflag=skip_bytes,count_bytes skip=1090 count=668160 status=none
```

![](/images/posts/mta-2026-hunt/pic5.png)

Using the above command, I successfully retrieve the payload appended after `.zip` file. After extracting the payload, I got a directory contains three components:

![](/images/posts/mta-2026-hunt/pic6.png)

| File | Role |
|---|---|
| `CNMNSST.exe` | A valid executable file, digitally signed by Canon |
| `CNCLID.dll` | Malicious DLL loaded using DLL side-loading |
| `Canon.dat` | Encrypted PlugX payload and lure document data |

When `CNMNSST.exe` executed, the program loaded `CNCLID.dll` from the same workspace. This DLL continued decrypting and executing the encrypted payload in `Canon.dat`. This chain is consistent with the technical description in the NCS report.

Hashes of IoCs directly associate with `Giấy mời` are:

| Files | SHA-256 |
|---|---|
| `Giấy mời.docx.zip` | `504fbe8ad953e5ba270fe0e25fbb494c3360dde794451ae241b52aa9a62f80bb` |
| `Giấy mời.docx.lnk` | `7ba9c652b8cad91cb764a641def3dd9c559cb035e154015d0eac1cf935c89759` |
| `CNCLID.dll` | `f93923341c3e4b43015a2a1ca0b21ec115035447f2398eaea1aff1377f6d9d5d` |
| `Canon.dat` | `1e05e5ec247641bfcfa51ea16d45a5330a8bcd2d4d5c8593be375c3e2acf9b82` |

### 4. Extracting the lure document from `Canon.dat`

Examining `Canon.dat`, I found a magic header of a ZIP file, which is `PK\x03\x04` at offset `276574`. Unlike the PlugX encrypted payload, this data field is a directly readable ZIP file. Furthermore, the content of the zip file displays attributes of a `.docx` file, such as `[Content_Types].xml`, `rels\.rels`, etc. This strongly indicates that a Word document has been attached to `Canon.dat`.

![](/images/posts/mta-2026-hunt/pic7.png)

We can retrieve the file using the following command:

```bash
dd if=Canon.dat of=decoy.docx bs=1M skip=276574 status=none
```

![](/images/posts/mta-2026-hunt/pic8.png)

The resulting file is a valid DOCX file, containing all the necessary components such as: `[Content_Types].xml`, `word/document.xml` and `docProps/core.xml`. Its hash is:

```text
0e1af119fcdf669dc18377ab346217b6b0d247c28d330a5a80f14aadc1d92225
```

The document contains an invitation from the Institute for Human Resource Training and Development to attend the opening ceremony. The content is practical, suggesting it was collected and reused as bait, which checks out with the information from the scenario.

### 5. Identifying the username

Metadata of this file lies in `docProps/core.xml`. We can read it directly:

```bash
7z x decoy.docx
```

Some interesting information:

```xml
<dc:creator>AutoBVT</dc:creator>
<cp:lastModifiedBy>HieuGLLite</cp:lastModifiedBy>
<dcterms:created>2026-04-14T07:03:00Z</dcterms:created>
<dcterms:modified>2026-04-14T07:13:00Z</dcterms:modified>
```

![](/images/posts/mta-2026-hunt/pic9.png)

### 6. Flag

I used `lastModifiedBy` value for the answer:

```text
username = HieuGLLite
SHA-256 = 0e1af119fcdf669dc18377ab346217b6b0d247c28d330a5a80f14aadc1d92225
```

Flag:

```text
MTA60{HieuGLLite_0e1af119fcdf669dc18377ab346217b6b0d247c28d330a5a80f14aadc1d92225}
```

---

## DDoS

### 1. Scenario

A bank's international payment application was hit by a DDoS attack. The investigation team extracted logs from that application to investigate the cause of the DDoS attack on the international payment gateway. Investigate how the attacker group carried out the DDoS attack on the bank's international payment gateway and find the attacker's IP address.

Format: MTA60{sha256(IP)}

### 2. Investigate bank's log

The log file is in JSON format, line by line, and the important fields include:

![](/images/posts/mta-2026-ddos/pic1.png)

- `timestamp`: timestamp of the request.
- `clientip`: IP of the request.
- `request`: method and path of the request.
- `status`: HTTP status.
- `user_agent`: User-Agent.
- `request_time`, `upstream_status`, `upstream_response_time`: processing time and backend status.

Error requests 404 increased significantly starting from `2026-07-15T23:15:25+07:00`. The first easily recognizable line of DDoS is:

![](/images/posts/mta-2026-ddos/pic2.png)

```text
timestamp: 2026-07-15T23:15:25+07:00
clientip: 188.165.59.127
status: 404
request: GET /payment/checkout?data?q=Okp4p18eFzgp HTTP/2.0
```

Auditing endpoints associated with payment process, I found 2 suspicious request groups:

```text
GET /payment/checkout?data?q=<random>
GET /payment/checkout?data=<token>
```

#### Group 1:

The first group has a higher quantity of requests. After the `q` parameter is always a random 12-character string, for example:

![](/images/posts/mta-2026-ddos/pic3.png)

```text
/payment/checkout?data?q=Okp4p18eFzgp
/payment/checkout?data?q=3JGp5t8j59YJ
/payment/checkout?data?q=8MN6s64P4Upj
```

This is the main vector used to flood the checkout endpoint. However, we can easily see that the IPs sent enormous amount of requests are only bots/proxies but not the real attacker's IP.

During the competition, I only assumed there was absolutely no way the attacker would send such a blatant flood of requests directly from their own IP.

After heading home, I used AI to analyze the pattern and found that almost all of them in this phase sent requests in multiples of 64. This is a sign that the DDoS tool is dividing the workload into fixed batches via a proxy list. Many requests were also routed through both upstream addresses: `10.16.11.69:443` and  `10.16.11.68:443`.

Continuing steering and gathering more insights from AI, I acknowledged that a malformed request can still cause the application checked several backends before throwing an error, results in the increasing processing costs for the bank. This is so called HTTP Layer-7 GET flooding at the checkout endpoint.

#### Group 2:

The second group is replay of a valid payment token:

![](/images/posts/mta-2026-ddos/pic4.png)

```text
eyJpZCI6MTg2MjE1NjEyOSwiY29udHJvbCI6ImEyYzcyMzBlODViYzU4M2UwNWRkMzc4OTFmYWNhZmRiIn0=
```

Base64 decoded:

```json
{"id":1862156129,"control":"a2c7230e85bc583e05dd37891facafdb"}
```

So, the attacker used 2 strategies here:

```text
Phase 1: malformed-query flood via proxy pool
Phase 2: valid-token flood via proxy/Tor/VPS pool
```

### 3. Workflow of a normal payment session

Using some time for observing, I realized the flow of a normal payment session:

```text
GET /payment/checkout?data=<token>
        |
        v
CSS, JavaScript, images, favicon downloaded
        |
        v
POST /payment/checkout
        |
        v
/payment/status or /payment/threeds
        |
        v
/payment/complete
```

![](/images/posts/mta-2026-ddos/pic5.png)

Typically, normal users only work with one token at a time, which results in the above chain of asset loading and subsequent payment steps. It's not by chance that they would be distributing tokens via Telegram, activating multiple nodes to test the infrastructure, and then reverting to the old token precisely when the system is under DDoS attack to check for errors.

But that was what the attacker had done in this challenge.

### 4. Operator's traces

Examining requests before the attack happened, I saw IP `42.114.215.243` had some suspicious behaviors:

At `2026-07-15T21:48:46+07:00`, this IP accessed to 2 different checkout token almost at the same time:

![](/images/posts/mta-2026-ddos/pic6.png)

```text
728891:
timestamp: 2026-07-15T21:48:46+07:00
clientip: 42.114.215.243
status: 200
request: GET /payment/checkout?data=eyJpZCI6MTg2MjEwNDU5OSwiY29udHJvbCI6IjE5Y2M1MjFhZjU4MjU0NzVlNGFlYjA2ODU4N2M5NjY1In0%3D HTTP/2.0
user_agent: Mozilla/5.0 (iPhone; CPU iPhone OS 15_2_1 like Mac OS X) ...

728892:
timestamp: 2026-07-15T21:48:46+07:00
clientip: 42.114.215.243
status: 200
request: GET /payment/checkout?data=eyJpZCI6MTg2MjEwMzgyMywiY29udHJvbCI6IjUwZGE5NTg3ZmZlMjI5YjhjN2ZjNmJiMjgzMzQyODYwIn0%3D HTTP/2.0
user_agent: Mozilla/5.0 (iPhone; CPU iPhone OS 15_2_1 like Mac OS X) ...
```

Base64 decode them subsequently:

```json
{"id":1862104599,"control":"19cc521af5825475e4aeb068587c9665"}
{"id":1862103823,"control":"50da9587ffe229b8c7fc6bb283342860"}
```

Right after that, token `1862104599` apppeared from TelegramBot:

![](/images/posts/mta-2026-ddos/pic7.png)

![](/images/posts/mta-2026-ddos/pic8.png)

```text
729051:
timestamp: 2026-07-15T21:48:53+07:00
clientip: 149.154.161.20
status: 200
request: GET /payment/checkout?data=eyJpZCI6MTg2MjEwNDU5OSwiY29udHJvbCI6IjE5Y2M1MjFhZjU4MjU0NzVlNGFlYjA2ODU4N2M5NjY1In0%3D HTTP/1.1
user_agent: TelegramBot (like TwitterBot)
```

`149.154.161.20` is a TelegramBot that creates a preview for the link sent via Telegram. A few seconds after the TelegramBot, the token is used again by the IP `5.18.87.231`:

```text
729189:
timestamp: 2026-07-15T21:48:58+07:00
clientip: 5.18.87.231
status: 200
request: GET /payment/checkout?data=eyJpZCI6MTg2MjEwNDU5OSwiY29udHJvbCI6IjE5Y2M1MjFhZjU4MjU0NzVlNGFlYjA2ODU4N2M5NjY1In0%3D HTTP/2.0
```

This IP address could be the second device or another member of the group, but not the first IP address in the recon chain. The same token is then accessed from multiple `CheckHost` nodes:

```text
729484:
timestamp: 2026-07-15T21:49:07+07:00
clientip: 185.209.161.169
user_agent: CheckHost (https://check-host.net/)

729487:
timestamp: 2026-07-15T21:49:07+07:00
clientip: 179.43.148.195
user_agent: CheckHost (https://check-host.net/)

729492:
timestamp: 2026-07-15T21:49:07+07:00
clientip: 88.119.179.10
user_agent: CheckHost (https://check-host.net/)
```

![](/images/posts/mta-2026-ddos/pic9.png)

This indicates that the checkout link was initially opened by the IP address `42.114.215.243`, then routed to Telegram and the CheckHost service to verify accessibility from multiple locations. This is preparation and testing behaviors before an attack, unlike normal customer.

The recon flow can be summarized:

```text
42.114.215.243
        | about 7 seconds
        v
TelegramBot
        | about 5 seconds
        v
5.18.87.231
        | about 9 seconds
        v
several CheckHost nodes
```

At `22:04:36`, `42.114.215.243` continued to open another payment token:

![](/images/posts/mta-2026-ddos/pic10.png)

```text
749332:
timestamp: 2026-07-15T22:04:36+07:00
clientip: 42.114.215.243
status: 200
request: GET /payment/checkout?data=eyJpZCI6MTg2MjExMDM3NywiY29udHJvbCI6IjlhMzg1NzljNWRkYWJkOTFhNjhhNTExZGU2NTJlNGQ4In0%3D HTTP/2.0

749355:
timestamp: 2026-07-15T22:04:38+07:00
clientip: 42.114.215.243
status: 200
request: GET /payment/checkout?data=eyJpZCI6MTg2MjExMDM3NywiY29udHJvbCI6IjlhMzg1NzljNWRkYWJkOTFhNjhhNTExZGU2NTJlNGQ4In0%3D HTTP/2.0
```

The request was repeated after two seconds, but there was no payment completion flow. This further reinforces the hypothesis that this IP address is checking the payment endpoint, not executing a normal transaction.

### 5. Cross-referencing with DDoS timestamp

During the DDoS attack, the token `1862103823`, which `42.114.215.243` had previously opened, reappeared.

![](/images/posts/mta-2026-ddos/pic11.png)

![](/images/posts/mta-2026-ddos/pic12.png)

```text
1737863:
timestamp: 2026-07-15T23:24:52+07:00
clientip: 37.110.114.174
status: 200
request: GET /payment/checkout?data=...1862103823...

1743167:
timestamp: 2026-07-15T23:24:59+07:00
clientip: 37.110.114.174
status: 499
request: GET /payment/checkout?data=...1862103823...

1746839:
timestamp: 2026-07-15T23:25:08+07:00
clientip: 42.114.215.243
status: 499
request: GET /payment/checkout?data=eyJpZCI6MTg2MjEwMzgyMywiY29udHJvbCI6IjUwZGE5NTg3ZmZlMjI5YjhjN2ZjNmJiMjgzMzQyODYwIn0%3D HTTP/2.0
upstream_status: 500, -
```

The last line is the key: `42.114.215.243` returned to check the old token while the system was already affected by the attack. The request returned `499` and the backend had `upstream_status: 500, -`, which  indicates the error state of the gateway.

This IP doesn't directly check the DDoS token `1862156129`. Instead, it uses the old token as a URL control to see if the payment gateway is still active. The `500` result followed by a timeout indicates that the attack affected the backend. This behavior is consistent with an attacker testing the effectiveness of their attack.

### 6. Conclusion

The attack chain was:

1. The operator accessed valid checkout links to obtain/verify tokens.
2. The checkout link was routed through Telegram and CheckHost to test accessibility from multiple locations.
3. The botnet/proxy flooded the endpoint.

```text
GET /payment/checkout?data?q=<random>
```

and replayed the checkout tokens, causing `499`, `500`, `502`, and `504` on the gateway.

General flow:

```text
[42.114.215.243]
        |
        |-- Open multiple payment tokens to recon
        |-- Send tokens via Telegram
        |          |-- TelegramBot opened preview
        |-- Token opened from a second device
        |-- Activate CheckHost from multiple locations
        v
[Preparing proxy/Tor/VPS pool]
        |
        |-- Phase 1: malformed GET requests
        |-- Phase 2: GET requests replay valid token
        v
[Backend overloaded, 500/499/timeout appears]
        |
        v
[42.114.215.243]
Re-check old token to confirm impact
```

IPs with a high volume of requests are simply bots/proxies in a DDoS attack. The IPs that leave traces of attack preparation and verification are:

```text
42.114.215.243
```

I caculated the SHA-256 của this IP using the exact command:

```bash
printf '42.114.215.243' | sha256sum
# Result: 5d8ff637aa91217932331185a75808fdc42762b0dd5173f25db0caca4383c403
```

### 7. Flag

```text
MTA{5d8ff637aa91217932331185a75808fdc42762b0dd5173f25db0caca4383c403}
```
