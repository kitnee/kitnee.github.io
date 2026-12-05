---
title: "Downgrade"
description: "During recent auditing, we noticed that network authentication is not forced upon remote connections to our Windows 2012 server. That led us to investigate our..."
pubDate: 2026-03-31
lang: vi
category: writeup
ctf: "HTB Forensics"
difficulty: "Easy"
tags:
  - "Writeup"
  - "Forensics"
  - "HTB"
  - "Easy"
cover: "/images/covers/htb.jpg"
---

### 1. Analysis
* **Given:** một file `bash_history.txt` và `sshd.log`
* **Description:** During recent auditing, we noticed that network authentication is not forced upon remote connections to our Windows 2012 server. That led us to investigate our system for suspicious logins further. Provided the server&#039;s event logs, can you find any suspicious successful login? To get the flag, connect to the docker service and answer the questions.
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### LOG READING IS EASY
* **Câu hỏi thứ nhất:** `Which event log contains information about logon and logoff events? (for example: Setup)`
    * Đây là kiến thức cơ bản.

Đáp án là: `Security`

* **Câu hỏi thứ hai:** `What is the event id for logs for a successful logon to a local computer? (for example: 1337)`
    * Cũng là kiến thức cơ bản.

Đáp án là: `4624`

* **Câu hỏi thứ ba:** `Which is the default Active Directory authentication protocol? (for example: http)`
    * Sau khi tìm hiểu một chút, mình thấy tài liệu này của Microsoft: [Kerberos authentication overview in Windows Server](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview)

Vậy đáp án là: `Kerberos`

* **Câu hỏi thứ tư:** `Looking at all the logon events, what is the AuthPackage that stands out as different from all the rest? (for example: http)`
    * Câu này không còn là lý thuyết nữa nên mình mở `Security` log bằng `Windows Event Viewer` để xem chuyện gì xảy ra. Kéo một lúc thì mình thấy event `Logon` này khác biệt hẳn:

![](/images/posts/downgrade/2026-03-27_21-10.png)

Vậy đáp án là: `NTML`

* **Câu hỏi thứ năm và thứ sáu:** `What is the timestamp of the suspicious login (yyyy-MM-ddTHH:mm:ss) UTC? (for example, 2021-10-10T08:23:12)`
    * Như ta thấy trong cùng ảnh trên, thời gian ghi nhận là `9/28/2022 8:10:57PM`, tuy nhiên `Event Viewer` sẽ tự chỉnh múi giờ theo máy local. Vì mình ở VNn(`UTC+7`) nên cần trừ đi 7 tiếng.

Vậy đáp án là: `2022-09-28T13:10:57`

```bash
kittne@DESKTOP-C0H1UVN:/mnt/d/sv_it/htb/Easy/Easy/Downgrade$ nc 154.57.164.76 30093

+-----------+---------------------------------------------------------+
|   Title   |                       Description                       |
+-----------+---------------------------------------------------------+
| Downgrade |         During recent auditing, we noticed that         |
|           |     network authentication is not forced upon remote    |
|           |       connections to our Windows 2012 server. That      |
|           |           led us to investigate our system for          |
|           |  suspicious logins further. Provided the server's event |
|           |       logs, can you find any suspicious successful      |
|           |                          login?                         |
+-----------+---------------------------------------------------------+

Which event log contains information about logon and logoff events? (for example: Setup)
> Security
[+] Correct!

What is the event id for logs for a successful logon to a local computer? (for example: 1337)
> 4624
[+] Correct!

Which is the default Active Directory authentication protocol? (for example: http)
> Kerberos
[+] Correct!

Looking at all the logon events, what is the AuthPackage that stands out as different from all the rest? (for example: http)
> NTLM
[+] Correct!

What is the timestamp of the suspicious login (yyyy-MM-ddTHH:mm:ss) UTC? (for example, 2021-10-10T08:23:12)
> 2022-09-28T13:10:57
[+] Correct!

[+] Here is the flag: HTB{34sy_t0_d0_4nd_34asy_t0_d3t3ct}
```

## 3. Solution
1. **Kết quả:** Flag là `HTB{34sy_t0_d0_4nd_34asy_t0_d3t3ct}`
