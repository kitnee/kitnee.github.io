---
title: "Valhalloween"
description: "As I was walking the neighbor's streets for some Trick-or-Treat, a strange man approached me, saying he was dressed as \"The God of Mischief!\". He handed me..."
pubDate: 2026-04-05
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
* **Given:** thư mục `Log` của một máy tính
* **Description:** Khi đang đi dạo quanh khu phố để chơi Trick-or-Treat, một người đàn ông lạ tiến lại gần và nói ông ta hóa trang thành "Vị thần Lừa lọc!". Ông ta đưa cho tôi ít kẹo rồi biến mất. Trong đống kẹo có một chiếc USB ngụy trang, và khi tôi cắm nó vào máy tính thì toàn bộ file đã bị hỏng! Trước tiên hãy khởi chạy Docker instance bị ám đó và kết nối vào! Đào sâu qua những thứ kinh dị nằm trong Logs được cung cấp và trả lời mọi câu hỏi được đưa ra!
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### RAGNAROK IS COMINGGG
* **Câu hỏi thứ nhất:** `What are the IP address and port of the server from which the malicious actors downloaded the ransomware? (for example: 98.76.54.32:443)`
    * Dùng `Windows PowerShell` logs, ở Event ID `403`, ta dễ dàng thấy IP và port của server. Ngoài ra ta cũng xác định được thời điểm tải về là `9/20/2023 10:03:24AM`:

    ![](/images/posts/valhalloween/2026-03-27_23-09.png) 

Đáp án là: `103.162.14.116:8888`

* **Câu hỏi thứ hai:** `According to the sysmon logs, what is the MD5 hash of the ransomware? (for example: 6ab0e507bcc2fad463959aa8be2d782f)`
    * Lần này câu hỏi chỉ rõ dùng `sysmon logs` nên ta mở nó lên. Bạn nên cài `Sysmon` để đọc được thông tin chi tiết hơn từ log này: [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
    * Đối chiếu với mốc thời gian vừa tìm ở câu trước, ta dễ dàng thấy MD5 hash của ransomware trong Event ID `1`:
    
    ![](/images/posts/valhalloween/2026-03-27_23-09_1.png)

Đáp án là: `B94F3FF666D9781CB69088658CD53772`

* **Câu hỏi thứ ba:** `Based on the hash found, determine the family label of the ransomware in the wild from online reports such as Virus Total, Hybrid Analysis, etc. (for example: wannacry)`
    * Ném hash vừa tìm được lên `VirusTotal` là ra ngay đáp án:

    ![](/images/posts/valhalloween/2026-03-27_23-11.png)

Vậy đáp án là: `lokilocker`

* **Câu hỏi thứ tư:** `What is the name of the task scheduled by the ransomware? (for example: WindowsUpdater)`
    * Thông thường ta sẽ tìm thông tin này trong log `TaskScheduler` và xem `schtasks.exe` được gọi ở đâu.
    * Tuy nhiên trong bài này log đó bị trống nên cần kiểm tra log khác. Mình nghĩ tới Sysmon, nên mở lại log Sysmon rồi dùng `Find` tìm từ khóa `schtasks`:

    ![](/images/posts/valhalloween/2026-03-28_00-07.png)

    * Ta dễ dàng thấy `TN - Task Name` là `Loki`.

Vậy đáp án là: `Loki`

* **Câu hỏi thứ năm:** `What are the parent process name and ID of the ransomware process?`
  * Quay lại mốc timestamp đã nhắc ở trên, ta sẽ thấy thông tin này:

    ![](/images/posts/valhalloween/2026-03-27_23-34.png)

Vậy đáp án là: `powershell.exe_3856`

* **Câu hỏi thứ sáu:** `Following the PPID, provide the file path of the initial stage in the infection chain. (for example: D:\Data\KCorp\FirstStage.pdf)`
    * Vẫn tập trung vào event đó, ta lần ngược lên tới event cha ban đầu của nó:
    ![](/images/posts/valhalloween/2026-03-27_23-38.png)
    ![](/images/posts/valhalloween/2026-03-27_23-38_1.png)
    ![](/images/posts/valhalloween/2026-03-27_23-40.png)

Vậy đáp án là: `C:\Users\HoaGay\Documents\Subjects\Unexpe.docx`

* **Câu hỏi thứ bảy:** `When was the first file in the infection chain opened (in UTC)? (for example: 1975-04-30_12:34:56)`
    * Sau khi đã xác định được event ở câu trước thì câu này khá dễ.
    * Tuy nhiên `Event Viewer` tự chỉnh giờ theo múi giờ máy bạn, nên nhớ đổi về `UTC` trước khi điền đáp án.

Vậy đáp án là: `2023-09-20_03:03:20`

```bash
kittne@DESKTOP-C0H1UVN:/mnt/d/sv_it/htb/Easy/Easy/Valhalloween$ nc 154.57.164.70 32275

+--------------+--------------------------------------------------------------------------------------+
|    Title     |                                     Description                                      |
+--------------+--------------------------------------------------------------------------------------+
| Valhalloween |           As I was walking the neighbor's streets for some Trick-or-Treat,           |
|              |    a strange man approached me, saying he was dressed as "The God of Mischief!".     |
|              | He handed me some candy and disappeared. Among the candy bars was a USB in disguise, |
|              |         and when I plugged it into my computer, all my files were corrupted!         |
|              |             First, spawn the haunted Docker instance and connect to it!              |
|              |                  Dig through the horrors that lie in the given Logs                  |
|              |                   and answer whatever questions are asked of you!                    |
+--------------+--------------------------------------------------------------------------------------+

What are the IP address and port of the server from which the malicious actors downloaded the ransomware? (for example: 98.76.54.32:443)
> 103.162.14.116:8888
[+] Correct!

According to the sysmon logs, what is the MD5 hash of the ransomware? (for example: 6ab0e507bcc2fad463959aa8be2d782f)
> B94F3FF666D9781CB69088658CD53772
[+] Correct!

Based on the hash found, determine the family label of the ransomware in the wild from online reports such as Virus Total, Hybrid Analysis, etc. (for example: wannacry)
> lokilocker
[+] Correct!

What is the name of the task scheduled by the ransomware? (for example: WindowsUpdater)
> svchost
[-] Wrong Answer.
What is the name of the task scheduled by the ransomware? (for example: WindowsUpdater)

> Loki
[+] Correct!

What are the parent process name and ID of the ransomware process? (for example: svchost.exe_4953)
> powershell.exe_3856
[-] Wrong Answer.
What are the parent process name and ID of the ransomware process? (for example: svchost.exe_4953)

> powershell.exe_3856
[+] Correct!

Following the PPID, provide the file path of the initial stage in the infection chain. (for example: D:\Data\KCorp\FirstStage.pdf)
> C:\Users\HoaGay\Documents\Subjects\Unexpe.docx
[+] Correct!

When was the first file in the infection chain opened (in UTC)? (for example: 1975-04-30_12:34:56)
> 2023-09-20_03:03_20
[-] Wrong Answer.
When was the first file in the infection chain opened (in UTC)? (for example: 1975-04-30_12:34:56)

> 2023-09-20_03:03:20
[+] Correct!

[+] Here is the flag: HTB{l0k1_R4ns0mw4r3_w4s_n0t_sc4ry_en0ugh}
```

## 3. Solution
1. **Kết quả:** Flag là `HTB{l0k1_R4ns0mw4r3_w4s_n0t_sc4ry_en0ugh}`
