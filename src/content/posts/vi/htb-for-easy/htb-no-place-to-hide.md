---
title: "No Place To Hide"
description: "We found evidence of a password spray attack against the Domain Controller, and identified a suspicious RDP session. We'll provide you with our RDP logs and..."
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
* **Given:** một file tên `bcache24.bmc` và một file tên `Cache0000.bin`.
* **Description:** Chúng tôi phát hiện bằng chứng của một cuộc tấn công password spray nhắm vào Domain Controller, và xác định được một phiên RDP khả nghi. Chúng tôi sẽ cung cấp RDP logs và các file liên quan. Bạn có thể xem chúng đang làm gì không?
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### I CAN SEE YOUU
Phần mô tả nhắc đến một phiên `RDP - Remote Desktop Protocol`. Thông thường ta có thể tìm các file `.rdp` hoặc Event Logs. Tuy nhiên trong bài này những thứ đó không có sẵn, nên ta sẽ khai thác `RDP Bitmap Caching`.

**RDP Bitmap Caching:** Để cải thiện hiệu năng và giảm băng thông mạng, RDP client sẽ lưu các mảnh hình ảnh đồ họa (bitmap) thường xuyên dùng như icon, mảnh taskbar hoặc một phần hình nền xuống ổ đĩa local. Ngay cả sau khi phiên kết thúc, các mảnh (tile) này vẫn còn trong file cache (`.bin` hoặc `.bmc`). Bằng cách ghép các mảnh này lại, ta gần như nhìn thấy được chính xác những gì attacker đã thấy trên màn hình của chúng. Trong bài này ta được cho:
* `bcache24.bmc`: Dùng bởi các RDP client cũ (Windows XP/7), nhưng file này đang trống.
* `Cache0000.bin`: Dùng bởi các RDP client hiện đại (Windows 8/10/11).

Sau khi tìm hiểu, mình tìm được công cụ dùng để parse Bitmap Cache RDP và chuyển các bitmap thô thành ảnh xem được: [bmc-tools](https://github.com/anssi-fr/bmc-tools)

![](/images/posts/no-place-to-hide/2026-03-26_17-31_1.png)

![](/images/posts/no-place-to-hide/2026-03-26_17-32.png)
```bash
mkdir output
python3 bmc-tools.py -s Cache0000.bin -d output
```

![](/images/posts/no-place-to-hide/2026-03-26_17-31.png)

Chạy script xong ta dễ dàng tìm được flag ẩn trong 4 mảnh ảnh.

### 3. Solution
1. **Kết quả:** Flag là `HTB{w47ch_y0ur_c0Nn3C71}`
