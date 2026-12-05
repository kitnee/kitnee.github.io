---
title: "Persistence"
description: "We're noticing some strange connections from a critical PC that can't be replaced. We've run an AV scan to delete the malicious files and rebooted the box, but..."
pubDate: 2026-04-04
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
* **Given:** một file tên `query`.
* **Description:** Chúng tôi phát hiện một số kết nối lạ từ một chiếc PC quan trọng không thể thay thế. Chúng tôi đã quét AV để xóa các file độc hại rồi khởi động lại máy, nhưng kết nối vẫn tự thiết lập lại. Chúng tôi đã sao lưu một số file hệ thống quan trọng, bạn có thể giúp tìm hiểu chuyện gì đang xảy ra không?
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### PERSISTENCE
Đầu tiên, mình chạy `file` để xem `query` là loại file gì:

![](/images/posts/persistence/2026-04-04_17-35.png)

Output xác nhận đây là một file Windows Registry Hive được trích xuất từ máy nạn nhân. Về cơ bản, **Windows Registry files** là cơ sở dữ liệu phân cấp lưu các thiết lập cấu hình mức thấp cho hệ điều hành và ứng dụng.

**Persistence** là kỹ thuật mà attacker dùng để duy trì kết nối giữa máy chủ Command and Control (C2) và máy nạn nhân, đảm bảo backdoor vẫn sống sót ngay cả sau khi máy khởi động lại. Thông thường, attacker sẽ chỉnh sửa các `Registry Run keys` để đạt được điều này. Bạn có thể đọc thêm tại đây: [Persistence](https://viblo.asia/p/gioi-thieu-ve-kiem-thu-xam-nhap-phan-6-persistence-Yym40n2dL91)

![](/images/posts/persistence/2026-03-29_23-07.png)

![](/images/posts/persistence/2026-03-29_23-08.png)


Các vị trí persistence phổ biến trong Registry gồm:
- HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run
- HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce
- HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run
- HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce


Từ thông tin đó, ta có thể mở file này bằng `Registry Viewer`. Mở ra ta thấy các folder như `Control panel`, `Software`, `Environment`, nên có thể chắc chắn `query` là một file `NTUSER.DAT` thuộc về `HKEY_CURRENT_USER`: [Registry Hives](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives). Lần theo cấu trúc registry, ta tìm thấy giá trị nằm trong `Software\Microsoft\Windows\CurrentVersion\Run`:

![](/images/posts/persistence/2026-03-29_23-08_1.png)

Dữ liệu trông giống một chuỗi base64, dùng CyberChef dễ dàng decode ra flag:

![](/images/posts/persistence/2026-03-29_23-06.png)


### 3. Solution
1. **Kết quả:** Flag là `HTB{1_C4n_kw3ry_4LR19h7}`
