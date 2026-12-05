---
title: "Keep Tryin'"
description: "This packet capture seems to show some suspicious traffic"
pubDate: 2026-05-27
lang: vi
category: writeup
ctf: "HTB Forensics"
difficulty: "Medium"
tags:
  - "Writeup"
  - "Forensics"
  - "HTB"
  - "Medium"
cover: "/images/covers/htb.jpg"
---

### 1. Analysis
* **Given:** một file pcap tên `keeptryin.pcap`
* **Description:** File packet capture này có vẻ chứa một số traffic khả nghi
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
File `pcap` được cho khá nhỏ, chỉ bắt được 26 gói tin. 4 gói trong số đó là giao thức DNS còn lại là TCP/HTTP:

![](/images/posts/keep-tryin/pic1.png)
    
Có một POST request chứa file tên `flag`, follow stream để xem payload nhưng chỉ nhận được lời động viên `TryHarder`:

![](/images/posts/keep-tryin/pic2.png)

TCP stream tiếp theo cũng là một POST request với payload là chuỗi base64, decode ra cũng chỉ là một red herring:

![](/images/posts/keep-tryin/pic3.png)

Đó cũng là TCP stream cuối cùng rồi, nên tất cả những gì còn lại chỉ là DNS stream. Stream đầu tiên khá đơn giản:

![](/images/posts/keep-tryin/pic4.png)

Lại là một chuỗi base64, decode ra thì có thông tin hữu ích hơn hẳn mấy TCP stream kia:

![](/images/posts/keep-tryin/pic5.png)

Artifact nhắc tới `secret.txt` (mà tất nhiên mình chưa tìm thấy) và số `1` sau dấu gạch đứng `|`. Ban đầu điều này làm mình liên tưởng tới **ADS** (`Alternative Data Stream`), tính năng cho phép gắn hoặc giấu thông tin vào luồng ẩn trong file.

Nhưng 2 file ở trên đều không có ADS nào cả, nên mình quay lại DNS stream 1:

![](/images/posts/keep-tryin/pic6.png)

Lần này DNS query dài hơn hẳn gói đầu tiên nên có thể nó đang giấu gì đó. Phần domain trông giống chuỗi base64 nên mình thử decode trước, nhưng không ra gì, vậy có thể chuỗi này còn bị mã hóa bằng một thuật toán khác:

![](/images/posts/keep-tryin/pic7.png)

Mình định thử AES decrypt nhưng không có key nào cả, 3 artifact duy nhất mình có là `TryHarder`, `Keep trying, buffy`, `secret.txt|1`, chẳng cái nào khớp kích thước key của AES.

Mình bị kẹt ở đây một lúc, đến lúc bất lực thì thử gần hết các thuật toán mã hóa trong CyberChef, và sau vài lần thử thì ra đáp án: **RC4**:

* **RC4:** là thuật toán mã hóa dòng đối xứng (symmetric stream cipher). Thay vì mã hóa dữ liệu theo từng khối cố định như AES, RC4 dùng một secret key để sinh ra một keystream giả ngẫu nhiên, rồi XOR keystream đó với plaintext để tạo ciphertext. Quá trình giải mã cũng tương tự: XOR ciphertext với cùng keystream đó để khôi phục dữ liệu gốc.

Key mình dùng ở đây là `TryHarder`, lấy từ POST request đầu tiên:

![](/images/posts/keep-tryin/pic8.png)

Sau khi decrypt thì hiện ra một file zip, mình lưu lại rồi giải nén, bên trong có file `secret.txt` chứa flag.

### 3. Solution
1. **Kết quả:** Flag là `HTB{$n3aky_DN$_Tr1ck$}`
