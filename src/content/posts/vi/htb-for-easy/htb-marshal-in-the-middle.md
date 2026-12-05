---
title: "Marshal in the Middle"
description: "The security team was alerted to suspicous network activity from a production web server.Can you determine if any data was stolen and what it was?"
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
* **Given:** một file `.pcapng` tên `chalcap.pcapng`, một file `bundle.pem`, một file `secrets.log`, và một thư mục con tên `bro` chứa thêm 7 file log nữa.
* **Description:** Đội bảo mật nhận được cảnh báo về hoạt động mạng đáng ngờ từ một production web server. Bạn có thể xác định xem có dữ liệu nào bị đánh cắp không và đó là gì không?
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### SHAKE MY HANDSSSS
Vì đây là lần đầu tiên mình nhận được một file `.pem`, mình tìm hiểu nhanh xem đây là loại file gì:

**PEM (Privacy-Enhanced Mail):** là một định dạng container dạng văn bản dùng để lưu trữ và truyền tải dữ liệu mật mã như public/private key và chứng chỉ số (digital certificates). Ban đầu được thiết kế cho email bảo mật, nay nó trở thành chuẩn công nghiệp cho bảo mật web (SSL/TLS) và xác thực server (SSH).

**TLS (Transport Layer Security):** là giao thức bảo mật phổ biến giúp đảm bảo quyền riêng tư và an toàn dữ liệu khi truyền tải qua Internet. Nó mã hóa giao tiếp giữa ứng dụng web và server (biến HTTP thành HTTPS). Vì traffic bị mã hóa nên các công cụ bắt gói tin như Wireshark chỉ nhìn thấy ciphertext không đọc được.

Biết đây là khóa TLS rồi, mình mở file pcapng lên và xem `Protocol Hierarchy` để kiểm tra xem có traffic `TLS` không:

![](/images/posts/marshal-in-the-middle/2026-04-05_16-02.png)

Sau đó mình import file `.pem` vào pcapng để decrypt dữ liệu TLS:

![](/images/posts/marshal-in-the-middle/2026-04-05_17-31.png)

Giờ ta có thể lần theo các TLS stream. Nhưng trước đó hãy ngó qua thư mục con `bro`. Bên trong có một file log tên `ssl.log`. Mở bằng `Notepad`, ta thấy ngay một địa chỉ IP nguồn cực kỳ khả nghi nổi bật hơn hẳn các IP còn lại:

![](/images/posts/marshal-in-the-middle/2026-04-05_17-43.png)

Vậy nên mình chỉ lọc các gói TLS xuất phát từ `ip.src == 10.10.20.13`:

![](/images/posts/marshal-in-the-middle/2026-04-05_17-48.png)

Như chúng ta có thể thấy, có 3 HTTP request **POST**, ta phân tích lần lượt từng cái:
1. Stream đầu tiên là `tls stream 97`:
![](/images/posts/marshal-in-the-middle/2026-04-05_17-52.png)
Có vẻ attacker đã chạy `curl` để exfil thông tin từ `/etc/passwd`, rồi dùng request **POST** gửi lên tài khoản pastebin của hắn.
1. Stream tiếp theo là `tls stream 115`:
![](/images/posts/marshal-in-the-middle/2026-04-05_18-03.png)
Lần này attacker lại chạy `curl` để exfiltrate thông tin từ `/etc/shadow`, nơi lưu hash mật khẩu của các user.
1. Cuối cùng là `tls stream 119`, có hàng loạt dữ liệu thẻ tín dụng American Express đang bị tuồn ra ngoài. Kéo xuống dưới là flag ta cần tìm:
![](/images/posts/marshal-in-the-middle/2026-04-05_18-01.png) 

### 3. Solution
1. **Kết quả:** Flag là `HTB{Th15_15_4_F3nD3r_Rh0d35_M0m3NT!!}`
