---
title: "MarketDump"
description: "We have got informed that a hacker managed to get into our internal network after pivoiting through the web platform that runs in public internet. He managed..."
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
* **Given:** một file `.pcapng` tên `MarketDump.pcapng`
* **Description:** Chúng tôi nhận được thông tin rằng một hacker đã xâm nhập vào mạng nội bộ sau khi pivot qua nền tảng web chạy trên Internet công cộng. Hắn đã vượt qua nền tảng quản lý sản phẩm tồn kho nhỏ của chúng tôi rồi lấy được file cơ sở dữ liệu của khách hàng. Chúng tôi tin rằng chỉ có duy nhất một khách hàng bị nhắm mục tiêu. Bạn có thể tìm xem khách hàng đó là ai không?
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### TELNET SNIFFINGGGGG
Mở file pcapng lên, đầu tiên mình kiểm tra `Protocol Hierarchy` và thấy một vài giao thức đáng chú ý như `Telnet`, `MySQL Protocol`, ...

![](/images/posts/marketdump/2026-04-05_14-51.png)

**Telnet (Teletype Network):** là tiền thân của `SSH`. Đây là giao thức tầng ứng dụng dùng trên Internet hoặc mạng LAN để cung cấp giao tiếp tương tác dạng văn bản hai chiều. Điểm quan trọng cho cuộc điều tra này là Telnet truyền toàn bộ dữ liệu - gồm username, password và các câu lệnh dưới dạng clear text không hề mã hóa. Điểm yếu bảo mật nghiêm trọng này cho phép bất kỳ ai bắt được traffic mạng đều đọc được chính xác từng phím bấm và dữ liệu trao đổi giữa client và server.

Lọc theo giao thức `Telnet`, ta thấy attacker cố brute force `USERNAME` và `PASSWORD` của một cơ sở dữ liệu `SQL`:

![](/images/posts/marketdump/2026-04-05_15-36.png)

Ở gói tin số 2559, ta thấy attacker đã truy cập được vào cơ sở dữ liệu SQL bằng cách đăng nhập thành công với quyền `root`.

Để nhìn rõ hơn những gì attacker làm tiếp theo, ta follow `TCP stream`. Vì Telnet truyền dữ liệu dạng plain text nên ta đọc được toàn bộ tương tác giữa attacker và server.

Trong TCP stream, ta quan sát được các lệnh của attacker. Sau khi có quyền `root`, ở stream 1056, attacker chạy hàng loạt lệnh như `ls -la`, `whoami`, và đặc biệt là dump cơ sở dữ liệu `costumers.sql` để lấy thông tin bằng:

```bash
python -m SimpleHTTPServer 9998
cat costumers.sql
```

![](/images/posts/marketdump/2026-04-05_15-47.png)

Kéo xuống một chút, ta thấy một dòng nổi bật hẳn so với phần còn lại:

![](/images/posts/marketdump/2026-04-05_15-51.png)

Ném chuỗi khả nghi này vào CyberChef với recipe `Magic` là ta dễ dàng tìm ra flag:

![](/images/posts/marketdump/2026-03-29_10-10.png)

### 3. Solution
1. **Kết quả:** Flag là `HTB{DonTRuNAsRoOt!MESsEdUpMarket}`
