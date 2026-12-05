---
title: "Wrong Spooky Season"
description: "\"I told them it was too soon and in the wrong season to deploy such a website, but they assured me that theming it properly would be enough to stop the ghosts from haunting us. I was wrong.\" Now there is an internal breach in the `Spooky Network` and you need to find out what happened. Analyze the the network traffic and find how the scary ghosts got in and what they did."
pubDate: 2026-03-23
lang: vi
category: writeup
ctf: "HTB Forensics"
difficulty: "Very Easy"
tags:
  - "Writeup"
  - "Forensics"
  - "HTB"
  - "VeryEasy"
cover: "/images/covers/htb.jpg"
---

## 1. Analysis
* **Given:** một file pcap tên `capture.pcap`
* **Description:**

* **Hints:**   
    * Không có gợi ý

## 2. Investigation
### SPRING4SHELL CVE
Ban đầu khi mở file pcap ra, ta có thể thấy rất nhiều file `.jpg` được truyền qua một số stream như thế này:

![](/images/posts/wrong-spooky-season/2026-03-23_09-06.png)

Lướt thêm một chút, ở `TCP stream 7`, ta bắt được một `HTTP POST request` kèm đoạn code Java trông khá khả nghi:

![](/images/posts/wrong-spooky-season/2026-03-23_09-07.png).

Sau khi tìm hiểu một chút, mình biết đây thực chất là lỗ hổng `CVE-2022-22965 SPRING4SHELL`:

![](/images/posts/wrong-spooky-season/2026-03-23_09-04.png)

Nói đơn giản thì bằng cách chèn giá trị vào `class.module.classLoader.resources.context.parent.pipeline.first.pattern`, kẻ tấn công cấu hình lại cơ chế ghi log để ghi một file `.jsp` độc hại vào thư mục `ROOT`. Sau khi tạo được file, kẻ tấn công có thể thực thi lệnh bằng cách gửi request tới file JSP đó.

HTTP access logs cho quá trình exploit sẽ có dạng như sau:
`GET /example/tomcatwar.jsp?pwd=j&cmd=whoami HTTP/1.1`

Tiếp theo, các stream kế tiếp chứa các `GET` request khớp với pattern trên:
![](/images/posts/wrong-spooky-season/2026-03-23_09-08.png)

Kẻ tấn công đã chạy `whoami`, `id`, cài đặt `socat`, sau đó dùng `socat` để tạo kết nối `reverse shell` tới địa chỉ TCP: `IP: 192.168.1.180` tại `port: 1337`.

Ở stream tiếp theo, ta có thể thấy rõ nội dung shell đã nhắc ở trên, và đó cũng là nơi ta thấy được flag:

![](/images/posts/wrong-spooky-season/2026-03-23_09-10.png)

![](/images/posts/wrong-spooky-season/2026-03-23_09-50.png)

## 3. Solution
1. **Kết quả:** Flag là `HTB{j4v4_5pr1ng_just_b3c4m3_j4v4_sp00ky!!}`
