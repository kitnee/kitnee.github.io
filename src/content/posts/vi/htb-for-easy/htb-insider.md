---
title: "Insider"
description: "A potential insider threat has been reported, and we need to find out what they accessed. Can you help?"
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
* **Given:** một folder tên `Mozilla`
* **Description:** Một mối đe dọa nội gián tiềm ẩn vừa được báo cáo, và chúng tôi cần biết kẻ đó đã truy cập những gì. Bạn có thể giúp không?
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### FIREFOX DECRYPTOR
Đề cho ta một folder lấy từ thư mục `Roaming` trong profile của người dùng. Bên trong `Mozilla` có 3 thư mục con là `Extensions`, `Firefox`, `SystemExtensionsDev`. Tuy nhiên chỉ có `Firefox` chứa dữ liệu nên ta sẽ tập trung vào folder này.

Dùng FTK Imager để mở `Mozilla`:

![](/images/posts/insider/2026-04-05_03-01.png)

Kiểm tra trong thư mục Profiles, ta thấy có 2 folder: `2542z9mo.default-release` và `yodxf5e0.default`. Trong khi `yodxf5e0` gần như trống với một file vô nghĩa, thì folder còn lại chứa rất nhiều thông tin.

Đầu tiên, mình tìm file `logins.json` nơi lưu mật khẩu người dùng:

![](/images/posts/insider/2026-04-05_03-08.png)

Ta thấy một encrypted password và encrypted username. Ý tưởng đầu tiên của mình là decrypt mật khẩu này. Sau khi tìm hiểu, mình biết để crack mật khẩu Firefox ta cần 2 file:
1. File `logins.json` đã nhắc ở trên
2. Một file tên `key4.db`

Tuy nhiên trước khi crack mật khẩu thì có vài thông tin sau, vào năm `2025`, Firefox đã đổi sang một cơ chế khác để mã hóa mật khẩu: [How Firefox securely saves passwords](https://support.mozilla.org/vi/kb/how-firefox-securely-saves-passwords). Ở các phiên bản cũ, họ dùng `3DES-CBC` vốn khá dễ bẻ, còn ở bản mới nhất họ đã nâng cấp lên `AES-256` mạnh và hiện đại hơn. Nếu bạn định tự viết script để decrypt dữ liệu thì cần lưu ý điểm khác biệt này.

May mắn là ta dễ dàng tìm đủ cả 2 nguyên liệu, giờ chỉ cần công thức để nấu thôi. Tìm hiểu nhanh một chút thì mình thấy trang này: [Firefox Passwords Decryptor](https://pkg.go.dev/github.com/sohimaster/Firefox-Passwords-Decryptor#section-readme), tool này decrypt được cả cách mã hóa cũ lẫn mới của Firefox nên ta không cần bận tâm phiên bản Firefox là gì.

Làm đúng theo file README chỉ sửa lại một chút đường dẫn file trong hàm main, mình dễ dàng decrypt được username và password, từ đó lấy được flag:

![](/images/posts/insider/2026-03-27_01-38.png)

![](/images/posts/insider/2026-03-27_01-38_1.png)

### 3. Solution
1. **Kết quả:** Flag là `HTB{ur_8RoW53R_H157Ory}`
