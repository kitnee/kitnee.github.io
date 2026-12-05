---
title: "Phreaky"
description: "In the shadowed realm where the Phreaks hold sway, A mole lurks within leading them astray. Sending keys to the Talents, so sly and so slick, A network packet..."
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
* **Given:** một file pcap tên `phreaky.pcap`
* **Description:** Trong vùng đất bóng tối nơi phe Phreaks nắm quyền, một kẻ nội gián đang ẩn mình dẫn lối chúng sai đường. Gửi chìa khóa cho phe Talents đầy xảo quyệt và tinh vi, bản network packet capture này phải lật tẩy được mánh khóe đó. Qua từng dữ liệu và từng byte, người điều tra truy tìm dấu vết, giải mã thông điệp và vượt qua ranh giới. Kẻ phản bội bị phơi bày, không còn chỗ trốn, Sự phản bội được xác nhận và không thể dung thứ thêm nữa.
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
File pcap khá lớn, nên đầu tiên mình phân tích bằng `Protocol Hierarchy` để xem có giao thức nào khả nghi không:

![](/images/posts/phreaky/pic1.png)

Rõ ràng có giao thức **SMTP** - `Simple Mail Transfer Protocol` chiếm 8.4% số gói tin, tuy không nhiều nhưng đáng để kiểm tra, nên mình lọc riêng giao thức này:

![](/images/posts/phreaky/pic2.png)

Ngay ở vài dòng đầu tiên, ta thấy rõ một số file zip được truyền qua giao thức này, follow stream để xem nội dung `MIME`:

![](/images/posts/phreaky/pic3.png)

Như ảnh cho thấy, có một tệp đính kèm là file zip kèm theo cả mật khẩu để giải nén. Follow các TCP stream, mình tìm thấy thêm 14 stream nữa có cùng pattern: một file zip đính kèm cùng mật khẩu khác nhau.

Vậy mình extract toàn bộ 15 file zip rồi dùng mật khẩu trong từng email để giải nén. Bên trong mỗi file là một tệp tên `phreaks_plan.pdf.part<number>` từ 1 đến 15, sắp theo số thứ tự. Giải nén hết 15 file xong, mình dùng `cat` để nối 15 phần lại thành file PDF hoàn chỉnh:

![](/images/posts/phreaky/pic4.png)

Sau đó mở file pdf ra là lấy được flag:

![](/images/posts/phreaky/pic5.png)

### 3. Solution
1. **Kết quả:** Flag là `HTB{Th3Phr3aksReadyT0Att4ck}`
