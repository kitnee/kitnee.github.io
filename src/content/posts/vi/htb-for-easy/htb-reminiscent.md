---
title: "Reminiscent"
description: "Suspicious traffic was detected from a recruiter&039;s virtual PC. A memory dump of the offending VM was captured before it was removed from the network for..."
pubDate: 2026-04-03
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
* **Given:** một folder chứa file memory dump tên `flounder-pc-memdump.elf`, một file tên `Resume.eml`, và một file tên `imageinfo.txt`.
* **Description:** Traffic đáng ngờ được phát hiện từ chiếc PC ảo của một nhân viên tuyển dụng. Một bản memory dump của máy ảo đó đã được chụp lại trước khi ngắt khỏi mạng để điều tra và phân tích. Nhân viên tuyển dụng cho biết anh ấy nhận được một email gửi kèm CV. Bản sao của email đó đã được khôi phục và cung cấp để tham khảo. Hãy tìm và giải mã mã nguồn của malware để lấy flag.
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### DON'T BE KIND
Đầu tiên, chạy `file *` xem ta có những gì:

![](/images/posts/reminiscent/2026-03-26_18-12.png)

`.eml` là định dạng file lưu trữ email theo chuẩn, thường được tạo bởi Microsoft Outlook, Thunderbird hoặc Apple Mail. Với thông tin đó, ta chạy `strings` trên mail SMTP này để xem nội dung:

![](/images/posts/reminiscent/2026-03-26_18-12_1.png)

Ta thấy một email gửi từ `Brian LoodWorm` tới `flounder` nhờ xem qua CV đính kèm. Bên trong email có một file `.zip` tên `resume.zip`. Giờ ta dùng memory dump để tìm file `resume` đó.
  * **Note:** Phiên bản mình dùng trong bài này là Volatility 3.

Ban đầu, mình dùng `windows.filescan` kết hợp `grep` để tìm `resume`:

![](/images/posts/reminiscent/2026-04-03_21-46.png)

Sau khi xác nhận có tồn tại file `resume.pdf.lnk`, mình dùng `windows.dumpfiles` để dump file về máy phân tích tiếp:

![](/images/posts/reminiscent/2026-04-03_21-47.png)

Ta có thể xóa file cache đi rồi đổi tên file data cho dễ thao tác. Tiếp theo mình dùng `strings` để xem nội dung file. Tuy nhiên vì đây là file shortcut nên cần dùng `strings` với tùy chọn `-e l` (encoding little endian) để đọc được dữ liệu trong phần ẩn:

![](/images/posts/reminiscent/2026-04-03_21-50.png)

Bên trong là một script base64 đi kèm lệnh `invoke request`, ta dùng CyberChef để decode payload:

![](/images/posts/reminiscent/2026-04-03_21-51.png)

Đây là một script PowerShell tìm file `resume.pdf.lnk`; nếu không thấy, nó sẽ tìm đệ quy trong thư mục `temp`. Sau khi tìm thấy file `lnk`, script này chỉ đọc từ byte 3230 rồi lấy đúng 9676 byte tiếp theo, đoạn này là một chuỗi mã hóa base64. Sau đó malware decode chuỗi đó rồi chạy bằng invoke request.

Vậy việc ta cần làm giờ chỉ là cắt đúng 9676 byte bắt đầu từ byte 3230 giống như script đã làm. Ta dùng `dd`:

```bash
# dd if=<input_file> bs=<byte_size> skip=<start_index> count=<length_to_read> of=<output_file>
dd if=resume.pdf.lnk bs=1 skip=3230 count=9676 of=payload_b64.txt
```

![](/images/posts/reminiscent/2026-04-03_21-58.png)

Lại là một script PowerShell khác với flag `-enc`, decode thêm một lần nữa là lấy được flag:

![](/images/posts/reminiscent/2026-04-03_21-59.png)

### 3. Solution
1. **Kết quả:** Flag là `HTB{$_j0G_y0uR_M3m0rY_$}`
