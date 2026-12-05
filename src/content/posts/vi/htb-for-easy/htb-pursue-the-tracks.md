---
title: "Pursue the Tracks"
description: "Luxx, leader of The Phreaks, immerses himself in the depths of his computer, tirelessly pursuing the secrets of a file he obtained accessing an opposing..."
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
* **Given:** một file `MFT` tên `z.mft`
* **Description:** Luxx, thủ lĩnh của The Phreaks, đang vùi đầu bên máy tính, không ngừng truy tìm bí mật trong một file mà anh ta lấy được khi xâm nhập vào máy trạm của một thành viên phe đối thủ. Với quyết tâm cao độ, anh rà soát từng mẩu dữ liệu, ghép nối các mảnh thông tin để tìm lợi thế trước các phe khác. Để lấy flag, bạn cần trả lời các câu hỏi từ docker instance.
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### MFT READING
**MFT - Master File Table:** MFT là một thành phần cốt lõi của hệ thống file NTFS, lưu giữ bản ghi của tất cả các file trên một phân vùng, bao gồm vị trí, metadata và danh sách kiểm soát truy cập (ACL). Mỗi entry trong MFT dài 1024 byte và chứa thông tin như ngày tạo, ngày chỉnh sửa và kích thước file. Bạn có thể đọc thêm tại đây:

[Master File Table](https://www.sciencedirect.com/topics/computer-science/master-file-table)

Để phân tích file này, ta cần cài một công cụ chuyên dụng. Ở đây mình chọn `MFTECmd` do `EricZimmerman` phát triển: [MFTECmd](https://github.com/EricZimmerman/MFTECmd).

Công cụ này sẽ đọc file `MFT` rồi parse sang file `.csv` cho dễ phân tích:

![](/images/posts/pursue-the-tracks/2026-03-30_00-40.png)

![](/images/posts/pursue-the-tracks/2026-04-04_01-12.png)

* **Câu hỏi thứ nhất:** `Files are related to two years, which are those? (for example: 1993,1995)`
    * Có 2 thư mục tên `2023` và `2024` nằm trong folder `documents`

Vậy đáp án là: `2023,2024`

* **Câu hỏi thứ hai:** `There are some documents, which is the name of the first file written? (for example: randomname.pdf)`
    * File đầu tiên được ghi nằm ngay dưới thư mục 2023.

Vậy đáp án là: `Final_Annual_Report.xlsx`

* **Câu hỏi thứ ba:** `Which file was deleted? (for example: randomname.pdf)`
    * Ta xem ở cột `InUse`, chỉ có duy nhất một dòng có giá trị `False`
  
Vậy đáp án là: `Marketing_Plan.xlsx`

* **Câu hỏi thứ tư:** `How many of them have been set in Hidden mode? (for example: 43)`
    * Dù ta thấy rất nhiều file ở chế độ ẩn (hidden), nhưng phần lớn là file hệ thống vốn bị ẩn theo mặc định.
    * Vì câu hỏi hỏi có bao nhiêu file đã được **SET** (chủ động đặt ẩn), nên chỉ có duy nhất một file không phải file hệ thống là `credentials.txt`

    ![](/images/posts/pursue-the-tracks/2026-04-04_01-26.png)

Vậy đáp án là: `1`

* **Câu hỏi thứ năm:** `Which is the filename of the important TXT file that was created? (for example: randomname.txt)`
    * Ta đã tìm ra ở câu trước.

Vậy đáp án là: `credentials.txt`

* **Câu hỏi thứ sáu:** `A file was also copied, which is the new filename? (for example: randomname.pdf)`
    * Có một cột `Copied` mang giá trị True hoặc False, ta chỉ cần tìm dòng nào là True:

Vậy đáp án là: `Financial_Statement_draft.xlsx`

* **Câu hỏi thứ bảy:** `Which file was modified after creation? (for example: randomname.pdf)`
    * Ta cần tìm file có timestamp `LastModified` khác với cột `Created`

    ![](/images/posts/pursue-the-tracks/2026-04-04_01-28.png)

Vậy đáp án là: `Project_Proposal.pdf`

* **Câu hỏi thứ tám:** `What is the name of the file located at record number 45? (for example: randomname.pdf)`
    * Ta tìm thông tin này trong cột `EntryNumber`

Vậy đáp án là: `Annual_Report.xlsx`

* **Câu hỏi thứ chín:** `What is the size of the file located at record number 40? (for example: 1337)`
    * Ta tìm thông tin này trong cột `FileSize`

Vậy đáp án là: `57344`
```bash
kittne@DESKTOP-C0H1UVN:/mnt/d/sv_it/htb/Easy/Easy/Pursue the Tracks$ nc 154.57.164.76 30764

+-------------------+---------------------------------------------------------------------------------------------------------------------------------------------------+
|       Title       |                                                                    Description                                                                    |
+-------------------+---------------------------------------------------------------------------------------------------------------------------------------------------+
| Pursue The Tracks |                                    Luxx, leader of The Phreaks, immerses himself in the depths of his computer,                                   |
|                   |                      tirelessly pursuing the secrets of a file he obtained accessing an opposing faction member workstation.                      |
|                   | With unwavering determination, he scours through data, putting together fragments of information trying to take some advantage on other factions. |
|                   |                                    To get the flag, you need to answer the questions from the docker instance.                                    |
+-------------------+---------------------------------------------------------------------------------------------------------------------------------------------------+

Files are related to two years, which are those? (for example: 1993,1995)
> 2023,2024
[+] Correct!

There are some documents, which is the name of the first file written? (for example: randomname.pdf)
> Final_Annual_Report.xlsx
[+] Correct!

Which file was deleted? (for example: randomname.pdf)
> Marketing_Plan.xlsx
[+] Correct!

How many of them have been set in Hidden mode? (for example: 43)
> 1
[+] Correct!

Which is the filename of the important TXT file that was created? (for example: randomname.txt)
> credentials.txt
[+] Correct!

A file was also copied, which is the new filename? (for example: randomname.pdf)
> Financial_Statement_draft.xlsx
[+] Correct!


Which file was modified after creation? (for example: randomname.pdf)
> Project_Proposal.pdf
[+] Correct!

What is the name of the file located at record number 45? (for example: randomname.pdf)
> Annual_Report.xlsx
[+] Correct!

What is the size of the file located at record number 40? (for example: 1337)
> 57344
[+] Correct!

[+] Here is the flag: HTB{MFT_p4rs1ng_1s_r34lly_us3full!}
```

### 3. Solution
1. **Kết quả:** Flag là `HTB{MFT_p4rs1ng_1s_r34lly_us3full!}`
