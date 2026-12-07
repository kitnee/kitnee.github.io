---
title: "CSCV 2026 Final - FOR02"
description: "FOR02 CSCV Final bảng B 2026"
pubDate: 2026-10-18
lang: vi
category: writeup
ctf: "CSCV 2026 Final"
tags:
  - "Writeup"
  - "Forensics"
  - "CSCV2026"
  - "Final"
cover: "/images/covers/cscv-2026.jpg"
---

## FOR02
### Description
* **Scenario:** Một máy trạm lưu trữ dữ liệu nội bộ đã bị xâm nhập. Attacker đã xóa sạch dữ liệu và ghi đè toàn bộ vùng trống trên ổ đĩa để khiến việc khôi phục trở nên bất khả thi. Biết rằng một file văn bản rất quan trọng từng tồn tại trên phân vùng dữ liệu nhưng nay không còn nữa. Hãy khôi phục đường dẫn thư mục đầy đủ của file đó.
* **Flag format:** `CSCV2026{<full_filepath>}`

### Investigation
Đề cho ta một disk image `.E01` nặng `6.8 GB` của máy trạm:

![](/images/posts/cscv-for02/pic1.png)

Dung lượng ổ đĩa khá nặng, nhưng mình đoán chỉ là để thuần dọa, chứ ý tưởng của bài thì khá dễ. Mở ổ đĩa bằng `FTK Imager`:

![](/images/posts/cscv-for02/pic2.png)

Như ta thấy, gần như toàn bộ dữ liệu trên ổ đĩa này đã bị xóa sạch đúng như kịch bản, tuy nhiên vẫn còn vài file quan trọng mà attacker quên xóa: `$MFT` và `$UsnJrnl`:

![](/images/posts/cscv-for02/pic3.png)

![](/images/posts/cscv-for02/pic4.png)

Mình trích xuất `$MFT` và `$J` từ alternate data stream của `$UsnJrnl`, rồi dùng `MFTECmd` của `Eric Zimmerman` để parse chúng sang file CSV:

![](/images/posts/cscv-for02/pic5.png)

Dùng `Timeline Explorer` mở file `$J` đã parse và tìm kiếm đuôi `.txt`:

![](/images/posts/cscv-for02/pic6.png)

Tại các bản ghi số `672-681` và `710`, mình tìm thấy một file khả nghi tên `playlist_balladsong.txt`, và chính file này đã bị xóa:

![](/images/posts/cscv-for02/pic7.png)

Thông thường khi parse `$J` cùng với `$MFT`, đường dẫn thư mục cha của file sẽ được tự động phân giải; tuy nhiên trên ổ đĩa này thư mục chứa file cũng đã bị xóa và ghi đè nên tool không phân giải được nữa. Dù vậy, nó vẫn giữ lại được `ParentEntryNumber` cũng như `ParentSequenceNumber` của file này:

> **ParentEntryNumber**: Chỉ số MFT record của thư mục cha chứa file đó.

> **ParentSequenceNumber**: Bộ đếm theo dõi số lần MFT record của thư mục cha đã được tái sử dụng, kết hợp với entry number để tránh phân giải sai đường dẫn khi các MFT entry bị ghi đè.

Vậy ta chỉ cần backtrack dần cho tới thư mục gốc để tìm ra đường dẫn đầy đủ:

![](/images/posts/cscv-for02/pic8.png)

![](/images/posts/cscv-for02/pic9.png)

![](/images/posts/cscv-for02/pic10.png)

![](/images/posts/cscv-for02/pic11.png)

![](/images/posts/cscv-for02/pic12.png)

![](/images/posts/cscv-for02/pic13.png)

`EntryNumber = 5` đại diện cho thư mục gốc, nghĩa là ta đã lần ra được đường dẫn đầy đủ của file bị xóa: `\Archive\legal_14\proj_F3\vault_CA\ops_7B\playlist_balladsong.txt`.

> **EntryNumber**: Trong kiến trúc NTFS, 16 MFT record đầu tiên (0-15) được dành riêng cho các file metadata hệ thống, trong đó Entry Number 5 được hardcode làm thư mục gốc (`.`) của phân vùng.

### Flag
* Flag là: `CSCV2026{\Archive\legal_14\proj_F3\vault_CA\ops_7B\playlist_balladsong.txt}`
