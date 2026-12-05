---
title: "Precious Guidance"
description: "Miyuki has come across what seems to be a suspicious process running on one of her spaceship's navigation systems. After investigating the origin of this..."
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
* **Given:** một file vbscript tên `SatelliteGuidance.vbs`.
* **Description:** Miyuki phát hiện một tiến trình có vẻ khả nghi đang chạy trên một trong các hệ thống điều hướng tàu vũ trụ của cô ấy. Sau khi điều tra nguồn gốc tiến trình này, có vẻ nó được khởi chạy từ một script tên "SatelliteGuidance.vbs". Sau đó một kỹ sư cho biết cô ấy tìm thấy file này trong hộp thư Intergalactic Inbox của con tàu và tưởng đó là hướng dẫn tương tác cho hoạt động vệ tinh. Cô thử chạy file nhưng không thấy gì xảy ra. Ta và Miyuki bắt đầu phân tích nhưng không hiểu nổi code của nó... nó đã bị obfuscate! Nó là gì và ai đứng sau việc tạo ra nó? Hãy vận dụng kỹ năng để vén màn sự thật đằng sau các lớp obfuscation này.
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
Script độc hại bị obfuscate rất nặng:

![](/images/posts/precious-guidance/pic1.png)

Hàm decrypt là `polymerase`:
```vb
Function polymerase(Iztv)

eHF201=1:GcoZG=9
WNh = lbound(Iztv)
Iqe = ubound(Iztv)
for gmG = WNh to Iqe
Randomize
if Iztv(gmG) = 999999 Then
KkF = KkF & ChrW(Int((eHF201-GcoZG+1)*Rnd+GcoZG))
Else
KkF = KkF & ChrW(Iztv(gmG) - ((6842 - 6781.0) - (89 + (-(37 + (0.0))))))
End if 
Next

polymerase = KkF
End Function
```

Cách hoạt động:
* Logic giải mã cốt lõi đơn giản là `ChrW(Iztv(gmG) - 9)` (trừ đi 9 ở mỗi giá trị trong mảng rồi chuyển thành ký tự ASCII).
* Trường hợp bình thường: duyệt qua từng số nguyên trong mảng đầu vào `Iztv`, trừ 9 rồi nối các ký tự kết quả thành chuỗi cuối cùng.
* Trường hợp đặc biệt `Iztv(gmG) = 999999`: nếu vòng lặp gặp số 999999, nó sẽ sinh ra một ký tự ngẫu nhiên.

Bên dưới, mình xác định các hàm được gọi:

![](/images/posts/precious-guidance/pic2.png)

Vì có quá nhiều chuỗi obfuscate dài, mình quyết định comment hết các hàm được gọi. Tiếp theo, mình thay toàn bộ lệnh `execute` thành `WScript.Echo`:

![](/images/posts/precious-guidance/pic3.png)

![](/images/posts/precious-guidance/pic4.png)

Giờ mình có thể chạy script để xem đoạn code sau khi giải mã:

```bash
cscript.exe //nologo SatelliteGuidance_edit.vbs
```

![](/images/posts/precious-guidance/pic5.png)

![](/images/posts/precious-guidance/pic6.png)

Sau khi chạy script đã sửa, mình lấy được toàn bộ các hàm thật sau khi deobfuscate và chia chúng thành 3 nhóm:

> *Anti-Analysis & System Checks*
> * femoral(): Kiểm tra xem CPU có ít hơn 3 nhân không. Nếu đúng thì dừng script để né sandbox.
> * Kim(): Kiểm tra uptime của hệ thống. Nếu máy vừa khởi động chưa tới 10 phút thì dừng.
> * RKKOG(): Kiểm tra RAM của máy. Nếu dưới ~1GB thì coi như đang chạy trong VM và dừng.
> * LBUd(): Kiểm tra các tiến trình đang chạy theo danh sách đen các công cụ phân tích (như Wireshark, Procmon) và đảm bảo có ít nhất 28 tiến trình đang chạy.
> * RCtu(): Kiểm tra dung lượng ổ đĩa logic. Nếu ổ cứng nhỏ hơn ~50GB thì dừng.
> * zWY(): Tạo độ trễ thực thi bằng cách chạy vòng lặp lớn và sleep nhằm vượt quá timeout của sandbox.
> 
> *Execution & Payload Handling:*
> * pooch(): Thả payload nhúng bằng cách giải mã một mảng và lưu thành `textual.m3u` trong thư mục `Temp`.
> * dciwP(): Dùng `Shell.Application` để giải nén nội dung của file `textual.m3u` vừa thả, rồi xóa file nén gốc.
> * serenade(): Hàm thực thi chính. Chạy payload độc hại vừa giải nén qua `rundll32` (hoặc chạy `calc.exe` nếu đang ở chế độ debug).
> * DRYX(): Tạo một shortcut `adobe.url` trong thư mục Temp để đảm bảo malware chỉ chạy một lần.
> * WIqe(): Gửi một `HTTP GET` request tới URL chỉ định bằng `MSXML2.ServerXMLHTTP`.
>
> *Helpers:*
> * hNZCG(): Hàm phụ trợ lấy đường dẫn tới thư mục `%TEMP%` của Windows.
> * coherent(): Xóa file VBScript gốc `WScript.ScriptFullName` để xóa dấu vết.
> * LgA(): Hàm kết thúc. Gọi hàm tự xóa và ép script thoát.
> * tarpon(): Kiểm tra sự tồn tại của file `76795.txt` trong `Downloads` để quyết định có chạy ở chế độ developer/debug hay không.
> * enamel(): Hàm ghi log. Hiển thị thông báo debug trong MsgBox nếu chế độ debug đang bật.
> * hTGtM(): Hiển thị thông báo lỗi giả "MSVCR101.dll is missing" để đánh lừa nạn nhân.

Vậy giờ ta biết `pooch` là hàm chính tạo ra file `textual.m3u`. Mình quyết định copy toàn bộ các hàm đã deobfuscate dán vào file `SatelliteGuidance_edit.vbs` ở trên, bỏ comment ở `pooch` rồi chạy lại script:

![](/images/posts/precious-guidance/pic7.png)

Tuy nhiên script bị crash do lỗi ở dòng 800, kéo lên xem thì là dòng này:

```vb
.WriteText polymerase(SECRET)
```

![](/images/posts/precious-guidance/pic8.png)

> Về bản chất đây là lỗi cú pháp và phạm vi (scoping) trong `VBScript`. Trong VBScript, các phương thức hoặc thuộc tính bắt đầu bằng dấu chấm như `.WriteText` hay `.SaveToFile` bắt buộc phải nằm bên trong một khối `With [ObjectName]` ... `End With`.

Vì đoạn giải mã mảng `SECRET` được gọi bên ngoài khối `With`, trình thông dịch gặp `.WriteText` nhưng không biết nó thuộc object nào. Do thiếu tham chiếu `ADODB.Stream` hoặc nằm ngoài phạm vi nên script crash ngay lập tức.

Để sửa lỗi này, mình thay `.WriteText` bằng `WScript.Echo` rồi chạy lại:

![](/images/posts/precious-guidance/pic9.png)

Mình đã trích xuất thành công chuỗi bí mật trong script nhưng nó không chứa flag. Hơn nữa vẫn còn một lỗi khác, lần này ở dòng 118, nhưng khoan, đó là hàm `polymerase` mà nãy giờ ta vẫn chạy bình thường không lỗi gì cả.

Để tìm nguyên nhân, mình rà lại gốc rễ của lỗi này. Vì mình chỉ sửa script để gọi `pooch` nên thủ phạm chắc chắn nằm ở đây:

```vb
Function pooch()
enamel("DEBUG: F_DROPPED - Start")
Dim Creon:Set Creon = CreateObject("ADOBE.Stream")
With Creon
.Type = 2
.Charset = "ISO-8859-1"
.Open()
For Each HCZ in Array(...)
.WriteText polymerase(HCZ)
Next
.Position = 0
.SaveToFile hNZCG + "textual.m3u", 2
.Close
End With
enamel("DEBUG: F_DROPPED - True")
End Function
```

Cùng hiểu tại sao đoạn này lại gây lỗi `Type mismatch: 'lbound'`:
* Trong `VBScript`, hai hàm `LBound()` và `UBound()` dùng để lấy giới hạn của một `Array`. Tuy nhiên nếu nhìn kỹ mảng trong `pooch`:

```vb
For Each HCZ in Array(Rk, xZ, Et, 9, 12, 9, ...)
```

* Hàm `Array(...)` tạo ra một mảng một chiều chứa lẫn lộn các biến được định nghĩa là số nguyên như `Rk`, `xZ`, `Et` và các số nguyên như `9`, `12`, ...
* Khi vòng lặp duyệt tới một biến, nó truyền biến đó vào hàm (ví dụ `polymerase(Rk)`). Hàm sau đó cố chạy `lbound(Rk)`. Tuy nhiên `Rk` là một số nguyên được hardcode chứ không phải mảng, nên trình thông dịch `VBScript` ném ra lỗi `Type mismatch exception`:

![](/images/posts/precious-guidance/pic10.png) 

Vậy sửa lỗi này thế nào?
* Mình xóa vòng lặp bằng cách bỏ `For Each` và `Next` rồi gán thẳng vào một biến, bằng cách này mình truyền nguyên cả mảng như một tham số duy nhất vào `polymerase(HCZ)`. Bên trong hàm, `Iztv` trở thành một mảng hợp lệ, giúp `lbound(Iztv)` chạy trơn tru không còn lỗi.
* Dạng pseudocode trông như sau:

```vb
Function pooch()
enamel("DEBUG: F_DROPPED - Start")
Dim Creon:Set Creon = CreateObject("ADOBE.Stream")
With Creon
.Type = 2
.Charset = "ISO-8859-1"
.Open()
HCZ = Array(...)
.WriteText polymerase(HCZ)
.Position = 0
.SaveToFile hNZCG + "textual.m3u", 2
.Close
End With
enamel("DEBUG: F_DROPPED - True")
End Function
```

Chạy lại script, lần này max mượt:

![](/images/posts/precious-guidance/pic11.png)

Kiểm tra thư mục `%TEMP%`, mình thu được file `textual.m3u`:

![](/images/posts/precious-guidance/pic12.png)

File này thực chất là một file thực thi `.NET`:

![](/images/posts/precious-guidance/pic13.png) 

Nên mình mở nó bằng `dnSpy`, bên trong thấy một class tên `Backdoor`:

![](/images/posts/precious-guidance/pic14.png)

Nó nối một chuỗi hex rồi dùng `ToString` để giải mã và gán vào biến tên `password`. Dùng `CyberChef` với recipe `From Hex`, mình lấy được flag từ chuỗi hex này:

![](/images/posts/precious-guidance/pic15.png)

### 3. Solution
1. **Kết quả:** Flag là `HTB{TrAvEl_GuIdAncE_AftEr_LifE}`
