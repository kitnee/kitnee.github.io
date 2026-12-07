---
title: "No Start Where"
description: "As echoes of the Dark War lingered in UNZ's cyber-warfare HQ, a beacon blinked ominously. An analyst turned a wary eye to the screen. The alarm signal..."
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

## 1. Scenario
* **Given:** một file pcap tên `capture.pcap`
* **Description:** Khi dư âm của cuộc Chiến tranh Bóng tối vẫn còn vương lại tại trụ sở tác chiến mạng của UNZ, một tín hiệu cảnh báo đã nhấp nháy. Một chuyên viên phân tích cảnh giác nhìn vào màn hình. Tín hiệu báo động phát ra từ hệ thống chính điều khiển máy móc khai thác mỏ! Đó là một cuộc tấn công từ Board of Arodor nhằm làm tê liệt hạ tầng khai thác. Điều tra ban đầu về network traffic cho thấy hệ thống đã bị xâm nhập! Nhiệm vụ của bạn là làm sạch hệ thống bằng cách tìm ra phương thức xâm nhập và các bước post-exploitation tiềm ẩn!
* **Hints:**   
    * Không có gợi ý

## 2. Investigation
Mở file pcap bằng `Wireshark`, kiểm tra `Protocol Hierarchy` thì thấy phần lớn gói tin được gửi qua `HTTP`, nên ta lần theo dấu vết này:

![](/images/posts/no-start-where/pic1.png)

![](/images/posts/no-start-where/pic2.png)

Ở TCP stream 1, mình thấy file `Security Baseline Discipline.zip`, bên trong chứa một file tên `baseline.scr`:

> **.scr**: File trình bảo vệ màn hình (screensaver) của Microsoft. Trong phân tích malware, cấu trúc của một file `.scr` hoàn toàn giống với một file `.exe` thông thường.

![](/images/posts/no-start-where/pic3.png)

`GET` request tiếp theo trông vô hại, chỉ là request lấy dữ liệu XML cho ứng dụng Microsoft Weather:

![](/images/posts/no-start-where/pic4.png)

Thứ thực sự đáng chú ý là `GET` request thứ ba: bên ngoài mang tên `WINWORD.EXE`, nhưng bên trong thực chất lại là một file nén 7z:

![](/images/posts/no-start-where/pic5.png)

Cùng với một số `POST` request có payload bị mã hóa, dấu hiệu rõ ràng của hoạt động C2 malware:

![](/images/posts/no-start-where/pic6.png)

Tuy nhiên mình chưa biết đây là loại C2 nào, nên trước tiên mình extract cả file `.zip` lẫn `.EXE` ra để phân tích tiếp. Mình giải nén file `.zip` dễ dàng, nhưng `WINWORD.EXE` lại đòi mật khẩu; thử `hackthebox` nhưng tất nhiên không đúng, nên tạm quay lại nó sau:

![](/images/posts/no-start-where/pic7.png)

Tài liệu trông khá vô hại vì mình chạy `oletools` kiểm tra thì không thấy nhúng VBA macro hay XML macro nào:

![](/images/posts/no-start-where/pic8.png)

Vậy chỉ còn lại `baseline.scr`, ném lên [VirusTotal](https://www.virustotal.com/) cũng không giúp được nhiều, chỉ xác nhận đây là binary độc hại thật:

![](/images/posts/no-start-where/pic9.png)

Mình quyết định phân tích động malware này trên máy ảo. Mình dùng `Procmon` để giám sát hoạt động của nó. Sau khi lọc theo tên malware rồi chạy thử, nó lộ ra nhiều hành vi đáng chú ý:

![](/images/posts/no-start-where/pic10.png)

Malware tạo thư mục mới `CB56.tmp` trong `%TEMP%` của máy ảo, sau đó tạo 2 file tên `CB58.bat` và `CB59.tmp`. Mình copy thư mục khả nghi đó về máy local để phân tích:

![](/images/posts/no-start-where/pic11.png)

![](/images/posts/no-start-where/pic12.png)

Như bạn thấy, file `CB58.bat` bị obfuscate rất nặng; mình có thể deobfuscate bằng tay nhưng sẽ tốn rất nhiều thời gian, nên mình dùng [công cụ này](https://github.com/dissectmalware/batch_deobfuscator) cho tiết kiệm thời gian:

> *Nếu muốn làm bằng tay thì logic deobfuscate là: với mỗi chuỗi dạng `%x:~a,b%`, ta lấy `b` ký tự bắt đầu từ vị trí index `a` của biến `x`.*
> *Ví dụ biến môi trường `%Public%` trỏ tới `C:\Users\Public`, thì `%pUBLIc:~13,1%` lấy 1 ký tự từ index 13 của `C:\Users\Public`, chính là chữ `i`.*

```bash
python3 batch_deobfuscator/batch_deobfuscator/batch_interpreter.py -f CB56.tmp/CB57.tmp/CB58.bat
```

![](/images/posts/no-start-where/pic13.png)

File này kiểm tra xem `bundau.dll` đã tồn tại trên máy nạn nhân chưa; nếu rồi thì chạy luôn, nếu chưa thì `curl` file dll độc hại từ Internet dưới dạng file nén `WINWORD.EXE` và giải nén bằng mật khẩu `Njg1NDM4NjY0YzQwNjc` trước khi chạy.

Vậy là giờ ta đã có mật khẩu để giải nén `WINWORD.EXE` lúc đầu và lấy ra `bundau.dll`:

```bash
7z x WINWORD.EXE -pNjg1NDM4NjY0YzQwNjc
```

![](/images/posts/no-start-where/pic14.png)

Upload file này lên [VirusTotal](https://www.virustotal.com/) một lần nữa, hóa ra nó là [Havoc C2 framework](https://github.com/havocframework/havoc):

> **Havoc**: Havoc là một framework post-exploitation Command and Control (C2) hiện đại và linh hoạt do **@C5pider** tạo ra. Là công cụ mã nguồn mở, nó rất được ưa chuộng bởi cả Red Team lẫn các nhóm tấn công thực tế. Payload chính của nó là implant `Demon`, có nhiều kỹ thuật né EDR nâng cao như sleep obfuscation, indirect syscalls và return address spoofing.
>
> Havoc cũng hỗ trợ malleable C2 profile để ngụy trang vào traffic mạng hợp pháp, và người dùng có thể tùy biến cấu hình payload theo ý muốn.
 
![](/images/posts/no-start-where/pic15.png)

Giờ ta đã biết payload bị mã hóa là sản phẩm của Havoc. Tiếp theo ta đọc qua source code của Havoc để xem nó mã hóa dữ liệu và cấu trúc payload như thế nào:

> *Kinh nghiệm của mình là nếu đọc kỹ source code, ta có thể tiết kiệm được rất nhiều thời gian debug mấy tool trên mạng nếu nó không chạy đúng với case của mình.*

Sau khi hiểu sơ về `Havoc`, mình tìm thấy [script này](https://github.com/Immersive-Labs-Sec/HavocC2-Forensics) có sẵn để dùng. Nó tự động tìm các tham số như `AES-key`, `AES-iv`, `agent-id`, ... nếu người dùng không truyền vào - quá xịn!

Vậy chỉ cần chạy script là có flag đúng không? Mỡ đấy mà húp, ta có thể chạy thử bằng:

```bash
python3 havoc_parser_pcap.py --pcap capture.pcap
```

![](/images/posts/no-start-where/pic16.png)

Như ta có thể thấy thấy, script không nhận diện được lệnh nào, cũng chẳng phát hiện được Havoc như trong mô tả của tool:

```md
python3 havoc-pcap-parser.py --pcap Havoc-MemoryCapture.pcapng
[+] Filtering for HTTP traffic
[+] Agent -> Team Server
[+] Found Havoc C2
  [-] Agent ID: 2f09db1e
  [-] Magic Bytes: deadbeef
  [-] C2 Address: http://havoc-http.the-briar-patch.cc/Collector/2.0/settings/
[+] Found AES Key
  [-] Key: d0f40032e0347cf4f42472ae2066e6eac82ce0d28ce8e4829edcc41ec48836d6
  [-] IV: dc0a16f0046c3c24bed2e29e88805296
```

> *Đó là lý do ta nên luôn đọc qua source code của C2 trước để nắm cơ chế rồi mới dùng các công cụ trên mạng.*

Quay lại bài, sau khi kiểm tra `Havoc\payloads\Demon\Demon.c`, mình nắm được cấu trúc của payload:

![](/images/posts/no-start-where/pic17.png)

Như ta có thể thấy thấy, header mặc định trông như sau:

```text
        [ SIZE         ] 4 bytes
        [ Magic Value  ] 4 bytes
        [ Agent ID     ] 4 bytes
        [ COMMAND ID   ] 4 bytes
        [ Request ID   ] 4 bytes
```

Ngoài ra, trong `payloads\Demon\include\core\Command.h`, code cho thấy `COMMAND ID` của payload `DEMON_INITIALIZE` (luôn được gửi đầu tiên) là `99`, đó chính là cách script ta tìm ở trên nhận diện payload của Havoc:

![](/images/posts/no-start-where/pic18.png)

![](/images/posts/no-start-where/pic19.png)

Vậy tại sao trong case của ta script lại không tìm thấy số này? Dùng `Wireshark` chuyển payload sang Hex dump thì có thể thấy ngay:

![](/images/posts/no-start-where/pic20.png)

20 byte đầu tiên được gửi đi là:

```text
00 00 00 d2 de ad be ef 19 45 ac c4 00 00 00 00 00 00 00 63
```

Lúc này mình nhận ra điểm lạ: 4 byte cuối `00 00 00 63` nằm ở vị trí `Request ID` đổi sang thập phân chính là `99`, vốn là `COMMAND ID` của gói init. Tức là attacker đã tráo chỗ 2 trường này để né các công cụ phát hiện.

> *Đó cũng là lý do Havoc rất phổ biến ngoài thực tế vì khả năng tùy biến mạnh.*

Giờ sửa lại tool cho khớp với bài này. Dòng tách header là:

```py
payload_size, magic_bytes, agent_id, command_id, mem_id = struct.unpack('>I4s4sI4s', header_bytes)
```

Mình tráo chỗ `mem_id` và `command_id` giống như attacker đã làm, rồi chạy lại script:

```py
payload_size, magic_bytes, agent_id, mem_id, command_id = struct.unpack('>I4s4s4sI', header_bytes)
```
 
![](/images/posts/no-start-where/pic21.png)

Tuy nhiên script không in output đã giải mã ra terminal, nên mình thêm tham số `--save`:

```bash
python3 havoc_parser_pcap.py --pcap capture.pcap --save check
```

Sau đó mình chạy `strings -f` xem các payload đã giải mã, bên trong phát hiện thêm một file thực thi khác:

![](/images/posts/no-start-where/pic22.png)

Nhưng khi chạy `file`, nó chỉ báo là một file text bình thường:

![](/images/posts/no-start-where/pic23.png)

Có vẻ có gì đó bất thường ở phần header, kiểm tra thử:

![](/images/posts/no-start-where/pic24.png)

Đúng như mình nghĩ, 16 byte đầu không phải phần payload thật ta cần. Điều này xảy ra vì script chỉ cắt 20 byte header chung, trong khi mỗi command lại có packer riêng để đóng gói payload.

Vậy ta chỉ cần bỏ đi 16 byte đầu của file thực thi:

```bash
cp check/0fdc7cfa-c221-4670-a58c-f50b1ca0ffba-response-1945acc4.bin payload.bin
dd if=payload.bin of=payload.exe bs=1 skip=16
```

![](/images/posts/no-start-where/pic25.png)

Vì là .NET assembly, mình mở bằng `dnSpy`, class `Main` trông như sau:

![](/images/posts/no-start-where/pic26.png)

Cả `Checks` và `Stage2` đều gán một mảng byte rồi gọi `unhide` để giải mã:

![](/images/posts/no-start-where/pic27.png)

Hàm `unhide` chỉ là một hàm xor đơn giản, xor từng phần tử trong mảng với một key được hardcode:

![](/images/posts/no-start-where/pic28.png)

![](/images/posts/no-start-where/pic29.png)

Mình dùng một script Python để giải mã 2 chuỗi đó:

```py
key = bytes([156, 164, 143, 100, 219, 10, 34, 92, 113, 212, 132, 229,159, 196, 170, 56])

encrypted1 = bytes([212, 240, 205, 31, 239, 85, 80, 104, 31, 167, 180, 136, 232, 240, 216, 11, 195, 144, 227, 19, 239, 115, 81, 3, 6, 166, 183, 209, 244, 241, 245, 80, 168, 210, 191, 7, 166])

encrypted2 = bytes([244, 208, 251, 20, 168, 48, 13, 115, 6, 189, 234, 129, 240, 179, 217, 84, 245, 210, 234, 17, 171, 110, 67, 40, 20, 166, 170, 134, 240, 169, 133, 89, 239, 215, 234, 16, 168, 37, 75, 49, 16, 179, 225, 150, 176, 160, 207, 94, 253, 209, 227, 16, 245, 122, 76, 59])

def unhide(key: bytes, data: bytes) -> str:
    result = bytearray(len(data))

    for i in range(len(data)):
        result[i] = key[i % len(key)] ^ data[i]

    return result.decode(errors="ignore")

decoded1 = unhide(key, encrypted1)
decoded2 = unhide(key, encrypted2)

print(f" Checks: {decoded1}")
print(f" Stage2: {decoded2}")
```

![](/images/posts/no-start-where/pic30.png)

## 3. Solution
1. **Kết quả:** Flag là `HTB{4_r4ns0mw4r3_4lw4ys_wr34k5_h4v0c}`
