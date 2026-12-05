---
title: "Logger"
description: "A client reported that a PC might have been infected, as it's running slow. We've collected all the evidence from the suspect workstation, and found a..."
pubDate: 2026-05-02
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
* **Given:** một file pcapng tên `keystrokes`
* **Description:** Một khách hàng báo cáo rằng một chiếc PC có thể đã bị nhiễm mã độc vì máy chạy rất chậm. Chúng tôi đã thu thập toàn bộ bằng chứng từ máy trạm khả nghi đó và phát hiện một dấu vết USB traffic bất thường. Bạn có thể xác định dữ liệu bị lộ là gì không?
* **Observation:**
    * Chạy `strings` nhưng không ra gì

* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### AMERICAN BEEEEE
Đầu tiên, mình mở file pcapng bằng `Wireshark`, xem qua dữ liệu thì thấy giao thức được sử dụng là USB, khớp với mô tả đề bài nên bắt đầu phân tích luôn.

Có hai nguồn chính đến từ `1.16.1` và `1.13.1`. Độ dài frame gửi từ `1.16.1` là `35` trong khi nguồn kia là `33`; sau khi kiểm tra một chút mình biết điều này xảy ra vì dữ liệu được gửi từ 2 thiết bị: chuột và bàn phím (keystroke).

![](/images/posts/logger/2026-04-02_13-42_1.png)

![](/images/posts/logger/2026-04-02_13-42.png)

Về cơ bản, USB URB Header thường chiếm kích thước cố định là 27 byte, áp dụng công thức `Payload Size = Frame Length - Header Size`, mình phân tích traffic từ `1.16.1`:
    Frame Length: 35 bytes. Payload: $35 - 27 = 8$ bytes.
    Một payload 8-byte khớp hoàn toàn với chuẩn USB HID Keyboard Report format (1 byte cho modifier, 1 byte reserved, và 6 byte cho keycodes).

Vì flag là chuỗi văn bản nên chắc chắn được gõ qua bàn phím. Do đó mình chỉ tập trung vào dữ liệu từ nguồn `1.16.1`.

## 3. Solution
1. Mình dùng lệnh `tshark` để extract toàn bộ HID data gửi từ `1.16.1` và lưu vào `keystrokes.txt`.
```bash
tshark -r "keystrokes.pcapng" -Y "usb.src == \"1.16.1\" && usbhid.data" -T fields -e usbhid.data > keystrokes.txt
```
2. **Decode:** Sau đó, mình viết một script Python để decode dữ liệu hex sang ký tự ASCII đọc được:

```python
lcasekey = {}
ucasekey = {}

# mapping
lcasekey[4]="a";   ucasekey[4]="A"
lcasekey[5]="b";   ucasekey[5]="B"
lcasekey[6]="c";   ucasekey[6]="C"
lcasekey[7]="d";   ucasekey[7]="D"
lcasekey[8]="e";   ucasekey[8]="E"
lcasekey[9]="f";   ucasekey[9]="F"
lcasekey[10]="g";  ucasekey[10]="G"
lcasekey[11]="h";  ucasekey[11]="H"
lcasekey[12]="i";  ucasekey[12]="I"
lcasekey[13]="j";  ucasekey[13]="J"
lcasekey[14]="k";  ucasekey[14]="K"
lcasekey[15]="l";  ucasekey[15]="L"
lcasekey[16]="m";  ucasekey[16]="M"
lcasekey[17]="n";  ucasekey[17]="N"
lcasekey[18]="o";  ucasekey[18]="O"
lcasekey[19]="p";  ucasekey[19]="P"
lcasekey[20]="q";  ucasekey[20]="Q"
lcasekey[21]="r";  ucasekey[21]="R"
lcasekey[22]="s";  ucasekey[22]="S"
lcasekey[23]="t";  ucasekey[23]="T"
lcasekey[24]="u";  ucasekey[24]="U"
lcasekey[25]="v";  ucasekey[25]="V"
lcasekey[26]="w";  ucasekey[26]="W"
lcasekey[27]="x";  ucasekey[27]="X"
lcasekey[28]="y";  ucasekey[28]="Y"
lcasekey[29]="z";  ucasekey[29]="Z"
lcasekey[30]="1";  ucasekey[30]="!"
lcasekey[31]="2";  ucasekey[31]="@"
lcasekey[32]="3";  ucasekey[32]="#"
lcasekey[33]="4";  ucasekey[33]="$"
lcasekey[34]="5";  ucasekey[34]="%"
lcasekey[35]="6";  ucasekey[35]="^"
lcasekey[36]="7";  ucasekey[36]="&"
lcasekey[37]="8";  ucasekey[37]="*"
lcasekey[38]="9";  ucasekey[38]="("
lcasekey[39]="0";  ucasekey[39]=")"
lcasekey[40]="\n"; ucasekey[40]="\n" 
lcasekey[44]=" ";  ucasekey[44]=" " 
lcasekey[45]="-";  ucasekey[45]="_"
lcasekey[46]="=";  ucasekey[46]="+"
lcasekey[47]="[";  ucasekey[47]="{"
lcasekey[48]="]";  ucasekey[48]="}"
lcasekey[49]="\\"; ucasekey[49]="|"
lcasekey[51]=";";  ucasekey[51]=":"
lcasekey[52]="'";  ucasekey[52]="\""
lcasekey[53]="`";  ucasekey[53]="~"
lcasekey[54]=",";  ucasekey[54]="<"
lcasekey[55]=".";  ucasekey[55]=">"
lcasekey[56]="/";  ucasekey[56]="?"
lcasekey[89]="1";  ucasekey[89]="1"
lcasekey[90]="2";  ucasekey[90]="2"
lcasekey[91]="3";  ucasekey[91]="3"
lcasekey[92]="4";  ucasekey[92]="4"
lcasekey[93]="5";  ucasekey[93]="5"
lcasekey[94]="6";  ucasekey[94]="6"
lcasekey[95]="7";  ucasekey[95]="7"
lcasekey[96]="8";  ucasekey[96]="8"
lcasekey[97]="9";  ucasekey[97]="9"
lcasekey[98]="0";  ucasekey[98]="0"
lcasekey[99]=".";  ucasekey[99]="."

caps_lock_on = False
output_chars = [] 
cursor = 0       

try:
    with open("keystrokes.txt", 'r') as keycodes:
        for line in keycodes:
            line = line.strip()
            try:
                bytesArray = bytearray.fromhex(line)
                modifier = bytesArray[0]
                val = int(bytesArray[2])

                if val == 0: continue
                
                # Handle capslock
                if val == 57: 
                    caps_lock_on = not caps_lock_on
                    continue

                shift_pressed = (modifier == 0x02) or (modifier == 0x20)
                output_char = ""
                
                if val in lcasekey:
                    if shift_pressed:
                         output_char = ucasekey[val]
                    elif caps_lock_on and lcasekey[val].isalpha():
                         output_char = ucasekey[val]
                    else:
                         output_char = lcasekey[val]
                
                if output_char:
                    output_chars.insert(cursor, output_char)
                    cursor += 1

            except ValueError:
                continue
    print("".join(output_chars))

except FileNotFoundError:
    print(f"File keystrokes.txt not found")
```

3. **Kết quả:** Flag là `HTB{i_C4N_533_yOUr_K3Y2}`
