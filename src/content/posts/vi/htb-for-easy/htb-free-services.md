---
title: "Free Services"
description: "Intergalactic Federation stated that it managed to prevent a large-scale phishing campaign that targeted all space personnel across the galaxy. The enemy's..."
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
* **Given:** một file `.xlsm` tên `free_decryption.js`
* **Description:** Liên bang Liên ngân hà tuyên bố đã ngăn chặn được một chiến dịch phishing quy mô lớn nhắm vào toàn bộ nhân sự không gian khắp thiên hà. Mục tiêu của kẻ địch là bổ sung càng nhiều phi thuyền vào space-botnet của chúng càng tốt để tiến hành phá hủy phân tán các dịch vụ liên ngân hà (DDOIS) bằng hạm đội đó. Vì chiến dịch kiểu này dễ bị phát hiện và ngăn chặn, các tác nhân độc hại đã đổi chiến thuật. Theo giới chức, một chiến dịch spear phishing mới đang nhắm vào các mục tiêu giá trị cao. Giờ Klaus hỏi ý kiến bạn về một email nhận được từ "sales@unlockyourmind.gal", tuyên bố rằng ở thiên hà của họ có thể khôi phục trí nhớ bằng cách làm theo các bước trong tệp đính kèm.
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### WHAT'S JOKER SAID ???
Ban đầu bạn không nên click mở trực tiếp file này; vì `.xlsm` thực chất là một file zip nên ta cứ unzip nó ra trước để xem các file `.xml`.

Sau khi giải nén, có ba thư mục con `_rels`, `docProps`, `xl` và một file `[Content_Types].xml`. Kiểm tra qua thì mình thấy file `sheet1.xml` nằm ở đường dẫn `xl\macrosheets\sheet1.xml` có chứa từ khóa khả nghi:

![](/images/posts/free-services/2026-03-27_00-33.png)

Xem toàn bộ nội dung của nó bằng `olevba`:

![](/images/posts/free-services/2026-03-27_00-37.png)

Như bạn thấy, có những từ khóa bất thường như `CALL("Kernel32", "VirtualAlloc", "JJJJJ", 0,386, 4096, 64)`, `CALL("Kernel32", "Write Process Memory", ...)`, ... Tại sao một script xml lại cần cấp phát bộ nhớ và ghi dữ liệu vào đó?

Nên mình copy đoạn script dán vào file text để phân tích tiếp. Trong file, khi tìm các lời gọi hàm khả nghi, mình thấy pattern sau:

![](/images/posts/free-services/2026-03-27_00-40.png)

![](/images/posts/free-services/2026-03-27_00-46.png)

Mỗi hàm đều được bọc giữa thẻ `<f>` và `</f>`, còn các con số ngẫu nhiên thì nằm trong thẻ `<v>` và `</v>`. Vì vậy mình viết một script Python để trích xuất toàn bộ các hàm trong thẻ `<f>` xem malware đang định làm gì:

```python
import re

def find_macro_logic(file_path):
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()

    formulas = re.findall(r'<f[^>]*>(.*?)</f>', content)
    
    if not formulas:
        print("No formulas founded")
    else:
        for form in formulas:
            print(f"{form}")

if __name__ == "__main__":
    find_macro_logic(r'sheet1.xml')
```

![](/images/posts/free-services/2026-03-27_00-43.png)

Ta thấy toàn bộ các hàm mà malware gọi:

```
SELECT(E1:G258)
CALL("Kernel32","VirtualAlloc","JJJJJ",0,386,4096,64)
SET.VALUE(C1, 0)
FOR("counter",0,772,2)
SET.VALUE(B1,CHAR(_xlfn.BITXOR(ACTIVE.CELL(),24)))
CALL("Kernel32","WriteProcessMemory","JJJCJJ",-1, A2 + C1,Β1, LEN(Β1), 0)
SET.VALUE(C1, C1 + 1)
SELECT(, "RC[2]")
NEXT()
WORKBOOK.ACTIVATE("Sheet1")
```
1. Đầu tiên nó yêu cầu `Kernel` cấp phát một vùng nhớ có quyền thực thi
2. `FOR("counter",0,772,2)` thực chất là vòng lặp for từ 0 đến 772 với bước nhảy là 2
3. `SET.VALUE(B1,CHAR(_xlfn.BITXOR(ACTIVE.CELL(),24)))` lấy giá trị của ô hiện tại XOR với 24 để ra payload thật, rồi ghi payload vào vùng nhớ vừa cấp phát.
4. `SELECT(, "RC[2]")` nhảy 2 bước sang ô tiếp theo để lấy giá trị mới.

Sau khi nắm được luồng chạy, mình viết một script Python nhỏ để giải mã các giá trị trong thẻ `<v>`:

```python
import re

with open(r'sheet1.xml', 'r') as f:
    matches = re.findall(r'<v>(\d+)</v>', f.read())

strings = ''
for i in matches[1::2]:
    strings += chr(int(i) ^ 24)
print(strings)
```

![](/images/posts/free-services/2026-03-27_00-56.png)

### 3. Solution
1. **Kết quả:** Flag là `HTB{1s_th1s_g4l4xy_l0st_1n_t1m3??!}`
