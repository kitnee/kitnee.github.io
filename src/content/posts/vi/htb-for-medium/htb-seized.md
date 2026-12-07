---
title: "Seized"
description: "Miyuki is now after a newly formed ransomware division which works for Longhir. This division's goal is to target any critical infrastructure and cause..."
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
* **Given:** một thư mục `AppData`
* **Description:** Miyuki hiện đang truy vết một nhánh ransomware mới thành lập làm việc cho Longhir. Mục tiêu của nhánh này là nhắm vào bất kỳ hạ tầng trọng yếu nào để gây thiệt hại tài chính cho đối thủ. Chúng không bao giờ khôi phục file đã mã hóa ngay cả khi nạn nhân trả tiền chuộc. Vụ án này hiện là ưu tiên số một của cả đội. Miyuki đã thu giữ ổ cứng của một thành viên trong nhóm và tin rằng bên trong có chứa thông tin đăng nhập vào Ransomware Dashboard. Với thư mục AppData được cung cấp, ta có thể lấy được các credential cần tìm không?
* **Hints:**   
    * Không có gợi ý

## 2. Investigation
Mô tả có nhắc đến `retrieve the wanted credentials`; mở thư mục trong FTK Imager, mình thấy một folder tên `Google` trong `Local`:

![](/images/posts/seized/pic1.png)

Trong `AppData/Local/Google/Chrome/User Data/Last Version`, mình tìm thấy phiên bản Chrome của máy bị xâm nhập này:

```text
101.0.4951.67
```

![](/images/posts/seized/pic2.png)

Tìm hiểu qua thì mình có các thông tin sau về phiên bản Chrome này:
* Chrome lưu mật khẩu người dùng trong một cơ sở dữ liệu SQLite.
* Các mật khẩu này được mã hóa theo chuẩn AES.
* Bản thân AES Master Key lại được bảo vệ bởi cơ chế DPAPI (Data Protection API) của Windows.

> **How Chrome Stores Password**: Tuy nhiên nói cụ thể hơn, Chrome đã thay đổi cách mã hóa mật khẩu và credential nhiều lần qua các phiên bản, nên ta cần cẩn thận khi decrypt dữ liệu ẩn.
>
> Dưới đây là một vài so sánh:
> 
| Chrome Version | Cơ chế mã hóa | Lưu trữ khóa & cấu trúc | Độ khó trích xuất offline |
| :--- | :--- | :--- | :--- |
| **< v80** *(Trước 2020)* | **Windows DPAPI** (Trực tiếp) | Mật khẩu trong SQLite được mã hóa trực tiếp bằng DPAPI Masterkey của user. | **Dễ:** Chỉ cần DPAPI Masterkey của user để decrypt các trường trong SQLite. |
| **v80 đến v113** *(2020 - Giữa 2023)* | **AES-256-GCM** + DPAPI Wrapper | Dùng khóa AES-256-GCM để mã hóa mật khẩu. Khóa AES này được encode base64, mã hóa bằng DPAPI rồi lưu trong file JSON `Local State` tại `os_crypt.encrypted_key`. Ciphertext bắt đầu bằng `v10` hoặc `v11`. | **Trung bình:** Cần quy trình 2 bước: (1) Decrypt khóa AES từ `Local State` bằng DPAPI Masterkey, (2) Decrypt dữ liệu SQLite bằng khóa AES. *(Trường hợp hiện tại)* |
| **v114+** *(Giữa 2023 - Hiện tại)* | **App-Bound Encryption** + AES-256-GCM | Tương tự v80+, nhưng lớp mã hóa DPAPI bị ràng buộc mật mã vào định danh tiến trình `chrome.exe` thông qua dịch vụ mức SYSTEM của Windows. | **Khó:** Cực kỳ khó decrypt hoàn toàn offline. Thường phải chạy code trong ngữ cảnh user/system hoặc bypass dịch vụ App-Bound. |

Ta tìm thấy file `Login Data` trong `AppData\Local\Google\Chrome\User Data\Default`, mở database bằng `DBrowser for SQLite`, mình thấy chỉ có duy nhất một bản ghi:

![](/images/posts/seized/pic3.png)

Giờ mục tiêu của chúng ta là decrypt mật khẩu tài khoản này. Nhưng trước khi decrypt mật khẩu, mình cần thứ gọi là `dpapi masterkey`, có thể tìm được qua:
1. `dpapi guid` trong `AppData\Roaming\Microsoft\Protect\<SID>\`
2. Chính `SID` đó
3. `user password`

![](/images/posts/seized/pic4.png)

Trong khi `dpapi guid` và `SID` dễ dàng thấy ngay trong thư mục, thì `user password` lại không có. Tuy nhiên ta có thể dùng 2 thành phần đó cùng một wordlist để crack mật khẩu.

Mình dùng script [DPAPImk2john](https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py) để trích xuất password hash:

```bash
python3 dpapi2john.py -S S-1-5-21-3702016591-3723034727-1691771208-1002 -mk AppData/Roaming/Microsoft/Protect/S-1-5-21-3702016591-3723034727-1691771208-1002/865be7a6-863c-4d73-ac9f-233f8734089d -c local > dpapi_hash.txt
```

![](/images/posts/seized/pic5.png)

Sau khi có password hash của user, mình dùng `hashcat` và wordlist `rockyou.txt` để crack mật khẩu, quá trình khá nhanh:

```bash
hashcat -m 15900 dpapi_hash.txt rockyou.txt
```

![](/images/posts/seized/pic6.png)

![](/images/posts/seized/pic7.png)

Mật khẩu của user là `ransom`. Sau khi có đủ 3 nguyên liệu, mình bật máy ảo `kali-linux vmware` lên vì đã cài sẵn `impacket-dpapi` - một công cụ dùng để crack DPAPI:

![](/images/posts/seized/pic8.png)

```bash
impacket-dpapi masterkey 
-file /var/run/vmblock-fuse/blockdir/nDFI0y/S-1-5-21-3702016591-3723034727-1691771208-1002/865be7a6-863c-4d73-ac9f-233f8734089d \
-sid S-1-5-21-3702016591-3723034727-1691771208-1002 \
-password ransom

Impacket v0.13.0.dev0 - Copyright Fortra, LLC and its affiliated companies

[MASTERKEYFILE]
Version     : 2 (2)
Guid        : 865be7a6-863c-4d73-ac9f-233f8734089d
Flags       : 5 (5)
Policy      : 0 (0)
MasterKeyLen: 000000b0 (176)
BackupKeyLen: 00000090 (144)
CredHistLen : 00000014 (20)
DomainKeyLen: 00000000 (0)

Decrypted key with User Key (SHA1)
Decrypted key: 0x138f089556f32b87e53c5337c47f5f34746162db7fe9ef47f13a92c74897bf67e890bcf9c6a1d1f4cc5454f13fcecc1f9f910afb8e2441d8d3dbc3997794c630
```

DPAPI masterkey là: `1abb18117d02bb5d53099ad3e9bb9d7a8a47f10671be975e3f6074d11d68426253db76369d8e79d6a5e7a2105d65c8ce43d61000dc80826a4d1452d90e13f5c5`

`masterkey` này sẽ được dùng để decrypt các DPAPI blob như **Chrome Password** mà mình đã nhắc ở trên.
Dưới đây là thêm thông tin về **cơ chế mã hóa Chromium** trên phiên bản máy này:
* **Layer 1 - AES Key (The Asset):**
    * Chrome tạo ngẫu nhiên một khóa AES-256 dùng để mã hóa toàn bộ mật khẩu được lưu.
    * Khóa này được lưu trong file Local State (JSON), ở trường `os_crypt.encrypted_key`.
    * Để bảo vệ khóa này, Chrome sử dụng Windows DPAPI (`CryptProtectData`). Đó là lý do ta cần Windows MasterKey (được decrypt bằng mật khẩu hệ thống, ví dụ `wuan`) để mở lớp này và lấy được khóa AES thực sự.

* **Layer 2 - Password Blob (The Final Data):**
    * Sau khi có khóa AES, mật khẩu được mã hóa bằng thuật toán AES-256-GCM.
    * Dữ liệu lưu trong cột `password_value` của cơ sở dữ liệu SQLite là một cấu trúc nhị phân (Blob) gồm:
        * Prefix (3 bytes): Thường là `v10` hoặc `v11`.
        * Nonce/IV (12 bytes): Một Initialization Vector duy nhất để đảm bảo tính ngẫu nhiên mật mã.
        * Ciphertext: Nội dung mật khẩu thực tế đã được mã hóa.
        * Auth Tag (16 bytes): Thẻ xác thực dùng để kiểm tra tính toàn vẹn của dữ liệu (đặc trưng chuẩn của chế độ GCM).

Để crack mật khẩu, chúng ta (lại) cần 3 artifact:
1. `DPAPI masterkey`
2. file `Local State` trong `AppData\Local\Google\Chrome\User Data`: File này chứa `Chrome AES key`
3. file `Login Data` ở trên

![](/images/posts/seized/pic9.png)

Đây là script Python của mình để decrypt blob:
```python
import os
import json
import sqlite3
import base64
from impacket.dpapi import DPAPI_BLOB
from binascii import unhexlify
from Cryptodome.Cipher import AES

local_state_path = '/var/run/vmblock-fuse/blockdir/oOPjwk/Local State' 
login_data_path = '/var/run/vmblock-fuse/blockdir/MlSQX9/Login Data'
masterkey = unhexlify("138f089556f32b87e53c5337c47f5f34746162db7fe9ef47f13a92c74897bf67e890bcf9c6a1d1f4cc5454f13fcecc1f9f910afb8e2441d8d3dbc3997794c630")

def get_encrypted_key(path):
    with open(path, 'r') as f:
        js = json.load(f)
        encrypted_key = base64.b64decode(js['os_crypt']['encrypted_key'])
        return encrypted_key[5:]

def decrypt_creds(key, value):
    try:
        if value.startswith(b'v10') or value.startswith(b'v11'):
            nonce = value[3:3+12]
            ciphertext = value[3+12:-16]
            tag = value[-16:]
            cipher = AES.new(key, AES.MODE_GCM, nonce)
            return cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8")
        else:
            return DPAPI_BLOB.decrypt(value).decode("utf-8")
    except Exception as e:
        return f"[Errors: {e}]"

# 1. Cut the first 5-bytes
key_data = get_encrypted_key(local_state_path)

# 2. Use Master Key to decrypt the real AES Key
enc_key_blob = DPAPI_BLOB(key_data)
localstate_key = enc_key_blob.decrypt(masterkey)

conn = sqlite3.connect(login_data_path)
cursor = conn.cursor()
cursor.execute('SELECT username_value, password_value FROM logins')

print(f"{'User':} | {'Pass'}")
print("-" * 80)

for row in cursor.fetchall():
    user, enc_pass = row
    if enc_pass:
        password = decrypt_creds(localstate_key, enc_pass)
        print(f"{user:} | {password}")

conn.close()
```

![](/images/posts/seized/pic10.png)

## 3. Solution
1. **Kết quả:** Flag là `HTB{Br0ws3rs_C4nt_s4v3_y0u_n0w}`
