---
title: "Tangled Heist"
description: "The survivors' group has meticulously planned the mission 'Tangled Heist' for months. In the desolate wasteland, what appears to be an abandoned facility is,..."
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
* **Given:** một file pcap tên `capture.pcap`
* **Description:** Nhóm người sống sót đã lên kế hoạch tỉ mỉ cho nhiệm vụ 'Tangled Heist' suốt nhiều tháng. Giữa vùng đất hoang vu, nơi tưởng chừng là một cơ sở bỏ hoang thực chất lại là tổng hành dinh của phe nổi dậy. Phe này canh giữ những dữ liệu quý giá có thể giúp tiếp cận hầm chứa. Kaila, hoạt động như một điệp viên ngầm, đã xâm nhập thành công vào cơ sở bằng tài khoản của một thành viên phe nổi dậy và tiếp cận được một tài sản quan trọng chứa thông tin vô giá. Dữ liệu này nắm giữ chìa khóa để vừa hiểu rõ tổ chức của phe nổi dậy vừa thúc đẩy nhiệm vụ tiến tới hầm chứa. Bạn có thể giúp cô ấy không?
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### LDAP CAPTURE
Trước khi đi vào các câu hỏi, điều quan trọng là hiểu giao thức cốt lõi được phân tích trong bài này.

![](/images/posts/tangled-heist/2026-03-28_17-46.png)

**LDAP (Lightweight Directory Access Protocol)** là một giao thức mở hoạt động trên mạng IP dùng để quản lý và truy cập các dịch vụ thư mục phân tán. Trong môi trường Windows, LDAP là giao thức chính dùng để truy vấn và chỉnh sửa các đối tượng bên trong **Active Directory (AD)**. Mỗi khi người dùng đăng nhập, tìm máy in hay quản trị viên đổi group policy, LDAP đều chạy ngầm phía sau để lấy hoặc cập nhật dữ liệu đó.

**Luồng phiên LDAP (LDAP Session Flow):**
Giống như kết nối HTTP cần bắt tay 3 bước TCP trước khi truyền dữ liệu, một phiên LDAP tuân theo vòng đời nhiều bước chặt chẽ:

1. **Khởi tạo kết nối (Connection Initialization):** Client thiết lập kết nối TCP tới server (thường qua port 389 cho LDAP hoặc 636 cho LDAPS).
2. **Xác thực (Bind):** Client phải chứng minh danh tính với directory server. Nó gửi một `BindRequest` chứa username và password (hoặc token). Server phản hồi bằng `BindResponse`. Nếu thành công, phiên làm việc được thiết lập.
3. **Thao tác (Search/Modify/Add/Delete):** Sau khi bind, client có thể yêu cầu dữ liệu hoặc thực hiện thay đổi. Ví dụ gửi `SearchRequest` để tìm user, hoặc `ModifyRequest` để sửa thuộc tính.
4. **Kết thúc (Unbind):** Client gửi `UnbindRequest` để đóng phiên và ngắt kết nối TCP.

* **Câu hỏi thứ nhất:** `Which is the username of the compromised user used to conduct the attack? (for example: username)`
    * Để tìm ai đã khởi tạo kết nối, mình lọc các LDAP bind request bằng `ldap.bindRequest_element`. Kiểm tra vài gói đầu tiên, quá trình xác thực lộ ra thuộc tính `name` được dùng để bind vào directory:
    ![](/images/posts/tangled-heist/2026-04-05_22-18.png)
Đáp án là: `Copper`

* **Câu hỏi thứ hai:** `What is the Distinguished Name (DN) of the Domain Controller? Don't put spaces between commas. (for example: CN=...,CN=...,DC=...,DC=...)`
    * Khi truy vấn domain, client thường hỏi Root DSE (Directory Specific Entry) để lấy cấu hình server. Lần theo các gói `SearchResEntry` trả về thông tin domain, mình tìm được đáp án:

    ![](/images/posts/tangled-heist/2026-04-05_22-26.png)

Đáp án là: `CN=SRV195,OU=Domain Controllers,DC=rebcorp,DC=htb`

* **Câu hỏi thứ ba:** `Which is the Domain managed by the Domain Controller? (for example: corp.domain)`
    * Có thể lấy trực tiếp từ các thành phần Domain Component `DC` trong DN ta vừa tìm ở trên.
    * Ghép `DC=rebcorp` và `DC=htb`, ta được `rebcorp.htb`.

Vậy đáp án là: `rebcorp.htb`

* **Câu hỏi thứ tư:** `How many failed login attempts are recorded on the user account named 'Ranger'? (for example: 6)`
    * Active Directory lưu số lần đăng nhập thất bại trong thuộc tính `badPwdCount`. Mình lọc traffic trả về chi tiết tài khoản Ranger bằng `ldap.AttributeDescription == "badPwdCount"`.
    * Lọc theo user `Ranger`, giá trị `badPwdCount` là `14`.

    ![](/images/posts/tangled-heist/2026-03-28_18-09.png) 

Vậy đáp án là: `14`

* **Câu hỏi thứ năm:** `Which LDAP query was executed to find all groups? (for example: (object=value))`
    * Vì câu hỏi nhắc đến lệnh `find`, mình lọc các LDAP search request bằng `ldap.searchRequest_element`. Xem qua các truy vấn của attacker, mình thấy duy nhất một truy vấn liên quan tới `group`:

    ![](/images/posts/tangled-heist/2026-04-05_22-31.png)
    

Vậy đáp án là: `(objectClass=group)`

* **Câu hỏi thứ sáu:** `How many non-standard groups exist? (for example: 1)`
   * Lần theo các response của truy vấn `(objectClass=group)`, mình cần phân biệt giữa các nhóm mặc định của Windows và các nhóm tự tạo. Trong Active Directory, các nhóm chuẩn có sẵn như Administrators, DnsUpdateProxy, ... được bảo vệ và gắn thuộc tính `isCriticalSystemObject` bằng `TRUE`.
    * Mở rộng mục `attributes` trong các gói `searchResEntry` của các nhóm trả về, mình đếm những nhóm không có thuộc tính này.
    ![](/images/posts/tangled-heist/2026-04-05_22-54.png)
    ![](/images/posts/tangled-heist/2026-04-05_22-56.png)
Vậy đáp án là: `5`

* **Câu hỏi thứ bảy:** `One of the non-standard users is flagged as 'disabled', which is it? (for example: username)`
    * Trong LDAP, trạng thái tài khoản được quản lý bởi thuộc tính `userAccountControl`. Tài khoản bị vô hiệu hóa thường bật cờ `ACCOUNTDISABLE` (ví dụ giá trị UAC như 514). Mình kiểm tra các search response cho user object và xem giá trị UAC của chúng.
     
    ![](/images/posts/tangled-heist/2026-03-28_18-41.png)

Vậy đáp án là: `Radiation`

* **Câu hỏi thứ tám:** `The attacker targeted one user writing some data inside a specific field. Which is the field name? (for example: field_name)`
    * Ghi dữ liệu nghĩa là attacker đã gửi một LDAP modify request. Mình lọc bằng `ldap.modifyRequest_element`.
    * Kiểm tra gói tin chỉnh sửa, attacker nhắm vào thuộc tính: `wWWHomePage`.

    ![](/images/posts/tangled-heist/2026-04-05_22-59.png)

Vậy đáp án là: `wWWHomePage`

* **Câu hỏi thứ chín:** `Which is the new value written in it? (for example: value123)`
    * Mở rộng mục `modification` trong chính gói `modifyRequest` đó sẽ thấy payload mà attacker đã chèn vào.

Vậy đáp án là: `http://rebcorp.htb/qPvAdQ.php`

* **Câu hỏi thứ mười:** `The attacker created a new user for persistence. Which is the username and the assigned group? Don't put spaces in the answer (for example: username,group)`
    * Tạo user mới sẽ sinh ra một LDAP add request. Lọc bằng `ldap.addRequest_element`, mình thấy một add request tạo user tên `B4ck`.
    * Sau đó, một modify request khác được gửi đi để cập nhật thuộc tính `member` của một nhóm nhằm thêm user mới này vào. Nhóm bị chỉnh sửa là `Enclave`.

    ![](/images/posts/tangled-heist/2026-03-28_18-49.png)
    ![](/images/posts/tangled-heist/2026-03-28_18-50.png)

Vậy đáp án là: `B4ck,Enclave`

* **Câu hỏi thứ mười một:** `The attacker obtained an hash for the user 'Hurricane' that has the UF_DONT_REQUIRE_PREAUTH flag set. Which is the correspondent plaintext for that hash?  (for example: plaintext_password)`
    * Để hiểu bước này, ta cần nắm một kỹ thuật tấn công Active Directory kinh điển gọi là `AS-REP Roasting`.
    * Mặc định, Kerberos yêu cầu `Pre-Authentication`. Khi user yêu cầu Ticket Granting Ticket (TGT), họ phải mã hóa một timestamp bằng password hash của mình. Tuy nhiên, nếu cờ `UF_DONT_REQUIRE_PREAUTH` được bật (nghĩa là `Do not require Kerberos preauthentication`), bất kỳ ai cũng có thể gửi AS-REQ (Authentication Service Request) thay mặt user đó mà không cần biết mật khẩu. Domain Controller sẽ trả về gói AS-REP chứa một đoạn dữ liệu mã hóa bằng password hash của user. Attacker chỉ việc bắt gói tin này, trích xuất hash rồi crack offline.
    * Mình lọc Kerberos traffic liên quan tới user này bằng `kerberos contains "Hurricane"`.
    
    ![](/images/posts/tangled-heist/2026-04-05_23-11.png)

    * Sau khi tìm thấy gói tin, mở rộng cây Kerberos -> `as-rep` -> `enc-part`, mình thấy ciphertext bị mã hóa.
    * Trích xuất ciphertext này và format theo chuẩn Hashcat AS-REP: `$krb5asrep$23$Hurricane@rebcorp.htb:<cipher>`, lưu vào file `hash.txt`. Cuối cùng dùng hashcat với wordlist `rockyou.txt` để crack hash offline:

    ![](/images/posts/tangled-heist/2026-03-28_19-06.png)

Vậy đáp án là: `april18`

```bash
+---------------+-----------------------------------------------------------------------------------------------------------------------------------------+
|     Title     |                                                               Description                                                               |
+---------------+-----------------------------------------------------------------------------------------------------------------------------------------+
| Tangled Heist |                          The survivors' group has meticulously planned the mission 'Tangled Heist' for months.                          |
|               |                                 In the desolate wasteland, what appears to be an abandoned facility is,                                 |
|               |                                             in reality, the headquarters of a rebel faction.                                            |
|               |                              This faction guards valuable data that could be useful in reaching the vault.                              |
|               |            Kaila, acting as an undercover agent, successfully infiltrates the facility using a rebel faction member's account           |
|               |                                 and gains access to a critical asset containing invaluable information.                                 |
|               | This data holds the key to both understanding the rebel faction's organization and advancing the survivors' mission to reach the vault. |
|               |                                                     Can you help her with this task?                                                    |
+---------------+-----------------------------------------------------------------------------------------------------------------------------------------+

[1/11] Which is the username of the compromised user used to conduct the attack? (for example: username)
> Copper
[+] Correct!

[2/11] What is the Distinguished Name (DN) of the Domain Controller? Don't put spaces between commas. (for example: CN=...,CN=...,DC=...,DC=...)
> CN=SRV195,OU=Domain Controllers,DC=rebcorp,DC=htb
[+] Correct!

[3/11] Which is the Domain managed by the Domain Controller? (for example: corp.domain)
> rebcorp.htb
[+] Correct!

[4/11] How many failed login attempts are recorded on the user account named 'Ranger'? (for example: 6)
> 14
[+] Correct!

[5/11] Which LDAP query was executed to find all groups? (for example: (object=value))
> (objectClass=group)
[+] Correct!

[6/11] How many non-standard groups exist? (for example: 1)
> 5
[+] Correct!

[7/11] One of the non-standard users is flagged as 'disabled', which is it? (for example: username)
> Radiation
[+] Correct!

[8/11] The attacker targeted one user writing some data inside a specific field. Which is the field name? (for example: field_name)
>   wWWHomePage
[+] Correct!

[9/11] Which is the new value written in it? (for example: value123)
> http://rebcorp.htb/qPvAdQ.php
[+] Correct!

[10/11] The attacker created a new user for persistence. Which is the username and the assigned group? Don't put spaces in the answer (for example: username,group)
>   B4ck,Enclave
[+] Correct!

[11/11] The attacker obtained an hash for the user 'Hurricane' that has the UF_DONT_REQUIRE_PREAUTH flag set. Which is the correspondent plaintext for that hash?  (for example: plaintext_password)
>  april18
[+] Correct!

[+] Here is the flag: HTB{1nf0rm4t10n_g4th3r3d_fr0m_ld4p_4nd_th3_w1r3!}
```

## 3. Solution
1. **Kết quả:** Flag là `HTB{1nf0rm4t10n_g4th3r3d_fr0m_ld4p_4nd_th3_w1r3!}`
