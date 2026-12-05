---
title: "EasyMoney"
description: "John is an employee at a mid-sized tech company. He works as a Senior IT support specialist, but his true passion is finding ways to make extra money. John is..."
pubDate: 2026-05-05
lang: vi
category: writeup
ctf: "HTB Sherlock"
tags:
  - "Writeup"
  - "DFIR"
  - "HTB"
  - "Sherlock"
cover: "/images/covers/ez_money.png"
---

### 1. Analysis
* **Given:** một thư mục ổ `C`.
* **Description:** John là nhân viên tại một công ty công nghệ tầm trung. Anh làm chuyên viên hỗ trợ IT cấp cao, nhưng đam mê thực sự lại là tìm cách kiếm thêm tiền. John luôn săn lùng các chương trình giveaway, giảm giá và mọi cơ hội kiếm tiền nhanh. Anh không quá rành về an ninh mạng, nhưng khá tháo vát và biết làm theo các hướng dẫn trên mạng.

Gần đây, John bắt gặp một chương trình giveaway hấp dẫn hứa hẹn nhiều phần thưởng thú vị. Tuy nhiên khi mở ra, anh chẳng thấy hay trúng gì cả. Điều này khiến anh nghi ngờ máy mình đã gặp vấn đề. Lo ngại trước hành vi bất thường đó, John đã nhờ tới điều tra viên là chúng ta để làm rõ chuyện gì đã xảy ra và liệu hệ thống của anh có bị xâm nhập hay không.
* **Hints:**
    * Câu đầu tiên: Dùng `Prefetch`
* **Tools:** Các công cụ mình đã dùng trong bài Sherlock này gồm:
    * MFTECmd
    * PECmd
    * chainsaw
    * Windows Event Viewer
    * FTK Imager
    * IDA
    * Vmware 

### 2. Investigation
* **Task 1:** `At what exact time did the user execute the malicious shortcut file?`
    * Ban đầu task này khá tốn thời gian, đây là thinking path của mình:
    * Vì thư mục đề cho có file `$MFT`, suy nghĩ đầu tiên của mình là dùng `MFTECmd` để parse file này sang định dạng dễ đọc hơn bằng lệnh:
    ```powershell
    D:\tools\MFTECmd\MFTECmd.exe -f 'D:\sv_it\htb\Sherlock\EasyMoney\C\$MFT' --csv 'D:\sv_it\htb\Sherlock\EasyMoney\output'
    ``` 
    * Sau khi parse xong, mình mở file bằng Excel và nhận ra ngay file khả nghi `2025-GiveAways.lnk`:
    
    ![](/images/posts/easymoney/2026-04-21_23-37.png)

    * Tuy nhiên mình đã thử đủ mọi khả năng ở các cột `LastAccessed`, `LastModified`, ... nhưng đều không đúng; dù vậy mình khá chắc về ngày `2025-01-26` và khung giờ từ `4:17:11 PM` đến `4:39:20 PM`, cho đến khi mình nhận được gợi ý: Dùng `prefetch`.
    * **Prefetch:** Prefetch là thư mục ghi lại các thông tin liên quan đến quá trình thực thi của các ứng dụng vừa chạy gần đây, như thời điểm chạy gần nhất, số lần chạy và các file được nạp khi khởi chạy.
    * Sau khi nhận gợi ý, mình tải và dùng `PECmd` để parse thư mục `prefetch` trong `C:\Windows\prefetch`:
    ```powershell
    D:\tools\PECmd\PECmd.exe -d "D:\sv_it\htb\Sherlock\EasyMoney\C\Windows\prefetch" --csv "D:\sv_it\htb\Sherlock\EasyMoney\output"
    ```
    * Kết quả cho ra 2 file: `20260421160800_PECmd_Output.csv` và `20260421160800_PECmd_Output_Timeline.csv`
     
    ![](/images/posts/easymoney/2026-04-21_23-39.png)

    * Mở file output thông thường, như ảnh cho thấy file shortcut được chạy thông qua `conhost.exe`, mình dùng file timeline để lấy đáp án:
    
    ![](/images/posts/easymoney/2026-04-21_23-40.png) 

Đáp án là: `2025-01-26 16:17:15`

* **Task 2:** `The previous malicious file executed an initial payload. What is the full path of this payload?`
    * Vì đã có timestamp lúc file shortcut độc hại được chạy, mình lọc timeline xem payload nào được tạo ra quanh mốc thời gian đó:

    ![](/images/posts/easymoney/2026-04-21_23-51.png) 

    * Như ta thấy, có một file `.exe` khả nghi tên `svch0st` được tạo ra vài giây sau khi shortcut được thực thi.

    * Một cách khác để ta xác định payload là dùng log `Windows PowerShell.evtx`, lọc Event ID 600 `Provider LifeCycle`, ta dễ dàng thấy được cả command line lẫn URL mà attacker dùng để tải payload về:

    ![](/images/posts/easymoney/2026-04-22_00-09.png)

Đáp án là: `C:\Temp\svch0st.exe`

* **Task 3:** `At what timestamp did the payload execute and grant the attacker shell access?`
    * Ở câu trên trong file timeline csv ta đã xác định được payload nên câu này khá dễ.

Đáp án là: `2025-01-26 16:17:54`

* **Task 4:** `What is the command line the attacker used to enumerate installed packages on the system?`
    * Vì câu hỏi nhắc đến command line, mình quay lại log `Windows PowerShell` và lấy được đáp án:

    ![](/images/posts/easymoney/2026-04-22_00-10.png) 

Đáp án là: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -Command Get-Package`

* **Task 5:** `Which application did the attacker identify as vulnerable?`
    * Sau vài lần thử sai, mình nhận ra file csv MFT và Prefetch không còn giúp ích nhiều nữa vì có rất nhiều ứng dụng được tải về như `Foxit PDF Reader`, `PDF X`, ...
    * Nên mình thử hướng mới, lần này dùng `chainsaw` để parse toàn bộ log và săn các event khả nghi:

    ![](/images/posts/easymoney/2026-04-22_04-42.png)

    * Sau khi lọc và đọc các event, mình thấy event này cực kỳ đáng ngờ:

    ![](/images/posts/easymoney/2026-04-22_04-45.png)  

    * Đây là Event ID 2097 - `Uncommon new firewall rule added in windows firewall exeption list` trong log `Windows-Windows-Windows Firewall With Advanced Security`, nơi ghi lại các thay đổi đối với chính sách và tập rule của Windows Defender Firewall.
    * Từ event này mình nắm được một số thông tin như `Direction: 1`, `Action: 3` cho phép máy khác thiết lập kết nối tới máy nạn nhân qua tiến trình `browser.exe` nằm tại `C:\Users\Administator\AppData\Local\Yandex\YandexBrowser\Application` trên `Protocol: 17` - `UDP`, `Port: 5353`.
    * Chừng đó bằng chứng là đủ để mình thử `YandexBrowser`.

Đáp án là: `YandexBrowser`

* **Task 6:** `What version of that vulnerable application did the attacker identify?`
    * Sau khi xác định được ứng dụng attacker nhắm tới, ban đầu mình thử tìm nó bằng `FTK Imager` nhưng không thấy file hay đường dẫn đâu.
    * Nên mình quay lại file MFT csv để lấy phiên bản của `YandexBrowser`:

    ![](/images/posts/easymoney/2026-04-22_00-57.png) 

Đáp án là: `24.4.5.498`

* **Task 7:** `What is the CVE associated with this vulnerability?`
    * Mình tìm kiếm nhanh trên Internet để lấy đáp án:

    ![](/images/posts/easymoney/2026-04-22_00-58.png) 
    
    * Tóm gọn lại, CVE này là lỗ hổng DLL hijacking trên Yandex Browser do sử dụng untrusted search path. Vì ứng dụng có thể nạp một DLL độc hại từ vị trí do attacker kiểm soát thay vì DLL hợp lệ, attacker có thể đạt được code execution bằng cách đặt DLL độc hại vào nơi binary có lỗ hổng sẽ tìm nạp.
Đáp án là: `CVE-2024-6473`

* **Task 8 & Task9:** `What is the name of the legitimate binary that the attacker used to deliver the malicious payload and establish persistence on the compromised system?` & `What is the name of the malicious Portable Executable (PE) file that enabled him to accomplish his objective?`
    * Câu này là câu khê nhất; nhìn qua thì `browser.exe` có vẻ rất khả nghi vì nó là tiến trình nạp DLL độc hại, nhưng đáp án này sai.
    * Sau đó mình thử dùng `Registry Viewer` xem có key nào được ghi trong `Run`, `RunOnce` không vì câu hỏi có nhắc tới persistence, nhưng vẫn chỉ trỏ tới `browser.exe`.
    * Tiếp theo mình thử liệt kê tất cả các file liên quan đến `Yandex`, có vài file nằm trong `C\Windows\System32\Tasks`, chạy strings trên chúng thì ra thêm vài binary như `service_update.exe`, ... nhưng đều không dùng được.
    * Đến lúc này khá mệt nên mình osint trên Internet, sau một lúc thì thấy repo này:

    ![](/images/posts/easymoney/2026-04-22_05-19.png)

    ![](/images/posts/easymoney/2026-04-22_05-21.png)

    * Trong phần tham khảo có một bài viết tiếng Nga, ta có thể đọc thêm tại đây: [ya-browser-malware](https://xakep.ru/2024/09/05/ya-browser-malware/), sau khi dịch ra mình thấy bức tranh rõ ràng hơn về chuỗi tấn công dùng lỗ hổng này:

    ![](/images/posts/easymoney/2026-04-22_05-24.png) 

    * Chiến dịch này khá giống case của chúng ta: nạn nhân mở một file `.lnk`, rồi nó âm thầm chạy một script PowerShell. Script tải về một dropper là `YandexUpdater.exe` và một DLL độc hại `Wldp.dll` bên cạnh file mồi `PDF`. Malware đặt DLL vào thư mục cài đặt `Yandex Browser`. Khi trình duyệt chạy, nó bị hijack để nạp DLL độc hại qua CVE-2024-6473. Điều này giúp attacker né tránh phát hiện, vượt firewall và chạy một .NET stager để thiết lập kết nối C2.

    * Có case tương tự rồi, mình quay lại MFT csv xem trong thư mục đó có thực sự tồn tại file `.dll` nào không:

    ![](/images/posts/easymoney/2026-04-22_05-37.png) 

    * Thế là thay vì giải xong task 8, mình vô tình tìm ra đáp án task 9 trước, đó là `wldp.dll`.

    * Giờ quay lại task 8, nhưng vì đã biết tên DLL độc hại, mình chỉ cần tìm xem binary hợp lệ nào đã gọi PE độc hại này bằng cách kiểm tra Prefetch csv:

    ![](/images/posts/easymoney/2026-04-22_05-46.png) 

    * Dùng chức năng tìm kiếm, ở cột `FileLoaded` của `certutil.exe`, ta thấy `wldp.dll` từ `\USERS\ADMINISTRATOR\APPDATA\LOCAL\YANDEX\YANDEXBROWSER\APPLICATION\` đã được nạp thay vì `.dll` thật.

Đáp án là: `certutil.exe` và `wldp.dll`

* **Task 10:** `What is the SHA-256 hash of that malicious file?`
    * Ở câu trước mình đã có tên file độc hại, ban đầu mình chạy `grep` để tìm vị trí file nhưng không ra gì, có vẻ attacker đã xóa payload.
    * Tuy nhiên mình biết `certutil.exe` đã tải payload về, tìm hiểu một chút thì biết có một thư mục lưu cache toàn bộ file được tiến trình này tải xuống: `CryptnetUrlCache` nằm ở `C\Users\Administrator\AppData\LocalLow\Microsoft`, ta có thể đọc thêm tại đây: [Certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/)
    * Sau khi tìm tới đúng thư mục, mình chạy `file *` xem có file thực thi nào không; ở đây có 2 file: `A16B2E6DE64B13EDF2C00F32C4559930` và `DE69F438F13416BEDB3F9D0DBC8165A8`
    
    ![](/images/posts/easymoney/2026-04-22_06-00.png)

    * Dùng VirusTotal, ta có thể vừa lấy được SHA-256 vừa xem VirusTotal có nhận diện được malware không:

    ![](/images/posts/easymoney/2026-04-22_06-03.png)

    ![](/images/posts/easymoney/2026-04-22_02-49.png) 

    * Đáp án khá rõ ràng: một file là `.dll` độc hại ta vừa tìm ở trên, file còn lại là C2 malware viết bằng framework `Sliver`. Tập trung vào câu này trước thì file `.dll` chính là `A16B2E6DE64B13EDF2C00F32C4559930`.
 
Đáp án là: `a1a17ebd90610d808e761811d17da3143f3de0d4cc5ee92bd66000dca87d9270`

* **Task 11:** `How many milliseconds of cumulative coded sleep delays occurred before the C2 binary provided a shell after the vulnerable application was launched?`
    * Đến đây khá rõ ràng file `.dll` là một dropper, nên mình dùng `IDA` phân tích tĩnh trước (trước đó mình cũng đã chạy strings nhưng không có gì lắm).
    * Dùng chức năng `find` tìm từ khóa `Sleep`, mình thấy hàm này:

    ![](/images/posts/easymoney/2026-04-22_02-52.png) 

    * Ta thấy malware sleep 2 lần liên tiếp với thời gian lần lượt là `0x2710u` và `0x3E8u` trước khi tạo tiến trình tên `yanda.tmp` trong `C:\Users\Administrator\AppData\Local\Temp`. Đổi hai giá trị này sang thập phân rồi cộng lại ta có đáp án.

Đáp án là: `11000`

* **Task 12:** `What is the mutex name used to ensure only one instance of the C2 binary runs at a time?`
    * Ngay trong cùng hàm đó mình tìm thấy đáp án:

    ![](/images/posts/easymoney/2026-04-22_02-56.png) 

    * **Mutex name:** Mutex thường được malware dùng để đảm bảo tại một thời điểm chỉ có duy nhất một bản sao của chương trình đang chạy. Nếu một instance khác khởi chạy và thấy mutex đó đã tồn tại, nó biết malware đang hoạt động rồi nên sẽ tự thoát thay vì chạy thêm lần nữa. Ta có thể đọc thêm tại đây: [Mutex Object](https://learn.microsoft.com/en-us/windows/win32/sync/mutex-objects)

Đáp án là: `Global\\YandaExeMutex`


    * Ở task 11 mình đã đề cập đến thông tin này.

Đáp án là: `C:\Users\Administrator\AppData\Local\Temp\yanda.tmp`

* **Task 14:** `What is the name of the C2 framework used by the attacker?`
    * VirusTotal lo hết rồi.

Đáp án là: `sliver`

* **Task 15:** `What is the IP address and port number of the malicious C2 server used by the attacker?`
    * Ban đầu mình định phân tích tĩnh `yanda.tmp` (tức `DE69F438F13416BEDB3F9D0DBC8165A8`), nhưng làm một lúc thì thấy đó không phải ý hay lắm.
    * Nên mình chuyển sang hướng mới là Dynamic Analysis. Về cơ bản mình kéo malware vào máy ảo, chỉnh Procmon lọc riêng hoạt động của malware. Sau khi chạy và lọc các sự kiện TCP connect thì thu được:
     
    ![](/images/posts/easymoney/2026-04-22_08-48.png) 

    ```text
    8:45:06.5984268 AM
    DE69F438F13416BEDB3F9D0DBC8165A8.exe
    10180
    TCP Reconnect
    kitne.localdomain:64426 -> ec2-18-192-12-126.eu-central-1.compute.amazonaws.com:8888
    SUCCESS
    Length: 0, seqnum: 0, connid: 0
    ```
    * remote host: ec2-18-192-12-126.eu-central-1.compute.amazonaws.com
    * remote IP: 18.192.12.126
    * remote port: 8888
 
Đáp án là: `18.192.12.126:8888`

### 3. Attack Chain
* Chuỗi tấn công:
```text
                ----------------------------------------------------------------
                | PHASE 1: Initial Access                                      |
                | - User chạy `2025-GiveAways.lnk`                             |
                | - PowerShell chạy ẩn tải `C:\Temp\svch0st.exe`               |
                | - Có shell lúc `2025-01-26 16:17:54`                |
                ----------------------------------------------------------------
                                               |
                ----------------------------------------------------------------
                | PHASE 2: Host Enumeration                                    |
                | - Attacker chạy `powershell.exe -Command Get-Package`        |
                | - Xác định `YandexBrowser 24.4.5.498` có lỗ hổng             |
                | - Lỗ hổng là `CVE-2024-6473`                                 |
                ----------------------------------------------------------------
                                               |
                ----------------------------------------------------------------
                | PHASE 3: Delivery & Persistence                              |
                | - Attacker dùng `certutil.exe` để tải file độc hại           |
                |   `wldp.dll`                                                 |
                | - DLL hijack lợi dụng đường dẫn tìm kiếm của Yandex Browser  |
                ----------------------------------------------------------------
                                               |
                ----------------------------------------------------------------
                | PHASE 4: Payload Execution                                   |
                | - `wldp.dll` thả và chạy                                     |
                |   `C:\Users\Administrator\AppData\Local\Temp\yanda.tmp`      |
                ----------------------------------------------------------------
                                               |
                ----------------------------------------------------------------
                | PHASE 5: C2 Server Connection                                |
                | - Payload thiết lập kết nối TCP outbound                     |
                | - remote host: ec2-18-192-12-126.eu-central-1.compute.       |
                |   amazonaws.com                                              |
                | - remote IP: 18.192.12.126                                   |
                | - remote port: 8888                                          |
                ----------------------------------------------------------------
```
