---
title: "An unusual sighting"
description: "As the preparations come to an end, and The Fray draws near each day, our newly established team has started work on refactoring the new CMS application for the competition. However, after some time we noticed that a lot of our work mysteriously has been disappearing!..."
pubDate: 2026-03-23
lang: vi
category: writeup
ctf: "HTB Forensics"
difficulty: "Very Easy"
tags:
  - "Writeup"
  - "Forensics"
  - "HTB"
  - "VeryEasy"
cover: "/images/covers/htb.jpg"
---

## 1. Scenario
* **Given:** một file tên `bash_history.txt` và `sshd.log`
* **Description:** Khi công tác chuẩn bị dần hoàn tất và The Fray ngày càng đến gần, đội ngũ mới thành lập của chúng tôi đã bắt tay vào tái cấu trúc ứng dụng CMS mới cho giải đấu. Tuy nhiên, sau một thời gian, chúng tôi nhận thấy rất nhiều công việc của mình biến mất một cách bí ẩn! Chúng tôi đã trích xuất được SSH Logs và Bash History từ dev server liên quan. Phe nào tìm ra được thủ phạm sẽ nhận được phần thưởng cực lớn khi giải đấu diễn ra! Note: Giờ hoạt động của Korp: 0900 - 1900.
* **Hints:**   
    * Không có gợi ý

## 2. Investigation
### IS THAT UNUSUAL
Bài này yêu cầu kết nối qua ssh, trong trường hợp của mình thì ô a wuan nờ đê và a trung tqt đã mở sẵn 1 instance cho mình:
```bash
nc 154.57.164.81 32071
+---------------------+---------------------------------------------------------------------------------------------------------------------+
|        Title        |                                                     Description                                                     |
+---------------------+---------------------------------------------------------------------------------------------------------------------+
| An unusual sighting |                        As the preparations come to an end, and The Fray draws near each day,                        |
|                     |             our newly established team has started work on refactoring the new CMS application for the competition. |
|                     |                  However, after some time we noticed that a lot of our work mysteriously has been disappearing!     |
|                     |                     We managed to extract the SSH Logs and the Bash History from our dev server in question.        |
|                     |               The faction that manages to uncover the perpetrator will have a massive bonus come the competition!   |
|                     |                                                                                                                     |
|                     |                                            Note: Operating Hours of Korp: 0900 - 1900                               |
+---------------------+---------------------------------------------------------------------------------------------------------------------+


Note 2: All timestamps are in the format they appear in the logs
```
#### Task 1

```text
What is the IP Address and Port of the SSH Server (IP:PORT)
```

Dùng file `sshd.log`, ngay ở dòng đầu tiên ta có thể thấy rõ dòng: `Server listening on 0.0.0.0 port 2221`.

Ngoài ra, ta cũng thấy một pattern thể hiện việc thiết lập kết nối tới server này:
`Connection from <src.ip> port <src.port> on <dst.ip> port <dst.port> rdomain ""` như các dòng sau:

![](/images/posts/an-unusual-sighting/2026-03-23_22-41.png)

Vậy đáp án là: `100.107.36.130:2221`

#### Task 2

```text
What time is the first successful Login
```

Tiếp tục với file `sshd.log`, sau các nỗ lực bruteforce mật khẩu cho `root`, ta có thể thấy lần đầu tiên mật khẩu được chấp nhận là:
`[2024-02-13 11:29:50] Accepted password for root from 100.81.51.199 port 63172 ssh2`

Vậy đáp án là: `2024-02-13 11:29:50`

#### Task 3

```text
What is the time of the unusual Login
```

Vì file `log` chỉ cho mình thấy thời điểm kẻ tấn công bruteforce và kết nối tới server, nên mình chuyển sang kiểm tra `bash_history.txt`.

Lướt qua một chút, bên cạnh vài script Python được chạy vào khung giờ hợp lý, mình để ý thấy đoạn này:

![](/images/posts/an-unusual-sighting/2026-03-23_22-49.png)

Làm j có ai lại chạy `whoami` và `cat /etc/passwd` lúc `04:00:20` trong khi giờ làm việc là từ `0900 - 1900` (như đã ghi trong note). Trông cực kỳ sus mình đối chiếu ngược lại file `log` để tìm thời điểm attacker đăng nhập quanh mốc đó và chốt được đáp án: `2024-02-19 04:00:14`

Vậy đáp án là: `2024-02-19 04:00:14`

#### Task 4

```text
What is the Fingerprint of the attacker's public key
```

Ta đã biết attacker chiếm được máy nạn nhân vào lúc `2024-02-19 04:00:14`, dựa vào file `.log` ta có thể dễ dàng xác định chuỗi `SHA256`:

![](/images/posts/an-unusual-sighting/2026-03-23_22-58.png)

Vậy đáp án là: `OPkBSs6okUKraq8pYo4XwwBg55QSo210F09FCe1-yj4`

#### Task 5 & Task 6

```text
What is the first command the attacker executed after logging in

What is the final command the attacker executed before logging out
```

Sau khi xác định được chính xác thời điểm attacker kiểm soát máy, hai câu này khá dễ, đáp án ở đây:

![](/images/posts/an-unusual-sighting/2026-03-23_23-01.png)

Vậy đáp án là: `whoami` và `./setup`

## 3. Solution
1. **Kết quả:** Flag là `HTB{4n_unusual_s1ght1ng_1n_SSH_l0gs!}`
