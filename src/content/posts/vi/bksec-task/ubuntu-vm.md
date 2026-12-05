---
title: "BKSec Task - Ubuntu VM"
description: "Linux DFIR investigation on an Ubuntu 20.04 VM: nginx & php-fpm CVE-2019-11043 RCE, web shell post-exploitation and OpenSSL ransomware recovery."
pubDate: 2026-04-16
lang: vi
category: writeup
ctf: "BKSec Task"
tags:
  - "Writeup"
  - "DFIR"
cover: "/images/covers/bksec-task-ubuntu.jpg"
---

## 1. Analysis
* **Given:** Một file `ubuntu2004_1.vdi`.
* **Hint:** binary exploitation on something leads to rce -> attackers start doing post exploiting things

## 2. Investigation
- **Notes:** Mình bắt đầu điều tra máy ảo này khá muộn nên đã có sẵn hint từ mentor giúp thu hẹp hướng suy nghĩ rất nhiều. Tuy nhiên mình vẫn sẽ ghi lại cách tiếp cận máy ảo này một cách đầy đủ nhất.
- Đề cho một ổ đĩa ảo `.vdi`, đầu tiên mình chạy:

```bash
file ubuntu2004_1.vdi
```

- Kết quả trả về kiểu QEMU VM Virtual Disk Image, nên mình cần chuyển nó sang `.vmdk` để nạp vào `VMware Workstation` bằng lệnh:

```bash
# sudo apt install qemu-utils
qemu-img convert ubuntu2004_1.vdi -O vmdk task.vmdk
```

- Sau khi chuyển sang định dạng `.vmdk`, mình tạo một máy ảo mới trong VMware để import ổ đĩa vào; nhìn tên file thì biết ngay đây là ổ `Ubuntu`.
- Sau khi import và khởi động máy, hệ thống yêu cầu `username/password` là `student/password`:

![](/images/posts/bksec-ubuntu-vm/pic1.png)

- Trước tiên mình lùi về thư mục gốc và chạy `ls -la` để xem các thư mục, nhưng sau vài lệnh mình nhận ra máy này không cho cuộn lên xuống hay thao tác thoải mái trên CLI:

![](/images/posts/bksec-ubuntu-vm/pic2.png)

- Nên mình tìm cách thiết lập kết nối SSH từ máy local để dễ thao tác hơn. Nhưng trước đó, hãy nhìn dòng cuối trong ảnh trên: có một file ẩn tên `.sudo_as_admin_successful`. Điều này gợi ý user `student` từng chạy lệnh với quyền `root` ít nhất một lần trước đây.
- Vì đã có mật khẩu của `student`, mình thử leo lên quyền root để có thể kiểm tra mọi file trong máy bằng lệnh:

```bash
student@ubuntu:~$ sudo su
[sudo] password for student:
```

- Sau khi lấy được quyền root, mình thiết lập kết nối SSH:
1. Đầu tiên cần xin địa chỉ IP cho máy ảo, nhớ chạy `ip a` trước để lấy tên card mạng:

![](/images/posts/bksec-ubuntu-vm/pic3.png)

2. Sau khi thấy tên card là `ens33`, ta xin địa chỉ IP:

```bash
ip link set ens33 up
dhclient ens33
```

3. Khi máy ảo đã có IP, mình chạy lại `ip a` để xem địa chỉ; của mình là `192.168.242.130`, giờ có thể cài và bật SSH:

```bash
apt install openssh-server -y
systemctl start ssh
systemctl enable ssh
```

4. Sau đó quay lại WSL trên máy host để kết nối vào:

```bash
ssh student@192.168.242.130
```

![](/images/posts/bksec-ubuntu-vm/pic4.png)

- Vậy là ta đã có giao diện dễ dàng hơn để tiến hành điều tra.

### EXPLOITATION PHASE
- Trong thư mục home, mình kiểm tra xem attacker có chạy gì trên dòng lệnh không:

![](/images/posts/bksec-ubuntu-vm/pic5.png)

- Như ta thấy, attacker cũng từng cố thiết lập kết nối SSH bằng cách chạy `ip a` và cài `net-tools`.
- Nhưng mình không thấy gì thêm đáng chú ý ở đây, nên chuyển sang kiểm tra `/var/log` để phân tích log của máy:

```bash
root@ubuntu:/home/student# ls -la /var/log/
total 3868
drwxrwxr-x  11 root      syslog            4096 Apr 14 09:23 .
drwxr-xr-x  14 root      root              4096 Apr 27  2021 ..
-rw-r--r--   1 root      root                 0 May 27  2025 alternatives.log
-rw-r--r--   1 root      root             22773 Apr 28  2021 alternatives.log.1
-rw-r-----   1 root      adm                  0 May 27  2025 apport.log
-rw-r-----   1 root      adm               2971 Apr 27  2021 apport.log.1
drwxr-xr-x   2 root      root              4096 May 27  2025 apt
-rw-r-----   1 syslog    adm              13150 Apr 14 09:37 auth.log
-rw-r-----   1 syslog    adm               5102 Apr 14 07:15 auth.log.1
-rw-r-----   1 syslog    adm                716 May 27  2025 auth.log.2.gz
-rw-r--r--   1 root      root            104003 Feb  1  2021 bootstrap.log
-rw-rw----   1 root      utmp               384 Apr 14 07:16 btmp
-rw-rw----   1 root      utmp                 0 May 27  2025 btmp.1
-rw-r-----   1 syslog    adm             683759 Apr 14 09:23 cloud-init.log
-rw-r-----   1 root      adm              27296 Apr 14 09:23 cloud-init-output.log
drwxr-xr-x   2 root      root              4096 Jan 19  2021 dist-upgrade
-rw-r-----   1 root      adm             127771 Apr 14 09:23 dmesg
-rw-r-----   1 root      adm             128297 Apr 14 08:20 dmesg.0
-rw-r-----   1 root      adm              25110 Apr 14 07:15 dmesg.1.gz
-rw-r-----   1 root      adm              14335 May 27  2025 dmesg.2.gz
-rw-r-----   1 root      adm              14300 May 27  2025 dmesg.3.gz
-rw-r-----   1 root      adm              14207 May 27  2025 dmesg.4.gz
-rw-r--r--   1 root      root                 0 Apr 28  2021 dpkg.log
-rw-r--r--   1 root      root             32064 Apr 28  2021 faillog
drwxr-xr-x   3 root      root              4096 Apr 27  2021 installer
drwxr-sr-x+  4 root      systemd-journal   4096 Apr 27  2021 journal
-rw-r-----   1 syslog    adm             323651 Apr 14 09:31 kern.log
-rw-r-----   1 syslog    adm             328841 Apr 14 07:15 kern.log.1
-rw-r-----   1 syslog    adm              82378 May 27  2025 kern.log.2.gz
drwxr-xr-x   2 landscape landscape         4096 Apr 27  2021 landscape
-rw-rw-r--   1 root      utmp            292584 Apr 14 09:31 lastlog
drwxr-xr-x   2 root      adm               4096 May 27  2025 nginx
drwxr-xr-x   2 root      www-data          4096 Apr 27  2021 php
drwx------   2 root      root              4096 Feb  1  2021 private
-rw-r-----   1 syslog    adm             973587 Apr 14 09:55 syslog
-rw-r-----   1 syslog    adm             469440 Apr 14 07:15 syslog.1
-rw-r-----   1 syslog    adm             132364 May 27  2025 syslog.2.gz
-rw-------   1 root      root                 0 Feb  1  2021 ubuntu-advantage.log
drwxr-x---   2 root      adm               4096 May 27  2025 unattended-upgrades
-rw-------   1 root      root               717 Apr 14 09:23 vmware-network.1.log
-rw-------   1 root      root               697 Apr 14 08:20 vmware-network.2.log
-rw-------   1 root      root               717 Apr 14 01:09 vmware-network.3.log
-rw-------   1 root      root               697 Apr 14 07:15 vmware-network.4.log
-rw-------   1 root      root               697 Apr 14 09:23 vmware-network.log
-rw-------   1 root      root              2324 Apr 14 09:23 vmware-vmsvc-root.1.log
-rw-------   1 root      root              2324 Apr 14 01:09 vmware-vmsvc-root.2.log
-rw-------   1 root      root              1447 Apr 14 09:23 vmware-vmsvc-root.log
-rw-------   1 root      root               522 Apr 14 09:23 vmware-vmtoolsd-root.log
-rw-rw-r--   1 root      utmp            301824 Apr 14 09:31 wtmp
```

- Có ba system log ta cần tập trung là `syslog`, `syslog.1`, `syslog.2.gz`, mình copy chúng về máy local để phân tích sâu hơn. Hơn nữa, đối chiếu với hint `binary exploitation` và nhìn kỹ thư mục log, mình thấy 2 thư mục application log đáng chú ý là `nginx` và `php`, nên mình cũng copy luôn log trong hai thư mục này.

- Mình tìm hiểu sơ về `nginx` trước: đây là web server chịu trách nhiệm nhận các HTTP request đến và chuyển tiếp xuống các dịch vụ backend. Trong thư mục `nginx`, file `error.log.1` đập vào mắt mình, nên mình dùng `cat` để xem web server đã gặp lỗi gì:

![](/images/posts/bksec-ubuntu-vm/pic6.png)

- Mình nhận ra một pattern cực kỳ đáng ngờ: rất nhiều lỗi `recv()` failed (`104: Connection reset by peer`) xảy ra khi `nginx` cố đọc response từ upstream. Thêm nữa, có hàng loạt ký tự `Q` trong payload; lúc đầu mình chưa biết chúng là gì nên cứ ghi nhớ lại đã.

- Tuy nhiên, hãy nhìn kỹ hơn vào upstream `url`: `fastcgi://127.0.0.1:9000`. Mình kiểm tra xem dịch vụ nào đang chạy trên IP và port này. Từ `.bash_history`, mình biết attacker từng cài `net-tools` nên định dùng nó để kiểm tra, nhưng hệ thống lại báo chưa cài. Mình đoán attacker đã gỡ công cụ này sau khi dùng, nên cách tốt nhất là kiểm tra `/var/log/apt/history.log.1` xem có lệnh gỡ nào không:

![](/images/posts/bksec-ubuntu-vm/pic7.png)

- Nhưng mình chẳng thấy lệnh gỡ cũng không thấy lệnh cài `net-tools`, thứ duy nhất có là lệnh cài `nginx`. Khá lạ, nhưng giờ cứ bỏ qua 1 bên, ta vẫn có thể dùng công cụ khác là `ss` (socket statistics):

![](/images/posts/bksec-ubuntu-vm/pic8.png)

- Mình xác nhận port 9000 được gán cho tiến trình `php-fpm`. Việc kết nối upstream bị reset gợi ý tiến trình `php-fpm` có thể đã bị sập. Để kiểm chứng, mình quay lại `syslog` tìm xem có lỗi crash dịch vụ nào không:

![](/images/posts/bksec-ubuntu-vm/pic9.png)

- Như ta thấy, có 2 lần `segfault` xảy ra với `php-fpm` vào lúc `April 27 09:05:23` và `April 27 09:07:22`. Đối chiếu với hint `binary exploitation`, mình cũng kiểm tra xem quá trình pwn của attacker có để lại crash file trong `/var/crash` không:

![](/images/posts/bksec-ubuntu-vm/pic10.png)

- Có ngay một crash file tên `_usr_sbin_php-fpm.0.crash`, cho thấy lỗi crash xuất phát từ `/usr/sbin/php-fpm`:

![](/images/posts/bksec-ubuntu-vm/pic11.png)

- Hoàn toàn khớp với giả thuyết của chúng ta: attacker đã cố khai thác `php-fpm` bằng cách gửi rất nhiều ký tự `Q` vào upstream. Tìm hiểu thêm thì đây chính là `CVE-2019-11043`:

![](/images/posts/bksec-ubuntu-vm/pic12.png)

- Theo tài liệu, lỗ hổng này cho phép attacker gây memory underflow và ghi đè cấu hình `PHP_VALUE`. Nhờ đó, attacker có thể chèn một persistent backdoor vào `/status.php`, cấu hình nó thực thi các lệnh hệ thống truyền qua tham số `?a=`.

### POST EXPLOITATION PHASE
- Giờ hãy xử lý file `access.log.1` trong `/var/log/nginx`; vì đã có timestamp lúc attacker khai thác tiến trình, mình thu hẹp được phạm vi tìm kiếm:

![](/images/posts/bksec-ubuntu-vm/pic13.png)

- Từ `09:04:26` có một khoảng trống trong timeline vì đây là lúc attacker pwn `php-fpm` thất bại. Hắn chỉ thành công và đạt được `RCE` sau `09:39:44`.

- Sau khi xác nhận RCE, mình lần theo các hoạt động post-exploitation của attacker. Rõ ràng hắn đã cài thành công một `web shell` tại `/status.php`, thực thi lệnh hệ thống qua tham số `?a=`. Ngoài ra, hắn còn dùng chuỗi `User-Agent` tên `evil_nextcry`:

  1. **Reconnaissance:** Attacker bắt đầu khảo sát filesystem bằng `/bin/ls` và `/bin/find /nextcloud/` để liệt kê cấu trúc thư mục và tìm dữ liệu có giá trị.
  2. **Data exfiltration:** Sau khi định vị dữ liệu, attacker lập tức đánh cắp chúng. Hắn dùng `/bin/cat` để đọc và dump một số file `.xml`: `clients_bank_data_1_.xml`, `clients_bank_data_2_.xml` và `clients_bank_data.xml`.
  3. **Encrypting & Ransomware:** Tiếp theo, attacker dùng `openssl` để mã hóa hai bảng tính nhân viên là `Employee_contact_list.xlsx` và `Employee_Salary_List.xlsx` thành file `.cry` bằng AES-256 trước khi chuyển sang định dạng `base64`. Sau đó hắn chạy `/bin/rm -f` để xóa các file gốc.

- Tuy nhiên, vì attacker thực thi lệnh `openssl` thông qua `HTTP GET request` tới web shell, khóa mã hóa đã bị ghi lại ở dạng plaintext trong log.

- Có một tham số dạng `--pass pass:d0nt_cry_n3xt`, giúp mình trích xuất được mật khẩu: `d0nt_cry_n3xt`. Với key này, chúng ta có thể dễ dàng đảo ngược quá trình mã hóa và khôi phục các file đã bị xóa.

- Để làm điều đó, ta dùng đúng lệnh mã hóa của attacker nhưng thêm tham số `-d` (decrypt):

```bash
openssl enc -d -aes256 -base64 --pass pass:d0nt_cry_n3xt -in /nextcloud/philip/files/employee/Employee_Salary_List.xlsx.cry -out Employee_Salary_List.xlsx
openssl enc -d -aes256 -base64 --pass pass:d0nt_cry_n3xt -in /nextcloud/philip/files/employee/Employee_contact_list.xlsx.cry -out Employee_contact_list.xlsx
```

- Tới bước này mình định khôi phục các file bị mã hóa, nhưng phát hiện ra các file đó đã được ai đó khôi phục sẵn rồi:

![](/images/posts/bksec-ubuntu-vm/pic14.png)

## 3. Conclusion
- Dưới đây là chuỗi tấn công (attack chain):

```text
                ----------------------------------------------------------------
                │ PHASE 1: Initial Access                                      │
                │ - Mục tiêu: nginx -> php-fpm port 9000                       │
                │ - Lỗ hổng: CVE-2019-11043                                    │
                │ - Artifacts: 'Connection reset' trong error log của nginx,   │
                │   'segfault' trong syslog, _usr_sbin_php-fpm.0.crash         │
                ----------------------------------------------------------------
                                               |
                ----------------------------------------------------------------
                │ PHASE 2: Persistence                                         │
                │ - Hành động: Cài đặt web shell                               │
                │ - Access Vector: /status.php?a=[system_command]              │
                │ - Nhận diện: User-Agent "evil_nextcry"                       │
                ----------------------------------------------------------------
                                               |
                ----------------------------------------------------------------
                │ PHASE 3: Exfiltration                                        │
                │ - Hành động: Reconnaissance & Data exfiltration              │
                │ - Lệnh đã dùng: /bin/ls, /bin/find, /bin/cat                 │
                │ - Các file: 'clients_bank_data.xml'                          │
                │             'clients_bank_data_1_.xml'                       │
                │             'clients_bank_data_2_.xml'                       │
                ----------------------------------------------------------------
                                               |
                ----------------------------------------------------------------
                │ PHASE 4: Ransomware                                          │
                │ - Hành động: Mã hóa file & xóa file gốc                      │
                │ - Công cụ: openssl với tham số AES-256, base64               │
                │ - Mật khẩu: 'd0nt_cry_n3xt'                                  │
                │ - Xóa file: /bin/rm -f                                       │
                ----------------------------------------------------------------
                                               |
                ----------------------------------------------------------------
                │ PHASE 5: Recovery                                            │
                │ - Hành động: Có người đã khôi phục các file bị mã hóa        │
                │ - Bằng chứng: Các file '.xlsx' chưa mã hóa có ngày Apr 28    │
                │   trong khi các file '.cry' có ngày Apr 27                   │
                ----------------------------------------------------------------
```
