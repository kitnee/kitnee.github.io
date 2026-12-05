---
title: "Silicon Data Sleuthing"
description: "In the dust and sand surrounding the vault, you unearth a rusty PCB... You try to read the etched print, it says Open..W...RT, a router! You hand it over to..."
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
* **Given:** một file router dump `chal_router_dump.bin`
* **Description:** Giữa lớp cát bụi quanh hầm chứa, bạn đào được một bảng mạch PCB gỉ sét... Bạn cố đọc dòng chữ khắc trên đó, nó ghi Open..W...RT, một chiếc router! Bạn đưa nó cho các cao thủ phần cứng và thật bất ngờ là chip ROM vẫn còn nguyên vẹn! Họ đọc được dữ liệu từ con chip xỉn màu đó và đưa lại cho bạn một firmware image. Giờ nhiệm vụ của bạn là kiểm tra firmware này và thử khôi phục các thông tin hữu ích giúp mở khóa cũng như vượt qua một số cơ chế phòng vệ của vault!
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### OPEN WRT CONFIG
Trước khi làm bài, hãy tìm hiểu qua về `Open WRT` để xem cấu trúc của nó như thế nào:

**OpenWRT:** là một hệ điều hành Linux mã nguồn mở dành cho các thiết bị nhúng, phổ biến nhất là router. Thay vì dùng firmware tĩnh và bị giới hạn của nhà sản xuất, người dùng flash OpenWrt để có một hệ thống file ghi được hoàn chỉnh cùng trình quản lý gói, cho phép tùy biến sâu.

Khi phân tích một bản dump firmware router như file `.bin` này, về cơ bản ta đang xem một flash memory image. OpenWrt sử dụng kiến trúc `OverlayFS`, thường kết hợp hai filesystem riêng biệt:
1. **SquashFS:** Hệ thống file chỉ đọc (read-only), chứa nhân hệ điều hành cốt lõi, cấu hình mặc định, ...
2. **JFFS2:** Hệ thống file đọc-ghi (read-write). OpenWrt dùng phân vùng này để lưu cấu hình riêng của người dùng, mật khẩu đã đổi và các gói mới cài đặt.

Bạn có thể đọc thêm về cấu trúc này tại tài liệu chính thức [OpenWrt Documentation](https://openwrt.org/docs/techref/flash.layout).

![](/images/posts/silicon-data-sleuthing/2026-04-05_20-12.png)

Trong bài này có nhiều câu hỏi yêu cầu phân tích filesystem JFFS2, nên mình khuyên bạn cài sẵn `jefferson` trước khi extract file `bin`:

```bash
binwalk -e chal_router_dump.bin
```

Sau khi extract file bin, bắt đầu giải thôi:

* **Câu hỏi thứ nhất:** `What version of OpenWRT runs on the router (ex: 21.02.0)`
    * Vì đây là câu hỏi về cấu hình mặc định nên ta tìm đáp án trong folder `squashfs-root`. Hơn nữa vì đây là một bản phân phối Linux nên nó tuân theo chuẩn Linux Filesystem Hierarchy Standard: [Filesystem Hierarchy Standard](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html), nên mình tìm thấy version tại `/squashfs-root/etc/openwrt_release`:
    ![](/images/posts/silicon-data-sleuthing/2026-03-28_16-47.png) 

Đáp án là: `23.05.0`

* **Câu hỏi thứ hai:** `What is the Linux kernel version (ex: 5.4.143)`
    * Trong link ở trên, mục 3.9 là `/lib : Essential shared libraries and kernel modules`, nên ta tìm được phiên bản kernel trong `/squashfs-root/lib/modules`

Đáp án là: `5.15.134`

* **Câu hỏi thứ ba:** `What's the hash of the root account's password, enter the whole line (ex: root:$2$JgiaOAai....)`
    * Câu này hỏi hash mật khẩu. Đáng chú ý đây là thông tin có thể thay đổi cấu hình, nên mình chuyển sang folder `jffs2-root`.
    * Với `jffs2` thì không dùng cấu trúc cây thư mục Linux chuẩn được nữa vì nó chỉ lưu các file đã chỉnh sửa trong các thư mục con như `#1`, `#3`, ...
    * Sau vài phút mình tìm thấy hash ở đường dẫn `jffs2-root/work/work/#32`
    ![](/images/posts/silicon-data-sleuthing/2026-03-28_17-20.png)

Vậy đáp án là: `root:$1$YfuRJudo$cXCiIJXn9fWLIt8WY2Okp1:19804:0:99999:7:::`

* **Câu hỏi thứ tư và thứ năm:** `What is the PPPoE username` và `What is the PPPoE password`
    * PPPoE (Point-to-Point Protocol over Ethernet) thường được lưu trong `/etc/config/network`
    * Ta tìm được đáp án cho 2 câu này trong `/jffs2-root/work/work/#4/network`
    ![](/images/posts/silicon-data-sleuthing/2026-03-28_17-16.png)

Vậy đáp án là: `yohZ5ah` và `ae-h+i$i^Ngohroorie!bieng6kee7oh`

* **Câu hỏi thứ sáu và thứ bảy:** `What is the WiFi SSID` và `What is the WiFi Password`
    * Trong cùng folder `#4` ta thấy thêm file `wireless` lưu thông tin về thiết bị không dây:
    ![](/images/posts/silicon-data-sleuthing/2026-03-28_17-19.png) 

Vậy đáp án là: `VLT-AP01` và `french-halves-vehicular-favorable`

* **Câu hỏi thứ tám:** `What are the 3 WAN ports that redirect traffic from WAN -> LAN (numerically sorted, comma sperated: 1488,8441,19990)`
    * Trong file `/jffs2-root/work/work/#b`, ta tìm được loại thông tin này:
    ![](/images/posts/silicon-data-sleuthing/2026-03-28_17-26.png) 
Vậy đáp án là: `1778,2289,8088`

```bash
kittne@DESKTOP-C0H1UVN:/mnt/d/sv_it/htb/Easy/Easy/Silicon Data Sleuthing$ nc 154.57.164.66 30638

+------------------------+------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------+
|         Title          |                                                                                       Description                                                                                        |
+------------------------+------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------+
| Silicon Data Sleuthing |                         In the dust and sand surrounding the vault, you unearth a rusty PCB... You try to read the etched print, it says Open..W...RT, a router!                         |
|                        |                                                         You hand it over to the hardware gurus and to their surprise the ROM Chip is intact!                                             |
|                        |                                                    They manage to read the data off the tarnished silicon and they give you back a firmware image.                                       |
|                        |              It's now your job to examine the firmware and maybe recover some useful information that will be important for unlocking and bypassing some of the vault's countermeasures! |
+------------------------+------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------+

What version of OpenWRT runs on the router (ex: 21.02.0)
> 23.05.0
[+] Correct!

What is the Linux kernel version (ex: 5.4.143)
> 5.15.134
[+] Correct!

What's the hash of the root account's password, enter the whole line (ex: root:$2$JgiaOAai....)
> root:$1$YfuRJudo$cXCiIJXn9fWLIt8WY2Okp1:19804:0:99999:7:::
[+] Correct!


What is the PPPoE username
> yohZ5ah
[+] Correct!

What is the PPPoE password
> ae-h+i$i^Ngohroorie!bieng6kee7oh
[+] Correct!

What is the WiFi SSID
> VLT-AP01
[+] Correct!

What is the WiFi Password
> french-halves-vehicular-favorable
[+] Correct!


What are the 3 WAN ports that redirect traffic from WAN -> LAN (numerically sorted, comma sperated: 1488,8441,19990)
> 1778,2289,8088
[+] Correct!

[+] Here is the flag: HTB{Y0u'v3_m4st3r3d_0p3nWRT_d4t4_3xtr4ct10n_4nd_c0nf1g!!}
```

## 3. Solution
1. **Kết quả:** Flag là `HTB{Y0u'v3_m4st3r3d_0p3nWRT_d4t4_3xtr4ct10n_4nd_c0nf1g!!}`
