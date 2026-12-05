---
title: "ZombieNet"
description: "There was an attack on the NOC (Network Operations Center) of Hackster University and as a result, a large number of Network devices were compromised! After..."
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
* **Given:** một file dump OpenWRT tên `openwrt-ramips-mt7621-xiaomi_mi-router-4a-gigabit-squashfs-sysupgrade.bin`
* **Description:** Đã có một cuộc tấn công vào NOC (Network Operations Center) của Đại học Hackster và kết quả là rất nhiều thiết bị mạng bị xâm nhập! Sau khi đẩy lùi thành công cuộc tấn công, các thiết bị đã được ngừng sử dụng và gửi đi kiểm tra. Tuy nhiên, đồng nghiệp nghi ngờ rằng không phải mọi thiết bị đều đã được phát hiện, và attacker vẫn duy trì được quyền truy cập vào mạng bất chấp nỗ lực của cả đội! Nhiệm vụ của chúng ta là điều tra một disk image vừa được sử dụng và tìm ra cách các Zombie duy trì quyền truy cập! Note: Nhớ chỉnh `/etc/hosts` để mọi hostname tìm được trỏ về Docker IP.
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
Đề cho một bản dump router OpenWRT; nếu chưa biết nó là gì thì nên thử một bài khác cũng trên `HackTheBox` tên `Silicon Data Sleuthing` để làm quen, còn nếu đã thử rồi thì bắt đầu điều tra bài này thôi.

Cho ai chưa biết:

* **OpenWRT:** là hệ điều hành Linux mã nguồn mở dành cho các thiết bị nhúng, phổ biến nhất là router. Thay vì dùng firmware tĩnh và bị giới hạn của nhà sản xuất, người dùng flash OpenWrt để có một hệ thống file ghi được hoàn chỉnh cùng trình quản lý gói, cho phép tùy biến sâu.
 
Đầu tiên mình extract bản dump bằng `binwalk`, sau đó mở thư mục vừa extract trong VSC để phân tích tiếp. Sau vài phút, mình thấy file tên `dead-reanimation` trong `squashfs-root/sbin`, file này chạy `zombie_runner` cũng trong `squashfs-root/sbin`:

![](/images/posts/zombienet/pic1.png)

![](/images/posts/zombienet/pic2.png)

Nó gọi thêm một file khác từ `/usr/bin/` tên `dead-reanimation`, lần theo dấu vết thì mình tìm thấy file khả nghi đó:

![](/images/posts/zombienet/pic3.png)

Hóa ra nó là một file **MIPS** ELF (**MIPS:** là kiến trúc CPU RISC thường dùng trong router, thiết bị nhúng và firmware IoT). Vì IDA của mình không hỗ trợ kiến trúc MIPS nên mình dùng Ghidra để decompile file ELF này.

Bên trong có một số hàm, nhưng mình tập trung vào `FUN_00400cf4` vì nó trông giống hàm main của chương trình:

```c
undefined4 FUN_00400cf4(void)

{
  int iVar1;
  char local_a8 [24];
  char local_90 [20];
  undefined1 auStack_7c [60];
  undefined1 auStack_40 [56];
  
  local_a8[0] = -0x10;
  local_a8[1] = 'e';
  local_a8[2] = 'o';
  local_a8[3] = -0x66;
  local_a8[4] = '~';
  local_a8[5] = -0x1c;
  local_a8[6] = -0xc;
  local_a8[7] = -0x53;
  local_a8[8] = 'i';
  local_a8[9] = 'p';
  local_a8[10] = -0x6d;
  local_a8[0xb] = 'N';
  local_a8[0xc] = 'U';
  local_a8[0xd] = -0x1f;
  local_a8[0xe] = -0x3b;
  local_a8[0xf] = -0x72;
  local_a8[0x10] = -0x3f;
  local_a8[0x11] = '_';
  local_a8[0x12] = -0xb;
  local_a8[0x13] = ':';
  local_a8[0x14] = 0;
  local_90[0] = -0x10;
  local_90[1] = 'e';
  local_90[2] = 'o';
  local_90[3] = -0x66;
  local_90[4] = '~';
  local_90[5] = -0xe;
  local_90[6] = -0xc;
  local_90[7] = -0x53;
  local_90[8] = 'c';
  local_90[9] = 'F';
  local_90[10] = -0x74;
  local_90[0xb] = 'J';
  local_90[0xc] = '@';
  local_90[0xd] = -0x16;
  local_90[0xe] = -0x7e;
  local_90[0xf] = -0x70;
  local_90[0x10] = -0x38;
  local_90[0x11] = '\0';
  memcpy(auStack_7c,&DAT_00400f74,0x3a);
  memcpy(auStack_40,&DAT_00400fb0,0x37);
  FUN_00400c04(local_a8);
  FUN_00400c04(local_90);
  FUN_00400c04(auStack_7c);
  FUN_00400c04(auStack_40);
  iVar1 = access(local_a8,0);
  if (iVar1 == -1) {
    FUN_00400b20(auStack_7c,local_a8);
    chmod(local_a8,0x1ff);
  }
  iVar1 = access(local_90,0);
  if (iVar1 == -1) {
    FUN_00400b20(auStack_40,local_90);
    chmod(local_90,0x1ff);
  }
  system(local_90);
  system(local_a8);
  return 0;
}
```

`FUN_00400c04` là một hàm xor:

![](/images/posts/zombienet/pic4.png)

Về cơ bản, hàm này tạo 2 mảng, gán các byte đã mã hóa vào 2 mảng đó, rồi lấy thêm 2 mảng byte mã hóa khác từ địa chỉ `00400f74` và `00400fb0`. Sau khi giải mã các mảng này, nó kiểm tra xem các file đã tồn tại chưa bằng `access()`; nếu chưa, chương trình sẽ gọi `FUN_00400b20()` để `curl` về rồi cấp quyền cho malware trước khi gọi `system()` để chạy.

Trong Ghidra, ta có thể vào mục `Listing`, bấm `G` rồi nhập địa chỉ để lấy mảng byte:

![](/images/posts/zombienet/pic5.png)

Sau khi trích xuất hết các mảng byte từ Ghidra, mình dùng script này để xem tên malware được tải về; mình cố tận dụng lại nhiều nhất có thể code decompile để tiết kiệm thời gian nên nhìn có thể hơi rối:

```c
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// xorkey
char DAT_00400f24[] = {0xdf, 0x11, 0x02, 0xea, 0x51, 0x80, 0x91, 0xcc, 0x0d, 0x2f, 0xe1, 0x2b, 0x34, 0x8f, 0xac, 0xe3, 0xa0, 0x2b, 0x90, 0x5e, 0x03, 0xa2, 0xa4, 0x32, 0xed, 0xee, 0x03, 0x96, 0x83, 0x57, 0xf4, 0xb0, 0x00, 0x00, 0x00, 0x00 };

void xor(char *param_1) //xor function copied from ghidra
{
  unsigned int uVar1;
  size_t sVar2;
  unsigned int local_10;
  
  for (local_10 = 0; sVar2 = strlen(param_1), local_10 < sVar2; local_10 = local_10 + 1) {
    uVar1 = local_10 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    param_1[local_10] = param_1[local_10] ^ (DAT_00400f24)[uVar1];
  }
  return;
}


int main(void) //main function
{
  int iVar1;
  char local_a8[24];
  char local_90[20];
  char auStack_7c[] = {0xb7, 0x65, 0x76, 0x9a, 0x6b, 0xaf, 0xbe, 0xaf, 0x62, 0x41, 0x87, 0x42, 0x53, 0xfc, 0x82, 0x91, 0xcf, 0x5e, 0xe4, 0x3b, 0x71, 0x8c, 0xcc, 0x46, 0x8f, 0xc1, 0x67, 0xf3, 0xe2, 0x33, 0xab, 0xc2, 0xba, 0x70, 0x6c, 0x83, 0x3c, 0xe1, 0xe5, 0xa9, 0x69, 0x70, 0x8c, 0x65, 0x59, 0xd5, 0xf8, 0xae, 0xd4, 0x65, 0xfa, 0x0b, 0x30, 0xfb, 0xf7, 0x02, 0xdd, 0x00, 0x00, 0x00 };
  char auStack_40[] = {0xb7, 0x65, 0x76, 0x9a, 0x6b, 0xaf, 0xbe, 0xaf, 0x62, 0x41, 0x87, 0x42, 0x53, 0xfc, 0x82, 0x91, 0xcf, 0x5e, 0xe4, 0x3b, 0x71, 0x8c, 0xcc, 0x46, 0x8f, 0xc1, 0x71, 0xf3, 0xe2, 0x39, 0x9d, 0xdd, 0xbe, 0x65, 0x67, 0xc4, 0x22, 0xe8, 0xce, 0xa6, 0x48, 0x55, 0xae, 0x7c, 0x79, 0xfb, 0xf6, 0xb7, 0xf5, 0x53, 0xdf, 0x0d, 0x33, 0x92, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

  
  local_a8[0] = -0x10;
  local_a8[1] = 'e';
  local_a8[2] = 'o';
  local_a8[3] = -0x66;
  local_a8[4] = '~';
  local_a8[5] = -0x1c;
  local_a8[6] = -0xc;
  local_a8[7] = -0x53;
  local_a8[8] = 'i';
  local_a8[9] = 'p';
  local_a8[10] = -0x6d;
  local_a8[0xb] = 'N';
  local_a8[0xc] = 'U';
  local_a8[0xd] = -0x1f;
  local_a8[0xe] = -0x3b;
  local_a8[0xf] = -0x72;
  local_a8[0x10] = -0x3f;
  local_a8[0x11] = '_';
  local_a8[0x12] = -0xb;
  local_a8[0x13] = ':';
  local_a8[0x14] = 0;
  local_90[0] = -0x10;
  local_90[1] = 'e';
  local_90[2] = 'o';
  local_90[3] = -0x66;
  local_90[4] = '~';
  local_90[5] = -0xe;
  local_90[6] = -0xc;
  local_90[7] = -0x53;
  local_90[8] = 'c';
  local_90[9] = 'F';
  local_90[10] = -0x74;
  local_90[0xb] = 'J';
  local_90[0xc] = '@';
  local_90[0xd] = -0x16;
  local_90[0xe] = -0x7e;
  local_90[0xf] = -0x70;
  local_90[0x10] = -0x38;
  local_90[0x11] = '\0';
  xor((char*)local_a8);
  xor((char*)local_90);
  xor((char*)auStack_7c);
  xor((char*)auStack_40);

  //print decoded strings
  printf("%s\n", local_a8);
  printf("%s\n", local_90);
  printf("%s\n", auStack_7c);
  printf("%s\n", auStack_40);

  return 0;
}
```

![](/images/posts/zombienet/pic6.png)

Sau khi chạy script, mình thu được 2 URL để tải các artifact. `curl` hai file đó về, mình chạy `strings` và lấy được phần đầu của flag dưới dạng chuỗi mã hóa base64:

![](/images/posts/zombienet/pic7.png)

* Phần đầu của flag là: `HTB{Z0mb13s_h4v3_inf`

Đó là file `.sh`, còn file kia tên `dead_reanimated` thì sao? Hóa ra nó lại là một file MIPS ELF khác:

![](/images/posts/zombienet/pic8.png)

Nhưng lần này câu chuyện dễ hơn nhiều vì chương trình này không bị stripped, nghĩa là ta thấy được toàn bộ tên hàm gốc, tiết kiệm được rất nhiều thời gian:

![](/images/posts/zombienet/pic9.png)

Xem qua hàm main, mình thấy ngay một hàm tên `init_crypto_lib`, gợi ý về một hàm mã hóa:

![](/images/posts/zombienet/pic10.png)

Sau khi tìm hiểu, mình xác nhận đây là thuật toán **RC4** chuẩn, một stream cipher tạo ra keystream giả ngẫu nhiên rồi XOR với plaintext.

RC4 có hai giai đoạn chính:
  * **KSA (Key Scheduling Algorithm):** khởi tạo một mảng trạng thái 256 byte, thường gọi là `S`, với các giá trị từ `0x00` đến `0xff`, rồi xáo trộn nó dựa trên key. Trong chương trình này, `key_rounds_init()` khớp với hành vi đó.
  * **PRGA (Pseudo-Random Generation Algorithm):** dùng mảng `S` đã xáo trộn để sinh lần lượt từng byte keystream. Mỗi byte keystream được XOR với dữ liệu mã hóa để khôi phục plaintext. Trong chương trình này, `perform_rounds()` khớp với hành vi đó.

Quay lại hàm main, mình tìm thấy key và các byte đã mã hóa:

![](/images/posts/zombienet/pic11.png)

![](/images/posts/zombienet/pic12.png)

Sau khi có đủ artifact, mình dùng cyberchef này để decrypt các byte mã hóa và lấy được phần còn lại của flag

![](/images/posts/zombienet/pic13.png)

### 3. Solution
1. **Kết quả:** Flag là `HTB{Z0mb13s_h4v3_inf3ct3d_0ur_c0mmun1c4t10ns!!}`
