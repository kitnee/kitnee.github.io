---
title: "Intergalactic Recovery"
description: "Miyuki's team stores all the evidence from important cases in a shared RAID 5 disk. Especially now that the case IMW-1337 is almost completed, evidences and..."
pubDate: 2026-04-02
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
* **Given:** một folder gồm 3 disk image.
* **Description:** Nhóm của Miyuki lưu toàn bộ bằng chứng của các vụ án quan trọng trên một ổ RAID 5 dùng chung. Đặc biệt là lúc này vụ IMW-1337 sắp hoàn tất, bằng chứng và manh mối lại càng cần thiết hơn bao giờ hết. Không may cho nhóm, một xung điện từ từ khẩu pháo EMP của Draeger đã phá hủy một phần ổ đĩa. Bạn có thể giúp cô ấy và cả nhóm khôi phục nội dung của ổ đĩa bị hỏng không?
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### RAIDER
Từ mô tả đề bài, ta biết 3 ổ đĩa này thuộc về một hệ thống RAID 5. Tìm hiểu thêm một chút thông tin về RAID 5:

![](/images/posts/intergalactic-recovery/2026-03-29_23-34.png)

[RAID 5](https://fptshop.com.vn/tin-tuc/danh-gia/raid-5-la-gi-165767)

Đọc bài viết thì mình nắm được cơ chế phía sau ổ RAID 5:

![](/images/posts/intergalactic-recovery/2026-03-29_23-38.png)

Trong RAID 5 gồm n ổ đĩa, cơ chế này cho phép ta khôi phục 1 ổ bị hỏng nếu vẫn còn nguyên n - 1 ổ còn lại bằng cách XOR n - 1 ổ đó lại với nhau. Ngoài ra, tất cả các ổ trong RAID 5 đều phải có kích thước giống nhau nên ta dễ dàng nhận ra ổ nào bị hỏng:

![](/images/posts/intergalactic-recovery/2026-03-29_23-39.png)

Đề cho RAID 5 gồm 3 ổ, nên mình viết một script Python nhỏ để khôi phục ổ bị hỏng từ 2 ổ còn lại:

```python
with open("06f98d35.img", "rb") as f1, open("fef0d1cd.img", "rb") as f2, open("disk3.img", "wb") as f3:
    b1 = f1.read()
    b2 = f2.read()

    result = bytes([a ^ b for a, b in zip(b1, b2)])
    f3.write(result)
```

Xong rồi, sau khi có đủ 3 ổ đĩa giờ ta có thể khôi phục nội dung gốc. Ở đây mình dùng `mdadm`:
1. Mình đổi tên `06f98d35` thành `disk1.img` và `fef0d1cd.img` thành `disk2.img` cho dễ thao tác.
2. Đầu tiên, vì máy tính không nhận diện disk image thông thường như phần cứng thật, ta cần biến các disk image này thành thiết bị ảo bằng `losetup`:
```bash
sudo losetup /dev/loop10 disk1.img
sudo losetup /dev/loop11 disk2.img
sudo losetup /dev/loop12 disk3.img
# Có thể dùng bất kì /dev/loop nào nếu máy tính trống, ở đây mình chọn các số cao cho cẩn thận
```
3. Giờ ta dùng `mdadm` để gộp ba ổ đĩa thành 1 ổ RAID chung. Thông thường ta chạy:
```bash
# sudo mdadm --create --level=<RAID level> --raid-devices=<number of disks> /dev/md0 <device list>
sudo mdadm --create --level=5 --raid-devices=3 /dev/md0 /dev/loop10 /dev/loop11 /dev/loop12
```
   * **Note:** Chỗ này do may mắn và là bài ctf nên vẫn lấy được flag. Ngoài đời thực thì nên thêm tham số `--assume-clean` vào lệnh để máy không ghi đè nội dung ổ đĩa và phá hỏng bằng chứng.
4. Quay lại bài, vì mình không biết thứ tự của các ổ đĩa, ban đầu mình định chạy `--examine` để xác định thứ tự nhưng không được. Vậy nên ta cần thử `3! = 6` trường hợp vì có 3 ổ cần sắp xếp.
5. Đầu tiên, mình thử thứ tự disk1, disk2, disk3:
```bash
sudo mdadm --create --level=5 --raid-devices=3 /dev/md0 /dev/loop10 /dev/loop11 /dev/loop12
```
   * Sau khi dựng lại RAID 5, mình mount ổ đĩa vào máy và kiểm tra file, thấy có một file `.PDF`:
   
![](/images/posts/intergalactic-recovery/2026-03-30_00-06.png)

6. Tuy nhiên mình không mở được file này nên biết ngay đây không phải thứ tự đúng:

![](/images/posts/intergalactic-recovery/2026-03-29_23-52.png)

1. Sau thêm vài lần thử, mình tìm ra đúng thứ tự: `disk2` (ban đầu là `fef0d1cd.img`), `disk3` (file bị hỏng ta vừa khôi phục), `disk1` (ban đầu là `06f98d35.img`) và lấy được flag:

![](/images/posts/intergalactic-recovery/2026-03-30_00-07.png)

![](/images/posts/intergalactic-recovery/2026-03-30_00-05.png)

**Note:** Nhớ umount ổ đĩa, dừng RAID và giải phóng các `/dev/loop`:

```bash
sudo umount #<path you mount the disk to>
sudo mdadm --stop /dev/md0
sudo losetup -d #<device loop you use>
```

### 3. Solution
1. **Kết quả:** Flag là `HTB{f33ls_g00d_t0_b3_1nterg4l4ct1c_m0st_w4nt3d}`
