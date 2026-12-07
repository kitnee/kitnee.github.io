---
title: "Red Miners"
description: "In the race for Vitalium on Mars, the villainous Board of Arodor resorted to desperate measures, needing funds for their mining attempts. They devised a botnet specifically crafted to mine cryptocurrency covertly. We stumbled upon a sample of Arodor's miner's installer on our server..."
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
* **Given:** một file tên `miner_installer.sh`
* **Description:** Trong cuộc đua giành Vitalium trên Sao Hỏa, hội đồng Arodor độc ác đã phải dùng đến những biện pháp liều lĩnh vì cần kinh phí cho hoạt động khai thác của chúng. Chúng tạo ra một botnet chuyên dụng để đào tiền mã hóa một cách lén lút. Chúng tôi tình cờ tìm thấy một mẫu trình cài đặt miner của Arodor trên server của mình. Nhận thấy tính nghiêm trọng của sự việc, chúng tôi đã mở một cuộc điều tra kỹ lưỡng. Với vai trò người dẫn dắt, ta cần giải mã cơ chế hoạt động bên trong của trình cài đặt này. Phát hiện này là một bước ngoặt, phơi bày mức độ tuyệt vọng của Arodor. Tuy nhiên, cuộc chiến giành Vitalium vẫn tiếp diễn, đòi hỏi chúng ta phải luôn cảnh giác và thích ứng hệ thống phòng thủ mạng để đối phó với các mối đe dọa trong tương lai.
* **Hints:**   
    * Không có gợi ý

## 2. Investigation
### MINING TIME
Nhận được file `.sh`, mình dùng `VSCode` để mở nó ra:

Có một hàm tên là `checkTarget`:

```sh
  EXPECTED_USERNAME="root7654"
  EXPECTED_HOSTNAME_PREFIX="UNZ-"

  CURRENT_USERNAME=$(whoami)
  CURRENT_HOSTNAME=$(hostname)

  if [[ "$CURRENT_USERNAME" != "$EXPECTED_USERNAME" ]]; then
      exit 1
  fi

  if [[ ! "$CURRENT_HOSTNAME" == "$EXPECTED_HOSTNAME_PREFIX"* ]]; then
      exit 1
  fi
```

Đầu tiên, chương trình dùng `whoami` và `hostname` để kiểm tra hai biến này, nếu khác `root7654` hoặc không bắt đầu bằng `UNZ-` thì chương trình sẽ tự động thoát.

Hàm tiếp theo đập vào mắt mình là `cleanEnv` vì nó dùng lệnh Linux để tương tác với các file quan trọng như `/root/.ssh/authorized_keys`, ...:

![](/images/posts/red-miners/2026-03-23_16-20.png)

Kéo xuống thêm một chút, hàm này tìm cách kill rất nhiều process bằng lệnh `pkill` và `ps aux`.
Có thể đọc thêm về nó tại đây: `https://www.linuxhowtos.org/Tips%20and%20Tricks/kill_processes.htm?print=154`.

Ngoài ra còn có một vài lệnh kill trông như sau:
```sh
ps auxf | grep -v grep | grep "mine.moneropool. whecom" | awk '{print $2}' | xargs -I % kill -9 %
  ps auxf | grep -v grep | grep "pool.t00ls.ru" | awk '{print $2}' | xargs -I % kill -9 %
  ps auxf | grep -v grep | grep "xmr.crypto-pool.fr:8080" | awk '{print $2}' | xargs -I % kill -9 %
  ps auxf | grep -v grep | grep "xmr.crypto-pool.fr:3333" | awk '{print $2}' | xargs -I % kill -9 %
  ps auxf | grep -v grep | grep "/tmp/a7b104c270" | awk '{print $2}' | xargs -I % kill -9 %
  ps auxf | grep -v grep | grep "xmr.crypto-pool.fr:6666" | awk '{print $2}' | xargs -I % kill -9 %
  ps auxf | grep -v grep | grep "xmr.crypto-pool.fr:7777" | awk '{print $2}' | xargs -I % kill -9 %
  ps auxf | grep -v grep | grep "xmr.crypto-pool.fr:443" | awk '{print $2}' | xargs -I % kill -9 %
  ps auxf | grep -v grep | grep "stratum.f2pool.com:8888" | awk '{print $2}' | xargs -I % kill -9 %
  ps auxf | grep -v grep | grep "xmrpool.eu" | awk '{print $2}' | xargs -I % kill -9 %
```
Tìm hiểu qua một chút thì mình biết đây là các crypto mining pool, ta không cần hiểu sâu về nó để giải bài này nên cứ để đấy đã, nhưng từ đây ta biết đây là một chương trình đào tiền ảo (crypto mining).

Kéo xuống thêm chút nữa, mình thấy hàm này:
![](/images/posts/red-miners/2026-03-23_16-35.png)

Hàm này có một URL chứa chuỗi base64 `cGFydDI9Il90aDMxcl93NHkiCg==`, và kiểm tra kết nối bằng cách gửi một `HEAD` request ẩn tới `url` đó rồi kiểm tra xem response header có `200 OK` hay không.

Tiếp theo là hàm tên `checkExists:`
![](/images/posts/red-miners/2026-03-23_16-40.png)

Hàm này kiểm tra `MD5 hash` để xác nhận `path` là chính xác, sau đó tạo một thư mục tại `BIN_PATH/$dest` rồi copy `$CHECK_PATH` sang `$BIN_PATH/$dest`. Btw ta tìm thêm được một chuỗi base64 nữa: `X3QwX200cnN9Cg==`.

Sau đó kéo xuống một chút nữa, ta thấy một chuỗi b64 khác được ghi vào file `.bashrc`:
`echo "ZXhwb3J0IHBhcnQ0PSJfdGgzX3IzZF9wbDRuM3R9Ig==" | base64 -d >> /home/$USER/.bashrc`

Và ngay ở dòng cuối cùng của đoạn code, ta tìm được chuỗi b64 cuối cùng là `cGFydDE9IkhUQnttMW4xbmciCg==`:
![](/images/posts/red-miners/2026-03-23_16-49.png)

Giờ để CyberChef làm phần việc của nó:
![](/images/posts/red-miners/2026-03-23_16-53.png)

## 3. Solution
1. **Kết quả:** Flag là `HTB{m1n1ng_th31r_w4y_t0_m4rs_th3_r3d_pl4n3t}`
