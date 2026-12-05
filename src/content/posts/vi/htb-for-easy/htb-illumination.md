---
title: "Illumination"
description: "A Junior Developer just switched to a new source control platform. Can you find the secret token?"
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
* **Given:** một folder tên `Illumination.JS`, bên trong gồm file json `config.json`, script js `bot.js` và thư mục con `.git`
* **Description:** Một Junior Developer vừa chuyển sang một nền tảng quản lý mã nguồn mới. Bạn có thể tìm ra secret token không?
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### COMMITMENT ISSUEEEE
Đầu tiên, mình mở `config.json` trong `VSCode`:

```json
{

	"token": "Replace me with token when in use! Security Risk!",
	"prefix": "~",
	"lightNum": "1337",
	"username": "UmVkIEhlcnJpbmcsIHJlYWQgdGhlIEpTIGNhcmVmdWxseQ==",
	"host": "127.0.0.1"

}
```
Nhưng khi decode bằng CyberChef thì chỉ ra một dòng cảnh báo: `Red Herring, read the JS carefully`.

Nên mình mở `bot.js` ra đọc, ở cuối script có một dòng đập vào mắt mình:

```js
client.login(Buffer.from(config.token, 'base64').toString('ascii')) //Login with secret token
```

Dòng này sẽ lấy giá trị token từ file `config.json` ở trên. Nhưng nhìn lại file config, ta thấy token thật đã bị thay bằng dòng thông báo: `Replace me with token when in use! Security Risk!`

Giờ ta cần tìm token bị ẩn đó. Nhớ thư mục `.git` không? Thư mục này chỉ được tạo khi tác giả dùng Git để quản lý phiên bản (version control) theo dõi quá trình làm việc. `Git` ghi lại toàn bộ thay đổi của project sau mỗi lệnh commit. Việc thư mục này xuất hiện ở đây gợi ý mạnh rằng tác giả đã sửa đổi gì đó so với file ban đầu.

Các thay đổi này được ghi trong file tên `HEAD`, ta dễ dàng thấy đường dẫn của nó tại `.git\logs\HEAD`. Chạy `strings` trên file này xem chuyện gì đã xảy ra:

![](/images/posts/illumination/2026-03-27_01-29.png)

Như bạn thấy, có một commit message ghi rằng tác giả đã xóa unique token vì nó là rủi ro bảo mật. Điều này xác nhận giả thuyết của ta về việc file đã bị chỉnh sửa.

Vậy làm sao để xem khác biệt giữa phiên bản đó và file hiện tại? Git xử lý việc này rất tốt. Nếu có commit id, bạn chỉ cần chạy:
```bash
git diff <commit_id>
```
để xem sự khác nhau giữa phiên bản mới nhất và phiên bản ở commit đó. Theo ảnh trên, ta thấy tác giả đã đổi token từ commit id `c9e94d1a85dc5db6fe95bf94b1953ffb328e6780` sang ` 441981f5e5eb82cccde5657c3ef77d643eb42da1`. Do đó ta cần kiểm tra phiên bản `c9e94d1a85dc5db6fe95bf94b1953ffb328e6780`:

```bash
git diff c9e94d1a85dc5db6fe95bf94b1953ffb328e6780
```

![](/images/posts/illumination/2026-03-27_01-31.png)

Sau khi nhấn enter để xem các thay đổi trong `config.json`, ta sẽ thấy một chuỗi token base64. Decode nó ra là có flag.

### 3. Solution
1. **Kết quả:** Flag là `HTB{v3rsi0n_c0ntr0l_am_I_right?}`
