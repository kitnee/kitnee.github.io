---
title: "TrueSecrets"
description: "Our cybercrime unit has been investigating a well-known APT group for several months. The group has been responsible for several high-profile attacks on..."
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
* **Given:** một file memory dump tên `TrueSecrets.raw`.
* **Description:** Đơn vị phòng chống tội phạm mạng của chúng tôi đã điều tra một nhóm APT khét tiếng suốt nhiều tháng. Nhóm này đứng sau nhiều vụ tấn công lớn nhắm vào các tổ chức doanh nghiệp. Điều thú vị ở vụ này là chúng đã tự phát triển một command & control server riêng. May mắn là đơn vị của chúng tôi đã đột kích được vào nhà của thủ lĩnh nhóm APT và chụp lại memory capture máy tính của hắn khi máy vẫn đang bật. Hãy phân tích bản capture này để tìm mã nguồn của server đó.
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### TRUE SECRETS
Đề cho ta một file memory dump, dùng `Volatility` để phân tích.
  * **Note:** Phiên bản mình dùng trong bài này là Volatility 3.

Đầu tiên, mình chạy `windows.psscan` để quét dấu vết các tiến trình:

![](/images/posts/truesecrets/2026-03-26_19-05.png) 

Như bạn thấy, có 2 tiến trình đập vào mắt mình là `TrueCrypt.exe` và `7zFM.exe`. Trước tiên tập trung vào `7z` xem attacker định giải nén file zip nào. Mình chạy lệnh `windows.cmdline`:

![](/images/posts/truesecrets/2026-04-02_17-02.png)

Ta thấy attacker dùng `7z` để giải nén một file khả nghi tên `backup_development.zip`. Ở đây mình chạy lệnh `windows.filescan` kết hợp `grep` để lấy `Offset` của file này:

![](/images/posts/truesecrets/2026-04-02_17-05.png)

Sau khi có offset, ta dump file này về máy để kiểm tra tiếp. Mình thử `--virtaddr` nhưng không ra gì, chuyển sang `--physaddr` thì extract file thành công:

![](/images/posts/truesecrets/2026-04-02_17-07.png)

Ta xóa file cache đi rồi đổi tên file còn lại bằng cách bỏ đuôi `data` để được `backup_development.zip`. Sau khi giải nén, ta thu được một file tên `development.tc`. Đuôi `.tc` cho biết đây là file tạo bởi `TrueCrypt`, khớp hoàn toàn với việc tiến trình này xuất hiện trong `psscan`.

Tìm hiểu qua về TrueCrypt thì chương trình này cho phép tạo ổ đĩa ảo được mã hóa, đồng thời dùng các thuật toán mã hóa mạnh như AES-256, ...

Mình cài TrueCrypt rồi thử load file `development.tc`, nhưng nó đòi mật khẩu:

![](/images/posts/truesecrets/2026-04-02_21-57.png)

Vì mình chỉ có file raw dump, mình đi tìm hiểu và xác nhận TrueCrypt lưu mật khẩu chưa mã hóa trong RAM khi ổ đĩa đang được mount, bạn có thể xem thêm tại link này: [Memory Dump Files](https://www.truecrypt.org/docs/memory-dump-files):

![](/images/posts/truesecrets/2026-03-26_18-46.png)

Do đó ta có thể trích xuất mật khẩu TrueCrypt bằng `windows.truecrypt.Passphrase`:

![](/images/posts/truesecrets/2026-04-02_21-10.png)

![](/images/posts/truesecrets/2026-03-26_19-04_1.png)

Dùng mật khẩu `X2Hk2XbEJqWYsh8VdbSYg6WpG9g7` vừa lấy được để mở file `tc`, cuối cùng ta cũng mount được ổ đĩa lên máy:

![](/images/posts/truesecrets/2026-04-02_21-43.png)

Bên trong ổ đĩa là một script `C#` và một thư mục tên `sessions`:
```c#
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Security.Cryptography;

class AgentServer {
  
    static void Main(String[] args)
    {
        var localPort = 40001;
        IPAddress localAddress = IPAddress.Any;
        TcpListener listener = new TcpListener(localAddress, localPort);
        listener.Start();
        Console.WriteLine("Waiting for remote connection from remote agents (infected machines)...");
    
        TcpClient client = listener.AcceptTcpClient();
        Console.WriteLine("Received remote connection");
        NetworkStream cStream = client.GetStream();
    
        string sessionID = Guid.NewGuid().ToString();
    
        while (true)
        {
            string cmd = Console.ReadLine();
            byte[] cmdBytes = Encoding.UTF8.GetBytes(cmd);
            cStream.Write(cmdBytes, 0, cmdBytes.Length);
            
            byte[] buffer = new byte[client.ReceiveBufferSize];
            int bytesRead = cStream.Read(buffer, 0, client.ReceiveBufferSize);
            string cmdOut = Encoding.ASCII.GetString(buffer, 0, bytesRead);
            
            string sessionFile = sessionID + ".log.enc";
            File.AppendAllText(@"sessions\" + sessionFile, 
                Encrypt(
                    "Cmd: " + cmd + Environment.NewLine + cmdOut
                ) + Environment.NewLine
            );
        }
    }
    
    private static string Encrypt(string pt)
    {
        string key = "AKaPdSgV";
        string iv = "QeThWmYq";
        byte[] keyBytes = Encoding.UTF8.GetBytes(key);
        byte[] ivBytes = Encoding.UTF8.GetBytes(iv);
        byte[] inputBytes = System.Text.Encoding.UTF8.GetBytes(pt);
        
        using (DESCryptoServiceProvider dsp = new DESCryptoServiceProvider())
        {
            var mstr = new MemoryStream();
            var crystr = new CryptoStream(mstr, dsp.CreateEncryptor(keyBytes, ivBytes), CryptoStreamMode.Write);
            crystr.Write(inputBytes, 0, inputBytes.Length);
            crystr.FlushFinalBlock();
            return Convert.ToBase64String(mstr.ToArray());
        }
    }
}
```
Mình tập trung hoàn toàn vào hàm `Encrypt`. Nó dùng một thuật toán mã hóa cũ là `DES`, attacker cũng hardcode sẵn `key` = `AKaPdSgV` và `iv` = `QeThWmYq` ngay trong code. Sau khi mã hóa payload, hàm này chuyển kết quả sang chuỗi base64.

Trong hàm `Main`, khi nạn nhân thiết lập kết nối, nó tạo một session ID và tạo file `.log.enc` để lưu các lệnh và output đã mã hóa.

Trong thư mục `sessions` ta thấy có 3 file như vậy, giờ chạy `strings` trên 3 file `.log.enc` đó để lấy payload đã mã hóa:

![](/images/posts/truesecrets/2026-04-02_21-44.png)

Dùng CyberChef với đúng recipe ta dễ dàng giải mã ra payload:

![](/images/posts/truesecrets/2026-03-26_19-03.png)

### 3. Solution
1. **Kết quả:** Flag là `HTB{570r1ng_53cr37_1n_m3m0ry_15_n07_g00d}`
