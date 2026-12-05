---
title: "Stonks"
description: "A major real estate and development corporation is under investigation for large-scale financial fraud. The company allegedly inflated revenues and concealed..."
pubDate: 2026-09-08
lang: vi
category: writeup
ctf: "HTB Sherlock"
difficulty: "Insane"
tags:
  - "Writeup"
  - "DFIR"
  - "HTB"
  - "Sherlock"
cover: "/images/covers/stonks.png"
---

## 1. Description
* **Given:** một logical image `evidence.ad1` được thu thập bằng `FTK Imager`. 
* **Description:** A major real estate and development corporation is under investigation for large-scale financial fraud. The company allegedly inflated revenues and concealed massive debt in order to secure bank loans and push through a stock exchange listing. Public reports painted a picture of strong growth, but the truth tells otherwise. Law enforcement has seized a corporate server believed to store critical documents. However, investigators suspect that the original financial statements reflecting the company's real losses were deleted in an attempt to cover up the fraud. As a digital forensics specialist, your mission is to recover the missing file and bring the hidden truth to light.
* **Hints:**
    * Không có hint.
* **Difficulty:** Insane 

## 2. Investigation
### A Quick Glance
Kích thước file là `174,250KB`. Mình mở file bằng `FTK Imager`:

![](/images/posts/stonks/pic1.png)

Image này cho thấy có hai phân vùng NTFS:
* Partition 2 [40095MB]: NONAME [NTFS] (chứa các thư mục gốc của ổ `C:\` trên Windows).
* Partition 3 [512MB]: Data [NTFS] (chứa dữ liệu các phòng ban như HR, IT, Finance, v.v., cùng với một thư mục đặc biệt tên `System Volume Information`).

Ban đầu mình phân tích Partition 3. Bên trong hầu hết các thư mục, phần lớn các entry (ngoại trừ `$I30`) đều xuất hiện theo cặp: file gốc và một entry `.FileSlack` tương ứng:

> **File Slack:** Phần byte chưa sử dụng nằm giữa logical EOF của file và điểm cuối của cluster cuối cùng được cấp phát cho nó. Các byte này không thuộc nội dung logic của file, nhưng vẫn có thể chứa dữ liệu còn sót lại từ các hoạt động filesystem trước đó. Ta có thể đọc thêm tại đây: [File Slack](https://www.networkintelligence.ai/blogs/file-slack-vs-ram-slack-vs-drive-slack/).

Nhưng đó chưa phải trọng tâm. Điều thú vị là đối với tất cả các file bình thường, cột `File Type` đều là `Reparse Point`, và nội dung file không còn được lưu trong các file stream gốc nữa:

![](/images/posts/stonks/pic2.png)

![](/images/posts/stonks/pic3.png)

![](/images/posts/stonks/pic4.png)

Kết hợp thông tin này với thư mục `System Volume Information` mà ta thấy ngay từ đầu, chúng ta có thể kết luận tính năng `Windows Server Data Deduplication` đang được bật trên máy này.

### NTFS Data Deduplication
**NTFS Data Deduplication:** Windows Server Data Deduplication giúp giảm dung lượng lưu trữ bằng cách chia file thành các chunk có kích thước biến thiên, lưu các chunk duy nhất vào `ChunkStore` bên dưới `System Volume Information`, và thay thế các file đã tối ưu bằng một reparse point tag chứa metadata cho phép Windows ánh xạ file logic ngược lại các chunk cần thiết để tái tạo file đó:

```text
|-- System Volume Information
    |-- Dedup
        |-- State            (metadata runtime/trạng thái của dedup)
        |-- Settings         (cấu hình và chính sách dedup)
        |-- Logs             (log và metadata khôi phục)
        |-- ChunkStore       (metadata và dữ liệu vật lý cho các file đã tối ưu)
            |-- {GUID}.ddp 
                |-- Stream   (stream map: ánh xạ các file stream logic tới các chunk của chúng)
                |-- Hotspot  (bản sao của các chunk được tham chiếu nhiều để tăng độ bền vững)
                |-- Data     (các chunk container chứa dữ liệu deduplicated thực tế)
```

Mặc dù cơ chế là giống nhau, cấu trúc dùng để lưu các chunk đã thay đổi qua các phiên bản Windows Server khác nhau kể từ khi xuất hiện lần đầu ở `Windows Server 2012 R2 / 2012`. Do đó trước tiên chúng ta cần xác định phiên bản server này. Ta có thể tìm thông tin đó trong registry hive `SOFTWARE`.

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`:

![](/images/posts/stonks/pic5.png)

Key `ProductName` là `Windows Server 2012 R2 Datacenter`. Ta có thể đọc thêm về tính năng này tại [Microsoft - Data Deduplication Overview (Windows Server 2012 R2 and 2012)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/hh831602(v=ws.11)). Đó là một vài bước kiểm tra ban đầu; giờ hãy chuyển sang các câu hỏi.

### Tasks
#### Data Deduplication Configuration
##### Task 1
```text
When was the Windows Data Deduplication feature first installed on the system?
```

Có một vài cách để cài đặt tính năng này: thông qua `PowerShell` hoặc giao diện `Server Manager`.

Ban đầu mình kiểm tra `Windows PowerShell.evtx` và `Microsoft-Windows-PowerShell/Operational.evtx`, nhưng cả hai đều không có thông tin cần tìm. Vì vậy file log tiếp theo mình dùng là `System.evtx`:

> **System:** Log `System.evtx` ghi lại các hoạt động của hệ điều hành và dịch vụ. Event `7045` từ `Service Control Manager` chứa thông tin về việc cài đặt các dịch vụ mới trên hệ thống.

Bằng cách lọc event `7045` hoặc tìm kiếm `Data Deduplication`, chúng ta có thể xác định timestamp của sự kiện đầu tiên được ghi nhận khi tính năng này được cài đặt trên server:

![](/images/posts/stonks/pic6.png)

Tuy nhiên, bài yêu cầu đáp án ở múi giờ UTC. Ta có thể lấy giá trị này từ phần XML view của event:

![](/images/posts/stonks/pic7.png)

Vậy đáp án là: `2025-09-18 09:56:40`.

##### Task 2 & Task 5
```text
How many bytes of disk space were saved after the first optimization job was completed by Data Deduplication?

How many files have been optimized by Data Deduplication?
```

Từ bài viết [Running Data Deduplication](https://learn.microsoft.com/en-us/windows-server/storage/data-deduplication/run), mình biết rằng thông tin về các Data Deduplication job được ghi lại trong log `Microsoft-Windows-Deduplication/Operational`. Tuy nhiên, nếu ta mở log này trên một máy không cài sẵn tính năng Data Deduplication, Event Viewer sẽ không thể hiển thị nội dung event text:

![](/images/posts/stonks/pic8.png)

Vì vậy mình đã dựng một máy ảo `Windows Server 2012 R2`. Ta có thể tải file ISO từ Microsoft [tại đây](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2012-r2). Sau vài bước thiết lập, mình mở `Microsoft-Windows-Deduplication/Operational.evtx` trong Event Viewer:

![](/images/posts/stonks/pic9.png)

Hình trên cho thấy event ID `6153` (Optimization job completed) sớm nhất vào lúc `2025-09-18 10:11:07 UTC`. Thời gian chạy của job là 3 giây, hoàn toàn khớp vì event ID `6148` (Optimization job started) trước đó được ghi nhận lúc `2025-09-18 10:11:04 UTC`, và `Saved space` là `6805707` bytes.

##### Task 5
Dùng chính file log đó, mình kiểm tra job hoàn tất gần nhất. Tại thời điểm đó, tổng số file đã được tối ưu là `168`. Một side note là `Optimized files count` mang tính cộng dồn; nó không thể hiện số file được tối ưu riêng trong job đó mà là tổng số file đã tối ưu được ghi nhận tính tới thời điểm đó:

![](/images/posts/stonks/pic10.png)

Vậy đáp án cho Task 2 là `6805707`, và đáp án cho Task 5 là `168`.

##### Task 3
```text
When was Data Deduplication most recently re-enabled on volume D:?
```

Lúc đầu, mình nghĩ đáp án là timestamp bắt đầu của job gần nhất nên tiếp tục dùng file log từ câu trước, ra `2025-09-20 05:45:05`, nhưng đó không phải đáp án.

Vì vậy mình tìm kiếm trên Internet và thấy bài viết này: [Backup and Restore of Data Deduplication-Enabled Volumes](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/dedup/backup-and-restore-of-data-deduplication-enabled-volumes). Microsoft cho biết cấu hình Data Deduplication của một volume được lưu tại `\System Volume Information\Dedup\Settings\*`:

![](/images/posts/stonks/pic11.png)

Bên trong thư mục này, mình tìm thấy `dedupConfig.01.xml` và `dedupConfig.02.xml`. Cả hai file đều chứa cùng một giá trị `changeTime`:

```xml
<property name="changeTime" type="VT_UI8" value="134028128759740533" />
```

![](/images/posts/stonks/pic12.png)

Con số này biểu thị lần thay đổi gần nhất đối với cấu hình dedup trên volume, tương ứng với thao tác bật lại (re-enable) gần nhất. Giá trị được lưu dưới dạng Windows FILETIME. Dùng CyberChef để chuyển đổi, mình thu được `Sat 20 September 2025 03:34:35 UTC`, tức là `2025-09-20 03:34:35` theo định dạng đáp án:

![](/images/posts/stonks/pic13.png)

Vậy đáp án là: `2025-09-20 03:34:35`.

##### Task 4
```text
List all file extensions that are not optimized by Data Deduplication in alphabetical order.
```

Mình tiếp tục kiểm tra `dedupConfig.01.xml` và thấy hai thuộc tính đáng chú ý:

```xml
<property name="excludeFileExtensions" type="VT_BSTR" value="mp4|avi|iso|bak|tif" /> 
<property name="excludeFileExtensionsDefault" type="VT_BSTR" value="edb|jrs" />
```

Tổng cộng có 7 phần mở rộng file bị loại trừ khỏi quá trình tối ưu hóa của dedup. Sau khi sắp xếp theo thứ tự bảng chữ cái, mình thu được đáp án (phải thêm dấu cách sau mỗi dấu phẩy).

Vậy đáp án là: `avi, bak, edb, iso, jrs, mp4, tif`.

##### Task 6
```text
When is the next Throughput Optimisation job scheduled to run?
```

> **Scheduled Tasks:** Định nghĩa của các task được lưu dưới dạng file XML trong `C:\Windows\System32\Tasks`. Trigger, lịch chạy, câu lệnh và trạng thái bật/tắt của chúng có thể kiểm tra trực tiếp từ các file này.

Các Data Deduplication job được triển khai thông qua scheduled task tại `Windows\System32\Tasks\Microsoft\Windows\Deduplication`. Theo [bài viết này](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/hh831434%28v%3Dws.11%29) của Microsoft, có ba lịch chạy được cấu hình mặc định: `Background Optimization`, `Weekly Garbage Collection` và `Weekly Scrubbing`, đồng thời có thể cấu hình thêm tối đa 2 lịch `Throughput Optimization`:

![](/images/posts/stonks/pic14.png)

Đó là lý do mình kiểm tra `Windows\System32\Tasks\Microsoft\Windows\Deduplication\ThroughputOptimization`:

![](/images/posts/stonks/pic15.png)

Như ta có thể thấy, nội dung file cho thấy một trigger hằng tuần đang bật, được lên lịch vào mỗi thứ Năm lúc `06:50:00`. Vì trigger này bắt đầu có hiệu lực từ `2025-09-20`, rơi vào thứ Bảy (như CyberChef đã hiển thị ở Task 3), nên thứ Năm kế tiếp sẽ là `2025-09-25`.

Vậy đáp án là: `2025-09-25 06:50:00`.

#### Master File Table
##### Task 7
```text
What is the name of the financial report that was recently deleted in an attempt to cover up criminal activity?
```

Mình giải ba task tiếp theo bằng file `$MFT`.

>  **Master File Table (MFT):** `$MFT` là file metadata cốt lõi của một phân vùng NTFS. Mỗi file và thư mục được biểu diễn bởi một MFT record chứa các thuộc tính như tên file, timestamp, thông tin dữ liệu và trạng thái cấp phát. Ngay cả sau khi file bị xóa, MFT record của nó vẫn có thể tồn tại cho đến khi bị ghi đè tái sử dụng, cho phép các công cụ khôi phục thông tin về file đã xóa.

Vì mô tả Task 7 nhắc tới một báo cáo tài chính, hiển nhiên mình kiểm tra thư mục `Finance`. Bên trong có thư mục tên `Reports` chứa toàn bộ tài liệu từ `Q1`, `Q2`, `Q3`, `Q4` và `Annual`, nhưng chỉ có duy nhất một file bị xóa: `Finance\Reports\Annual\Internal Consolidated Financial Statements 2024.docx`:

![](/images/posts/stonks/pic16.png)

Để kiểm tra xem file có thực sự bị xóa hay không, mình dùng công cụ `MFTExplorer` của Eric Zimmerman:

![](/images/posts/stonks/pic17.png)

Ở thời điểm này, chúng ta chưa thể xem nội dung file để xác nhận liệu việc xóa nó có thực sự nhằm che giấu hành vi phạm tội như mô tả hay không, nhưng đây là báo cáo tài chính duy nhất bị xóa, nên như vậy là đủ.

Vậy đáp án là: `Internal Consolidated Financial Statements 2024.docx`.

##### Task 8
```text
What is the MFT entry number of that report file?
```

Chúng ta đã tìm thấy đáp án ngay ở task trước.

Vậy đáp án là: `46`.

##### Task 9
```text
List all the FILE_ATTRIBUTE flags that are set on the report file. Submit answer in ascending order based on the hex value of each flag.
```

> **NTFS Attributes:** Một MFT record có nhiều NTFS attribute, mỗi attribute được định danh bằng mã loại (type code) riêng. Ví dụ, `$STANDARD_INFORMATION` là `0x10`, `$FILE_NAME` là `0x30`, `$DATA` là `0x80`. Các attribute này mô tả những phần khác nhau trong metadata và nội dung của file. Ta có thể xem thêm các hằng số tại đây: [NTFS Attributes](https://learn.microsoft.com/en-us/windows/win32/devnotes/attribute-record-header)

> **FILE_ATTRIBUTE:** Các cờ `FILE_ATTRIBUTE_*` được lưu bên trong attribute `$STANDARD_INFORMATION` của một MFT record. Các cờ này mô tả đặc tính của file và có thể được bật đồng thời nhiều cờ. Mỗi cờ có một giá trị hex định sẵn, chẳng hạn `FILE_ATTRIBUTE_READONLY (0x1)`, `FILE_ATTRIBUTE_NORMAL (0x80)`, v.v. Ta có thể xem thêm các hằng số tại đây: [Microsoft - File Attribute Constants](https://learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants).

Trong attribute `$STANDARD_INFORMATION`, chúng ta thấy có 3 file attribute được liệt kê cho file này: `Archive|SparseFile|ReparsePoint`:

![](/images/posts/stonks/pic18.png)

Dựa vào tài liệu Microsoft ở trên, mình thấy chúng đã được sắp xếp sẵn theo thứ tự tăng dần giá trị hex: `FILE_ATTRIBUTE_ARCHIVE (0x20)`, `FILE_ATTRIBUTE_SPARSE_FILE (0x200)` và `FILE_ATTRIBUTE_REPARSE_POINT (0x400)`.

Vậy đáp án là: `FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_REPARSE_POINT`.

##### Task 10
```text
At what offset in the $MFT file does the $REPARSE_POINT attribute of the report begin? (Answer as an 8-digit hexadecimal offset, prefixed with 0x)
```

Từ chính tài liệu ở Task 9, mình biết attribute `$REPARSE_POINT` có type code là `0xC0`. Mình cũng tìm thấy tài liệu [Reparse Tags](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/c8e77b37-3909-4fe6-a4ea-2b9d423b1ee4). Tài liệu nêu rõ mỗi reparse point chứa một tag xác định chủ sở hữu của nó. Với data dedup, tag này là `IO_REPARSE_TAG_DEDUP` có giá trị `0x80000013`; ở dạng little-endian, nó là `13 00 00 80`.

Vậy chúng ta chỉ cần tìm chuỗi byte này bên trong MFT entry 46:

![](/images/posts/stonks/pic20.png)

Trong bài này nó bắt đầu tại offset `0x1C8`. Công cụ cho thấy attribute này là resident và nội dung của nó bắt đầu tại offset `0x18` tính từ đầu attribute, nghĩa là `$REPARSE_POINT attribute start + 0x18 = IO_REPARSE_TAG_DEDUP`, do đó:

```math
\text{REPARSE\_POINT attribute start} = \text{IO\_REPARSE\_TAG\_DEDUP} - 0\text{x}18 = 0\text{x}1\text{C}8 - 0\text{x}18 = 0\text{x}1\text{B}0
```

Kiểm tra chéo lại, các byte tại `0x1B0` bắt đầu bằng `C0 00 00 00`, đúng với type code của attribute `$REPARSE_POINT`. Nhưng đó mới chỉ là offset của attribute trong bản thân entry, chứ chưa phải trong toàn bộ file `$MFT`. Mỗi MFT entry có kích thước `1024` = `0x00000400` bytes, và số thứ tự entry của file DOCX là `46` = `0x2E`, nên offset cuối cùng là:

```math
0\text{x}00000400 * 0\text{x}2\text{E} + 0\text{x}1\text{B}0 = 0x0000\text{B}9\text{B}0
```

Vậy đáp án là: `0x0000B9B0`.

Nghe có vẻ khá đơn giản. Nhưng hãy xem cơ chế thực sự bên dưới và cách công cụ thực hiện điều đó. Qua tài liệu về NTFS attribute, mình biết mỗi cấu trúc `ATTRIBUTE_RECORD_HEADER` bắt đầu bằng `TypeCode` và `RecordLength`. `TypeCode` xác định loại attribute, còn `RecordLength` cho biết kích thước của attribute record hiện tại:

```c++
typedef struct _ATTRIBUTE_RECORD_HEADER {
  ATTRIBUTE_TYPE_CODE TypeCode;
  ULONG               RecordLength;
...
}
```

Hơn nữa, từ tài liệu [FILE_RECORD_SEGMENT_HEADER](https://learn.microsoft.com/en-us/windows/win32/devnotes/file-record-segment-header), ta biết rằng:

```c++
typedef struct _FILE_RECORD_SEGMENT_HEADER {
  MULTI_SECTOR_HEADER   MultiSectorHeader;
  ULONGLONG             Reserved1;
  USHORT                SequenceNumber;
  USHORT                Reserved2;
  USHORT                FirstAttributeOffset;
  ...
}
```

`FirstAttributeOffset` cho chúng ta biết NTFS attribute đầu tiên bắt đầu ở đâu tính từ đầu MFT record. Nhờ đó, ta có thể đọc `TypeCode` của attribute hiện tại, rồi nhảy thêm một đoạn bằng `RecordLength` để tới attribute kế tiếp.

Với các resident attribute, chính cấu trúc `ATTRIBUTE_RECORD_HEADER` đó còn chứa `ValueOffset`, trỏ tới nội dung thực sự của attribute tính từ đầu attribute record đó:

```c++
struct {
      ULONG  ValueLength;
      USHORT ValueOffset;
      UCHAR  Reserved[2];
    } Resident;
```

```mermaid
flowchart TB
    RP["REPARSE_POINT attribute"]

    subgraph ARH["ATTRIBUTE_RECORD_HEADER: dạng resident"]
        direction LR
        H00["+0x00 TypeCode: 4 bytes"]
        H04["+0x04 RecordLength: 4 bytes"]
        H08["+0x08 FormCode: 1 byte"]
        H09["+0x09 NameLength: 1 byte"]
        H0A["+0x0A NameOffset: 2 bytes"]
        H0C["+0x0C Flags: 2 bytes"]
        H0E["+0x0E Instance: 2 bytes"]
        H10["+0x10 ValueLength: 4 bytes"]
        H14["+0x14 ValueOffset: 2 bytes"]
        H16["+0x16 Reserved: 2 bytes"]
        H00 --> H04 --> H08 --> H09 --> H0A --> H0C --> H0E --> H10 --> H14 --> H16
    end

    subgraph VALUE["Giá trị resident tại attribute + ValueOffset"]
        direction LR
        V00["+0x00 ReparseTag: 4 bytes, giá trị 0x80000013"]
        V04["+0x04 ReparseDataLength: 2 bytes"]
        V06["+0x06 Reserved: 2 bytes"]
        V08["+0x08 Dữ liệu reparse riêng của Dedup"]
        V00 --> V04 --> V06 --> V08
    end

    RP --> ARH
    ARH -->|ValueOffset trỏ tới| VALUE

    classDef metadata fill:#e1d5e7,stroke:#9673a6,color:#000
    classDef pointer fill:#d5e8d4,stroke:#82b366,color:#000
    class H10,H16 metadata
    class H14 pointer
```

Vì vậy, để xác định `$REPARSE_POINT`, mình có thể bắt đầu từ attribute đầu tiên của MFT entry 46, đọc type code của từng attribute và tiếp tục nhảy theo giá trị `RecordLength` cho đến khi gặp type code `0xC0`. Cơ chế bên dưới có thể tái hiện lại bằng script sau:

```py
import struct

mft_file = "$MFT"
mft_entry = 46
mft_record_size = 0x400

with open(mft_file, "rb") as f:
    record_offset = mft_entry * mft_record_size
    f.seek(record_offset)
    record = f.read(mft_record_size)

first_attr_offset = struct.unpack_from("<H", record, 0x14)[0]
offset = first_attr_offset

while offset < mft_record_size:
    type_code = struct.unpack_from("<I", record, offset)[0]

    if type_code == 0xFFFFFFFF:
        break

    record_length = struct.unpack_from("<I", record, offset + 0x04)[0]

    print(
        f"TypeCode=0x{type_code:02X}, "
        f"RelativeOffset=0x{offset:X}, "
        f"Length=0x{record_length:X}"
    )

    if type_code == 0xC0:
        absolute_offset = record_offset + offset
        form_code = record[offset + 0x08]

        if form_code == 0:
            value_offset = struct.unpack_from("<H", record, offset + 0x14)[0]
            reparse_tag = struct.unpack_from(
                "<I", record, offset + value_offset
            )[0]

            print(f"$REPARSE_POINT found at: 0x{absolute_offset:08X}")
            print(f"ValueOffset: 0x{value_offset:X}")
            print(f"ReparseTag: 0x{reparse_tag:08X}")
        break

    if record_length == 0:
        break

    offset += record_length
```

![](/images/posts/stonks/pic21.png)

#### Data Deduplication structure & Rehydrate
##### Task 11
```text
After the report was optimized by Data Deduplication, into how many chunks was its data divided?
```

Từ những thông tin đã nêu ở đầu bài writeup, chúng ta biết dữ liệu thực tế của file được lưu dưới dạng các chunk, trong khi `ChunkStore\{GUID}.ddp\Stream\` chứa metadata mô tả cách các chunk đó được ánh xạ ngược lại file logic. Trong bài này chỉ có duy nhất `{6F89FF76-AE45-4802-BD0E-4075177C075F}.ddp`, nhưng trên thực tế có thể có nhiều hơn một. Nếu gặp trường hợp đó, ta có thể kiểm tra GUID nằm trong MFT entry ngay sau `IO_REPARSE_TAG_DEDUP`:

![](/images/posts/stonks/pic22.png)

Nhưng làm sao chúng ta tìm được nơi lưu chunk metadata của riêng file này bên trong `Stream\`?

Mình tìm thấy một bài báo rất hay từ DFRWS EU 2017: [Forensic Analysis of Deduplicated File Systems](https://dfrws.org/sites/default/files/session-files/2017_EU_paper_forensic_analysis_of_deduplicated_file_systems.pdf). Bài báo thực hiện phân tích cấp thấp đối với Windows Server 2012 Data Deduplication và mô tả mối liên hệ giữa `$REPARSE_POINT`, Stream container và Data container.

Theo bài báo, `$REPARSE_POINT` của một dedup file chứa nhiều giá trị quan trọng. Bên cạnh kích thước file gốc và ChunkStore GUID, còn có một `stream header` dài 30 byte tại relative offset `0x78`. Tuy nhiên, trong image Windows Server 2012 R2 này, mình có thể xác nhận chuỗi byte này dài 32 byte. Giá trị này định danh stream thuộc về đúng file đó bên trong Stream container:

![](/images/posts/stonks/pic23.png)

Vì attribute bắt đầu tại `0x1B0`, chuỗi hex ta cần tìm sẽ nằm tại `0x228`, và giá trị của nó là `F0973CBB3C2B95864EE8409F58687917C2B1865E0175731E6895F7808C867D19`:

![](/images/posts/stonks/pic24.png)

Điều này cho ta một pivot tốt hơn nhiều so với việc mò qua toàn bộ các cấu trúc `Smap`. Thay vào đó, ta có thể trích xuất trực tiếp stream header từ `$REPARSE_POINT` của báo cáo và tìm đúng chuỗi byte đó ở bên trong.

Bài báo cũng giải thích rằng một stream `.ccc` container chứa một số cấu trúc nội bộ:

```text
Cthr    -> container/file header
Rrtl    -> bảng redirect
Ckhr    -> stream map entry
```

Một `Ckhr` entry bắt đầu bằng magic bytes `43 6B 68 72` và chứa stream header tại relative offset `0x38`. Do đó, nếu tìm thấy giá trị 32 byte trích xuất từ `$REPARSE_POINT` bên trong một stream container, điểm bắt đầu của `Ckhr` entry tương ứng sẽ nằm trước nó `0x38` bytes.

![](/images/posts/stonks/pic25.png)

Vì vậy, mình dùng một script để tìm kiếm stream header trích xuất từ `$REPARSE_POINT` của báo cáo trên các stream container:

```py
import os

dir = r"./Dedup/ChunkStore/{6F89FF76-AE45-4802-BD0E-4075177C075F}.ddp/Stream"
header = bytes.fromhex("F0973CBB3C2B95864EE8409F58687917C2B1865E0175731E6895F7808C867D19")

for name in os.listdir(dir):
    if not name.endswith(".ccc"):
        continue

    path = os.path.join(dir, name)
    with open(path, "rb") as f:
        data = f.read()

    pos = data.find(header)
    if pos == -1:
        continue

    ckhr_offset = pos - 0x38

    print(f"[+] Stream header found in: {path}")
    print(f"[+] Stream header offset: 0x{pos:X}")
    print(f"[+] Expected Ckhr offset: 0x{ckhr_offset:X}")
```

![](/images/posts/stonks/pic26.png)

Script đã định vị được `Ckhr` entry khớp trong `Stream/00010000.00000001.ccc` tại offset `0x5260`. Ta có thể xác nhận lại:

![](/images/posts/stonks/pic27.png)

Giờ ta có thể kiểm tra cấu trúc của `Ckhr` entry này. Từ thông tin trong bài báo và quan sát của riêng mình, mỗi `Ckhr` entry có thể chia thành 2 phần, hãy gọi chúng là `control block` và `chunk block`. `control block` luôn bắt đầu tại `Ckhr offset + 0x30`, và mỗi block đầy đủ luôn dài 64 bytes. Điều này có nghĩa là các `chunk block` sẽ xuất hiện tại `Ckhr offset + 0x70`, `Ckhr offset + 0xB0`, v.v., tùy vào số lượng chunk mà file được chia thành:

* `control block` chứa chuỗi 32 byte, signature `Smap` (`53 6D 61 70`), và chuỗi byte `01 04 04 01`:

```c++
struct control_block {
      uint8_t  zero[8];
      uint8_t  stream_header[32];
      uint8_t  unknown[16];
      uint8_t  smap_prefix[8];
    };
```

* Như mình đã nói trước đó, số lượng `chunk block` có thể thay đổi; một `Ckhr` entry có thể chứa nhiều `chunk block`. Bài báo cũng cho biết `offset + 0x00` của một `chunk block` chứa số thứ tự `Ckhr` (ordinal), tăng cộng dồn qua tất cả các `Ckhr` entry. Tại `offset + 0x08` là offset bên trong Data `.ccc` container được xác định tại offset `0x0C` (bài báo không đề cập điều này, nhưng mình đã xác nhận rằng `offset + 0x0C` chỉ định chunk container, nên nó đi thành cặp với `0x08` để định vị đúng Data `Ckhr`). Tại `offset + 0x10` là tổng độ dài payload cộng dồn, tại `offset + 0x18` là một chuỗi 32 byte (các tác giả DFRWS đoán đây là SHA-256 hash, nhưng trong trường hợp này nó không khớp), và tại `offset + 0x38` là độ dài của chunk payload.

```c++
struct chunk_block {
    uint32_t ckhr_ordinal;
    uint32_t unknown;
    uint32_t data_ckhr_offset;
    uint32_t data_container;
    uint64_t cumulative_end;
    uint8_t  chunk_id[32];
    uint64_t chunk_length;
    };
```

Hãy kiểm chứng điều này:

![](/images/posts/stonks/pic28.png)

Từ hình trên, chúng ta thu được thông tin sau về file báo cáo:

```text
Chunk block 1:
- sequence_number       = 7
- data_ckhr_offset      = 0x06CE20
- data_container        = 00000001
- chunk_length          = 0xEEA7
- cumulative_end_offset = 0xEEA7
- chunk_id              = 68E568E2F0F41373AF76172D2C1648B8E95E95CEF3C5125D151DAA3F211E2939

Chunk block 2:
- sequence_number       = 8
- data_ckhr_offset      = 0x07BD20
- data_container        = 00000001
- chunk_length          = 0x733A
- cumulative_end_offset = 0x161E1
- chunk_id              = 5FFBE14EF8342BB7D2E8F048C38347940C423F2C5725A40B137AA6AD56C6E54C
```

Vậy đáp án là: `2`.

##### Task 12
```text
What is the data length in bytes of the first deduplicated chunk belonging to the report file under investigation?
```

Ở câu hỏi trước, chúng ta đã xác định độ dài của chunk đầu tiên thuộc báo cáo là `0xEEA7`, tương ứng `61095` ở hệ thập phân.

Vậy đáp án là: `61095`.

##### Task 13
```text
After recovering the file, provide the SHA-256 hash of the recovered financial report.
```

Giờ chúng ta cần khôi phục file để trả lời câu hỏi này. Quá trình này được gọi là `rehydration`, và trên Windows Server 2012, `Dedup.sys` là binary thực hiện việc đó.

Vì ta đã biết offset của `Ckhr` và độ dài của 2 chunk, việc này sẽ khá đơn giản. Do metadata trong stream map chỉ định Data container là `00000001`, ta có thể nhảy tới offset `0x06CE20` của `{6F89FF76-AE45-4802-BD0E-4075177C075F}.ddp/Data/00000001.00000001.ccc` để thấy đúng signature `Ckhr` như mong đợi:

![](/images/posts/stonks/pic29.png)

Dựa vào cùng bài báo DFRWS đó và quan sát thực tế của mình, ta có thể kiểm tra cấu trúc `Ckhr` của `Data\.ccc`:

* Gọi byte đầu tiên của signature `Ckhr` là offset `0x00`. Tại offset `0x08` là số ordinal giống với số thứ tự trong stream entry. Tại offset `0x0C` là kích thước payload của chunk, còn tại `0x28` là chuỗi 32 byte `chunk_id` ánh xạ với stream map. Đáng chú ý là bài báo ghi payload bắt đầu tại offset `0x5C`, nhưng theo quan sát của mình, payload thực tế bắt đầu tại `0x58`, ngay từ magic header của file đã bị deduplicate:

```c++
struct data_ckhr {
    char     magic[4];
    uint8_t  unknown[4];
    uint32_t ckhr_ordinal;
    uint32_t chunk_size;
    uint8_t  unknown[24];
    uint8_t  chunk_id[32];
    uint8_t  preamble[16];
    uint8_t  payload[];
    };
```

![](/images/posts/stonks/pic30.png)

![](/images/posts/stonks/pic31.png)

Một chi tiết quan trọng được đề cập trong bài báo DFRWS là các chunk đã tối ưu có thể được lưu ở dạng nén. Trong trường hợp đó, kích thước chunk lưu trong `Data` container sẽ khác với kích thước logic của chunk, và cần giải nén chunk trước khi có thể tái tạo file gốc.

Tuy nhiên, đối với báo cáo này, độ dài payload lưu trữ của cả hai chunk trong `Data` đều khớp với độ dài chunk logic rút ra từ metadata trong `Stream`:

```math
\text{Chunk 1: }
\text{Stored size} = \text{Logical size} = 0\text{x}\text{E}\text{E}\text{A}7.
```

```math
\text{Chunk 2: }
\text{Logical size} = 0x161\text{E}1 - 0\text{x}\text{E}\text{E}\text{A}7 = 0x733\text{A} = \text{Stored size}.
```

Vì vậy mình trích xuất `0xEEA7` bytes bắt đầu từ `0x06CE20 + 0x58 = 0x06CE78` và `0x733A` bytes từ `0x07BD20 + 0x58 = 0x07BD78`, sau đó ghép chúng lại để lấy được báo cáo. Tổng kích thước file phải là `0x161E1` (90,593) bytes:

![](/images/posts/stonks/pic32.png)

![](/images/posts/stonks/pic33.png)

Mình dùng `sha256sum` để lấy mã hash SHA-256 của file này:

![](/images/posts/stonks/pic34.png)

Vậy đáp án là: `e51e773e5404f29cc2816cff3fbdcc8b2c28f9e8040a6e7fe926b21336b66513`.

##### Task 14
```text
The person who drafted this report must also be held legally accountable. What is their Full name?
```

Để tìm người soạn thảo báo cáo, mình kiểm tra metadata của file bằng `exiftool`:

![](/images/posts/stonks/pic35.png)

Cả người tạo lẫn người chỉnh sửa gần nhất đều là `Elaine Chua`.

Vậy đáp án là: `Elaine Chua`.

##### Task 15
```text
How much was the profit for the year overstated in the audited report compared to the actual one?
```

Để trả lời câu hỏi này, chúng ta phải rehydrate file `Audited Consolidated Financial Statements 2024.docx` tại MFT entry `44`:

![](/images/posts/stonks/pic36.png)

Quy trình hoàn toàn giống với cách ta đã rehydrate báo cáo `Internal`, nên có thể áp dụng lại như sau:

- Dùng `MFTExplorer` tìm attribute `$REPARSE_POINT` tại offset `0x1A8`, suy ra stream header nằm ở `0x1A8 + 0x78 = 0x220`: `19E49892840D301C26D1CEBEFC6CB6FFDBAF4F0FA043B577ACF38B990BBDA146`:

![](/images/posts/stonks/pic37.png)

- Dùng script ở Task 11 để tìm Stream `Ckhr` entry:

![](/images/posts/stonks/pic38.png)

- Offset của `Ckhr` entry của file này là `0x5000`, nên ta có thể nhảy tới offset `0x5000` của `Stream/00010000.00000001.ccc` để lấy metadata về Data `Ckhr`:

![](/images/posts/stonks/pic39.png)

```text
Chunk block 0:
- sequence_number       = 1
- data_ckhr_offset      = 0x5000
- data_container        = 00000001
- chunk_length          = 0x131F3
- cumulative_end_offset = 0x131F3
- chunk_id              = B15592F4B6CB7601868A2FBCA424C4CB82954BE1A279006E9F612BFD2F7A1FDA
```

- Data `Ckhr` entry có cùng offset `0x5000` với Stream entry, vì vậy ta nhảy tới offset `0x5000` của `Data/00000001.00000001.ccc` và trích xuất `0x131F3` bytes bắt đầu từ offset `0x5000 + 0x58 = 0x5058`:

![](/images/posts/stonks/pic40.png)

- Mã hash SHA-256 của báo cáo đã kiểm toán là `b2db23c3b4c09467ed465cc6ffe7ba841412d03a3ad2444310f9e730c0eb6702`. Sau khi khôi phục file audited, mình mở ra và thấy lợi nhuận là `2,672,196`, trong khi ở báo cáo nội bộ (internal) là `–1,647,555` (đúng là số âm thật):

![](/images/posts/stonks/pic41.png)

![](/images/posts/stonks/pic42.png)

Chênh lệch giữa báo cáo đã kiểm toán và báo cáo nội bộ là:

```math
2,672,196 - (–1,647,555) = 4,319,751.
```

Vậy đáp án là: `4319751`.

## 3. Questions and Answers
<table style="width: 100%; border-collapse: collapse; color: #ffffff; background-color: #1e1e1e; font-family: sans-serif;">
  <thead>
    <tr style="background-color: #333333;">
      <th style="border: 1px solid #444444; padding: 10px; text-align: center; width: 5%;">Task</th>
      <th style="border: 1px solid #444444; padding: 10px; text-align: center; width: 55%;">Question</th>
      <th style="border: 1px solid #444444; padding: 10px; text-align: center; width: 40%;">Answer</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">1</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">When was the Windows Data Deduplication feature first installed on the system?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">2025-09-18 09:56:40</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">2</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">How many bytes of disk space were saved after the first optimization job was completed by Data Deduplication?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">6805707</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">3</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">When was Data Deduplication most recently re-enabled on volume D:?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">2025-09-20 03:34:35</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">4</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">List all file extensions that are not optimized by Data Deduplication in alphabetical order.</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">avi, bak, edb, iso, jrs, mp4, tif</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">5</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">How many files have been optimized by Data Deduplication?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">168</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">6</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">When is the next Throughput Optimisation job scheduled to run?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">2025-09-25 06:50:00</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">7</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">What is the name of the financial report that was recently deleted in an attempt to cover up criminal activity?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">Internal Consolidated Financial Statements 2024.docx</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">8</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">What is the MFT entry number of that report file?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">46</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">9</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">List all the FILE_ATTRIBUTE flags that are set on the report file. Submit answer in ascending order based on the hex value of each flag.</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_REPARSE_POINT</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">10</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">At what offset in the $MFT file does the $REPARSE_POINT attribute of the report begin? (Answer as an 8-digit hexadecimal offset, prefixed with 0x)</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">0x0000b9b0</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">11</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">After the report was optimized by Data Deduplication, into how many chunks was its data divided?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">2</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">12</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">What is the data length in bytes of the first deduplicated chunk belonging to the report file under investigation?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">61095</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">13</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">After recovering the file, provide the SHA-256 hash of the recovered financial report.</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">e51e773e5404f29cc2816cff3fbdcc8b2c28f9e8040a6e7fe926b21336b66513</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">14</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">The person who drafted this report must also be held legally accountable. What is their Full name?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">Elaine Chua</td>
    </tr>
    <tr>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">15</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: left;">How much was the profit for the year overstated in the audited report compared to the actual one?</td>
      <td style="border: 1px solid #444444; padding: 10px; text-align: center;">4319751</td>
    </tr>
  </tbody>
</table>
