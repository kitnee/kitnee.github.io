---
title: "Event Horizon"
description: "Our CEO's computer was compromised in a phishing attack. The attackers took care to clear the PowerShell logs, so we don't know what they executed. Can you help us?"
pubDate: 2026-04-06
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
* **Given:** thư mục `Logs` và `TraceFormat`
* **Description:** Máy tính của CEO chúng tôi đã bị xâm nhập trong một chiến dịch phishing. Attacker đã cẩn thận xóa sạch PowerShell logs, nên chúng tôi không biết chúng đã thực thi những gì. Bạn có thể giúp chúng tôi không?
* **Hints:**   
    * Không có gợi ý

### 2. Investigation
#### EVENT HORIZON
Vì đề cho thư mục `Logs`, ta có thể dùng `chainsaw` - một công cụ rất mạnh để phát hiện các event khả nghi trên máy. Do phần mô tả có nhắc tới `Powershell`, ta chỉ cần hunt trong file PowerShell log:

```bash
~/tools/chainsaw/chainsaw hunt "/mnt/d/sv_it/htb/Easy/Easy/Event Horizon/Logs/Microsoft-Windows-PowerShell%4Operational.evtx" -s ~/sigma-rules/rules --mapping ~/tools/chainsaw/mappings/sigma-event-logs-all.yml

 ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗███████╗ █████╗ ██╗    ██╗
██╔════╝██║  ██║██╔══██╗██║████╗  ██║██╔════╝██╔══██╗██║    ██║
██║     ███████║███████║██║██╔██╗ ██║███████╗███████║██║ █╗ ██║
██║     ██╔══██║██╔══██║██║██║╚██╗██║╚════██║██╔══██║██║███╗██║
╚██████╗██║  ██║██║  ██║██║██║ ╚████║███████║██║  ██║╚███╔███╔╝
 ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝ ╚══╝╚══╝
    By WithSecure Countercept (@FranticTyping, @AlexKornitzer)

[+] Loading detection rules from: /home/kittne/sigma-rules/rules
[!] Loaded 2887 detection rules (227 not loaded)
[+] Loading forensic artefacts from: /mnt/d/sv_it/htb/Easy/Easy/Event Horizon/Logs/Microsoft-Windows-PowerShell%4Operational.evtx (extensions: .evtx, .evt)
[+] Loaded 1 forensic artefacts (5.1 MiB)
[+] Current Artifact: /mnt/d/sv_it/htb/Easy/Easy/Event Horizon/Logs/Microsoft-Windows-PowerShell%4Operational.evtx
[+] Hunting [========================================] 1/1   [00:00:00]
[+] Group: Sigma
┌─────────────────────┬────────────────────────────────┬───────┬──────────────────────────────┬──────────┬───────────┬─────────────────┬──────────────────────────────────┐
│      timestamp      │           detections           │ count │    Event.System.Provider     │ Event ID │ Record ID │    Computer     │            Event Data            │
├─────────────────────┼────────────────────────────────┼───────┼──────────────────────────────┼──────────┼───────────┼─────────────────┼──────────────────────────────────┤
│ 2020-10-22 22:06:14 │ ‣ Malicious PowerShell         │ 1     │ Microsoft-Windows-PowerShell │ 4104     │ 31        │ WIN-PTFPHFCRDJ0 │ MessageNumber: 1                 │
│                     │ Commandlets - ScriptBlock      │       │                              │          │           │                 │ ScriptBlockText: |-              │
│                     │ ‣ Potential Suspicious         │       │                              │          │           │                 │  <#                              │
│                     │ PowerShell Keywords            │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  PowerUp aims to be a clearing   │
│                     │                                │       │                              │          │           │                 │ house of common Windows privil   │
│                     │                                │       │                              │          │           │                 │ ege escalation                   │
│                     │                                │       │                              │          │           │                 │  vectors that rely on misconfi   │
│                     │                                │       │                              │          │           │                 │ gurations. See README.md for m   │
│                     │                                │       │                              │          │           │                 │ ore information.                 │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  Author: @harmj0y                │
│                     │                                │       │                              │          │           │                 │  License: BSD 3-Clause           │
│                     │                                │       │                              │          │           │                 │  Required Dependencies: None     │
│                     │                                │       │                              │          │           │                 │  Optional Dependencies: None     │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  #>                              │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  #Requires -Version 2            │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  #############################   │
│                     │                                │       │                              │          │           │                 │ ###########################      │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  # HTB{8Lu3_734m_F0r3v3R}        │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  # PSReflect code for Windows    │
│                     │                                │       │                              │          │           │                 │ API access                       │
│                     │                                │       │                              │          │           │                 │  # Author: @mattifestation       │
│                     │                                │       │                              │          │           │                 │  #  https://raw.githubusercont   │
│                     │                                │       │                              │          │           │                 │ ent.com/mattifestation/PSRefle   │
│                     │                                │       │                              │          │           │                 │ ct/master/PSReflect.psm1         │
│                     │                                │       │                              │          │           │                 │  #                               │
│                     │                                │       │                              │          │           │                 │  #############################   │
│                     │                                │       │                              │          │           │                 │ ###########################      │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  function New-InMemoryModule {   │
│                     │                                │       │                              │          │           │                 │  <#                              │
│                     │                                │       │                              │          │           │                 │  .SYNOPSIS                       │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  Creates an in-memory assembly   │
│                     │                                │       │                              │          │           │                 │  and module                      │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  Author: Matthew Graeber (@mat   │
│                     │                                │       │                              │          │           │                 │ tifestation)                     │
│                     │                                │       │                              │          │           │                 │  License: BSD 3-Clause           │
│                     │                                │       │                              │          │           │                 │  Required Dependencies: None     │
│                     │                                │       │                              │          │           │                 │  Optional Dependencies: None     │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  .DESCRIPTION                    │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  When defining custom enums, s   │
│                     │                                │       │                              │          │           │                 │ tructs, and unmanaged function   │
│                     │                                │       │                              │          │           │                 │ s, it is                         │
│                     │                                │       │                              │          │           │                 │  necessary to associate to an    │
│                     │                                │       │                              │          │           │                 │ assembly module. This helper f   │
│                     │                                │       │                              │          │           │                 │ unction                          │
│                     │                                │       │                              │          │           │                 │  creates an in-memory module t   │
│                     │                                │       │                              │          │           │                 │ hat can be passed to the 'enum   │
│                     │                                │       │                              │          │           │                 │ ',                               │
│                     │                                │       │                              │          │           │                 │  'struct', and Add-Win32Type f   │
│                     │                                │       │                              │          │           │                 │ unctions.                        │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  .PARAMETER ModuleName           │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  Specifies the desired name fo   │
│                     │                                │       │                              │          │           │                 │ r the in-memory assembly and m   │
│                     │                                │       │                              │          │           │                 │ odule. If                        │
│                     │                                │       │                              │          │           │                 │  ModuleName is not provided, i   │
│                     │                                │       │                              │          │           │                 │ t will default to a GUID.        │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  .EXAMPLE                        │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  $Module = New-InMemoryModule    │
│                     │                                │       │                              │          │           │                 │ -ModuleName Win32                │
│                     │                                │       │                              │          │           │                 │  #>                              │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │    [Diagnostics.CodeAnalysis.S   │
│                     │                                │       │                              │          │           │                 │ uppressMessageAttribute('PSUse   │
│                     │                                │       │                              │          │           │                 │ ShouldProcessForStateChangingF   │
│                     │                                │       │                              │          │           │                 │ unctions', '')]                  │
│                     │                                │       │                              │          │           │                 │    [CmdletBinding()]             │
│                     │                                │       │                              │          │           │                 │    Param (                       │
│                     │                                │       │                              │          │           │                 │      [Parameter(Position = 0)]   │
│                     │                                │       │                              │          │           │                 │      [ValidateNotNullOrEmpty()   │
│                     │                                │       │                              │          │           │                 │ ]                                │
│                     │                                │       │                              │          │           │                 │      [String]                    │
│                     │                                │       │                              │          │           │                 │      $ModuleName = [Guid]::New   │
│                     │                                │       │                              │          │           │                 │ Guid().ToString()                │
│                     │                                │       │                              │          │           │                 │    )                             │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │    $AppDomain = [Reflection.As   │
│                     │                                │       │                              │          │           │                 │ sembly].Assembly.GetType('Syst   │
│                     │                                │       │                              │          │           │                 │ em.AppDomain').GetProperty('Cu   │
│                     │                                │       │                              │          │           │                 │ rrentDomain').GetValue($null,    │
│                     │                                │       │                              │          │           │                 │ @())                             │
│                     │                                │       │                              │          │           │                 │    $LoadedAssemblies = $AppDom   │
│                     │                                │       │                              │          │           │                 │ ain.GetAssemblies()              │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │    foreach ($Assembly in $Load   │
│                     │                                │       │                              │          │           │                 │ edAssemblies) {                  │
│                     │                                │       │                              │          │           │                 │      if ($Assembly.FullName -a   │
│                     │                                │       │                              │          │           │                 │ nd ($Assembly.FullName.Split('   │
│                     │                                │       │                              │          │           │                 │ ,')[0] -eq $ModuleName)) {       │
│                     │                                │       │                              │          │           │                 │        return $Assembly          │
│                     │                                │       │                              │          │           │                 │      }                           │
│                     │                                │       │                              │          │           │                 │    }                             │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │    $DynAssembly = New-Object R   │
│                     │                                │       │                              │          │           │                 │ eflection.AssemblyName($Module   │
│                     │                                │       │                              │          │           │                 │ Name)                            │
│                     │                                │       │                              │          │           │                 │    $Domain = $AppDomain          │
│                     │                                │       │                              │          │           │                 │    $AssemblyBuilder = $Domain.   │
│                     │                                │       │                              │          │           │                 │ DefineDynamicAssembly($DynAsse   │
│                     │                                │       │                              │          │           │                 │ mbly, 'Run')                     │
│                     │                                │       │                              │          │           │                 │    $ModuleBuilder = $AssemblyB   │
│                     │                                │       │                              │          │           │                 │ uilder.DefineDynamicModule($Mo   │
│                     │                                │       │                              │          │           │                 │ duleName, $False)                │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │    return $ModuleBuilder         │
│                     │                                │       │                              │          │           │                 │  }                               │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │  # A helper function used to r   │
│                     │                                │       │                              │          │           │                 │ educe typing while defining fu   │
│                     │                                │       │                              │          │           │                 │ nction                           │
│                     │                                │       │                              │          │           │                 │  # prototypes for Add-Win32Typ   │
│                     │                                │       │                              │          │           │                 │ e.                               │
│                     │                                │       │                              │          │           │                 │  function func {                 │
│                     │                                │       │                              │          │           │                 │    Param (                       │
│                     │                                │       │                              │          │           │                 │      [Parameter(Position = 0,    │
│                     │                                │       │                              │          │           │                 │ Mandatory = $True)]              │
│                     │                                │       │                              │          │           │                 │      [String]                    │
│                     │                                │       │                              │          │           │                 │      $DllName,                   │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │      [Parameter(Position = 1,    │
│                     │                                │       │                              │          │           │                 │ Mandatory = $True)]              │
│                     │                                │       │                              │          │           │                 │      [string]                    │
│                     │                                │       │                              │          │           │                 │      $FunctionName,              │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │      [Parameter(Position = 2,    │
│                     │                                │       │                              │          │           │                 │ Mandatory = $True)]              │
│                     │                                │       │                              │          │           │                 │      [Type]                      │
│                     │                                │       │                              │          │           │                 │      $ReturnType,                │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │      [Parameter(Position = 3)]   │
│                     │                                │       │                              │          │           │                 │      [Type[]]                    │
│                     │                                │       │                              │          │           │                 │      $ParameterTypes,            │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │      [Parameter(Position = 4)]   │
│                     │                                │       │                              │          │           │                 │      [Runtime.InteropServices.   │
│                     │                                │       │                              │          │           │                 │ CallingConvention]               │
│                     │                                │       │                              │          │           │                 │      $NativeCallingConvention,   │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │      [Parameter(Position = 5)]   │
│                     │                                │       │                              │          │           │                 │      [Runtime.InteropServices.   │
│                     │                                │       │                              │          │           │                 │ CharSet]                         │
│                     │                                │       │                              │          │           │                 │      $Charset,                   │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │      [String]                    │
│                     │                                │       │                              │          │           │                 │      $EntryPoint,                │
│                     │                                │       │                              │          │           │                 │                                  │
│                     │                                │       │                              │          │           │                 │      [Switch]                    │
│                     │                                │       │                              │          │           │                 │      $SetLastError               │
│                     │                                │       │                              │          │           │                 │    )                             │
# ....
```

Ta lấy được flag max nhanh. Tuy nhiên làm vậy thì không học thêm được gì mấy, nên mình mở file `evtx` bằng Event Viewer:

![](/images/posts/event-horizon/2026-04-06_02-51.png)

Ta có thể thấy attacker cố chạy một file `.ps1` tải từ một URL gist, và file này chứa hàm `Invoke-Mimikatz` - tool dùng để trích xuất hash, password, ... trực tiếp từ bộ nhớ (process `lsass.exe`). Tuy nhiên phần mềm antivirus của Windows đã phát hiện và chặn lại. **Lưu ý:** Nếu nhìn kỹ hơn, tên của script `ps1` là một chuỗi base64, decode ra cũng cho đúng flag ta vừa tìm được.

Phân tích tiếp log, ta thấy attacker còn thử tải Mimikatz thêm nhiều lần nữa nhưng đều thất bại.

Kéo xuống dưới log thêm chút nữa, ta thấy rất nhiều event mức `warning`. Lần ngược về đầu chuỗi sự kiện, ta thấy script sau:

![](/images/posts/event-horizon/2026-04-06_03-04.png)

Script này nhắc đến `PowerUp`, một công cụ dùng cho `Privilege Escalation` trên Windows. Hacker thường tận dụng nó để tìm các lỗi cấu hình sai nhằm leo thang lên quyền admin hoặc system.

Ngay tại event đó ta cũng thấy luôn flag.

Vậy ta có thể hình dung được chuỗi tấn công của attacker: Phishing (như mô tả đề bài) -> Dùng PowerUp để leo thang đặc quyền -> Cố dump credential của CEO bằng Mimikatz nhưng thất bại -> Xóa `Windows PowerShell` log nhưng quên mất `Microsoft-Windows-PowerShell%4Operational`.

## 3. Solution
1. **Kết quả:** Flag là `HTB{8Lu3_734m_F0r3v3R}`
