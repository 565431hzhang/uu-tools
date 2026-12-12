# Windows 被控端專有架構、驅動堆疊與主機服務規格（v4.50.0 NSIS 靜態拆解）

> **證據等級**：全部結論均基於 `scratch/win_extract/$_38_/*` 與 `scratch/win_extract/$PLUGINSDIR/*`（Windows v4.50.0 離線解包 PE 載荷）100% 純靜態二進位反組譯與區段偏移核驗（L1 Verified），並與 iOS v4.50.1 既有規格（`notes/06_terminal_filetransfer_cloudpc.md`、`notes/09_signplugin_xlog_assistance_and_capabilities.md`、`notes/gv_pb.proto`）完成跨端對齊。

---

## 0. 核心模組 PE 基線清單（L1 Verified）

下表列出本次拆解涵蓋之 23 個核心 Windows PE 模組、`ImageBase`、`AddressOfEntryPoint`（`EP RVA` 與原始檔案偏移 `fileoff`）及職責定位：

| 模組路徑（相對於 `scratch/win_extract/`） | 架構 / 子系統 | `ImageBase` | `EP RVA` (`fileoff`) | 檔案大小 (Bytes) | 核心職責與跨端定位 |
|---|---|---|---|---|---|
| `$_38_/GameViewerService.exe` | x64 / GUI (`2`) | `0x140000000` | `0xbfff` (`0xb5ff`) | `8,470,520` | Session-0 `SYSTEM` 服務與雙路看門狗、Winlogon 權杖複製、SAS 注入 |
| `$_38_/GameViewerHealthd.exe` | x64 / GUI (`2`) | `0x140000000` | `0x1019a` (`0xf59a`) | `11,963,896` | Session-0 健康度探針守護進程（共享記憶體 + `127.0.0.1` HTTP 上報） |
| `$_38_/GameViewerLauncher.exe` | x64 / GUI (`2`) | `0x140000000` | `0xea66` (`0xe066`) | `10,987,512` | 桌面啟動器、快捷方式 AUMID (`NetEase.uuyc`) 寫入與版本目錄跳板 |
| `$_38_/GameViewerServer.exe` | x64 / GUI (`2`) | `0x140000000` | `0x2bd55` (`0x2b155`) | `34,669,560` | **被控端核心引擎**：`"mipc"` 總線、採集/注入、PortMapping、`TERM`、FT、MuMu |
| `$_38_/GameViewer.exe` | x64 / GUI (`2`) | `0x140000000` | `0x81bd3` (`0x80fd3`) | `79,692,280` | **互動桌面 UI 與主控端引擎**：Qt/QML 介面、遠程協助彈窗、PortMapping 本地監聽 |
| `$_38_/cleanup_utils.exe` | x64 / GUI (`2`) | `0x140000000` | `0xed1d` (`0xe11d`) | `11,228,664` | 卸載/升級清理工具（驅動卸載、註冊表/防火牆清理、卸載問卷指紋） |
| `$_38_/PsExec64.exe` | x64 / CUI (`3`) | `0x140000000` | `0x1c6c8` (`0x1bac8`) | `833,472` | 隨包 Sysinternals `PsExec` v2.43，供雲電腦/桌面跨工作階段互動啟動應用 |
| `$_38_/nrd_renderer_ipc.dll` | x64 / GUI (`2`) | `0x180000000` | `0x70d0` (`0x64d0`) | `185,336` | MuMu 模擬器 `nemu-graphics` `ncalrpc` 本地 MS-RPC 畫面/音訊零拷貝橋接 |
| `$PLUGINSDIR/UURemoteHelper.dll` | x86 / GUI (`2`) | `0x10000000` | `0x91ed` (`0x85ed`) | `60,416` | 32 位元 NSIS 安裝器輔助插件（快捷方式解析、正則匹配、AUMID 綁定） |
| `$_38_/drivers/DriverHelper.exe` | x64 / CUI (`3`) | `0x140000000` | `0x3dff0` (`0x3d3f0`) | `554,488` | 驅動生命週期 CLI 管理器（附帶 `136 B` `DriverHelper.exe.sig` 旁路簽章） |
| `$_38_/drivers/GameViewerIddDriver/GameViewerIddDriver.dll` | x64 / GUI (`2`) | `0x180000000` | `0x5580` (`0x4980`) | `67,824` | UMDF `2.15` / `IddCx` `1.2` 間接顯示驅動（虛擬屏、超清屏、增強隱私屏） |
| `$_38_/drivers/uuycinput/uuycinput.sys` | x64 / Native (`1`) | `0x140000000` | `0x4724` (`0x3b24`) | `51,440` | KMDF + `vhfkm.sys` 虛擬 HID 鍵鼠注入驅動（含內核態 `.sig` ECDSA-P521 驗簽） |
| `$_38_/drivers/uuycinput/uuycinputmf.sys` | x64 / Native (`1`) | `0x140000000` | `0x1240` (`0x640`) | `19,696` | `MouFilter` 滑鼠上層過濾驅動（注入 `MOUSE_VIRTUAL_DESKTOP = 0x0002`） |
| `$_38_/drivers/nevaudio/nevaudio.sys` | x64 / Native (`1`) | `0x140000000` | `0xda20` (`0xce20`) | `157,936` | PortCls WaveRT 虛擬聲卡與回環擷取驅動（含內核態 `.sig` ECDSA-P521 驗簽） |
| `$_38_/Nevaudiosdk.dll` | x64 / GUI (`2`) | `0x180000000` | `0x108e08` (`0x108208`) | `1,707,000` | `nevaudio.sys` 使用者態 KS 屬性控制與音訊擷取 SDK（5 個序號導出） |
| `$_38_/drivers/ViGEmBus/ViGEmBus.sys` | x64 / Native (`1`) | `0x140000000` | `0x1b580` (`0x1a980`) | `249,400` | 虛擬 Xbox 360 / DualShock 4 手柄匯流排驅動（支撐 `0x0f` 震動回饋） |
| `$_38_/uuyc-mux.exe` | x64 / CUI (`3`) | `0x140000000` | `0x73a6ac` (`0x739aac`) | `10,003,448` | 基於 Rust `psmux` 定制之獨立 **ConPTY 終端多路復用守護進程**（無 PortMapping） |
| `$_38_/uuyc-cli.exe` | x64 / CUI (`3`) | `0x140000000` | `0x256bc` (`0x24abc`) | `12,666,872` | 本地命令列診斷與會話控制工具（`term` / `lterm` / `assist` / `input-diag`） |
| `$_38_/conpty_bridge.exe` | x64 / CUI (`3`) | `0x140000000` | `0xd74c` (`0xcb4c`) | `6,556,664` | `GameViewerServer.exe` 與 `conpty.dll` + `uuyc-mux.exe` 間之匿名管道橋接器 |
| `$_38_/conpty.dll` | x64 / GUI (`2`) | `0x180000000` | `0xaaf0` (`0x9ef0`) | `109,880` | 隨包 Windows PseudoConsole 核心動態庫（避免舊版系統 `kernelbase` ConPTY 缺陷） |
| `$_38_/OpenConsole.exe` | x64 / GUI (`2`) | `0x140000000` | `0x240b0` (`0x234b0`) | `1,066,296` | 隨包 Windows Terminal ConPTY 宿主進程（由 `conpty.dll` 調起） |
| `$_38_/nemu-api.dll` | x64 / CUI (`3`) | `0x180000000` | `0x1b40` (`0xf40`) | `10,529,784` | MuMu 模擬器主控 SDK（75 個 C 導出，含本地 RPC / 視窗 / 多開生命週期接口） |
| `$_38_/remote-nemu-api.dll` | x64 / CUI (`3`) | `0x180000000` | `0x15af` (`0xbaf`) | `4,939,256` | MuMu 精簡版 ABI 同名導出庫（PE 導出名同為 `nemu-api.dll`，45 導出，未被直接字串引用） |

---

## 1. 多進程服務、看門狗與 Session-0 / Session-X 權限拓撲

### 1.1 跨工作階段進程與 IPC 權限拓撲全景

```mermaid
flowchart TD
    NSIS["NSIS Installer + UURemoteHelper.dll (x86)"] -->|"安裝服務與 AUMID"| SVC["GameViewerService.exe (Session 0 / SYSTEM)"]
    SVC -->|"看門狗 1: Global\healthd-3E04A9C6..."| HD["GameViewerHealthd.exe (Session 0 / SYSTEM)"]
    SVC -->|"SeTcbPrivilege + winlogon.exe Token 複製 (winsta0\default)"| SRV["GameViewerServer.exe (Session X / SYSTEM + UIAccess)"]
    SVC -->|"Global\SessionEventGameViewerCad"| SAS["sas.dll!SendSAS (SoftwareSASGeneration)"]
    SRV <-->|"共享記憶體 GameViewerServerHealthStateSource + 127.0.0.1 HTTP"| HD
    SRV <-->|"Named Pipe: Global\GAMEVIEWER-IPC-SERVER-8C83A13E... (12B mipc + Authenticode 驗簽)"| UI["GameViewer.exe (Session X / Active User)"]
    LNCH["GameViewerLauncher.exe (Active User)"] -->|"--auto-run / 桌面快捷方式"| UI
    SRV -->|"PsExec64.exe -accepteula -d -i"| APP["雲電腦 / 桌面目標應用程式"]
    SRV <-->|"nrd_renderer_ipc.dll (ncalrpc) + nemu-api.dll"| MUMU["MuMu 模擬器 (nemu-graphics)"]
    SRV -->|"DriverHelper.exe (.sig 旁路簽章)"| DRV["5 大內核 / UMDF 虛擬硬體驅動"]
```

### 1.2 `GameViewerService.exe`：Session-0 服務主控、雙看門狗與 Winlogon 權杖提權投射

`GameViewerService.exe`（`ImageBase = 0x140000000`，內部組件版本字串 `"4.0.6.0"` @ `VA=0x140602610, fileoff=0x601c10`）為整個被控端在無人值守、鎖屏、UAC 彈窗與多使用者切換場景下維持遠端畫面與輸入控制的核心根基：

1. **Windows 服務註冊與工作階段變更監聽**：
   - 服務名稱固定為 `W"GameViewerService"`（`VA=0x140602e60, fileoff=0x602460`）。
   - 於 `VA=0x1400e2676`（`fileoff=0xe1ac6`，函數入口 `VA=0x1400e2470, fileoff=0xe1a70`）呼叫 `ADVAPI32.dll!StartServiceCtrlDispatcherW`；`ServiceMain` 內於 `VA=0x1400e2007`（`fileoff=0xe1607`，函數入口 `VA=0x1400e1e50, fileoff=0xe1450`）呼叫 `RegisterServiceCtrlHandlerExW`。
   - 擴展控制處理器 `ServiceCtrlHandlerEx`（`VA=0x1400e1010..0x1400e1172, fileoff=0xe0610..0xe0772`）專門攔截 `SERVICE_CONTROL_STOP`、`SERVICE_CONTROL_SHUTDOWN` 與 `SERVICE_CONTROL_SESSIONCHANGE`（`0x0E`，監聽 RDP / Console / Lock / Logon 切換並觸發跨 Session 重投射）。
2. **三大 `Global\` 內核事件與軟硬體 SAS（`Ctrl+Alt+Del`）模擬**：
   - 事件初始化例程（`VA=0x1400e1230..0x1400e141b, fileoff=0xe0830..0xe0a1b`）建立具全局命名空間之同步事件：
     - `W"Global\\SessionEventGameViewerCad"`（`VA=0x140603170, fileoff=0x602770`）：當桌面端 `GameViewerServer.exe` 收到遠端發送 `Ctrl+Alt+Del` 指令並觸發此事件時，Session-0 服務執行 `simulateCtrlAltDel`（`VA=0x1400e4a40..0x1400e4e3f, fileoff=0xe4040..0xe443f`）：先動態開啟 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` 之 `W"SoftwareSASGeneration"`（`VA=0x140603a60, fileoff=0x603060`）寫入臨時策略值 `3`，再動態載入 `W"sas.dll"`（`VA=0x140603b88, fileoff=0x603188`）解析 `"SendSAS"`（`VA=0x140603b98, fileoff=0x603198`）並呼叫 `SendSAS(FALSE)`，最後還原註冊表原值。
     - `W"Global\\Session-390E1176-E8F4-4474-A211-B8BC0511F864"`（`VA=0x1406030f0, fileoff=0x6026f0`）：`GameViewerService.exe` 與活躍桌面 `GameViewerServer.exe` 間之存活信標。
     - `W"Global\\healthd-3E04A9C6-9282-4116-8BC1-E85DA4B90234"`（`VA=0x1406031c0, fileoff=0x6027c0`）：`GameViewerService.exe` 與 `GameViewerHealthd.exe` 間之存活信標。
3. **雙路滾動退避看門狗（`rolling_counter.h`）**：
   - `SystemService::handleServerState`（`VA=0x1400dee20..0x1400dfdbe, fileoff=0xde420..0xdf3be`，源碼路徑 `"...\service\win\system_service.cpp"` @ `VA=0x140602680, fileoff=0x601c80`）：監控活躍 Console/RDP Session 中 `W"GameViewerServer.exe"`（`VA=0x140602fd8, fileoff=0x6025d8`）生命週期；異常退出時依據 `rolling_counter.h`（`VA=0x140603500, fileoff=0x602b00`）計數，若短時間連續崩潰達上限則進入 `delay_s=60` 秒冷卻退避（日誌 `"server restart delayed: rolling_count="` @ `VA=0x140602ba8, fileoff=0x6021a8`）。
   - `SystemService::handleHealthdState`（`VA=0x1400ddc30..0x1400dea82, fileoff=0xdd230..0xde082`）：以相同退避機制守護 Session-0 中之 `W"GameViewerHealthd.exe"`（`VA=0x140602ce0, fileoff=0x6022e0`）。
4. **Session-0 -> Session-X 三級權杖複製鏈（`process_launcher_win.cpp`）**：
   - 源碼路徑位於 `"...\platform\process_launcher_win.cpp"`（`VA=0x140608aa0, fileoff=0x6080a0`），實作三種目標桌面權杖構造器：
     - **`WinlogonTokenInSession`（最高權限桌面投射，供 `GameViewerServer.exe` 使用）**（`VA=0x1401713c0..0x140171c14, fileoff=0x1709c0..0x171214`）：先透過 `WTSEnumerateSessionsW` / `WTSGetActiveConsoleSessionId` 鎖定活躍互動 Session，再於該 Session 枚舉 `W"winlogon.exe"`（輔助查找函數 `VA=0x140170400, fileoff=0x16fa00`）；隨後在服務自身權杖啟用 `W"SeTcbPrivilege"`（`VA=0x14016f6ca, fileoff=0x16ecca` 內部 `AdjustTokenPrivileges`），開啟 `winlogon.exe` 進程權杖並呼叫 `DuplicateTokenEx` 複製為主權杖（`TokenPrimary`），接著以 `SetTokenInformation` 寫入目標 `TokenSessionId` 與 `TokenUIAccess = 1`（穿透 UAC Secure Desktop 與高完整性視窗），最終於 `VA=0x14016eb74`（`fileoff=0x16e174`，函數入口 `VA=0x14016eac0, fileoff=0x16e0c0`）設定 `STARTUPINFOW.lpDesktop = L"winsta0\\default"`（`VA=0x140608a98, fileoff=0x608098`）呼叫 `ADVAPI32.dll!CreateProcessAsUserW`。
     - **`ActiveUserNormalToken`**（`VA=0x1401706a0..0x140170b10, fileoff=0x16fca0..0x170110`）：呼叫 `WTSAPI32.dll!WTSQueryUserToken`（`VA=0x140170920, fileoff=0x16ff20`）取得當前登入標準使用者權杖（供降權啟動 `GameViewer.exe` UI 或普通桌面進程）。
     - **`ActiveUserElevatedToken`**：透過 `GetTokenInformation(TokenLinkedToken)` 提取 UAC 關聯管理員權杖。

### 1.3 `GameViewerServer.exe` `"mipc"` 命名管道總線與對等端 Authenticode 信任邊界

`GameViewerServer.exe`（跑在 Session-X `SYSTEM` + `UIAccess`）與一般使用者態 `GameViewer.exe`（跑在 Session-X 登入使用者權限）之間存在明確的**跨權限等級信任邊界**。靜態反組譯證明其採用雙重鎖定機制：

1. **命名管道與 SDDL 存取控制（`ipc_local_server.cpp`）**：
   - 初始化互斥鎖：`W"Global\\GAMEVIEWER-IPC-SERVER-INIT-KEY-E59D03D6-1522-430B-8EEA-35904D724BC7"`（`VA=0x14171dcb0, fileoff=0x171c4b0`）。
   - 管道建立函數 `VA=0x140b352c0..0x140b35cbe`（`fileoff=0xb346c0..0xb350be`）以最大實例數 `8` 建立命名管道：
     `W"\\\\.\\pipe\\Global\\GAMEVIEWER-IPC-SERVER-8C83A13E-D2C4-450C-B69E-6427B73FBD7B"`（`VA=0x14171dc10, fileoff=0x171c410`）。
   - 綁定顯式 SDDL 字串：`W"D:(A;OICI;GRGWGXSD;;;AU)(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"`（`VA=0x1418302c0, fileoff=0x182eac0`），允許已驗證本機使用者（`AU`）連線讀寫，同時禁止匿名網路端點存取。
2. **對等端 PID 反查與 Authenticode 數位簽章強校驗（`ipc_server_object.cpp`）**：
   - 每當新客戶端連入管道，`ipc_server_object.cpp`（`VA=0x140b33000..0x140b33643, fileoff=0xb32400..0xb32a43`）立即呼叫 `GetNamedPipeClientProcessId` -> `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` -> `QueryFullProcessImageNameW` 取得連入進程之磁碟絕對路徑。
   - 隨後呼叫 `WinVerifyTrust` 與憑證主體比對，強制要求連入進程必須具備有效之 `W"NetEase (Hangzhou) Network Co., Ltd"`（`VA=0x14182f8e0, fileoff=0x182e0e0`）程式碼簽章；未簽章或非網易簽章之同機使用者態進程將在握手期直接被斷開（防禦同機低權限惡意進程透過 IPC 總線劫持 `SYSTEM` 級 `GameViewerServer.exe`）。
3. **12-Byte `"mipc"` 二進位幀頭與 JSON `"cmd"` 分派（`ipc_server_channel.cpp`，詳見 `notes/13_windows_updater_mipc_and_ipc_boundaries.md`）**：
   - 通道收發器 `IpcServerChannel::onRead`（`VA=0x140b33f20..0x140b34486, fileoff=0xb33320..0xb33886`）與 `IpcServerChannel::send`（`VA=0x140b34610..0x140b3482d, fileoff=0xb33a10..0xb33c2d`）校驗固定 12 位元組小端幀頭：
     - `[0..3]`：`magic = "mipc"`（`0x6370696D`，常數錨點 @ `VA=0x141e964b0, fileoff=0x1e948b0`，比對 @ `VA=0x140b3406d`）
     - `[4..7]`：`total_frame_len`（`uint32_le`，含 12B 幀頭之總長度 `12 + payload_len`；下限 `>= 0x0C` 校驗 @ `VA=0x140b34141`，上限 `<= 0x80000`［512 KiB］校驗 @ `VA=0x140b3466a`，接收端以 `add r15d, -12` @ `VA=0x140b342ef` 計算負載長度）
     - `[8..11]`：`reserved = 0`（`uint32_le`，發送端固定清零 `xor ebx, ebx; mov [rax+8], ebx` @ `VA=0x140b34646` / `0x140b34728`）
     - `[12..]`：UTF-8 `nlohmann::json` 物件負載（由 `IpcSvrWrapper` @ `VA=0x140345255` 解析整數鍵 `"cmd"` `1..43` 並交由 `IpcMessageDispatcher::isSessionMessage` @ `VA=0x1403dabe0` 路由）

### 1.4 其餘周邊服務與支撐組件定位

| 組件 | 關鍵符號 / 字串 / 命令列開關 | 驗證位址 (`VA`, `fileoff`) | 靜態確認行為 |
|---|---|---|---|
| `GameViewerHealthd.exe` + `GameViewerServer.exe` (`server_healthd.cpp`) | `"GameViewerServerHealthStateSource"`<br>`"/healthd/config"` / `"/healthd/report"` | `GameViewerServer.exe`:<br>`VA=0x14171dec0` (`0x171c6c0`)<br>`VA=0x141733090` (`0x1731890`)<br>`VA=0x1417330a8` (`0x17318a8`) | `GameViewerServer.exe` 將採集幀率、編碼延遲與執行緒心跳寫入 FileMapping 共享記憶體 `GameViewerServerHealthStateSource`，並透過 `127.0.0.1` 本地 HTTP 與 `GameViewerHealthd.exe` 同步配置與異常崩潰上報。 |
| `GameViewerLauncher.exe` | `W"--launcher-action=create-desktop-shortcut"`<br>`W"\"%s\" --auto-run"`<br>AUMID `W"NetEase.uuyc"` | `GameViewerLauncher.exe`:<br>`VA=0x1407e84b0` (`0x7e6eb0`)<br>`VA=0x1407e8b48` (`0x7e7548`) | 負責解析安裝根目錄下最新子版本目錄並跳板拉起 `GameViewer.exe`，支援建立桌面快捷方式、寫入開機自啟 `--auto-run` 及綁定 Windows Toast 通知 AUMID。 |
| `cleanup_utils.exe` | `W"--check-nevaudio"`<br>`W"--skip-uninstall-survey"`<br>`"/api/v1/tool/fp/token"` | `cleanup_utils.exe`:<br>`VA=0x140827180` (`0x826380`)<br>`VA=0x140826788` (`0x825988`) | 升級或卸載時執行 `DriverHelper.exe ... remove` 清理虛擬聲卡/輸入驅動、移除殘留服務與防火牆規則；非靜默卸載時請求 `/api/v1/tool/fp/token` 開啟卸載問卷。 |
| `PsExec64.exe`（由 `GameViewerServer.exe` 調用） | `W" -accepteula -d -i \""`<br>`application_manager.cpp`<br>`cloud_device_app_manager.cpp` | `GameViewerServer.exe`:<br>`VA=0x141742710` (`0x1740f10`)<br>`VA=0x1404273b4` (`0x4267b4`)<br>`VA=0x140536e47` (`0x536247`) | 當雲電腦或遠端應用管理器需以互動桌面模式（`-i`）非阻塞（`-d`）拉起外部遊戲/啟動器且自動跳過 EULA（`-accepteula`）時，由 `GameViewerServer.exe` 組裝命令列調起隨包 `PsExec64.exe`。 |
| `nrd_renderer_ipc.dll` | 10 個導出（`nrd_ipc_client_*` / `nrd_ipc_server_*`）<br>RPC 協定 `W"ncalrpc"`<br>3 組 MuMu `nemu-graphics` UUID | `nrd_renderer_ipc.dll`:<br>`VA=0x180024548` (`0x23748`)<br>`VA=0x180022680` (`0x21880`)<br>`VA=0x180022ae0` (`0x21ce0`)<br>`VA=0x180023f70` (`0x23170`) | 透過 Windows 本地輕量級 RPC（`ncalrpc`）對接 MuMu 12 渲染進程介面（`678b7cff-d383-4537-b187-9f971cf8ef7c`、`db65d5c3-1cc5-467d-846c-05e298ce1bbe`、`4f867f27-7292-4fe3-a424-cf166fcfc326`），直接交換 DXGI 共享紋理句柄與音訊緩衝。 |
| `$PLUGINSDIR/UURemoteHelper.dll` | 3 個 C 導出：`GetShortcutTarget`、`RegexMatch`、`SetShortcutAumid` | `UURemoteHelper.dll`:<br>`VA=0x10007da0` (`0x71a0`)<br>`VA=0x10007fd0` (`0x73d0`)<br>`VA=0x10008310` (`0x7710`) | 32 位元 NSIS 安裝階段插件：透過 `IShellLinkW` / `IPropertyStore` 讀取既有 `.lnk` 目標、執行正則校驗並寫入 `PKEY_AppUserModel_ID`（`NetEase.uuyc`）。 |

---

## 2. 五大已簽章內核 / UMDF 驅動與虛擬硬體堆疊

### 2.1 `DriverHelper.exe` 生命週期管理器與內核態旁路 `.sig` 雙重驗簽機制

Windows 被控端在 `$_38_/drivers/` 下隨包部署了 `DriverHelper.exe`（附帶 `136 B` 旁路簽章檔 `DriverHelper.exe.sig`）以及 5 套具備完整 `.cat` / `.inf` 簽章的驅動套件。

1. **`DriverHelper.exe` 命令列契約與 `F24` 自檢探針**：
   - 用法字串（`VA=0x14006ed10, fileoff=0x6df10`）：
     `DriverHelper [--protocol=json] <uuycinput|gvinput|nevaudio> <report|ready|ready-existing|probe|remove> [driver-directory]`
   - 全局互斥鎖：`W"Global\\NewDriverHelper_LifecycleMutation"`（`VA=0x140070f20, fileoff=0x70120`），防止多進程並發安裝/移除設備節點。
   - 注入端到端自檢（`probe`）：建立隱藏探針視窗類別 `W"NewDeviceHelperUuycProbeWindow"`（`VA=0x14006ff20, fileoff=0x6f120`），透過 `uuycinput.sys` 寫入一幀虛擬 `VK_F24` 按鍵報告並驗證視窗訊息迴圈是否實際收到 `WM_KEYDOWN`，確保 VHF HID 堆疊未被第三方安全軟體攔截。
   - `GameViewerServer.exe` 調用點：`input_driver_runtime.cpp`（源碼字串 @ `VA=0x14175cbc0, fileoff=0x175b3c0`），並在觸控板/滑鼠並存時檢查 `HKCU\Software\Microsoft\Windows\CurrentVersion\PrecisionTouchPad` 下之 `LeaveOnWithMouse`。
2. **`uuycinput.sys` 與 `nevaudio.sys` 內核態 `NeSigVerify` 呼叫者旁路簽章校驗**：
   - 為防止本機惡意軟體直接開啟虛擬鍵鼠或虛擬聲卡設備控制柄進行未授權按鍵注入/竊聽，`uuycinput.sys`（`NeSigVerify` @ `VA=0x140009fb4, fileoff=0x73b4`）與 `nevaudio.sys`（`NeSigVerify` @ `VA=0x140023988, fileoff=0x21188`）在 `IRP_MJ_CREATE` / 控制路徑中實作了完全一致的內核態呼叫者校驗（依賴 `ksecdd.sys` CNG API）：
     1. 查詢當前呼叫進程主執行檔完整 NT 路徑（`<CallerExePath>`），並在核心態以 `ZwCreateFile` 開啟同目錄旁路簽章檔 `<CallerExePath>.sig`（固定 `136 Bytes`，例如隨包之 `GameViewerServer.exe.sig` 與 `DriverHelper.exe.sig`）。
     2. 以 `BCryptCreateHash`（`BCRYPT_SHA512_ALGORITHM`）串流計算 `<CallerExePath>` 磁碟整個 PE 檔案之 `SHA-512` 雜湊（`64 Bytes`）。
     3. 以硬編碼於驅動 `.rdata` 區段之 `140 Bytes` `BCRYPT_ECCKEY_BLOB`（魔數 `'ECS5' = 0x35534345`，即 `BCRYPT_ECDSA_PUBLIC_P521_MAGIC`，位於 `uuycinput.sys` `VA=0x1400062d0, fileoff=0x52d0` 及 `nevaudio.sys` `VA=0x140011670, fileoff=0x10270`，公鑰座標字面量已按規範脫敏為 `[REDACTED]`）匯入 `ECDSA_P521` 公鑰，呼叫 `BCryptVerifySignature` 校驗 `.sig` 內之 `132 Bytes` `(r, s)` 簽章與 `4 Bytes` 頭部。校驗失敗直接返回 `STATUS_ACCESS_DENIED`（`0xC0000022`）。

### 2.2 五大驅動介面 GUID、IOCTL 分派表與資料結構總覽

| 驅動模組 | 框架与硬體 ID (`.inf`) | 設備名稱 / Device Interface GUID | 核心 IOCTL / IRP 分派位址與功能細節 |
|---|---|---|---|
| `GameViewerIddDriver.dll` | UMDF `2.15` + `IddCx` `1.2`<br>`Root\GameViewerIddDriver` | Interface GUID:<br>`{C5710012-F569-4079-8414-564AB6328347}` (`VA=0x18000a3d0, fileoff=0x95d0`)<br>硬體游標同步事件：<br>`W"GameViewerIddDriverEvent"` (`VA=0x18000a590, fileoff=0x9790`) | `EvtIoDeviceControl` @ `VA=0x180002340` (`fileoff=0x1740`)：<br>• `0x0030C004` (`0x180002ff8`)：動態插入虛擬螢幕（載入內嵌 2 組 `128 B` EDID @ `VA=0x18000a3e0..0x18000a4df, fileoff=0x95e0..0x96df`，模擬 Dell `S2719DGF` / Lenovo `LEN Y27fA` 高刷寬頻顯示器，支撐 `screen_virtual` 與 `screen_super`）<br>• `0x0030C008` (`0x1800033a0`)：拔除指定虛擬螢幕連接器<br>• `0x0030C00C` (`0x180003a8c`)：更新自訂解析度與刷新率模式列表<br>• `0x0030C010` (`0x180003870`)：查詢活躍虛擬顯示器拓撲與 Adapter LUID<br>• `0x0030C014` (`0x18000243d`)：綁定 `IddCxMonitorSetupHardwareCursor`（最大 `512×512` 硬體游標緩衝與命名事件）<br>• SwapChain 消費迴圈 @ `VA=0x180003518` (`fileoff=0x2918`)：綁定 MMCSS `W"Distribution"` 優先級並呼叫 `IddCxSwapChainReleaseAndAcquireBuffer`。 |
| `uuycinput.sys` | KMDF `1.15` + `vhfkm.sys`<br>`ROOT\UUYCINPUT`<br>虛擬 VID/PID：`0x5E2A` / `0x71B4` (`VA=0x140009d84, fileoff=0x7184`) | RawPDO 裝置路徑與 SDDL：<br>`W"{C0B7A4F1-2E5D-4B8A-9C3E-1F6A7D2B8E40}\\uuycinput"` (`VA=0x14000b210, fileoff=0x8610`)<br>`D:P(A;;GA;;;SY)(A;;GA;;;BA)` (`VA=0x14000b2c0, fileoff=0x86c0`)<br>Interface GUID:<br>`{A2D9E4C7-3B61-4F0A-8E72-5C9D1A3F6B80}` (`VA=0x140006270, fileoff=0x5270`) | • 控制面 `EvtIoDeviceControl` @ `VA=0x140009a64` (`fileoff=0x6e64`)：`0x0022A000`（查詢驅動協定版本與 VHF 狀態）、`0x0022A004`（強制重置全部按鍵/滑鼠按壓狀態）。<br>• 資料面 RawPDO `EvtIoWrite` (`IRP_MJ_WRITE`) @ `VA=0x140001000` (`fileoff=0x400`) + 長度校驗器 @ `VA=0x140001d30` (`fileoff=0x1130`)：直接寫入原始 HID Input Report 並經 `VhfReadReportSubmit` 提交。<br>• 句柄關閉防卡鍵保護 `EvtFileCleanup` @ `VA=0x1400015d8` (`fileoff=0x9d8`)：當 `GameViewerServer.exe` 斷線或關閉句柄時自動送出全零釋放報告。 |
| `uuycinputmf.sys` | KMDF Mouse Class Upper Filter<br>`HID\VID_5E2A&PID_71B4&Col03` | 僅掛載於 `uuycinput` 絕對座標滑鼠集合 (`Col03`) 之上層過濾器 | 攔截內部控制碼 `IOCTL_INTERNAL_MOUSE_CONNECT`（`0x000F0203` @ `VA=0x1400050fc, fileoff=0x16fc`），替換為 `MouFilter_ServiceCallback`（`VA=0x14000109c, fileoff=0x49c`）：對每筆 `MOUSE_INPUT_DATA.Flags` 執行 `or word ptr [rcx+2], 2`（強制置位 `MOUSE_VIRTUAL_DESKTOP = 0x0002`），使 `0..32767` 絕對座標精確映射至多螢幕拼接虛擬桌面全範圍。 |
| `nevaudio.sys` + `Nevaudiosdk.dll` | PortCls WaveRT 虛擬音訊<br>`NEVirtualDevice\nevaudio` | KS Property Set GUID:<br>`{903EB3CC-7AEF-4FEE-AE30-09390D55B491}`<br>(`nevaudio.sys` `VA=0x14000f8d0, fileoff=0xe4d0`; `Nevaudiosdk.dll` `VA=0x180163b48, fileoff=0x162348`) | 透過標準 `IOCTL_KS_PROPERTY`（`0x002F0003`）搭配私有屬性集 GUID 通訊；`nevaudio.sys` 屬性分派表位於 `VA=0x1400069e0` (`fileoff=0x5de0`)，涵蓋 Property ID `0..13`（WaveRT 環形緩衝映射、取樣率格式查詢、系統靜音回環開關與共享事件通知），由 `Nevaudiosdk.dll` 5 個序號導出封裝供 `GameViewerServer.exe` 擷取遠端音訊。 |
| `ViGEmBus.sys` | KMDF + DMF 虛擬手柄匯流排<br>`Nefarius\ViGEmBus\Gen1` | Interface GUID:<br>`{96E42B22-F5E9-42F8-B043-ED0F932F014F}` (`VA=0x14001e568, fileoff=0x1cf68`) | DMF IOCTL 定義表 @ `VA=0x140022440` (`fileoff=0x20840`)、主分派器 @ `VA=0x140039480` (`fileoff=0x36880`)：<br>`0x0022A000` (CheckVersion)、`0x0022A004` (PluginTarget)、`0x0022A008` (UnplugTarget)、`0x00226010` (WaitDeviceReady)、`0x00226014`/`0x00226018` + XUSB 狀態提交與震動通知佇列。<br>`GameViewerServer.exe` 於 `VA=0x1405fa4bf` (`fileoff=0x5f98bf`) 註冊 `vigem_target_x360_register_notification`，將遊戲寫入虛擬 XInput 手柄之左右馬達強度 `(largeMotor, smallMotor)` 封裝為控制通道 `0x0f` 震動回饋幀下發至 iOS/桌面主控端。 |

### 2.3 `uuycinput.sys` 185-Byte HID Report Descriptor 報告結構與多點觸控分工

反組譯 `uuycinput.sys` `.rdata` 內嵌之 `185 Bytes` HID Report Descriptor（`VA=0x140007080..0x140007138, fileoff=0x5e80..0x5f38`）及 `EvtIoWrite` 校驗器（`VA=0x140001d30, fileoff=0x1130`），精確還原其三類 `IRP_MJ_WRITE` 二進位注入結構：

| `Report ID` | 集合與用途 | 固定長度 | 位元組佈局（Little-Endian） |
|---|---|---|---|
| `0x01` (`Col01`) | 虛擬標準鍵盤 | `9 Bytes` | `[0]=0x01`, `[1]=Modifiers` (`LCtrl..RGui` 8 bits), `[2]=Reserved(0x00)`, `[3..8]=KeyCodes[6]` (6-Key Rollover HID Usage) |
| `0x02` (`Col02`) | 相對座標滑鼠 + 雙滾輪 | `8 Bytes` | `[0]=0x02`, `[1]=Buttons` (5 鍵 bitmask), `[2..3]=dX` (`int16`, `-32767..32767`), `[4..5]=dY` (`int16`), `[6]=VWheel` (`int8`), `[7]=HWheel` (`int8`, `AC Pan`) |
| `0x03` (`Col03`) | 絕對座標滑鼠（配 `uuycinputmf.sys`） | `6 Bytes` | `[0]=0x03`, `[1]=Buttons` (5 鍵 bitmask), `[2..3]=AbsX` (`uint16`, `0..32767`), `[4..5]=AbsY` (`uint16`, `0..32767`) |

- **多點觸控與增強隱私屏協同機制（L1 邊界澄清）**：
  - `uuycinput.sys` 的 HID 描述符**不包含** Digitizer/Multi-Touch 集合；Windows 被控端之多點觸控注入由 `GameViewerServer.exe` 內 `touch_handler.cpp` 直接呼叫系統 Win32 API `USER32.dll!InitializeTouchInjection` 與 `InjectTouchInput` 完成。
  - 在 `screen_privacy_enhanced`（增強隱私屏）模式下，`GameViewerServer.exe` 結合 `GameViewerIddDriver.dll` 虛擬顯示器與三個使用者態防護模組：`private_screen_window.cpp`（建立全螢幕遮罩視窗類別 `W"GameViewerPrivateWindowClass"` @ `VA=0x141768cc0, fileoff=0x17674c0`）、`system_cursor_guard.cpp`（呼叫 `Magnification.dll!MagShowSystemCursor(FALSE)` 隱藏物理螢幕游標，源碼字串 @ `VA=0x141769488, fileoff=0x1767c88`）以及 `window_capture_exclusion.cpp`（呼叫 `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)` 排除遮罩自身被桌面採集器錄入，源碼字串 @ `VA=0x141769a28, fileoff=0x1768228`）。

---

## 3. `PortMappingFrame`（`gv_pb.Message` Tag 27）主動式 TCP 隧道與 `uuyc-mux.exe` 架構辨析

### 3.1 關鍵架構辨析：`uuyc-mux.exe` / `uuyc-cli.exe` 與 `PortMappingFrame` 無關

在 iOS v4.50.1 中，`gv_pb.PortMappingFrame`（`gv_pb.Message` field `27`，`ChannelType.CT_PORTMAPPING = 9`）屬於純 Schema 兼容節點（無業務收發代碼）。對 Windows v4.50.0 全量 PE 進行交叉檢索後得出重要架構結論：

1. **`uuyc-mux.exe` 零 `PortMappingFrame` 代碼**：`uuyc-mux.exe` 內部說明字串明確宣告 `"NOTE: uuyc-mux is the standalone uuyc multiplexer."`（`VA=0x140783667, fileoff=0x782267`），實為基於 Rust `psmux` 定制的 **ConPTY 終端會話多路復用器**（詳見第 4 節），完全不參與 TCP 端口映射，亦不與 `GameViewerServer.exe` 建立任何 PortMapping IPC。
2. **`uuyc-cli.exe` 僅靜態連結共用 `gv_pb` 描述符池**：`uuyc-cli.exe` 雖含有 `port_mapping.proto` 描述符字串（`VA=0x14096a032, fileoff=0x969432`），但其 CLI 子命令僅服務 `term` / `lterm` / `assist` / `input-diag`。
3. **真正的雙端原生實作位置**：`PortMappingFrame` TCP 隧道由**主控端 `GameViewer.exe`**（`port_mapping_tunnel.cpp` @ `VA=0x144166a70, fileoff=0x4165470`，`.text` `VA=0x1412e3e30..0x1412ec210`；規則模型 `port_mapping_model.cpp` @ `VA=0x14415e6f0, fileoff=0x415d0f0`）與**被控端 `GameViewerServer.exe`**（`port_mapping_service.cpp` @ `VA=0x141764770, fileoff=0x1762f70`，`.text` `VA=0x140656310..0x140661350`）在各自進程內直接透過 WebRTC DataChannel 收發，**無需跨進程外部代理**。

### 3.2 `PortMappingFrame` 線格式、狀態機與雙端地址綁定邊界

```mermaid
sequenceDiagram
    participant App as 本地端 TCP 客戶端
    participant Ctrl as 主控端 GameViewer.exe (127.0.0.1:LocalPort)
    participant DC as WebRTC DataChannel (gv_pb.Message Tag 27)
    participant Host as 被控端 GameViewerServer.exe (PortMappingService)
    participant Target as 被控端目標服務 (Loopback 或被控端 LAN)

    Ctrl->>Ctrl: 綁定 127.0.0.1:LocalPort (bind @ 0x1412ebe97 -> 0x141d277b0, listen(128))
    App->>Ctrl: TCP connect()
    Ctrl->>DC: PortMappingFrame(type=SYN[0], session_id, rule_id, stream_id, data='{"version":1,"target_host":"...","target_port":N}')
    DC->>Host: PortMappingService::onFrame (0x14065e9a0) -> ServerRuleState::onFrame (0x14065ed70)
    Host->>Target: DNS 解析 + 非阻塞 TCP connect() (0x140e282d0, 無 127.0.0.1 限制)
    Target-->>Host: TCP 連線建立
    Host->>DC: sendSynAck (0x140660fd0): PortMappingFrame(type=SYN_ACK[3], code=0)
    DC->>Ctrl: 收到 SYN_ACK (0x1412e9920)
    Ctrl->>DC: 回傳確認幀 PortMappingFrame(type=DATA_ACK[4]) (0x1412e9f08)
    App->>Ctrl: TCP payload (<= 524,160 B / chunk)
    Ctrl->>DC: PortMappingFrame(type=DATA[2], data=chunk)
    DC->>Host: RuleStateBase::handleCommonFrame (0x14065b280) -> 入佇列 (上限 8 MiB)
    Host->>Target: select() / send() 轉發
    Target-->>Host: recv(0x7ff80) -> PortMappingFrame(type=DATA[2])
    Note over Host,Ctrl: 任一端異常、佇列超 8 MiB (buffer_limit) 或 EOF 時發送 PortMappingFrame(type=FIN[1], message=reason)
```

1. **五種幀類型（`PortMappingFrame.Type`）與 `SYN` JSON 握手負載**：
   - 依 `notes/gv_pb.proto` 與 `GameViewerServer.exe` `PortMappingService::onFrame`（`VA=0x14065e9a0, fileoff=0x65dda0`）/`ServerRuleState::onFrame`（`VA=0x14065ed70, fileoff=0x65e170`）反組譯核實：
     - `SYN = 0`：主控端每 `accept()` 一條本地 TCP 連線即分配遞增 `stream_id`（`lock xadd` @ `GameViewer.exe` `VA=0x1412e769b, fileoff=0x12e6a9b`），並在 `PortMappingFrame.data` 填入 UTF-8 JSON：`{"version": 1, "target_host": "<host>", "target_port": <port>}`。
     - `FIN = 1`：單流關閉通知，`code` / `message` 攜帶關閉原因（如 `"eof"`、`"buffer_limit"`、`"connect_failed"`、`"duplicate_stream"`）。
     - `DATA = 2`：雙向原始 TCP 位元組流切片，以 `(session_id, rule_id, stream_id)` 三元組多路復用。
     - `SYN_ACK = 3`：被控端 `sendSynAck`（Thunk `VA=0x140043c25` -> `VA=0x140660fd0, fileoff=0x6603d0`）在目標 TCP 非阻塞連線完成後回傳。
     - `DATA_ACK = 4`：主控端 `GameViewer.exe` 在收到 `SYN_ACK (3)` 成功建立隧道時（`VA=0x1412e9920..0x1412ea040, fileoff=0x12e8d20..0x12e9440`）立即回發一幀 `type = 4`（`mov dword ptr [rsp+0x38], 4` @ `VA=0x1412e9f08, fileoff=0x12e9308`）；而在被控端 `GameViewerServer.exe` `RuleStateBase::handleCommonFrame`（`VA=0x14065b280, fileoff=0x65a680`）中，`type == 4` 分支（`VA=0x14065b2e7, fileoff=0x65a6e7`）直接返回 `no-op`（v4.50.0 尚未啟用基於 `DATA_ACK` 的逐包滑動視窗扣減，改由下方佇列上限與通道背壓控制）。
2. **雙端地址綁定與網絡可達邊界（Loopback vs LAN 重要安全特性）**：
   - **主控端本地監聽強制鎖定 `127.0.0.1`（僅本機回環可連）**：在 `GameViewer.exe` `port_mapping_tunnel.cpp`（`VA=0x1412ebe50..0x1412ec049, fileoff=0x12eb250..0x12eb449`）中，程式直接從 `.rdata` `VA=0x1441669f0`（`fileoff=0x41653f0`）內聯載入常數 `"127.0.0.1"`，呼叫綁定封裝器 `VA=0x141d27720`（`fileoff=0x1d26b20` -> `WS2_32.dll!bind` @ `VA=0x141d277b0, fileoff=0x1d26bb0`）與 `listen(128)`（`mov edx, 0x80` @ `VA=0x1412ec03a, fileoff=0x12eb43a`），並對 `WSAEADDRINUSE`（`0x2740` @ `VA=0x1412ebff4`）與特權端口 `<= 1024`（`0x400` @ `VA=0x1412ec006`）之 `WSAEACCES`（`0x271d`）給出細分錯誤碼。因此主控端不會把映射端口暴露給主控機所在區域網路。
   - **被控端目標連線不限於 `127.0.0.1`（可觸達被控端本機與被控端內網 LAN）**：主控端規則校驗器 `VA=0x141233270`（`fileoff=0x1232670`）僅檢查規則名稱長度 `1..32`（`VA=0x141233310`）、端口範圍 `1..65535`（`lea eax, [rcx-1]; cmp eax, 0xfffe` @ `VA=0x141233260, fileoff=0x1232660`）以及 `target_host` 為合法 IPv4/IPv6 或網域名稱（`VA=0x141233510, fileoff=0x1232910`）。被控端 `GameViewerServer.exe` 在收到 `SYN` 後呼叫通用 DNS + 非阻塞 TCP 連線器 `VA=0x140e282d0`（`fileoff=0xe276d0`）發起連線，**未限制 `target_host` 必須為回環地址**，故主控端可透過被控主機跳板存取被控機所在內網（LAN）之任意 TCP 服務，並透過內部自喚醒 socket 寫入單一字元 `'W'`（`0x57`）喚醒 `ServerRuleState::ioLoop`（`VA=0x14065c6a0, fileoff=0x65baa0`）之 `select()` 迴圈。
3. **流量控制與背壓閾值（L1 常數核驗）**：
   - **單次 TCP `recv()` 切片上限**：`524,160 Bytes`（`0x7FF80`，位於 `GameViewerServer.exe` `VA=0x14065b982, fileoff=0x65ad82`，預留 `128 Bytes` Protobuf 外層封裝餘量以對齊 `512 KiB` DataChannel 訊息上限）。
   - **單流寫入緩衝硬上限**：`8 MiB`（`0x800000 Bytes`，位於 `VA=0x14065b3f3, fileoff=0x65a7f3`）；一旦對端發送速率超過本地目標 TCP socket 消費速率導致單一 `stream_id` 待寫佇列超過 `8 MiB`，立即主動切斷該流並回發 `FIN(reason="buffer_limit")`。
   - **DataChannel 擁塞重試暫存超時**：`30 秒`（`30,000,000,000 ns = 0x6FC23AC00`，位於 `VA=0x140660a14, fileoff=0x65fe14`）；當底層 DataChannel 傳送佇列滿時幀進入 `pending_retry`，超時 30 秒仍無法排空則終止規則會話。

---

## 4. 遠端終端主機伺服器（`GameViewerServer.exe` + `conpty_bridge.exe` + `uuyc-mux.exe` + `uuyc-cli.exe`）

### 4.1 `"TERM"` v1 16-Byte 二進位幀協議與全量 16 Opcode 分派表

被控端 `GameViewerServer.exe` 內 `TerminalManager::onBinaryFrame`（`VA=0x140692840, fileoff=0x691c40`，Opcode 名稱映射表 @ `VA=0x14068fb30, fileoff=0x68ef30`）在 `BINARY_DATA_CHANNEL` 上解析與 iOS 主控端完全對齊之 16 位元組小端幀頭：

- `[0..3]`：`magic = "TERM"`（`0x4D524554`）
- `[4]`：`version = 1`（`uint8`）
- `[5]`：`opcode`（`uint8`，有效範圍 `0x01..0x10`）
- `[6..7]`：`flags`（`uint16_le`）
- `[8..11]`：`session_id`（`uint32_le`，全局會話句柄或控制請求 `0`）
- `[12..15]`：`payload_len`（`uint32_le`，硬性上限校驗 `<= 0x100000` 即 `1 MiB`）

| Opcode | 內部常數名稱 (`0x14068fb30`) | 方向 | 負載格式與主機端處理函數 (`GameViewerServer.exe`) |
|---|---|---|---|
| `0x01` | `open` | 主控 -> 被控 | JSON 開啟/重連請求（`shell`, `cols`, `rows`, `mux_session`, `display_name`），由 `handleFrameOpen` (`VA=0x140693000, fileoff=0x692400`) 處理。 |
| `0x02` | `stdin` | 主控 -> 被控 | 原始 UTF-8 / VT 鍵盤輸入位元組流，寫入對應 `TerminalSession` 之 `--stdin-handle` 匿名管道。 |
| `0x03` | `resize` | 主控 -> 被控 | JSON / 二進位視窗尺寸 `(cols, rows)`，經 `--ctl-handle` 控制管道通知 `conpty_bridge.exe` 呼叫 `ResizePseudoConsole`。 |
| `0x04` | `close` | 主控 -> 被控 | **永久銷毀會話**（`VA=0x14068fe20, fileoff=0x68f220`）：終止橋接器並執行 `uuyc-mux.exe kill-session` 徹底清除後台 shell。 |
| `0x05` | `stdout` | 被控 -> 主控 | 從 `conpty_bridge.exe` `--stdout-handle` 讀出之 VT100/ANSI 終端輸出流。 |
| `0x06` | `exit` | 被控 -> 主控 | JSON 進程退出通知（攜帶 shell `exit_code`）。 |
| `0x07` | `signal` | 主控 -> 被控 | 控制訊號（如 `SIGINT` / `Ctrl+C` 轉譯寫入 ConPTY）。 |
| `0x08` | `error` | 被控 -> 主控 | JSON 錯誤幀（例如未知 `session_id` 時回傳 `code=1001, message="terminal session not found"`）。 |
| `0x09` | `list_sessions_req` | 主控 -> 被控 | 查詢當前存活與已分離（detached）之 `uuyc-mux` 終端會話清單。 |
| `0x0A` | `list_sessions_resp` | 被控 -> 主控 | JSON 會話陣列（含 `session_id`、`mux_session`、`shell`、`display_name`、`attached` 狀態）。 |
| `0x0B` | `kill_session_req` | 主控 -> 被控 | 指定銷毀某個後台保留會話（呼叫 `uuyc-mux.exe ... kill-session -t <name>` @ `VA=0x14071005e, fileoff=0x70f45e`）。 |
| `0x0C` | `kill_session_resp` | 被控 -> 主控 | JSON 銷毀結果回執。 |
| `0x0D` | `open_resp` | 被控 -> 主控 | JSON 開啟結果（`code=0, resumed=true/false` 或 `400/401/403/409/410/500/503/1004` 狀態碼）。 |
| `0x0E` | `unlock_req` | 主控 -> 被控 | JSON 憑證解鎖/認證請求（由 `VA=0x14069b480, fileoff=0x69a880` 分派雙模式處理）。 |
| `0x0F` | `unlock_resp` | 被控 -> 主控 | JSON 解鎖認證結果（`code=0, message="ok"` 或憑證錯誤原因）。 |
| `0x10` | `detach` | 主控 -> 被控 | **無損分離會話**（`VA=0x140690260..0x140690466, fileoff=0x68f660`）：僅解綁當前連線串流而不殺死 `uuyc-mux.exe`。 |

### 4.2 進程拉起鏈（`conpty_bridge.exe` + `conpty.dll` + `uuyc-mux.exe`）與 `0x10 DETACH` 持久化

1. **三條匿名管道與顯式句柄白名單繼承**：
   - `TerminalSession::open`（`VA=0x140707b50..0x140709350, fileoff=0x706f50..0x708750`）建立 3 對匿名管道（`stdin`、`stdout`、`ctl`），並呼叫 `UpdateProcThreadAttribute` 設定 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`（`0x20002` @ `VA=0x1407081d7, fileoff=0x7075d7`），確保子進程僅繼承這 3 個管道句柄而不洩漏 `GameViewerServer.exe` 內其他高權限句柄。
   - 在當前活躍桌面使用者權杖下生成配置檔 `%LOCALAPPDATA%\uuyc-mux\uuyc-mux.conf`，並組裝命令列拉起 `conpty_bridge.exe`（`VA=0x140708449..0x140708ef9`）：
     `conpty_bridge.exe --shell <powershell|cmd> --cols <N> --rows <N> --stdin-handle 0x%IX --stdout-handle 0x%IX --ctl-handle 0x%IX --uuyc-mux-session <name> --uuyc-mux-config <path> [--uuyc-mux-attach-existing] --display-name <title>`
2. **`conpty_bridge.exe` 嚴格 Shell 白名單與隨包 `conpty.dll` 綁定**：
   - `conpty_bridge.exe` 參數解析器（`VA=0x1400cba40..0x1400cbdaa, fileoff=0xcae40..0xcb1aa`，參數常數 `W"--ctl-handle"` @ `VA=0x1404a94b8, fileoff=0x4a86b8`）強制執行白名單比對：僅接受 `W"powershell"`（`VA=0x1400cbce5` -> `VA=0x1404aa090, fileoff=0x4a9290`）與 `W"cmd"`（`VA=0x1400cbd21` -> `VA=0x1404aa0b0, fileoff=0x4a92b0`），自動注入 UTF-8 字碼頁（`chcp.com 65001 >nul` 或 `[Console]::OutputEncoding` @ `VA=0x1404a9790, fileoff=0x4a8990`）。
   - 於 `VA=0x1400cee10..0x1400ceeb0`（`fileoff=0xce210..0xce2b0`）優先從同目錄載入隨包 `W"conpty.dll"`（`VA=0x1404a9f10, fileoff=0x4a9110`），動態解析 `"CreatePseudoConsole"`（`0x1404a9f30`）、`"ResizePseudoConsole"`（`0x1404a9f48`）與 `"ClosePseudoConsole"`（`0x1404a9f60`），由 `conpty.dll` 拉起同目錄 `OpenConsole.exe` 承載虛擬終端緩衝。
   - 在建立之 PseudoConsole 內執行 `uuyc-mux.exe -f "<conf>" -L uuyc-terminal new -d -s "<session>"`（新建）或 `attach -t "<session>"`（重連，`W"attach -t "` @ `VA=0x1404a9598, fileoff=0x4a8798`）。
3. **跨 `0x10 DETACH` 會話持久化與本地命名管道協同**：
   - 當收到 `0x10 DETACH` 或 WebRTC 意外斷線時，`GameViewerServer.exe` 僅關閉當前 `conpty_bridge.exe` 附著實例，**背景 `uuyc-mux.exe` 伺服器進程與其託管之 PowerShell/CMD 子進程樹繼續在桌面 Session 中執行**。下次主控端發送 `0x01 OPEN` 指定同一會話時，`TerminalSession::open` 附加 `--uuyc-mux-attach-existing`（`conpty_bridge.exe` `VA=0x1404a9538, fileoff=0x4a8738`），並在 `0x0D OPEN_RESP` 中標記 `resumed = true`（`VA=0x14068c394`）無縫恢復歷史螢幕與執行中任務。
   - 此外，`GameViewerServer.exe` 暴露命名管道 `\\.\pipe\uuyc-terminal-control-<sid>`（字串模板 @ `VA=0x141852d08, fileoff=0x1851508`）供同機 `uuyc-cli.exe lterm` 查詢/管理本地終端，以及 `\\.\pipe\uuyc-terminal-visible-<uuid>`（`VA=0x14176ff28, fileoff=0x176e728`）支援將背景終端投射至本地可見 Windows Terminal 視窗（`--visible-attach` @ `conpty_bridge.exe` `VA=0x1404a9fe8, fileoff=0x4a91e8`）。

### 4.3 冷啟動返回 `503`（`0x1F7`）之四大精確根因

在 iOS 規格 `notes/06_terminal_filetransfer_cloudpc.md` 中觀測到主控端針對狀態碼 `503` 實作了專屬冷啟動退避重試。反組譯 `GameViewerServer.exe` 之 `handleFrameOpen`（`VA=0x140693000..0x140695580, fileoff=0x692400..0x694980`）與非同步開啟完成回呼（`VA=0x14068a790..0x14068b460, fileoff=0x689b90..0x68a860`），證實被控端設定了 **`25 秒` 單調時鐘開啟死線**（`25,000,000,000 ns = 0x5D21DBA00` @ `VA=0x140693077, fileoff=0x692477`），並在以下 **4 種冷啟動競態/未就緒條件** 下回傳 `0x0D OPEN_RESP`（`code = 503`）：

1. **`"terminal_open_in_progress"`**（`VA=0x140694eb8, fileoff=0x6942b8`）：同一會話或冷啟動初始化尚在非同步拉起 `uuyc-mux.exe` 守護進程期間，主控端重複送入 `0x01 OPEN`。
2. **`"terminal_open_timeout"`**（`VA=0x14067ea67` / `VA=0x14068ac77, fileoff=0x68a077`）：首次啟動 `conpty_bridge.exe` -> `OpenConsole.exe` -> `uuyc-mux.exe` -> `powershell.exe` 冷載入超過 `25 秒` 仍未完成首幀握手。
3. **`"terminal_bridge_unavailable"`**（`VA=0x14068adc9, fileoff=0x68a1c9`）：桌面 Session 剛切換或 `conpty_bridge.exe` / 匿名管道初始化瞬時失敗，橋接器尚未就緒。
4. **`"terminal_open_unavailable"`**（`VA=0x140695170..0x140695542, fileoff=0x694570..0x694942`）：`TerminalManager` 子系統正處於桌面工作階段重綁定過渡態。
- *其餘非 503 狀態碼對照*：`400`（參數非法）、`401`（`device_not_logged_in` / `device_locked` 未通過憑證校驗）、`403`（遠端終端功能被控端策略禁用）、`409`（會話衝突）、`410`（`terminal_session_limit_reached` 達並發上限）、`500`（內部錯誤）、`1004`（`client_version_too_low`）。

### 4.4 `CheckEnvReq` 與 `0x0E UNLOCK_REQ` 雙模式鎖屏校驗 / 互動登入機制

當 iOS 主控端開啟終端前發送 Protobuf `CheckEnvReq`（`GameViewerServer.exe` 處理器 @ `VA=0x14069e540..0x14069e90d, fileoff=0x69d940..0x69dd0d`）時，被控端依序探測活躍桌面 Session、鎖屏狀態及 `uuyc-mux.exe --version`：若桌面處於已解鎖狀態，直接將該連線標記為已授權並返回 `"ok"`；若處於鎖屏或無登入使用者狀態，則返回 `"device_locked"` / `"device_not_logged_in"`，觸發主控端彈出 Windows 密碼輸入框並發送 `"TERM"` `0x0E UNLOCK_REQ`。

反組譯 `0x0E UNLOCK_REQ` 處理鏈（`VA=0x14069b480..0x14069ba90, fileoff=0x69a880..0x69ae90` 與 `VA=0x14069ce50..0x14069d180`）揭示了一個極為精巧的**雙模式安全設計**：

1. **模式 A — 已有登入使用者但處於鎖屏狀態（`action = "keep_locked"` @ `VA=0x14069b6bd, fileoff=0x69aabd`）**：
   - **不解開物理螢幕鎖！** 為了在無人值守辦公室/機房環境下保護物理螢幕隱私，`GameViewerServer.exe` 呼叫 `verifyActiveUserCredential`（`VA=0x1406a1820..0x1406a1c7b, fileoff=0x6a0c20..0x6a107b`）：將傳入密碼轉為 UTF-16LE，直接呼叫 `ADVAPI32.dll!LogonUserW(username, domain, password, LOGON32_LOGON_NETWORK = 3, LOGON32_PROVIDER_DEFAULT = 0, &hToken)`（`VA=0x1406a1aa8, fileoff=0x6a0ea8`）。
   - 校驗返回後立即將記憶體中之明文密碼緩衝區清零並關閉臨時 `hToken`；若 `LogonUserW` 成功，僅在記憶體中將當前遠端終端連線標記為已通過認證並回傳 `0x0F UNLOCK_RESP`（`code=0, "ok"`），隨後直接使用該已登入使用者既有 Session 權杖在背景拉起 ConPTY 終端，**物理顯示器全程維持 Windows 鎖屏畫面**。
2. **模式 B — 系統冷開機後尚無任何已登入使用者（`action = "interactive_logon"` @ `VA=0x14069b7fd, fileoff=0x69abfd`）**：
   - 因尚無目標使用者桌面 Session 可供附著 ConPTY，轉交 `auto_logon.cpp`（`VA=0x140661900..0x140665860, fileoff=0x660d00..0x664c60`）：切換執行緒桌面至 `Winlogon` 安全桌面，透過 Windows UIAutomation 定位 `'LogonUI Logon Window'` 憑證輸入控制項自動填入帳號密碼完成互動式登入，待使用者 Session 建立後再啟動終端。

---

## 5. `FILE_DATA_CHANNEL` 落盤沙箱與斷點續傳、遠端協助主機確認及 MuMu 模擬器橋接

### 5.1 `":/Default"` 虛擬路徑解析鏈與 6 大 KnownFolder 映射

在跨平台檔案傳輸協議（`FILE_DATA_CHANNEL`）中，iOS/桌面主控端預設將上傳目標路徑設為虛擬路徑 `":/Default"`。反組譯 `GameViewerServer.exe` 之 `server_ft_data_utils.cpp`、`file_transfer_ftp.cpp` 與 `server_ft_task_manager.cpp` 完整還原其落盤規則：

1. **6 大虛擬根目錄與 Windows KnownFolder GUID 映射（`server_ft_data_utils.cpp` @ `VA=0x1406afbe0..0x1406afe60, fileoff=0x6aefe0..0x6af260`）**：
   - 透過 `SHELL32.dll!SHCreateItemFromParsingName`（`VA=0x1406afe2c, fileoff=0x6af22c`）解析 `shell:::{GUID}`：
     - `document` -> `{FDD39AD0-238F-46AF-ADB4-6C85480369C7}`（`VA=0x1418267f0, fileoff=0x1824ff0`）
     - `desktop` -> `{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}`（`VA=0x141826760, fileoff=0x1824f60`）
     - `picture` -> `{33E28130-4E1E-4676-835A-98395C3BC3BB}`（`VA=0x141826a00, fileoff=0x1825200`）
     - `video` -> `{18989B1D-99B5-455B-841C-AB7C74E4DDFC}`（`VA=0x141826b20, fileoff=0x1825320`）
     - `music` -> `{4BD8D571-6D19-48D3-BE97-422220080E43}`（`VA=0x141826b08, fileoff=0x1825308`）
     - `download` -> `{374DE290-123F-4565-9164-39C4925E467B}`（`VA=0x141826d18, fileoff=0x1825518`）
2. **`":/Default"` 兩級真實目錄解析鏈**：
   - 當 `file_transfer_ftp.cpp`（`VA=0x1405b08cf, fileoff=0x5afccf` 及 `VA=0x1405b0f6f, fileoff=0x5b036f`）或 `server_ft_task_manager.cpp`（`VA=0x1406bc40e, fileoff=0x6bb80e`）匹配到 `W":/Default"`（`VA=0x14175c210, fileoff=0x175aa10` 及 `VA=0x141769ec8, fileoff=0x17686c8`）時：
     1. **優先讀取使用者自訂接收目錄**：呼叫 `IServerFtConfigProvider` 虛表 `[vtable + 0x10]`（實作位於 `VA=0x140188ff0..0x1401891f5, fileoff=0x1883f0..0x1885f5`），查詢本地配置項 `"FileRecvPath"`（`VA=0x14171d9b0, fileoff=0x171c1b0`）。
     2. **預設回退至 `<GameViewerRoot>\Download`**：若 `"FileRecvPath"` 未配置或為空字串（`VA=0x1405b0a83, fileoff=0x5afe83`），呼叫預設路徑構造器（Thunk `VA=0x14000c513` -> `VA=0x140cfdac0, fileoff=0xcfcec0`）：先以 `GetModuleFileNameW(NULL)`（`VA=0x140274400, fileoff=0x273800`）取得 `<GameViewerRoot>\<Version>\GameViewerServer.exe` 路徑，連續取兩次 `.parent_path()` 回到安裝根目錄 `<GameViewerRoot>`，再拼接子目錄常數 `W"Download"`（`VA=0x1418528b0, fileoff=0x18510b0`），最終落盤於 **`<GameViewerRoot>\Download\`**。
   - **目錄穿越與危險路徑攔截**：接收任務 `server_ft_receiver_task.cpp` 於 `VA=0x14072ebcb`（`fileoff=0x72dfcb`）執行路徑正規化與邊界檢查，非法路徑直接拒絕並記錄 `"file_receive_security result=rejected reason=unsafe_folder_path"`（`VA=0x141770c80, fileoff=0x176f480`）。

### 5.2 NTFS `FOS_RESUME` 斷點續傳雙重元數據與 ReparsePoint 校驗

反組譯 `server_ft_receiver_task.cpp` 斷點續傳校驗核心（`VA=0x14072da04..0x14072e1a9, fileoff=0x72ce04..0x72d5a9`），確認被控端在收到 `FileOperateStrategy::FOS_RESUME` 時執行嚴格的三步驗證：

1. **80-Byte 持久化續傳記錄與 `(file_size, last_modified)` 雙 64 位元精確比對**：
   - 遍歷每筆大小為 `0x50 Bytes`（`80 B`，`add rdi, 0x50` @ `VA=0x14072da52, fileoff=0x72ce52`）之本地持久化接收記錄。
   - 於 `VA=0x14072dc35..0x14072dc4b`（`fileoff=0x72d035..0x72d04b`）同時比對記錄中之 **`[entry + 0x20]`（來源 `file_size`，`uint64`）** 與 **`[entry + 0x28]`（來源 `last_modified` 時間戳，`uint64`）** 是否與本次請求完全相等。
   - 只要任一欄位發生變動，立即判定來源檔案已被修改，記錄 `"file_receive_resume result=failed reason=source_changed"`（`VA=0x141770d70, fileoff=0x176f570`），並呼叫 `unlink`（`VA=0x14072e051, fileoff=0x72d451`）刪除舊的 `<target>.downloading` 暫存檔（後綴 `W".downloading"` @ `VA=0x141769db8, fileoff=0x17685b8`），強制從偏移 `0` 重新傳輸。
2. **NTFS 符號連結 / 掛載點（ReparsePoint）防劫持檢查**：
   - 當元數據匹配時，先對磁碟上既有之 `<target>.downloading` 執行屬性查詢（Thunk `VA=0x14001fafa` -> `VA=0x140b2a5d0, fileoff=0xb299d0`），於 `VA=0x14072dc94`（`fileoff=0x72d094`）以 `bt eax, 0xa` 檢測 `FILE_ATTRIBUTE_REPARSE_POINT`（`0x400`），拒絕向 `IO_REPARSE_TAG_SYMLINK`（`0xA000000C`）或 `IO_REPARSE_TAG_MOUNT_POINT`（`0xA0000003`）追加寫入，防止本地低權限使用者透過軟連結將 `SYSTEM`/高權限檔案接收流導向任意系統檔案。
3. **真實磁碟長度對齊續傳**：
   - 呼叫檔案大小查詢器（Thunk `VA=0x14000153c` -> `VA=0x1402714b0, fileoff=0x2708b0`，呼叫點 @ `VA=0x14072de5a`）取得 NTFS 上 `.downloading` 實際已落盤位元組數作為續傳起始 `offset`，置位續傳標誌 `[r12 + 1] = 1`（`VA=0x14072df0e`）並以追加模式完成剩餘滑動視窗塊寫入，全部校驗無誤後原子重命名移除 `.downloading` 後綴。

### 5.3 遠端協助（Remote Assistance）主機端檔案傳輸門控與 `.passwordConfirmation` 強制確認

對照 iOS 端 `notes/09_signplugin_xlog_assistance_and_capabilities.md` 中之 `AssistanceConnector` 三模式狀態機與 `RemoteAssistFileTransferState`，Windows 被控端在 `remote_assist_module.cpp`（源碼路徑 @ `VA=0x14174d7f0, fileoff=0x174bff0`）與 `remote_assist_code.cpp`（`VA=0x14174b310, fileoff=0x1749b10`）中實施主機側強制執行：

1. **三種協助驗證模式枚舉與 DPAPI 協助碼保護（`remote_assist_code.cpp`）**：
   - 本地協助碼與臨時密碼使用 `CRYPT32.dll!CryptProtectData`（DPAPI）加密儲存。
   - `getRemoteAssistMode`（`VA=0x1404c08a0..0x1404c0a0f, fileoff=0x4bfca0..0x4bfe0f`）讀取物件偏移 `[rcx + 0x1EC]` 之模式枚舉並映射為雲端控制模式字串：
     - `0` -> `"by_password"`（`VA=0x14174c428, fileoff=0x174ac28`，憑驗證碼直連）
     - `1` -> `"by_confirmation"`（`VA=0x14174c438, fileoff=0x174ac38`，免密碼但須被控端桌面點擊同意）
     - `2` -> `"password_confirmation"`（`VA=0x14174c450, fileoff=0x174ac50`，對應 iOS `.passwordConfirmation` / `AssistNeedConfirmData`，**既校驗協助密碼、又必須經被控端人工二次確認**）
2. **跨 `"mipc"` 桌面確認彈窗與 `control_id` 防偽綁定**：
   - 當處於 `by_confirmation` 或 `password_confirmation` 模式時，`GameViewerServer.exe` 透過 `"mipc"` 命名管道向活躍使用者桌面之 `GameViewer.exe` 推送協助請求彈窗；若桌面 UI 未運行（`ipc_unavailable`）或功能關閉（`feature_disabled`），則直接透過雲端回報拒絕（日誌錨點 `"remote_assist_confirmation_upload result=success reason=ipc_unavailable"` @ `VA=0x14174c670, fileoff=0x174ae70`，上傳回呼處理器 @ `VA=0x1404b75e0..0x1404b7712, fileoff=0x4b69e0..0x4b6b12`，對應 REST `/api/v2/room/share/confirmation`）。
   - 主機端在收到使用者點擊結果及後續控制授權時，嚴格比對當前會話 `control_id`（日誌 `"remote_assist_response result=rejected reason=control_id_mismatch"` @ `VA=0x14174c9d0, fileoff=0x174b1d0`），未獲 `allow=true` 前拒絕開啟串流與輸入注入。
3. **`RemoteAssistFileTransferState` 主機側即時開關**：
   - `remote_assist_module.cpp`（`VA=0x1404ccf30..0x1404ce5c0, fileoff=0x4cc330..0x4cd9c0`）解析房間狀態與 `participants_info` / `user_join_type`，並於 `VA=0x1404d0379..0x1404d0528`（`fileoff=0x4cf779..0x4cf928`）即時切換檔案傳輸閘門（日誌 `"remote_assist_file_transfer enabled="` @ `VA=0x14174db98, fileoff=0x174c398`）；在協助會話未顯式授權檔案傳輸時，被控端直接在 `FILE_DATA_CHANNEL` 任務入口阻斷讀寫請求。

### 5.4 MuMu 模擬器橋接架構（`nemu-api.dll` / `remote-nemu-api.dll` 與 `gv_pb.MumuOperate`）

Windows 被控端透過 `Server.MuMu` 業務模組（包含 `c_mumu_operate.cpp` @ `VA=0x141761d20, fileoff=0x1760520`、`api_manager_impl.cpp` @ `VA=0x14176bf50, fileoff=0x176a750`、`nemu_api_impl.cpp` @ `VA=0x1417719a0, fileoff=0x17701a0` 及 `mumu_capture_source.cpp` @ `VA=0x141749170, fileoff=0x1747970`）承接 iOS/桌面主控端下發之 `gv_pb.MumuOperate` 多開與模擬器控制協議：

1. **`nemu-api.dll` vs `remote-nemu-api.dll` 雙 DLL 靜態鑑別（零臆測核驗）**：
   - **`nemu-api.dll`（活躍載入之完整版 SDK）**：檔案大小 `10,529,784 B`，導出 **75 個 C 函數**（`init` @ `RVA=0x823d, fileoff=0x763d`、`getPlayerList` @ `RVA=0x252bb, fileoff=0x246bb`、`createPlayer` @ `RVA=0x25388, fileoff=0x24788`、`copyPlayer` @ `RVA=0x27a02, fileoff=0x26e02`、`launchPlayer` @ `RVA=0x1b4c3, fileoff=0x1a8c3`、`shutdownPlayer` @ `RVA=0x16da1, fileoff=0x161a1`、`deletePlayer` @ `RVA=0x15758, fileoff=0x14b58`、`backupPlayer` @ `RVA=0x14e02, fileoff=0x14202`、`importPlayer` @ `RVA=0x120c1, fileoff=0x114c1`、`getPlayerRendererInstance` @ `RVA=0x1af0f, fileoff=0x1a30f` 等），導入表涵蓋 `RPCRT4.dll`、`USER32.dll`、`WTSAPI32.dll`、`SHELL32.dll`。`GameViewerServer.exe` 在 `api_manager_impl.cpp`（`VA=0x1406e5d6b, fileoff=0x6e516b`）明確組裝寬字串 `W"nemu-api.dll"`（`VA=0x14176bf28, fileoff=0x176a728`）動態載入此 DLL，並在 `nemu_api_impl.cpp`（`VA=0x140742f20..0x1407456e5, fileoff=0x742320..0x744ae5`）透過函數指標表呼叫各導出符號。
   - **`remote-nemu-api.dll`（隨包靜默之精簡版同 ABI 備用庫）**：檔案大小 `4,939,256 B`，僅導出 **45 個 C 函數**（`init` @ `RVA=0x48ef, fileoff=0x3eef`、`getPlayerList` @ `RVA=0x12cc9, fileoff=0x122c9`、`launchPlayer` @ `RVA=0xde95, fileoff=0xd495`、`shutdownPlayer` @ `RVA=0xbc1c, fileoff=0xb21c` 等），其 PE `IMAGE_EXPORT_DIRECTORY.Name` 內部標頭名稱同樣寫為 `"nemu-api.dll"`，且僅導入 `IPHLPAPI.DLL`、`WS2_32.dll`、`KERNEL32.dll`、`ADVAPI32.dll`（純 TCP 遠端控制子集，無本地 `RPCRT4` / `USER32` 渲染依賴）。全掃描解包目錄內所有 `.exe` / `.dll` 均**無任何直接載入 `"remote-nemu-api.dll"` 之字串引用**，屬隨包發佈之 ABI 兼容精簡備用組件。
2. **`host::CMumuOperate` 對 `gv_pb.MumuOperate` 的橋接執行鏈**：
   - `c_mumu_operate.cpp`（`.text` `VA=0x140615991..0x14061cbe8, fileoff=0x614d91..0x61bfe8`）接收 `gv_pb.MumuOperate` Protobuf 請求，將多開實例查詢（`get_player_list` @ `VA=0x14176c2f0, fileoff=0x176aaf0`）、新建/複製/刪除/啟動/關閉/重啟模擬器實例（`create_player`、`copy_player`、`delete_player`、`launch_player`、`shutdown_player`、`restart_player` @ `VA=0x14176c090..0x14176c6a8`）、APK 安裝/卸載/啟停（`install_apk`、`uninstall_app`、`launch_app`、`close_app` @ `VA=0x14176c170..0x14176c1f0`）及 VT/Hyper-V 虛擬化環境檢測（`vt_enabled` / `hyperv_enabled` @ `VA=0x14176c220..0x14176c258`）分派至 `nemu-api.dll`。
   - 當主控端選中特定模擬器實例（`select_player` @ `VA=0x14176c420, fileoff=0x176ac20`）進入模擬器專屬串流時，`mumu_capture_source.cpp` 結合 `nemu-api.dll!getPlayerRendererInstance` 與 `nrd_renderer_ipc.dll`（`ncalrpc` MS-RPC）直接從 `nemu-graphics` 擷取獨立 Android 實例畫面，實現免桌面視窗遮擋的模擬器多開直連串流。
