# Windows 升級器（`Upgrade.exe`）、`"mipc"` 命名管道內層協議、跨會話調用邊界與主機 `SLOG v2` 規格

> **證據等級**：全部結論均基於 `scratch/win_extract/$_38_/{Upgrade.exe,Uninstall.exe,aria2c.exe,GameViewerServer.exe,GameViewer.exe,PsExec64.exe}`（Windows v4.50.0 離線解包 PE 載荷）100% 純靜態二進位反組譯與區段偏移核驗（L1 Verified），未在宿主機執行任何解包程式。

---

## 0. 目標組件 PE 基線（L1 Verified）

| 模組路徑（相對於 `scratch/win_extract/`） | 架構 | `ImageBase` | `EP RVA` (`fileoff`) | 大小 (Bytes) | SHA-256 | 核心職責定位 |
|---|---|---|---|---:|---|---|
| `$_38_/Upgrade.exe` | x64 | `0x140000000` | `0x4de91` (`0x4d291`) | `30,478,840` | `1199be21fd91b5003da51852497caeccdf28b8735caa06196cbafe2bcddc3ec9` | 獨立遠端／靜默升級器（`aria2c` RPC 調度、MD5 + Authenticode 雙重驗包、失敗回滾） |
| `$_38_/Uninstall.exe` | x86 | `0x400000` | `0x3557` (`0x2957`) | `456,456` | `627428f8f5b1a4fe5b70288aa8eebb538cf8cbab2e956b7a3e623e931b17bc6e` | 32 位元 NSIS 卸載引導殼（委派 `cleanup_utils.exe` 與 `DriverHelper.exe remove`） |
| `$_38_/aria2c.exe` | x86 | `0x400000` | `0x14e0` (`0x8e0`) | `6,173,776` | `19dfb6b884a35a6a12d6eefe8d557ad27255e103fc3b17dd157feab3b9222926` | 隨包第三方多連線下載引擎（由 `Upgrade.exe` 透過隨機本機埠與 `--rpc-secret` 受控拉起） |
| `$_38_/GameViewerServer.exe` | x64 | `0x140000000` | `0x2bd55` (`0x2b155`) | `34,669,560` | `862cb2a59615472441b77145cb4db77463689506cf85e0cf8fb4ab163a70d258` | 被控端 `SYSTEM` 引擎（`bak` 升級預備、`12B mipc` JSON IPC 總線、`PsExec64` 調度、`SLOG v2`） |

---

## 1. 遠端與靜默升級鏈路（`GameViewerServer.exe` -> `Upgrade.exe`）及雙重簽章驗證

### 1.1 控制面觸發與 `bak` 預備目錄抗符號連結／ACL 加固

當遠端主控端透過 `gv_pb.RemoteAction`（或 `FF_UpdateAcquire` 能力協商）觸發被控端版本升級時，`GameViewerServer.exe` 內 `UpgradeModule`（`upgrade_module.cpp` @ `fileoff=0x174e4b0`）與 `SystemActionsModule::startUpgradeProgram`（`VA=0x1404d8080`, `system_actions_module.cpp` @ `fileoff=0x174cf10`）執行以下受控預備流程：

1. **升級元數據請求端點**：
   - 自動輪詢：`"/api/v1/release/fetch/update"`（`VA=0x141830f88, fileoff=0x182f788`）
   - 手動觸發：`"/api/v1/release/fetch/update/manual"`（`VA=0x141830fb0, fileoff=0x182f7b0`）
   - 遠端升級準備通知：`"/api/v1/device/update/prepare"`（`VA=0x141831428, fileoff=0x182fc28`）
2. **抗 NTFS Junction / Symlink 本地提權防護（`bak` Staging）**：
   - 因 `GameViewerServer.exe` 以 `SYSTEM` 權限執行，為防止本機低權限使用者在升級暫存目錄植入 NTFS 掛載點（Junction）或符號連結（Symbolic Link）誘使 `SYSTEM` 越權覆寫系統檔案，`startUpgradeProgram` 在複製升級組件前後兩次顯式檢查 `FILE_ATTRIBUTE_REPARSE_POINT`：
     - 檢查 `bak` 目錄本身：命中即報 `"bak path is unavailable or is a reparse point"`（`fileoff=0x174d020`）並中止。
     - 檢查預備完成之 `bak\Upgrade.exe`：命中即報 `"prepared bak or Upgrade.exe is unavailable or is a reparse point"`（`fileoff=0x174d1b0`）並中止。
   - **ACL 強制修復與簽章二次核驗**：執行 `bak_acl_repair`（`fileoff=0x174d200`）收緊 `bak` 目錄 DACL，將 `Upgrade.exe`、`aria2c.exe` 與 `bin` 子目錄拷入 `bak\` 後，先對 `bak\Upgrade.exe` 執行數位簽章校驗（`fileoff=0x174d160`），確認無誤後才以對應工作模式（`SilentMode`、`SilentModeStartup`、`UpdateModeAcquire`、`InstallProgressMode` 或 `TraditionalMode`）拉起 `bak\Upgrade.exe`。

### 1.2 `Upgrade.exe` 下載調度、雙層包體校驗與回滾狀態機

```mermaid
flowchart LR
    GVS["GameViewerServer.exe (SYSTEM)"] -->|"ReparsePoint 攔截 + ACL 收緊 + 驗簽"| UPG["bak\Upgrade.exe"]
    UPG -->|"RSA-2048 響應驗簽"| API["/api/v1/release/fetch/update"]
    UPG -->|"--enable-rpc=true --stop-with-process --rpc-secret"| ARIA["aria2c.exe -> /upgrade"]
    ARIA -->|"下載安裝包"| VER["ProgramUpgrader::verify_package (0x1401dcc40)"]
    VER -->|"1. MD5 雜湊比對 (0x1401da24c)"| AUTH["2. WinVerifyTrust Authenticode"]
    AUTH -->|"主體必為 NetEase (Hangzhou) Network Co., Ltd"| NSIS["NSIS /S /mode=... /D=%s"]
    NSIS -->|"upgrade_release_file_validation"| DONE["落地驗簽或失敗 upgrade_restore 回滾"]
```

1. **內嵌 `RSA-2048` 響應驗簽與 `aria2c.exe` 受控 RPC 下載**：
   - `Upgrade.exe` 於 `.rdata`（`RVA 0x016495e0`）內嵌與主程式一致的 `RSA-2048` HTTP 響應驗簽公鑰 PEM，防止升級清單 JSON 在傳輸途中被篡改。
   - 下載器組裝參數（`VA=0x1416154d0..0x141615728`，代碼引用 @ `VA=0x1402615c9`）：以 `--enable-rpc=true --rpc-listen-all=false --rpc-listen-port=<port> --stop-with-process=<pid> --rpc-secret=<token>` 啟動同目錄 `aria2c.exe`，僅綁定本機回環介面並隨父進程生命週期自動銷毀，將安裝包寫入 `/upgrade`（狀態持久化於 `upgrade.ini` @ `fileoff=0x14b1d09`）。
2. **雙重安裝包完整性與來源校驗（防禦 MD5 單點碰撞風險）**：
   - **第一層（傳輸完整性 MD5）**：於 `VA=0x1401da24c` 與 `VA=0x1401e3f35` 比對清單下發之檔案 MD5（失敗報 `"Check md5 error"` @ `VA=0x1414b4398` 或 `"upgrade_package_verification result=failed type=md5 reason=hash_missing|hash_mismatch"` @ `fileoff=0x14b3070..0x14b30d0`）。
   - **第二層（強制 `WinVerifyTrust` Authenticode 簽發者校驗）**：於 `ProgramUpgrader::verify_package`（`VA=0x1401dcc40..0x1401dce20`, `program_upgrader.cpp` @ `fileoff=0x14b2b40`）載入硬編碼預期簽章主體字串 `W"NetEase (Hangzhou) Network Co., Ltd"`（`VA=0x1414b3ee0`，指令 `lea rdx, [0x1414b3ee0]` @ `VA=0x1401dccdd`），呼叫 `WINTRUST.dll!WinVerifyTrust` 校驗 PE Authenticode 憑證鏈與主體名稱。即使攻擊者構造 MD5 碰撞或中間人替換雜湊，未持有網易代碼簽章私鑰的安裝包亦無法通過 `verify_package`。
3. **靜默安裝、落地檔案逐一複核與自動回滾**：
   - 驗簽通過後以 `/S /mode=... /D=%s`（`fileoff=0x14b0ff0`, `0x14b2db0`）執行 NSIS 靜默覆蓋安裝。
   - `silent_download_presenter_impl.cpp`（`fileoff=0x14b34f0`）隨後執行 `upgrade_release_file_validation`（`fileoff=0x14b3580..0x14b35e0`），逐一核對解包落地後各核心 PE 的檔案大小與 Authenticode 簽章；若任一檔案校驗失敗，自動觸發 `upgrade_restore`（`fileoff=0x14b2c68`）從備份還原舊版。

### 1.3 `Uninstall.exe` 卸載職責鏈

`$_38_/Uninstall.exe`（`456,456 B`, 32 位元 `x86` PE）本身為標準 NSIS 卸載器引導殼（僅調用 `SHFileOperationW`、註冊表鍵值清理與進程等待），所有高權限內核驅動與系統服務拆卸均委派予 64 位元 `cleanup_utils.exe`（`--check-nevaudio`、`--skip-uninstall-survey`）及 `DriverHelper.exe <uuycinput|gvinput|nevaudio> remove` 完成，無獨立網路服務或自定義密碼學協議面。

---

## 2. `"mipc"` 命名管道內層幀結構與 43 類 JSON `"cmd"` 路由表

### 2.1 12-Byte `"mipc"` 線格式精確佈局（L1 反組譯校準）

對 `GameViewerServer.exe` 之 `IpcServerChannel::onRead`（`VA=0x140b33f20..0x140b34486, fileoff=0xb33320`）與 `IpcServerChannel::send`（`VA=0x140b34610..0x140b3482d, fileoff=0xb33a10`）入口對齊反組譯證明，管道在通過對等端 PID `WinVerifyTrust` Authenticode 握手校驗後，所有雙向訊息均採用以下 **12-Byte 小端幀頭 + UTF-8 JSON 負載**格式：

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         magic = "mipc" (0x6D, 0x69, 0x70, 0x63 / LE 0x6370696D)|  +0x00
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            total_frame_len (uint32_le = 12 + N)               |  +0x04
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  reserved = 0 (uint32_le)                     |  +0x08
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           UTF-8 JSON Payload (N bytes, nlohmann::json)        |  +0x0C .. +0x0B+N
|                   e.g. {"cmd": 12, ...}                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **邊界不變量**：
  - `magic`：`0x140b3406d` 比對前 4 Bytes 是否等於 `"mipc"`（常數位於 `VA=0x141e964b0`），失配即記錄錯誤並斷開管道。
  - `total_frame_len`：**包含 12-Byte 幀頭本身**。接收端於 `0x140b34141` 強制檢查 `total_frame_len >= 0x0C`，並於 `0x140b342ef` 執行 `add r15d, -12` 提取 JSON 負載長度 `N = total_frame_len - 12`；發送端 `IpcServerChannel::send(this /*rcx*/, const uint8_t* data /*rdx*/, int32_t len /*r8d*/)` 於 `0x140b34667..0x140b3466a` 計算 `lea esi, [rbp + 0xc]; cmp esi, 0x80000`，超過 **`524,288` Bytes（512 KiB）** 直接拒絕發送並輸出 `"ipc_server_send result=rejected reason=message_too_large bytes="`（`VA=0x14182fea0`）。
  - `reserved`：發送端固定寫入 `0`（`xor ebx, ebx; mov [rax+8], ebx` @ `0x140b34646` / `0x140b34728`）。

### 2.2 `IpcSvrWrapper` JSON 解析與 `IpcMessageDispatcher` 43 類訊息分類

1. **JSON 解析與 `"cmd"` 路由鍵**：
   - `IpcSvrWrapper::onMessage`（`VA=0x140345255` -> `nlohmann::json::parse` `0x14001eb0a`）將 `[+0x0C..]` 負載解析為 JSON 物件（解析失敗報 `"generic ipc payload parse result=failed"` @ `fileoff=0x1731fb8`）。
   - 於 `VA=0x140345336` 讀取頂層整數欄位 `"cmd"`（字串錨點 @ `VA=0x1417337e8`），將訊息交由 `IpcMessageDispatcher` 分派至各業務模組 `onIpcMessage` 處理器。
2. **`IpcMessageDispatcher::isSessionMessage`（`VA=0x1403dabe0`）43 項查表分類**：
   - 反組譯 `0x1403dabe0..0x1403dac0a` 顯示合法 `"cmd"` 枚舉值域為 **`1..43`**（`dec ecx; cmp ecx, 0x2a; ja return_false`）。
   - 位於 `.text` 尾部之 43-Byte 靜態索引表（`VA=0x1403dac14..0x1403dac3e`）將 `"cmd"` 劃分為兩大生命週期類別：
     - **全局服務／設備控制類（`isSessionMessage == false`，共 12 項）**：`cmd ∈ {1, 2, 4, 5, 6, 7, 8, 12, 13, 42, 43}`（以及 `0` 越界），涵蓋 `ipc_client_ui_ready`、`ipc_device_initialized_notify`、`ipc_relogin_notify`、`ipc_signal_server_state`、全局設定同步與服務握手／回應（`ipc_response`）。
     - **遠控會話綁定類（`isSessionMessage == true`，共 31 項）**：`cmd ∈ {3, 9, 10, 11, 14..41}`，涵蓋 `ipc_room_created_notify`、`ipc_session_update`、遠程協助授權確認、隱私屏切換、剪貼簿／檔案傳輸進度與虛擬顯示器控制，僅在活躍被控會話存在時投遞。

---

## 3. 隨包 `PsExec64.exe` 調用邊界核實

針對隨包攜帶之 Sysinternals `PsExec64.exe`（v2.43，`833,472 B`），全量交叉引用掃描確認 `GameViewerServer.exe` 僅有 **2 處受控調用點**，不存在任意遠端 Shell 注入拼接：

1. **標準桌面應用啟動器**：`ApplicationManager`（`application_manager.cpp`, `VA=0x1404273b4..0x140427530, fileoff=0x4267b4`）。
2. **雲電腦遊戲／啟動器管理器**：`CloudDeviceAppManager`（`cloud_device_app_manager.cpp`, `VA=0x140536e47..0x140536e90, fileoff=0x536247`）。
3. **門控條件與固定參數模板**：
   - 兩處均先檢查調用上下文布林旗標（`[rsp+0x30]` / `r12b`）：預設路徑優先使用 `CreateProcessAsUserW`（桌面使用者權杖）；**僅當特定雲電腦或跨權限互動桌面應用需脫離服務作業物件（Job Object）限制時**，才定位 `<AppDir>\PsExec64.exe`（`VA=0x1417426f0`）並以雙引號包裹目標程式路徑組裝：
     `<AppDir>\PsExec64.exe -accepteula -d -i "<target_exe_path>" <launch_args>`（模板字串 `W" -accepteula -d -i \""` @ `VA=0x141742710`）。
   - `<target_exe_path>` 來自本地已登記之應用清單或雲電腦白名單資產路徑，而非主控端任意未驗證命令列。

---

## 4. 主機服務 `.slog` `version = 2` vs `streamer.dll` `version = 1` 差異規格

Phase 5 對 `GameViewerServer.exe` 內 `EncryptedLogSink`（`VA=0x140266850`、`VA=0x14026b080`、`VA=0x14026cd80`、`VA=0x14026d490`）之完整反組譯揭示：Windows 主機服務與 `streamer.dll` 雖共用相同的檔案頭與 `RSA-3072-OAEP-SHA256` + `AES-256-GCM` 密碼學原語，但主機服務使用了 **`version = 2` 流式壓縮記錄格式**：

| 結構維度 | `SLOG v1`（`streamer.dll` @ `RVA 0xd295c0 / 0xd29860`） | `SLOG v2`（`GameViewerServer.exe` @ `RVA 0x26b080 / 0x26d490`） |
|---|---|---|
| **檔案頭（`24 + kid_len + wrap_len` B）** | `"SLOG\r\n\x1a\n"` + `>HHHHHH4s`（`version = 1`, `suite = 1`）+ `key_id` + `384B OAEP` | `"SLOG\r\n\x1a\n"` + `>HHHHHH4s`（**`version = 2`** @ `0x14026b16a`, `suite = 1`）+ `key_id` + `384B OAEP` |
| **單條記錄頭（Record Header）** | **20 Bytes**（`>QBBHII`：`u64 seq_no`, `u8 r0=0`, `u8 is_comp`, `u16 r1=0`, `u32 payload_len`, `u32 raw_ulen`） | **16 Bytes**（`>QII` @ `0x14026d549..0x14026d56c`：`u64 seq_no`, `u32 raw_uncompressed_len`, `u32 payload_len`） |
| **zlib 壓縮模式** | 單條記錄獨立 `zlib.compress(level=1)`（若未縮小則 `is_comp = 0` 存明文） | **跨記錄持久 `z_stream` 流式壓縮**（`zlib "1.3.0"` @ `0x14026cdac`，`Z_DEFAULT_COMPRESSION = -1`，每條記錄 `deflate(Z_SYNC_FLUSH = 2)` @ `0x140267456`） |
| **字典重置檢查點** | 每條記錄天然獨立 | **每 `1024` 條記錄自動重置 `z_stream`**（`seq_no & 0x3ff == 0` @ `0x140266897` 重新呼叫 `deflateInit_`），支援大日誌分段恢復 |
| **GCM Nonce / AAD / Tag** | `12B`（`nonce_prefix_4 + u64_be seq_no`）/ **`52B` AAD**（`32B hdr_sha256 + 20B rec_hdr`）/ `16B` Tag | `12B`（`nonce_prefix_4 + u64_be seq_no`）/ **`48B` AAD**（`32B hdr_sha256 + 16B rec_hdr` @ `0x14026d715..0x14026d742`）/ `16B` Tag |
