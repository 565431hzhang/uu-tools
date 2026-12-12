# Windows v4.50.0 與 iOS v4.50.1 跨平台協議、媒體管線與密碼學對齊規範（L1 實證）

本規範基於 Windows 端安裝包 `samples/uuyc_4.50.0.exe`（靜態解包至 `scratch/win_extract/$_38_/*`，產品版本 `4.50.0.6652`）與 iOS 端解密 IPA `samples/UU_4.50.1_decrypted.ipa`（主執行檔 `Payload/nrd-ios-client.app/nrd-ios-client`，版本 `4.50.1` build `213`）之 100% 純靜態二進位拆解（PE 節表/`.pdata` 函數邊界對齊反彙編、內嵌描述符提取與離線密碼學實跑校驗）編製。所有偏移均直接對齊磁盤 PE/Mach-O 原始字節核驗，硬編碼對稱密鑰字面量統一脫敏為 `[REDACTED]`。

---

## 0. 跨平台架構全景與核心對齊結論矩陣

### 0.1 雙端核心模塊基線（PE vs Mach-O）

| 模塊路徑（相對於 `$_38_\` 或 `.app/`） | 平台 / 架構 | 文件大小 | 默認 `ImageBase` | 編譯工具鏈 / 關鍵節偏移差 (`RVA -> FileOff`) | 角色定位 |
|---|---|---:|---|---|---|
| `streamer.dll` | Win x64 PE | `20,453,368 B` | `0x180000000` | `clang-cl` + MSVC Linker (`/OPT:REF`)；`.text -0xC00`、`.rdata -0x1800`、`.data -0x2400` | 核心串流引擎 **`streamer/V4.16.1`** + 定制 WebRTC **`5405.1.30`**（113 個導出） |
| `StreamerCodecDetector.exe` | Win x64 PE | `3,901,944 B` | `0x140000000` | MSVC / `clang-cl`；`.text -0xC00`、`.rdata -0x1600` | 進程外 GPU 硬編解碼能力沙箱探測器（`--batch` 管道協議） |
| `GameViewer.exe` | Win x64 PE | `79,692,280 B` | `0x140000000` | MSVC C++17/20 (`Qt5` + `Protobuf 3.21.12` + `Crypto++ 8.6.0`)；`.text -0xC00`、`.rdata -0x1600` | 主控端 / 桌面 UI 宿主進程（導入 `ExchangeControllerInterface`） |
| `GameViewerServer.exe` | Win x64 PE | `34,669,560 B` | `0x140000000` | MSVC C++17/20；`.text -0xC00`、`.rdata -0x1800` | 被控端核心守護進程（導入 `ExchangeControlledInterface`，附 `136 B` `.sig`） |
| `GameViewerService.exe` | Win x64 PE | `8,470,520 B` | `0x140000000` | MSVC C++17/20；`.text -0xC00` | `SYSTEM` 服務宿主與 Session-0 / 桌面會話橋接管理 |
| `GameViewerLauncher.exe` | Win x64 PE | `10,987,512 B` | `0x140000000` | MSVC C++17/20；`.text -0xC00` | 啟動引導與 Authenticode 簽名校驗 (`security_win.cpp`) |
| `uuyc-cli.exe` | Win x64 PE | `12,666,872 B` | `0x140000000` | MSVC C++17/20（內嵌 14 份 `gv_pb` 描述符） | 命令行控制與自動化接入工具 |
| `uuyc-mux.exe` | Win x64 PE | `10,003,448 B` | `0x140000000` | **Rust (`rustc`)**（272 個 `.rs` 源路徑，無 `gv_pb` 描述符） | Windows ConPTY 遠程終端複用守護進程（對接 `"TERM"` 通道） |
| `drivers\uuycinput\uuycinput.sys` | Win x64 KMDF | `51,440 B` | `0x140000000` | WDK / MSVC Kernel；`.text -0x1000`、`.rdata -0x1000`、`PAGE -0x2C00` | 虛擬 HID 輸入驅動（VHF，內核態 `ECDSA-P521-SHA512` 校驗 `.sig`） |
| `drivers\nevaudio\nevaudio.sys` | Win x64 WDM | `157,936 B` | `0x140000000` | WDK / MSVC Kernel；`.rdata -0x1400`、`PAGE -0x1A00` | 虛擬音頻採集驅動（內核態同款 `ECS5` 公鑰校驗調用進程 `.sig`） |
| `drivers\DriverHelper.exe` | Win x64 PE | `554,488 B` | `0x140000000` | MSVC C++（附 `drivers\DriverHelper.exe.sig` `136 B`） | 驅動安裝與設備節點初始化助手（受內核 `.sig` 白名單保護） |
| `drivers\GameViewerIddDriver\GameViewerIddDriver.dll` | Win x64 UMDF | `67,824 B` | `0x180000000` | WDK UMDF 2 (`FxDriverEntryUm`) | IddCx 間接顯示器虛擬屏幕驅動（支撐虛擬屏 / 隱私屏 / 擴展副屏） |
| `libcrypto-3-x64.dll` / `libssl-3-x64.dll` | Win x64 PE | `5,168,632 B` / `870,392 B` | `0x180000000` | **`OpenSSL 3.5.9 29 Sep 2026`** | 僅供宿主 Qt5 / HTTP 異步客戶端調用（`streamer.dll` **不導入**此組 DLL） |
| `nrd-ios-client`（對照基線） | iOS `arm64` Mach-O | `46,957,792 B` | `0x100000000` | Swift + Clang C++（`cryptid=0`，單體靜態合編） | 內嵌 **`streamer/V5.1.3`** + WebRTC **`5405.1.39`** + 249 個 `gv_pb` SwiftProtobuf 類型 |

### 0.2 跨平台關鍵對齊與非對稱差異總表

| 技術維度 | Windows v4.50.0 (`4.50.0.6652`) | iOS v4.50.1 (build `213`) | 互通性 / 安全評估結論 |
|---|---|---|---|
| **串流核心與 WebRTC 版本** | **`streamer/V4.16.1`** + **`nrd-webrtc 5405.1.30`** | **`streamer/V5.1.3`** + **`nrd-webrtc 5405.1.39`** | 主版本差一代，但底層線格式（QUIC / Mix-KCP / RS-FEC / Protobuf）**100% 互通** |
| **C ABI 工廠與方法虛表** | `ExchangeControllerInterface` (21 槽) / `ExchangeControlledInterface` (23 槽) | `GetController` (21 槽) / `GetControlled` (23 槽) | **21 / 23 方法槽位 100% 對齊**；Windows 回調表多 1 個尾部槽 `OnSignalHandle` (`18/16` vs `17/15`) |
| **畫面採集與色彩/HDR 管線** | DXGI Desktop Duplication + IddCx 虛擬屏 + 58 個 `DXBC` 著色器（支持 **4:2:0 / 4:4:4**、**8-bit / 10-bit HDR10 PQ**） | 僅作為接收端硬解渲染（單一 `MTLB` 僅支持 `NV12`/`P010` 雙平面 BT.601 SDR，不支持 `4:4:4` 硬解） | Windows 被控端具備完整真彩 `AYUV`/`Y410` 與 HDR10 編碼能力；iOS 端由能力協商降級為 `4:2:0` |
| **`DecryptConfig` 媒體解密** | `streamer.dll` 與 `StreamerCodecDetector.exe` 均 **0 命中**（未編入或 `/OPT:REF` 裁剪） | `nrd-ios-client` 殘留類方法但 **0 調用點（死代碼）** | **雙端實證確認媒體流無應用層二次加密**，完全依賴 DTLS-SRTP / QuicTLS 1.3 |
| **SDP 自定義傳輸協商屬性** | 僅識別 `a=x-uuremote-quic` 與 `a=x-uuremote-mix-kcp` | 同時發送/識別 `x-uuremote-*` 與新版 `x-transport-*` | 解釋了 iOS `5405.1.39` 雙發兩套 SDP 屬性的歷史原因：**向下兼容 Windows `5405.1.30`** |
| **P2P QUIC (`ngtcp2` + QuicTLS)** | 靜態鏈接 `OpenSSL 1.1.1w+quic` + `ngtcp2` BBR / `1300B` MTU / `TLS_AES_256_GCM_SHA384` / `P-521` / `[u32_be]+payload+[u16_le sid]+[u16_le type]` | 參數、密碼套件、無 ALPN、雙向 `a=fingerprint` 與流幀封裝 **逐字節一致** | **100% 線格式與擁塞控制參數恆等** |
| **`DcKcpTransport` + RS-FEC** | `"PCK"+ver` (`conv=0x00023356`)、28B KCP + 32B `'V'` CM256 + 37B `'W'` 反饋 + 210 項閾值表 | 所有幀頭偏移、魔數與 **210 項閾值表數值逐項恆等** | **100% 線格式與自適應冗餘策略恆等** |
| **`gv_pb` Protobuf Schema** | 14 個 `.proto` `FileDescriptorProto`（178 Messages + 51 Enums），含 **`Client_LINUX = 5`** 與 6 個顯式 `proto3_optional` | 178 Messages + 51 Enums（無 `Client_LINUX = 5`） | **100% 線格式標籤兼容**；Windows C++ 描述符消解了 iOS Swift `_NameMap` 反射的字段順序歧義 |
| **二進位簽名保護 (`.sig`)** | 用戶態 Authenticode + **內核驅動 (`uuycinput.sys`/`nevaudio.sys`) 校驗 `136B` `ECDSA-P521-SHA512` `.sig`** | Apple FairPlay / CodeSign / Entitlements | Windows 通過內核驅動強制校驗調用進程 `.sig`，防止第三方進程濫用虛擬鍵鼠/音頻驅動 |
| **REST 請求簽名與響應驗簽** | `X-Param-PLAT="1"`；`.rdata` **明文存放** 24B `apiSignKey` 與 `pluginSignKey` `[REDACTED]`；啟用同款 `RSA-2048` 響應驗簽 | `X-Param-PLAT="3"`；`NEShelter` (`XOR 0x5A`+Base64+Hex) 混淆 `apiSignKey`；同款 `RSA-2048` 響應驗簽 | **Windows 缺失密鑰混淆保護**（對稱密鑰直接暴露於 `.rdata`），但下行 `RSA-2048` 防篡改一致啟用 |
| **本地日誌加密體系** | **無 Mars `.xlog`**；全面採用 `spdlog` + **`.slog` (`SLOG\r\n\x1a\n`, `RSA-3072-OAEP-SHA256` + `zlib` + `AES-256-GCM`)** 雙公鑰體系 | 宿主使用 **Mars `.xlog`** (`secp256k1` ECDH + TEA)；僅 `libstreamer` 內嵌同款 `"streamer-log-2026-08"` 公鑰 | Windows `.slog` 密碼學強度（`RSA-3072-OAEP` + `AES-256-GCM` 帶 52B AAD 鏈）顯著高於 iOS Mars 16 輪 TEA |
| **本地憑證與配置持久化** | `.ini` + 註冊表；`token_v2`/`userId_v2`/`deviceId_v2` 採用 **機器級 DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`, `dwFlags=0x5`) + Base64 + DACL** | Keychain + `CryptoKit.AES.GCM`（綁定 UID AAD 保護會員緩存）+ 4 個明文無密碼 `MMKV` | Windows 利用機器級 DPAPI 打通 `SYSTEM` 服務與用戶態 UI 憑證共享，防跨機提取；同機高權限或同機進程需依賴文件 DACL 隔離 |

```mermaid
flowchart TB
    subgraph WIN["Windows v4.50.0 (4.50.0.6652)"]
        GV["GameViewer.exe / GameViewerServer.exe (MSVC, 14 gv_pb FileDescriptorProto)"]
        SDLL["streamer.dll (streamer/V4.16.1, nrd-webrtc 5405.1.30, Static QuicTLS 1.1.1w+quic)"]
        DET["StreamerCodecDetector.exe (--batch Out-of-Process GPU Probe)"]
        KDRV["uuycinput.sys / nevaudio.sys (Kernel CNG ECDSA-P521-SHA512 .sig Gate)"]
        WSTORE["user_info.ini / config.ini + Registry (DPAPI dwFlags=0x5 LOCAL_MACHINE + .slog RSA-3072)"]
        GV -->|"ExchangeController/ControlledInterface"| SDLL
        SDLL -->|"CreateProcessW + Pipe"| DET
        GV -->|"DeviceIoControl (.sig Verified)"| KDRV
        GV --> WSTORE
    end

    subgraph WIRE["100% 跨平台互通線格式 (Wire Parity)"]
        QUIC["ngtcp2 P2P QUIC (BBR, 1300B MTU, TLS_AES_256_GCM_SHA384 + P-521)"]
        KCP["DcKcpTransport ('PCK'+ver, conv=0x00023356, 28B KCP + 32B 'V' RS-FEC + 37B 'W' + 210B Table)"]
        REST["HTTPS Control Plane (HMAC-SHA256 X-Param-SIGN + RSA-2048 X-Param-Sign Verify)"]
    end

    subgraph IOS["iOS v4.50.1 (Build 213)"]
        IAPP["nrd-ios-client (Single Static Mach-O, Swift UI + 249 gv_pb SwiftProtobuf Types)"]
        IST["Embedded libstreamer (streamer/V5.1.3, nrd-webrtc 5405.1.39, VideoToolbox + Single SDR MTLB)"]
        ISTORE["Keychain + AES-GCM Entitlement + MMKV (NEShelter XOR 0x5A + Mars .xlog secp256k1/TEA)"]
        IAPP -->|"GetController / GetControlled"| IST
        IAPP --> ISTORE
    end

    SDLL <-->|"a=x-uuremote-quic"| QUIC
    IST <-->|"a=x-uuremote-quic + a=x-transport-quic"| QUIC
    SDLL <-->|"a=x-uuremote-mix-kcp"| KCP
    IST <-->|"a=x-uuremote-mix-kcp + a=x-transport-mix-kcp"| KCP
    GV <--> REST
    IAPP <--> REST
```

---

## 1. `streamer.dll` (`20.45 MB`, 113 Exports) C ABI、採集/硬編解碼管線與 `StreamerCodecDetector.exe`

### 1.1 PE 佈局、版本標識與 PDB 溯源

- **文件指紋**：`scratch/win_extract/$_38_/streamer.dll`（`20,453,368` 字節，`SHA-256: fa1af76d3540a8a1026576c216e11857d327e0cb6a901480a7490a32459a45ca`，默認 `ImageBase = 0x180000000`）。
- **節表映射（核驗基準）**：
  - `.text`：`RVA = 0x00001000`、`VirtualSize = 0x00f86883`、`RawOffset = 0x00000400`（`FileOff = RVA - 0xC00`）
  - `.rodata`：`RVA = 0x00f88000`、`VirtualSize = 0x00000920`、`RawOffset = 0x00f86e00`（`FileOff = RVA - 0x1200`）
  - `.rdata`：`RVA = 0x00f89000`、`VirtualSize = 0x0034a294`、`RawOffset = 0x00f87800`（`FileOff = RVA - 0x1800`）
  - `.data`：`RVA = 0x012d4000`、`VirtualSize = 0x0016dd44`、`RawOffset = 0x012d1c00`、`RawSize = 0x0001e400`（已初始化數據 `FileOff = RVA - 0x2400`；`RVA >= 0x012f2400` 為 `.bss`）
  - `.pdata`：`RVA = 0x01442000`、`VirtualSize = 0x000794e8`、`RawOffset = 0x012f0000`（共 `41,406` 條 `RUNTIME_FUNCTION` 記錄）
- **PDB 路徑**（`RVA = 0x01275c70`, `fileoff = 0x01274470`）：
  `E:\gitlab-runner\builds\[REDACTED]\0\nrd\nrd-streamer\streamer\build\win-x64\Release\streamer.pdb`（`GUID = e649a949-a270-6f4e-88de-21e02ee1dd7e`, `Age = 1`）。
- **核心版本號（跨平台代差實證）**：
  - 引擎 UA / 版本串：**`"streamer/V4.16.1"`**（`.rdata RVA = 0x0123ebb8`, `VA = 0x18123ebb8`, `fileoff = 0x0123d3b8`）與短版本串 **`"V4.16.1"`**（`RVA = 0x01217820`, `fileoff = 0x01216020`；同時存放於 `.data RVA = 0x012e5f40` / `0x012e5f70`）。
  - 定制 WebRTC 版本串：**`"5405.1.30"`**（`.rdata RVA = 0x01217828`, `VA = 0x181217828`, `fileoff = 0x01216028`），由初始化日誌 `"Init streamer version:{} nrd-webrtc version:{} success"`（`RVA = 0x01218738`）打印。
  - 對照 iOS v4.50.1 `nrd-ios-client`：`streamer/V5.1.3`（`0x1023a0830`）+ `5405.1.39`（`0x10238f172`）。可見 Windows v4.50.0 搭載的是 `V4.16.1` 分支，而幾天後發佈的 iOS v4.50.1 已切換至 `V5.1.3` 主線。

### 1.2 `streamer.dll` 全部 113 個 PE 導出符號分類枚舉

PE Export Directory 位於 `RVA = 0x012efd70`（`fileoff = 0x012ee570`），共導出 **113** 個命名符號（`Ordinal 1..113`），嚴格分為三大類：

#### 類別 A & B：核心業務與雙顯卡驅動親和性導出（4 個，唯一被業務宿主使用的符號）

| Ord | 導出符號名 | `RVA` | `VA` (`0x180000000+`) | `FileOff` | 節區 | 調用方與逆向語義 |
|---:|---|---|---|---|---|---|
| 1 | `AmdPowerXpressRequestHighPerformance` | `0x012e5fa0` | `0x1812e5fa0` | `0x012e3ba0` | `.data` | `uint32_t = 0x00000001`，指示 AMD 雙顯卡驅動強制綁定高性能獨立顯卡 |
| 2 | **`ExchangeControlledInterface`** | `0x00a2a9e0` | `0x180a2a9e0` | `0x00a29de0` | `.text` | 被控端 C ABI 工廠（由 `GameViewerServer.exe` IAT `RVA 0x0211a7ca` 導入）：校驗並拷貝 16 槽 `ControlledCallback` 至 `.bss RVA 0x014415e0`，返回 23 槽 `const Controlled*` (`RVA 0x012e7dd0`) |
| 3 | **`ExchangeControllerInterface`** | `0x00a2a950` | `0x180a2a950` | `0x00a29d50` | `.text` | 主控端 C ABI 工廠（由 `GameViewer.exe` IAT `RVA 0x04b462b8` 與 `Upgrade.exe` 導入）：校驗並拷貝 18 槽 `ControllerCallback` 至 `.bss RVA 0x01441660`，返回 21 槽 `const Controller*` (`RVA 0x012e7e90`) |
| 4 | `NvOptimusEnablement` | `0x012e5fa4` | `0x1812e5fa4` | `0x012e3ba4` | `.data` | `uint32_t = 0x00000001`，指示 NVIDIA Optimus 驅動強制啟用獨立 GPU 以支撐 NVENC/NVDEC |

#### 類別 C：靜態鏈接 Intel Graphics Control Library (`IGCL` SDK `ctl*`) 符號洩漏（109 個，`Ord 5..113`）

由於 `streamer.dll` 將 Intel IGCL C SDK 以靜態庫方式編入但未清除頭文件中的 `__declspec(dllexport)` (`CTL_APIEXPORT`) 宏，導致 109 個 `ctl*` 顯示/編碼器/HDR/功耗控制 API 原樣暴露在 PE 導出表中（宿主 `.exe` 均不從外部導入它們，`streamer.dll` 內部用於查詢 Intel Arc / Xe 核顯與獨顯的顯示拓撲、EDID、HDR WireFormat 與硬件編碼屬性）：

| Ord | 導出符號名 (`IGCL` API) | `RVA` | `VA` | `FileOff` | 節區 | 功能子域 |
|---:|---|---|---|---|---|---|
| 5 | `ctlAUXAccess` | `0x00adbac0` | `0x0000000180adbac0` | `0x00adaec0` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 6 | `ctlCheckDriverVersion` | `0x00adb5b0` | `0x0000000180adb5b0` | `0x00ada9b0` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 7 | `ctlClose` | `0x00adb360` | `0x0000000180adb360` | `0x00ada760` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 8 | `ctlEdidManagement` | `0x00adc370` | `0x0000000180adc370` | `0x00adb770` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 9 | `ctlEngineGetActivity` | `0x00adc850` | `0x0000000180adc850` | `0x00adbc50` | `.text` | Engine / VRAM / PCIe / Telemetry |
| 10 | `ctlEngineGetProperties` | `0x00adc7f0` | `0x0000000180adc7f0` | `0x00adbbf0` | `.text` | Engine / VRAM / PCIe / Telemetry |
| 11 | `ctlEnumEngineGroups` | `0x00adc780` | `0x0000000180adc780` | `0x00adbb80` | `.text` | Engine / VRAM / PCIe / Telemetry |
| 12 | `ctlEnumFans` | `0x00adc8b0` | `0x0000000180adc8b0` | `0x00adbcb0` | `.text` | Power / Thermal / Frequency / Overclock |
| 13 | `ctlEnumFrequencyDomains` | `0x00adcb50` | `0x0000000180adcb50` | `0x00adbf50` | `.text` | Power / Thermal / Frequency / Overclock |
| 14 | `ctlEnumLeds` | `0x00adce10` | `0x0000000180adce10` | `0x00adc210` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 15 | `ctlEnumMemoryModules` | `0x00add070` | `0x0000000180add070` | `0x00adc470` | `.text` | Engine / VRAM / PCIe / Telemetry |
| 16 | `ctlEnumPowerDomains` | `0x00add950` | `0x0000000180add950` | `0x00adcd50` | `.text` | Power / Thermal / Frequency / Overclock |
| 17 | `ctlEnumTemperatureSensors` | `0x00addb40` | `0x0000000180addb40` | `0x00adcf40` | `.text` | Power / Thermal / Frequency / Overclock |
| 18 | `ctlEnumerateDevices` | `0x00adb600` | `0x0000000180adb600` | `0x00adaa00` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 19 | `ctlEnumerateDisplayOutputs` | `0x00adb670` | `0x0000000180adb670` | `0x00adaa70` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 20 | `ctlEnumerateI2CPinPairs` | `0x00adb6e0` | `0x0000000180adb6e0` | `0x00adaae0` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 21 | `ctlEnumerateMuxDevices` | `0x00adc180` | `0x0000000180adc180` | `0x00adb580` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 22 | `ctlFanGetConfig` | `0x00adc980` | `0x0000000180adc980` | `0x00adbd80` | `.text` | Power / Thermal / Frequency / Overclock |
| 23 | `ctlFanGetProperties` | `0x00adc920` | `0x0000000180adc920` | `0x00adbd20` | `.text` | Power / Thermal / Frequency / Overclock |
| 24 | `ctlFanGetState` | `0x00adcae0` | `0x0000000180adcae0` | `0x00adbee0` | `.text` | Power / Thermal / Frequency / Overclock |
| 25 | `ctlFanSetDefaultMode` | `0x00adc9e0` | `0x0000000180adc9e0` | `0x00adbde0` | `.text` | Power / Thermal / Frequency / Overclock |
| 26 | `ctlFanSetFixedSpeedMode` | `0x00adca20` | `0x0000000180adca20` | `0x00adbe20` | `.text` | Power / Thermal / Frequency / Overclock |
| 27 | `ctlFanSetSpeedTableMode` | `0x00adca80` | `0x0000000180adca80` | `0x00adbe80` | `.text` | Power / Thermal / Frequency / Overclock |
| 28 | `ctlFrequencyGetAvailableClocks` | `0x00adcc20` | `0x0000000180adcc20` | `0x00adc020` | `.text` | Power / Thermal / Frequency / Overclock |
| 29 | `ctlFrequencyGetProperties` | `0x00adcbc0` | `0x0000000180adcbc0` | `0x00adbfc0` | `.text` | Power / Thermal / Frequency / Overclock |
| 30 | `ctlFrequencyGetRange` | `0x00adcc90` | `0x0000000180adcc90` | `0x00adc090` | `.text` | Power / Thermal / Frequency / Overclock |
| 31 | `ctlFrequencyGetState` | `0x00adcd50` | `0x0000000180adcd50` | `0x00adc150` | `.text` | Power / Thermal / Frequency / Overclock |
| 32 | `ctlFrequencyGetThrottleTime` | `0x00adcdb0` | `0x0000000180adcdb0` | `0x00adc1b0` | `.text` | Power / Thermal / Frequency / Overclock |
| 33 | `ctlFrequencySetRange` | `0x00adccf0` | `0x0000000180adccf0` | `0x00adc0f0` | `.text` | Power / Thermal / Frequency / Overclock |
| 34 | `ctlGetAdaperDisplayEncoderProperties` | `0x00adb810` | `0x0000000180adb810` | `0x00adac10` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 35 | `ctlGetBrightnessSetting` | `0x00adbca0` | `0x0000000180adbca0` | `0x00adb0a0` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 36 | `ctlGetCurrentScaling` | `0x00adbf40` | `0x0000000180adbf40` | `0x00adb340` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 37 | `ctlGetCurrentSharpness` | `0x00adb940` | `0x0000000180adb940` | `0x00adad40` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 38 | `ctlGetDeviceProperties` | `0x00adb750` | `0x0000000180adb750` | `0x00adab50` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 39 | `ctlGetDisplayProperties` | `0x00adb7b0` | `0x0000000180adb7b0` | `0x00adabb0` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 40 | `ctlGetIntelArcSyncInfoForMonitor` | `0x00adc120` | `0x0000000180adc120` | `0x00adb520` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 41 | `ctlGetIntelArcSyncProfile` | `0x00adc2b0` | `0x0000000180adc2b0` | `0x00adb6b0` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 42 | `ctlGetLACEConfig` | `0x00adc000` | `0x0000000180adc000` | `0x00adb400` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 43 | `ctlGetLinkedDisplayAdapters` | `0x00adc600` | `0x0000000180adc600` | `0x00adba00` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 44 | `ctlGetMuxProperties` | `0x00adc1f0` | `0x0000000180adc1f0` | `0x00adb5f0` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 45 | `ctlGetPowerOptimizationCaps` | `0x00adbb20` | `0x0000000180adbb20` | `0x00adaf20` | `.text` | Power / Thermal / Frequency / Overclock |
| 46 | `ctlGetPowerOptimizationSetting` | `0x00adbb80` | `0x0000000180adbb80` | `0x00adaf80` | `.text` | Power / Thermal / Frequency / Overclock |
| 47 | `ctlGetSet3DFeature` | `0x00adb550` | `0x0000000180adb550` | `0x00ada950` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 48 | `ctlGetSetCombinedDisplay` | `0x00adc430` | `0x0000000180adc430` | `0x00adb830` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 49 | `ctlGetSetCustomMode` | `0x00adc3d0` | `0x0000000180adc3d0` | `0x00adb7d0` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 50 | `ctlGetSetDisplayGenlock` | `0x00adc490` | `0x0000000180adc490` | `0x00adb890` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 51 | `ctlGetSetDisplaySettings` | `0x00adc720` | `0x0000000180adc720` | `0x00adbb20` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 52 | `ctlGetSetDynamicContrastEnhancement` | `0x00adc660` | `0x0000000180adc660` | `0x00adba60` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 53 | `ctlGetSetRetroScaling` | `0x00adbe80` | `0x0000000180adbe80` | `0x00adb280` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 54 | `ctlGetSetVideoProcessingFeature` | `0x00add010` | `0x0000000180add010` | `0x00adc410` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 55 | `ctlGetSetWireFormat` | `0x00adc6c0` | `0x0000000180adc6c0` | `0x00adbac0` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 56 | `ctlGetSharpnessCaps` | `0x00adb8e0` | `0x0000000180adb8e0` | `0x00adace0` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 57 | `ctlGetSupported3DCapabilities` | `0x00adb4f0` | `0x0000000180adb4f0` | `0x00ada8f0` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 58 | `ctlGetSupportedRetroScalingCapability` | `0x00adbe20` | `0x0000000180adbe20` | `0x00adb220` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 59 | `ctlGetSupportedScalingCapability` | `0x00adbee0` | `0x0000000180adbee0` | `0x00adb2e0` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 60 | `ctlGetSupportedVideoProcessingCapabilities` | `0x00adcfb0` | `0x0000000180adcfb0` | `0x00adc3b0` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 61 | `ctlGetVblankTimestamp` | `0x00adc500` | `0x0000000180adc500` | `0x00adb900` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 62 | `ctlGetZeDevice` | `0x00adb870` | `0x0000000180adb870` | `0x00adac70` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 63 | `ctlI2CAccess` | `0x00adba00` | `0x0000000180adba00` | `0x00adae00` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 64 | `ctlI2CAccessOnPinPair` | `0x00adba60` | `0x0000000180adba60` | `0x00adae60` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 65 | `ctlInit` | `0x00adb220` | `0x0000000180adb220` | `0x00ada620` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 66 | `ctlLedGetProperties` | `0x00adce80` | `0x0000000180adce80` | `0x00adc280` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 67 | `ctlLedGetState` | `0x00adcee0` | `0x0000000180adcee0` | `0x00adc2e0` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 68 | `ctlLedSetState` | `0x00adcf40` | `0x0000000180adcf40` | `0x00adc340` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 69 | `ctlLinkDisplayAdapters` | `0x00adc560` | `0x0000000180adc560` | `0x00adb960` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 70 | `ctlMemoryGetBandwidth` | `0x00add1a0` | `0x0000000180add1a0` | `0x00adc5a0` | `.text` | Engine / VRAM / PCIe / Telemetry |
| 71 | `ctlMemoryGetProperties` | `0x00add0e0` | `0x0000000180add0e0` | `0x00adc4e0` | `.text` | Engine / VRAM / PCIe / Telemetry |
| 72 | `ctlMemoryGetState` | `0x00add140` | `0x0000000180add140` | `0x00adc540` | `.text` | Engine / VRAM / PCIe / Telemetry |
| 73 | `ctlOverclockGetProperties` | `0x00add200` | `0x0000000180add200` | `0x00adc600` | `.text` | Power / Thermal / Frequency / Overclock |
| 74 | `ctlOverclockGpuFrequencyOffsetGet` | `0x00add2a0` | `0x0000000180add2a0` | `0x00adc6a0` | `.text` | Power / Thermal / Frequency / Overclock |
| 75 | `ctlOverclockGpuFrequencyOffsetSet` | `0x00add300` | `0x0000000180add300` | `0x00adc700` | `.text` | Power / Thermal / Frequency / Overclock |
| 76 | `ctlOverclockGpuLockGet` | `0x00add420` | `0x0000000180add420` | `0x00adc820` | `.text` | Power / Thermal / Frequency / Overclock |
| 77 | `ctlOverclockGpuLockSet` | `0x00add480` | `0x0000000180add480` | `0x00adc880` | `.text` | Power / Thermal / Frequency / Overclock |
| 78 | `ctlOverclockGpuVoltageOffsetGet` | `0x00add360` | `0x0000000180add360` | `0x00adc760` | `.text` | Power / Thermal / Frequency / Overclock |
| 79 | `ctlOverclockGpuVoltageOffsetSet` | `0x00add3c0` | `0x0000000180add3c0` | `0x00adc7c0` | `.text` | Power / Thermal / Frequency / Overclock |
| 80 | `ctlOverclockPowerLimitGet` | `0x00add670` | `0x0000000180add670` | `0x00adca70` | `.text` | Power / Thermal / Frequency / Overclock |
| 81 | `ctlOverclockPowerLimitSet` | `0x00add6d0` | `0x0000000180add6d0` | `0x00adcad0` | `.text` | Power / Thermal / Frequency / Overclock |
| 82 | `ctlOverclockResetToDefault` | `0x00add850` | `0x0000000180add850` | `0x00adcc50` | `.text` | Power / Thermal / Frequency / Overclock |
| 83 | `ctlOverclockTemperatureLimitGet` | `0x00add730` | `0x0000000180add730` | `0x00adcb30` | `.text` | Power / Thermal / Frequency / Overclock |
| 84 | `ctlOverclockTemperatureLimitSet` | `0x00add790` | `0x0000000180add790` | `0x00adcb90` | `.text` | Power / Thermal / Frequency / Overclock |
| 85 | `ctlOverclockVramFrequencyOffsetGet` | `0x00add4f0` | `0x0000000180add4f0` | `0x00adc8f0` | `.text` | Power / Thermal / Frequency / Overclock |
| 86 | `ctlOverclockVramFrequencyOffsetSet` | `0x00add550` | `0x0000000180add550` | `0x00adc950` | `.text` | Power / Thermal / Frequency / Overclock |
| 87 | `ctlOverclockVramVoltageOffsetGet` | `0x00add5b0` | `0x0000000180add5b0` | `0x00adc9b0` | `.text` | Power / Thermal / Frequency / Overclock |
| 88 | `ctlOverclockVramVoltageOffsetSet` | `0x00add610` | `0x0000000180add610` | `0x00adca10` | `.text` | Power / Thermal / Frequency / Overclock |
| 89 | `ctlOverclockWaiverSet` | `0x00add260` | `0x0000000180add260` | `0x00adc660` | `.text` | Power / Thermal / Frequency / Overclock |
| 90 | `ctlPanelDescriptorAccess` | `0x00adbdc0` | `0x0000000180adbdc0` | `0x00adb1c0` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 91 | `ctlPciGetProperties` | `0x00add890` | `0x0000000180add890` | `0x00adcc90` | `.text` | Engine / VRAM / PCIe / Telemetry |
| 92 | `ctlPciGetState` | `0x00add8f0` | `0x0000000180add8f0` | `0x00adccf0` | `.text` | Engine / VRAM / PCIe / Telemetry |
| 93 | `ctlPixelTransformationGetConfig` | `0x00adbd00` | `0x0000000180adbd00` | `0x00adb100` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 94 | `ctlPixelTransformationSetConfig` | `0x00adbd60` | `0x0000000180adbd60` | `0x00adb160` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 95 | `ctlPowerGetEnergyCounter` | `0x00adda20` | `0x0000000180adda20` | `0x00adce20` | `.text` | Power / Thermal / Frequency / Overclock |
| 96 | `ctlPowerGetLimits` | `0x00adda80` | `0x0000000180adda80` | `0x00adce80` | `.text` | Power / Thermal / Frequency / Overclock |
| 97 | `ctlPowerGetProperties` | `0x00add9c0` | `0x0000000180add9c0` | `0x00adcdc0` | `.text` | Power / Thermal / Frequency / Overclock |
| 98 | `ctlPowerSetLimits` | `0x00addae0` | `0x0000000180addae0` | `0x00adcee0` | `.text` | Power / Thermal / Frequency / Overclock |
| 99 | `ctlPowerTelemetryGet` | `0x00add7f0` | `0x0000000180add7f0` | `0x00adcbf0` | `.text` | Power / Thermal / Frequency / Overclock |
| 100 | `ctlReservedCall` | `0x00adb490` | `0x0000000180adb490` | `0x00ada890` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 101 | `ctlSetBrightnessSetting` | `0x00adbc40` | `0x0000000180adbc40` | `0x00adb040` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 102 | `ctlSetCurrentScaling` | `0x00adbfa0` | `0x0000000180adbfa0` | `0x00adb3a0` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 103 | `ctlSetCurrentSharpness` | `0x00adb9a0` | `0x0000000180adb9a0` | `0x00adada0` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 104 | `ctlSetIntelArcSyncProfile` | `0x00adc310` | `0x0000000180adc310` | `0x00adb710` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 105 | `ctlSetLACEConfig` | `0x00adc060` | `0x0000000180adc060` | `0x00adb460` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 106 | `ctlSetPowerOptimizationSetting` | `0x00adbbe0` | `0x0000000180adbbe0` | `0x00adafe0` | `.text` | Power / Thermal / Frequency / Overclock |
| 107 | `ctlSetRuntimePath` | `0x00adb3d0` | `0x0000000180adb3d0` | `0x00ada7d0` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 108 | `ctlSoftwarePSR` | `0x00adc0c0` | `0x0000000180adc0c0` | `0x00adb4c0` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |
| 109 | `ctlSwitchMux` | `0x00adc250` | `0x0000000180adc250` | `0x00adb650` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 110 | `ctlTemperatureGetProperties` | `0x00addbb0` | `0x0000000180addbb0` | `0x00adcfb0` | `.text` | Power / Thermal / Frequency / Overclock |
| 111 | `ctlTemperatureGetState` | `0x00addc10` | `0x0000000180addc10` | `0x00add010` | `.text` | Power / Thermal / Frequency / Overclock |
| 112 | `ctlUnlinkDisplayAdapters` | `0x00adc5c0` | `0x0000000180adc5c0` | `0x00adb9c0` | `.text` | Display / HDR / Encoder / Pixel Pipeline |
| 113 | `ctlWaitForPropertyChange` | `0x00adb430` | `0x0000000180adb430` | `0x00ada830` | `.text` | Core Device / Lifecycle / Event / I2C-AUX |

### 1.3 C ABI 虛表與回調表跨平台對齊（Windows `V4.16.1` vs iOS `V5.1.3`）

雙端採用相同的「雙向函數指針結構體交換」模式，但在導出入口簽名與回調槽數上存在一處精確版本演進差異：
- **入口簽名差異**：
  - Windows：`const Controller* __fastcall ExchangeControllerInterface(const ControllerCallback* cb)`（`RVA = 0x00a2a950`）——單步傳入 `cb` 並直接返回 `Controller*`；內部調用 `RVA 0x00d1a130`（`Controlled` 為 `RVA 0x00d1aaf0`）逐槽檢查 `cb` 指針，若任一槽為 `NULL`，自動填入打印 `"streamer callback fallback in use: {}"`（`RVA = 0x01262088`）的防崩潰樁函數。
  - iOS：`const Controller* GetController(void)`（`0x10141b860`）無參返回虛表，隨後由 `slot[0]` (`Init`) 傳入回調表。
- **`struct Controller`（21 槽 = `168 B`）與 `struct Controlled`（23 槽 = `184 B`）100% 槽位對齊**：

| 槽位 (`Offset`) | `Controller` 虛表 (`RVA 0x012e7e90`, `off 0x012e5a90`) | Windows `RVA` | iOS `V5.1.3` `VA` (`0x1029ea710`) | `Controlled` 虛表 (`RVA 0x012e7dd0`, `off 0x012e59d0`) | Windows `RVA` | iOS `V5.1.3` `VA` (`0x1029ea7b8`) |
|---|---|---|---|---|---|---|
| `slot[0]` (`+0x00`) | `Init` / `StartController` | `0x00a2d080` | `0x10141c2e8` | `Init` / `StartControlled` | `0x00a2dae0` | `0x101456100` |
| `slot[1]` (`+0x08`) | `Release` / `StopController` | `0x00a2d160` | `0x10141c35c` | `Release` / `StopControlled` | `0x00a2dbc0` | `0x101456174` |
| `slot[2]` (`+0x10`) | `CreateConnection` (`LoginRoom`) | `0x00a2d180` | `0x10141c3a0` | `CreateConnection` (`StartRoom`) | `0x00a2dbe0` | `0x1014561b8` |
| `slot[3]` (`+0x18`) | `DestroyConnection` (`ExitRoom`) | `0x00a2d1e0` | `0x10141c43c` | `DestroyConnection` (`StopRoom`) | `0x00a2dc40` | `0x101456244` |
| `slot[4]` (`+0x20`) | `Connect` | `0x00a2d210` | `0x10141c498` | `StartVideoCapture` (`start video capture track`) | `0x00a2dc70` | `0x1014562a0` |
| `slot[5]` (`+0x28`) | `Disconnect` | `0x00a2d250` | `0x10141c500` | `StopVideoCapture` | `0x00a2dcb0` | `0x101456308` |
| `slot[6]` (`+0x30`) | `StartVideoRender` | `0x00a2d280` | `0x10141c55c` | `StartAudioCapture` | `0x00a2dcf0` | `0x101456370` |
| `slot[7]` (`+0x38`) | `StartAudioRender` | `0x00a2d2c0` | `0x10141c5c4` | `StopAudioCapture` | `0x00a2dd30` | `0x1014563c8` |
| `slot[8]` (`+0x40`) | `StopVideoRender` (`stop video render video track`) | `0x00a2d300` | `0x10141c62c` | `SendControlData` (`CONTROL_DATA_CHANNEL`) | `0x00a2dd70` | `0x101456420` |
| `slot[9]` (`+0x48`) | `StopAudioRender` (`stop audio render track`) | `0x00a2d340` | `0x10141c684` | `SendTextData` (`TEXT_DATA_CHANNEL`) | `0x00a2ddc0` | `0x10145647c` |
| `slot[10]` (`+0x50`) | `SendControlData` (`CONTROL_DATA_CHANNEL`) | `0x00a2d450` | `0x10141c6dc` | `SendBinaryData` (`BINARY_DATA_CHANNEL`) | `0x00a2de10` | `0x1014564d8` |
| `slot[11]` (`+0x58`) | `SendTextData` (`TEXT_DATA_CHANNEL`) | `0x00a2d4a0` | `0x10141c738` | `SendFileData` (`FILE_DATA_CHANNEL`) | `0x00a2de60` | `0x101456534` |
| `slot[12]` (`+0x60`) | `SendBinaryData` (`BINARY_DATA_CHANNEL`) | `0x00a2d4f0` | `0x10141c794` | `UpdateVideoCaptureConfig` | `0x00a2deb0` | `0x101456590` |
| `slot[13]` (`+0x68`) | `SendFileData` (`FILE_DATA_CHANNEL`) | `0x00a2d540` | `0x10141c7f0` | `RequestKeyFrame` / `ForceIDR` | `0x00a2df10` | `0x1014565d0` |
| `slot[14]` (`+0x70`) | `GetConnectionStats` | `0x00a2d590` | `0x10141c84c` | `ClearRoom` / `KickConnection` | `0x00a2df40` | `0x10145662c` |
| `slot[15]` (`+0x78`) | `GetDecodeCapability` | `0x00a2d610` | `0x10141c8a8` | `GetEncodeCapability` | `0x00a2dfc0` | `0x101456688` |
| `slot[16]` (`+0x80`) | `UpdateConfig` (`"{}, config_json={}"`) | `0x00a2d6f0` | `0x10141c9ec` | `UpdateConfig` (`"{}, config_json={}"`) | `0x00a2e0a0` | `0x1014567bc` |
| `slot[17]` (`+0x88`) | `GetVersion` / `UpdateIceConfig` | `0x00a2d7d0` | `0x10141cab8` | `GetSystemInfo` / `ClearAll` | `0x00a2e180` | `0x101456888` |
| `slot[18]` (`+0x90`) | `SwitchIceNetwork` | `0x00a2d950` | `0x10141cad4` | `GetVersion` (`-> "V4.16.1"`) | `0x00a2e1a0` | `0x1014568cc` |
| `slot[19]` (`+0x98`) | `StartAudioCapture` (語音麥克風上行) | `0x00a2d990` | `0x10141cb3c` | `SendSignalData` (`SendSignalData data size:{}`) | `0x00a2e240` | `0x1014568e8` |
| `slot[20]` (`+0xa0`) | `StopAudioCapture` (`stop audio capture track`) | `0x00a2d9d0` | `0x10141cba4` | `StopAudioRender` | `0x00a2e290` | `0x101456944` |
| `slot[21]` (`+0xa8`) | *(無)* | — | — | `StartAudioRender` (`start audio render track`) | `0x00a2e2d0` | `0x1014569ac` |
| `slot[22]` (`+0xb0`) | *(無)* | — | — | `OnExternalVideoFrame` / `SetPrivacyScreen` | `0x00a2e440` | `0x101456a14` |

- **回調結構差異（`18/16` vs `17/15`）**：
  - Windows `ControllerCallback`（`144 B` = **18 槽**，拷貝至 `.bss RVA 0x01441660`，回退日誌名位於 `.rdata RVA 0x01261b90..0x01261d78`）：
    `[0]` `OnSignalState`, `[1]` `OnRoomState`, `[2]` `OnPeerData`, `[3]` `OnControlData`, `[4]` `OnTextData`, `[5]` `OnFileData`, `[6]` `OnBinaryData`, `[7]` `OnQosStats`, `[8]` `OnVideoTrackInfo`, `[9]` `OnFirstFrameRendered`, `[10]` `OnAudioState`, `[11]` `OnDecodeError`, `[12]` `OnNetworkProbeResult`, `[13]` `OnNatTypeChanged`, `[14]` `OnFrameRenderStats`, `[15]` `OnEventReport`, `[16]` `OnLogCallback`, **`[17]` (`+0x88`) `OnSignalHandle`**（`RVA = 0x01261d78`）。
  - Windows `ControlledCallback`（`128 B` = **16 槽**，拷貝至 `.bss RVA 0x014415e0`，回退日誌名位於 `.rdata RVA 0x01261ec0..0x012620b0`）：前 15 槽與 iOS `V5.1.3` 一致，第 16 槽 **`[15]` (`+0x78`) 為 `OnSignalHandle`**（`RVA = 0x012620b0`）。iOS `V5.1.3` 移除了雙表尾部的 `OnSignalHandle`，縮減為 `17` / `15` 槽。

### 1.4 Windows 桌面採集、硬件編解碼管線與 58 個內嵌 `DXBC` 著色器

1. **畫面採集管線（DXGI Desktop Duplication 為主，無 WGC 路徑）**：
   - `streamer.dll` 內置 `DxgiDuplicatorController` / `DesktopScreenCapturer`，按 `IDXGIOutput6` → `IDXGIOutput5` → `IDXGIOutput1` 順序請求 `DuplicateOutput1` / `DuplicateOutput`，在 `RVA = 0x0124782e` 記錄採集元數據（`hdr`、`format`、`color_encoding`、`rotation`），支持 10-bit `DXGI_FORMAT_R10G10B10A2_UNORM` / `R16G16B16A16_FLOAT` HDR 桌面紋理直接捕獲。
   - **WGC 核查結論**：全二進位檢索 `Windows.Graphics.Capture`、`IGraphicsCaptureItem`、`CreateForMonitor`、`Direct3D11CaptureFramePool` 均為 **0 命中**，證實 `streamer/V4.16.1` 在 Windows 上尚未引入 WGC API，而是由 **DXGI Desktop Duplication + `CroppedWindowCapturer`（單窗口裁剪）+ `MuMuVideoCapturer`（MuMu 模擬器共享紋理直通）+ GDI 回退 + UMDF 虛擬顯示器驅動 `GameViewerIddDriver.dll`** 組成完整採集棧。
2. **三大 GPU 廠商硬件編解碼矩陣（`4:2:0` vs `4:4:4`、8-bit vs 10-bit HDR10 PQ）**：
   - **NVIDIA NVENC / NVDEC**：動態加載 `nvEncodeAPI64.dll`（`RVA = 0x0124ae48`），支持 H.264 / HEVC `4:2:0` 8-bit (`NV12`)、`4:2:0` 10-bit (`P010`) 與 **`4:4:4` 8-bit / 10-bit 真彩無損色度模式**。
   - **AMD AMF**：動態加載 `amfrt64.dll`（`RVA = 0x01263720`），調用 `AMFVideoEncoderHW_HEVC`、`AMFVideoEncoderVCE_AVC` 與對應硬件解碼組件。
   - **Intel oneVPL / MediaSDK (QSV)**：動態探測 `libvpl.dll` / `libmfxhw64.dll` / `libmfx64-gen.dll`（`RVA = 0x00ff1e68..0x011cc740`）；在像素格式映射函數 `RVA = 0x00cb7d5f`（`fileoff = 0x00cb715f`）中顯式寫入四種硬件 FourCC 立即數：
     - `'NV12'` (`0x3231564E`)：YUV `4:2:0` 8-bit
     - `'P010'` (`0x30313050`)：YUV `4:2:0` 10-bit（HDR10 PQ / Main10）
     - `'AYUV'` (`0x56555941`)：YUV **`4:4:4` 8-bit**（`screen_true_color` 真彩模式）
     - `'Y410'` (`0x30313459`)：YUV **`4:4:4` 10-bit**（高色深真彩模式）
   - **D3D11VA 硬解與碼流解析**：靜態編入 C++20 Module `d3d11_h264_decoder.cppm`、`d3d11_h265_decoder.cppm` 及與 iOS 同源的 `h265_parser.cpp`（`RVA = 0x0125da50`）。
3. **58 個內嵌 `DXBC` D3D11 編譯態著色器（`.rdata RVA 0x011f4530..0x01210850`）**：
   - 與 iOS `nrd-ios-client` 僅內嵌 **1 個** SDR-only `MTLB`（`0x10214df28`，寫死 BT.601 Limited-Range 且無 HDR PQ / `4:4:4` 分支）形成鮮明對比，Windows `streamer.dll` 內嵌了 **58 個** `DXBC` 字節碼塊：
     - **`Shader[0..33]`（渲染端像素/頂點著色器，同時提供 SM5.0 `SHEX` 與 `Aon9` D3D_FEATURE_LEVEL_9_x 兼容變體）**：覆蓋雙平面 (`NV12`/`P010`)、三平面 (`I420`/`I444`)、打包格式 (`AYUV`/`Y410`) 到 RGB 的色彩矩陣（BT.601 / BT.709 / BT.2020）轉換，以及帶 `display_luma` / `display_luminance` 常量緩衝區的 **HDR10 ST.2084 PQ → SDR 色調映射（Tone-Mapping）**。
     - **`Shader[34..57]`（採集端預編碼 DirectCompute `CS 5.0` 計算著色器）**：在 GPU 顯存內直接完成桌面 BGRA / HDR Float16 / R10G10B10A2 紋理（疊加硬件光標 `cursor_texture` 與水印 `watermark_texture`，乘算 `sdr_white_multiplier` / `peek_luminance`）到編碼器輸入平面 UAV 的零拷貝色彩空間轉換（`Shader[36, 42]` 輸出 `y_plane_uav` + `uv_plane_uav` 供 `NV12`/`P010`；`Shader[40]` 輸出 `ayuv_uav` `4:4:4` 8-bit；`Shader[51]` 輸出 `y410_uav` `4:4:4` 10-bit）。

### 1.5 `StreamerCodecDetector.exe` 進程外探測協議、`streamer-config.json` 與 `DecryptConfig` 死代碼審計

1. **`StreamerCodecDetector.exe`（`3,901,944 B`, `ImageBase = 0x140000000`）沙箱隔離架構**：
   - 當本地 GPU 硬件指紋緩存缺失或顯卡驅動版本變更時，`streamer.dll` 中的探測調度器（`RVA = 0x00a7aa90..0x00a7ad1f`, `fileoff = 0x00a79e90`）以命令行格式 **`"\"{}\" --batch {} {} {}"`**（`RVA = 0x0121c088`，參數依次為可執行檔路徑、編解碼方向、廠商類型與顯示適配器索引）通過 `CreateProcessW` 拉起子進程並重定向 `stdout` 匿名管道。
   - 子進程在獨立地址空間內實例化 NVENC / AMF / oneVPL / D3D11 編解碼上下文，每測完一組 `(codec, chroma_format, bit_depth, max_width, max_height, status)` 即向 `stdout` 輸出一行 **`"RESULT,%d,%d,%d,%d,%d,%d"`**（`streamer.dll` 解析串位於 `RVA = 0x0121c280`），全部完成後輸出 **`"BATCH_DONE"`**（`RVA = 0x0121c190`）。若老舊顯卡驅動在初始化硬編碼器時發生 Access Violation 或死鎖，僅子進程崩潰/超時被殺，不會拖垮宿主 `GameViewerServer.exe` 或 `GameViewer.exe`。
2. **`streamer-config.json` 跨平台差異**：
   - Windows 隨包 `$_38_\streamer-config.json`（`763 B`）較 iOS `Bundle/streamer-config.json`（`590 B`）在 `disable_h265_codec` 正則黑名單中新增了桌面/移動端老架構卡型號：`"GTX\\s*6"`, `"GT\\s*6"`, `"GTX\\s*8"`, `"GT\\s*8"`, `"NVIDIA\\s*QUADRO"`（與原有的 `GTX/GT 7`、`GTX/GT 9` 並列禁用早於 Maxwell Gen2 的不完整 HEVC 硬編解碼）。
3. **`DecryptConfig` (`decrypt_config.cpp`) 全量靜態審計**：
   - 對 `streamer.dll`（`20.45 MB`）與 `StreamerCodecDetector.exe`（`3.90 MB`）執行符號、RTTI、源文件斷言路徑與魔數掃描：`decrypt_config`、`DecryptConfig`、`m_key_id`、`kDecryptionKeySize`、FourCC `'CENC'` (`0x434E4543`) 與 `'CBCS'` (`0x53434243`) 均為 **0 命中**。
   - **結論**：Windows `V4.16.1` 中該類要麼尚未引入，要麼因全工程零調用點被 MSVC 鏈接器 `/OPT:REF` 完全剔除；與 iOS `V5.1.3`（雖保留 `DecryptConfig` 成員函數但全包 `BL` 交叉引用為 0）相互印證，**確認雙端音視頻媒體流均不存在業務層對稱加密**。

---

## 2. WebRTC `DcKcpTransport`、`ngtcp2` P2P QUIC 與 `gv_pb` Schema 跨平台對齊

### 2.1 靜態 QuicTLS (`1.1.1w+quic`) vs 隨包 `OpenSSL 3.5.9` DLL 邊界

- `streamer.dll` 的 PE Import Table 僅導入 Windows 系統 DLL（`WS2_32.dll`、`CRYPT32.dll`、`d3d11.dll`、`dxgi.dll`、`WINMM.dll`、`IMM32.dll` 等），**不導入**隨包分發的 `libcrypto-3-x64.dll` 與 `libssl-3-x64.dll`。
- 在 `streamer.dll` `.rdata RVA = 0x011a9a50`（`fileoff = 0x011a8250`）處檢出靜態編入的 **`"OpenSSL 1.1.1w+quic  11 Sep 2023"`**（QuicTLS 分支）與 **`ngtcp2`**（`ngtcp2_settings_default_versioned` 位於 `RVA = 0x00edebb0`, `fileoff = 0x00eddfb0`，支持 `NGTCP2_SETTINGS_VERSION = 2` 結構體大小 `0xB8` 字節 / v1 `0xA4` 字節，與 iOS `ngtcp2 1.10.0` 完全一致）。
- 同目錄下的 `libcrypto-3-x64.dll` / `libssl-3-x64.dll` 內嵌版本串為 **`"OpenSSL 3.5.9 29 Sep 2026"`**，專供 `GameViewer*.exe` 的 Qt5 網絡棧與 `http_async_client.cpp` HTTPS 控制面使用。

### 2.2 SDP 屬性向下兼容演進（`5405.1.30` vs `5405.1.39`）

| SDP 擴展屬性名 | Windows `streamer.dll` (`5405.1.30`) | iOS `nrd-ios-client` (`5405.1.39`) | 跨平台協商行為 |
|---|---|---|---|
| `a=x-uuremote-quic` | **存在**（`RVA = 0x010011f0`, `off = 0x00fff9f0`；引用於 `0x000f7b50`, `0x0010203f`） | **存在**（`0x1021bf46f`） | **雙端共同主協商鍵**（Windows 與 iOS 互通時靠此鍵激活 P2P QUIC） |
| `a=x-uuremote-mix-kcp` | **存在**（`RVA = 0x010011d0`, `off = 0x00fff9d0`；引用於 `0x000f7ac8`, `0x00101ee7`） | **存在**（`0x1021bf448`） | **雙端共同主協商鍵**（激活 DTLS `DcKcpTransport` `"PCK"+ver`） |
| `a=x-transport-quic` | **不存在（0 命中）** | 存在（`0x1021bf47f`） | `5405.1.39` 新增的去品牌化別名；iOS 雙發兩套屬性以向下兼容 Windows `5405.1.30` |
| `a=x-transport-mix-kcp` | **不存在（0 命中）** | 存在（`0x1021bf45b`） | 同上 |

### 2.3 `ngtcp2` P2P QUIC 參數與流幀封裝 100% 恆等核驗

對 `streamer.dll` 中 `QuicConnectionInternal`、`QuicTlsContext` 與 `QuicTransport` 進行 `.pdata` 對齊反彙編，所有線格式與傳輸層常數與 iOS `notes/08_p2p_quic_and_media_pipeline.md` **逐項完全一致**：

| 組件 / 函數 | Windows `streamer.dll` `RVA` (`FileOff`) | iOS `nrd-ios-client` `VA` | L1 核驗參數與指令證據 |
|---|---|---|---|
| `QuicConnectionInternal` 構造 / `InitSettings` | `0x00530d1e..0x005313ac` (`0x0053011e`) | `0x10171f128..0x10171f608` | 合成路徑 `127.0.0.1:10000` (`0x2710`) ↔ `127.0.0.1:8443` (`0x20FB`)；`64 KiB` (`0x10000`) 發送緩衝、`1,800,000 B` (`0x1B7740`) 高水位線；`cc_algo = 2` (**BBR**)、`initial_rtt = 333 ms` (`0x13D92D40 ns`)、`max_tx_udp_payload_size = 1,300 B` (`0x514`)、`no_tx_udp_payload_size_shaping = 1`、`ack_thresh = 2`、`handshake_timeout = UINT64_MAX`；連接窗口 **`16 MiB`** (`0x1000000`)、單流窗口 **`2,000,000 B`** (`0x1E8480`)、`max_streams_bidi = 512` (`0x200`)、`uni = 0`、`max_idle_timeout = 0`、`active_cid_limit = 2`、`max_datagram_frame_size = 0` |
| `QuicTlsContext::InitCtx` | `0x0073c0b8..0x0073c379` (`0x0073b4b8`) | `0x101723ed4` | 強制鎖定 TLS 1.3 單一密碼套件 **`"TLS_AES_256_GCM_SHA384"`**（`RVA = 0x010ee9ea`）與密鑰交換曲線 **`"P-521"`**（`RVA = 0x00fd7c40`），不設置 ALPN，雙向校驗 SDP `a=fingerprint` X.509 摘要 |
| `QuicTransport::OnReadPacket` 單端口分流 | `0x0036faa0..0x0036fbba` (`0x0036eea0`) | `0x10171b168` | `< 22 B` (`0x16`) 直接丟棄；首字節 `> 0xBF`（Long Header）或 `(b & 0xC0) == 0x40`（Short Header）進入 QUIC 引擎；支持被控端尚未就緒時緩存含 QUIC v1 (`0x00000001`) 或 **QUIC v2 (`0x6B3343CF` @ `RVA 0x0036fb17`)** 的 Early Client Initial 包 |
| `QuicTransport::SendData` 流幀封裝 | `0x003714b6..0x0037189c` (`0x003708b6`) | `0x10171c62c` | 完全一致的 **`[u32_be total_len(N+4)] + payload[N] + [u16_le sid] + [u16_le msg_type]`**（`msg_type`: `1=kBinary`, `2=kControl/DCEP`, `3=kText`；每條 DataChannel 映射一條獨立雙向 QUIC Stream，狀態回調見 `0x00370938..0x00370e5c`） |

### 2.4 `DcKcpTransport` `"PCK"+ver`、CM256 RS-FEC 與 210 項閾值表逐字節恆等核驗

- **KCP 核心參數**（`DcKcpTransport::Start @ RVA 0x0052a5ee..0x0052a993`, `fileoff = 0x005299ee`）：
  - 固定會話號 **`conv = 0x00023356` (`144214`)**（`RVA = 0x0052a6ec: b9 56 33 02 00 -> mov ecx, 0x23356`）；
  - 收發窗口 `snd_wnd = 256`、`rcv_wnd = 256`，極速模式 `nodelay = 1, interval = 5 ms, resend = 2, nc = 1`，`rx_minrto = 10 ms`；
  - 當協商 `kcp_version >= 2`（`RVA = 0x0052a85a`）時啟動 `"KcpRsFecWorker"` 線程。
- **三類 DTLS 載荷幀頭 100% 一致**：
  1. **28B KCP 數據/ACK 幀**（編碼器 `RVA = 0x007366cc..0x00736e5a`）：`"PCK"` (`0x50 0x43 0x4B`) + `u8 ver` + 標準 KCP 24B 小端頭（`conv=0x00023356`）。
  2. **32B (`0x20`) CM256 RS-FEC 冗餘校驗幀 `'V'` (`0x56`)**（編碼器 `RVA = 0x0073716b..0x00737205`，解碼器 `RVA = 0x00737205..0x00737288`）：`"PCK"+ver` + `[+0x18] cmd = 0x56 ('V')` + `group_seq` / `k` / `m` / `block_idx` + GF(256) 校驗塊。
  3. **37B (`0x25`) 接收端丟包反饋幀 `'W'` (`0x57`)**（編碼器 `RVA = 0x00737288..0x00737318`）：`"PCK"+ver` + `[+0x18] cmd = 0x57 ('W')` + 滑動窗口統計，驅動發送端動態查表調整 `m`。
- **210 項自適應 RS-FEC 冗餘閾值表 100% 數值恆等證明**：
  - 在 Windows `streamer.dll` 中，`clang-cl` 生成了 `.CRT` 靜態初始化函數 **`RVA = 0x00737459..0x00737948`**（`fileoff = 0x00736859`），在 DLL 加載時將二維查找表 `uint8_t fec_m_table[20][100]` 構建於 `.bss RVA = 0x01412e30`（查詢函數位於 `RVA = 0x00737ff7`，上限 `max_k = 20`）：
    - 第 1 行（`k = 1`，單包組閾值 `[100]`）：由編譯器自動向量化展開為 `100` 個 `0x01`；
    - 第 `2..20` 行（`k = 2..20`，共 `209` 個百分位上界字節）：靜態存放於 `.rdata RVA = 0x010ee22c..0x010ee333`（`fileoff = 0x010eca2c..0x010ecb33`，其中 `k >= 16` 的子數組按 16 字節對齊排布）。
  - 經腳本逐行提取全部 20 行共 210 個閾值（例如 `k=2: [6, 100]`、`k=3: [4, 11, 100]`、`k=20: [1, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 21, 23, 25, 26, 28, 29, 30, 32, 100]`），與 iOS `nrd-ios-client` (`0x1029eb288..0x1029eb359`) **210/210 項 100% 恆等**。

### 2.5 `gv_pb` 內嵌 C++ `FileDescriptorProto` 提取與跨平台 Schema Diff

從 `GameViewer.exe`、`GameViewerServer.exe` 與 `uuyc-cli.exe` 的 `.rdata` 節中均可無損提取出 **14 份 SHA-256 完全一致的 Protobuf 二進位 `FileDescriptorProto`**（`syntax = "proto3"`, `package gv_pb;`；註：`streamer.dll` 不內嵌業務 Protobuf，而 `uuyc-mux.exe` 為純 Rust 編譯的 ConPTY 終端複用器，走 16B `"TERM"` 二進位幀協議，亦不含 Protobuf）：

| 序號 | 內嵌原始 `.proto` 文件名 | 描述符字節數 | `GameViewerServer.exe` `RVA` (`FileOff`) | `GameViewer.exe` `RVA` (`FileOff`) | 依賴 (`import`) 與承載消息域 |
|---:|---|---:|---|---|---|
| 1 | `defines.proto` | `2,223 B` | `0x01849d50` (`0x01848550`) | `0x041704a0` (`0x0416eea0`) | 基礎枚舉（`ClientType`、`ErrorCode`、`AudioCodecType` 等） |
| 2 | `feature_flag.proto` | `1,843 B` | `0x0183a5b0` (`0x01838db0`) | `0x04171050` (`0x0416fa50`) | 雙端特性位協商（`FeatureFlag`、`FeatureConfig`） |
| 3 | `input_event.proto` | `472 B` | `0x0184dc80` (`0x0184c480`) | `0x04184290` (`0x04182c90`) | 鍵鼠/觸控/手柄 Protobuf 輸入事件包裝 |
| 4 | `port_mapping.proto` | `246 B` | `0x018511c0` (`0x0184f9c0`) | `0x04180c90` (`0x0417f690`) | `PortMappingFrame`（Windows `GameViewerServer.exe` 已實裝 `port_mapping_io` 隧道邏輯） |
| 5 | `draw.proto` | `984 B` | `0x01851690` (`0x0184fe90`) | `0x041800c0` (`0x0417eac0`) | 遠程協助屏幕標註白板（`DrawStrokeRequest`、`DrawClearRequest`） |
| 6 | `notification.proto` | `1,318 B` | `0x01847fd0` (`0x018467d0`) | `0x04171c80` (`0x04170680`) | 會話內狀態通知推送 |
| 7 | `clipboard.proto` | `3,154 B` | `0x01845940` (`0x01844140`) | `0x04173fc0` (`0x041729c0`) | 跨端剪貼板與剪貼板文件同步 |
| 8 | `mumu.proto` | `3,270 B` | `0x0184e320` (`0x0184cb20`) | `0x04184930` (`0x04183330`) | MuMu 模擬器多開與窗口控制（`MumuOperate`、`MumuSetting`） |
| 9 | `connect.proto` | `1,785 B` | `0x01848ce0` (`0x018474e0`) | `0x04172990` (`0x04171390`) | 連接握手與安全桌面狀態（`SecureDesktopState`） |
| 10 | `general.proto` | `5,398 B` | `0x0183d860` (`0x0183c060`) | `0x041783e0` (`0x04176de0`) | 採集配置、顯示器拓撲與矩形（`CaptureConfig`、`WinRect` 等） |
| 11 | `main.proto` | `1,492 B` | `0x0183b0b0` (`0x018398b0`) | `0x0416faf0` (`0x0416e4f0`) | DataChannel 頂層信封分發消息 |
| 12 | `rpc_file_transfer.proto` | `3,551 B` | `0x0184b150` (`0x01849950`) | `0x04181760` (`0x04180160`) | `FILE_DATA_CHANNEL` 200 KiB 滑動視窗與斷點續傳 RPC |
| 13 | `rpc_message.proto` | `3,976 B` | `0x01840f20` (`0x0183f720`) | `0x0417b9f0` (`0x0417a3f0`) | 控制與文件業務 RPC 請求/響應載荷 |
| 14 | `rpc_main.proto` | `3,933 B` | `0x0183bad0` (`0x0183a2d0`) | `0x04176650` (`0x04175050`) | `PbRpcManager` 頂層 `RpcRequest` / `RpcResponse` 路由表 |

*(註：全部 14 份二進位描述符總計包含 **178 個 Message** 與 **51 個 Enum**，與 iOS `notes/gv_pb.proto` 的 **178 個 Message + 51 個 Enum** 消息總數及字段編號 100% 對齊，無任何新增或刪除的消息/Tag。)*

#### 跨平台 Schema 精確差異（Windows `4.50.0` C++ 描述符 vs iOS `4.50.1` Swift `_NameMap`）

1. **真實枚舉值差異（1 處，跨平台枚舉演進）**：
   - Windows `4.50.0` 在 `defines.proto` 的 `enum ClientType` 與 `general.proto` 的 `enum CaptureConfig.ClientType` 中均定義了 **`Client_LINUX = 5`**（`defines.proto` 完整集合 `{0: Client_UNSPECIFIED, 1: Client_IOS, 2: Client_ANDROID, 3: Client_WINDOWS, 4: Client_MAC, 5: Client_LINUX}`；`general.proto` `CaptureConfig.ClientType` 為 `{0: Client_IOS, 1: Client_MAC, 2: Client_ANDROID, 3: Client_WINDOWS, 5: Client_LINUX}`）；而 iOS `4.50.1` 的對應枚舉中不包含 `Client_LINUX = 5`（現已於 `notes/gv_pb.proto` 合併超集並以雙端二進位校準為 0 偏差）。
   - 此外，在 Windows 被控端 `GameViewerServer.exe`（`RVA = 0x01764a10..0x01764b70`）中檢出完整的 **`port_mapping_io` / `port_mapping_stream` / `[PM] frame for unknown rule_id=`** 實裝代碼，證實 `PortMappingFrame` 在 iOS `4.50.1` 上雖為「僅保留 Schema 的空殼節點」，但在 Windows `4.50.0` 被控端已是**活躍實裝的端口映射隧道功能**。
2. **C++ `FileDescriptorProto` 揭示的元數據精度提升（非線格式不兼容）**：
   - **顯式 `proto3_optional`（合成單字段 `oneof _<name>`，共 6 處）**：`DrawClearRequest.screen_id`、`DrawStrokeRequest.{screen_id, line_width, color}`、`MumuSetting.setting_range`、`SecureDesktopState.is_client_ui_ready`（Swift `_NameMap` 不區分普通標量與 `proto3_optional`）。
   - **消解 Swift `_NameMap` 後綴碰撞與同形枚舉歧義**：C++ 描述符給出了權威原始字段編號（如 `WinRect` 為 `1:left, 2:top, 3:width, 4:height, 5:pixel_width, 6:pixel_height`、`SettingRangeResolution` 為 `9:range_resolution_width, 10:range_resolution_height, 11:range_resolution_dpi, 12:list_resolution`）及雙值枚舉 `enum FF_Qos_Stat` ↔ `enum FF_UpdateAcquire` 的權威名稱映射（已全部校準至 `notes/gv_pb.proto`）。

---

## 3. 136 字節 `.sig` 分離簽名信封與內核驅動 `ECDSA-P521-SHA512` 驗簽機制

### 3.1 用戶態 Authenticode 與內核態 `.sig` 的雙層職責邊界

逆向證實 Windows 客戶端採用**「用戶態 Authenticode + 內核態分離式 `.sig`」**的雙層獨立簽名校驗架構，切勿混淆：
1. **用戶態進程互信（`src\platform\security_win.cpp`）**：`GameViewerService.exe`、`GameViewerLauncher.exe`、`GameViewerServer.exe`（`RVA = 0x01726a30`）與 `GameViewer.exe`（`RVA = 0x042ccb80`）在拉起子進程或接受本地 IPC 連接時，調用 Windows `WinVerifyTrust` 與 `CryptCATAdminCalcHashFromFileHandle` (`mscat32.dll`) 校驗目標 PE 的 **Authenticode 數字簽名及發行者證書主題 CN**，**不讀取 `.sig` 文件**。
2. **內核態驅動調用者門禁（`uuycinput.sys` & `nevaudio.sys`）**：隨包僅有的兩個 `136 B` 分離簽名文件——`$_38_\GameViewerServer.exe.sig` 與 `$_38_\drivers\DriverHelper.exe.sig`——專由虛擬 HID 鍵鼠/手柄驅動 **`drivers\uuycinput\uuycinput.sys`** 與虛擬音頻驅動 **`drivers\nevaudio\nevaudio.sys`** 在 **`IRP_MJ_CREATE` / `DeviceIoControl` 內核態入口**通過 Windows CNG (`cng.sys` / `ksecdd.sys`) 進行密碼學校驗！只有當打開設備句柄之用戶態進程映像旁邊存在合法 `.sig` 且通過 `ECDSA-P521-SHA512` 驗簽時，內核驅動才放行虛擬輸入注入與虛擬音頻控制，從根源阻斷本機惡意軟件借用已簽名驅動偽造物理鍵鼠輸入（BYOVD / 驅動濫用防護）。

```mermaid
sequenceDiagram
    participant UProc as "GameViewerServer.exe / DriverHelper.exe"
    participant KDrv as "uuycinput.sys / nevaudio.sys (Kernel Mode)"
    participant FS as "NTFS (ZwCreateFile / ZwReadFile)"
    participant CNG as "cng.sys (BCrypt SHA512 + ECDSA_P521)"

    UProc->>KDrv: "NtCreateFile / NtDeviceIoControlFile (\\.\uuycinput)"
    KDrv->>KDrv: "SeLocateProcessImageName(PsGetCurrentProcess())"
    KDrv->>FS: "Read <ProcessImagePath> in 64 KiB chunks"
    KDrv->>CNG: "BCryptHashData(BCRYPT_SHA512_ALGORITHM) -> 64B Digest"
    KDrv->>FS: "Read <ProcessImagePath>.sig (Max 16 KiB, Actual 136 B)"
    KDrv->>KDrv: "Parse u32_le sig_len == 0x84 (132 B == file_size - 4)"
    KDrv->>CNG: "BCryptImportKeyPair('ECS5' 140B Public Key Blob)"
    KDrv->>CNG: "BCryptVerifySignature(Digest[64], IEEE_P1363_RS[132])"
    CNG-->>KDrv: "STATUS_SUCCESS (0x00000000) or STATUS_INVALID_SIGNATURE (0xC000A000)"
    KDrv-->>UProc: "Grant / Deny Kernel Device Access"
```

### 3.2 136 字節 (`0x88 B`) `.sig` 二進位結構與解析器反彙編

對 `uuycinput.sys`（`ImageBase = 0x140000000`）中的 `.sig` 頭部解析函數 **`RVA = 0x0000a05c..0x0000a0b4`**（`PAGE` 節，`fileoff = 0x0000745c`）逐指令核驗：
- 檢查 `file_size >= 4`（`cmp edx, 4; jb fail`）；
- 以小端序組裝首 4 字節 `uint32_t sig_len`（`[rcx+3]<<24 | [r10+2]<<16 | [r10+1]<<8 | [r10]`）；
- 檢查 `1 <= sig_len <= 0x4000`（`lea eax, [rcx-1]; cmp eax, 0x3fff; ja fail`）且嚴格滿足 **`sig_len == file_size - 4`**（`lea eax, [rdx-4]; cmp ecx, eax; jne fail`）；不滿足時直接返回 `STATUS_INVALID_SIGNATURE` (`0xC000A000`)。

| 字節偏移 | 長度 | 類型與端序 | 固定值 / 取值範圍 | 字段語義 |
|---|---:|---|---|---|
| `+0x00..+0x03` | `4 B` | `uint32_t` (LE) | **`0x00000084` (`132`)** | 後續原始簽名字節長度（`84 00 00 00`，嚴格等於 `136 - 4`） |
| `+0x04..+0x45` | `66 B` | Big-Endian UInt (`521-bit`) | `0x0000..0x01FF...` | IEEE P1363 格式 **ECDSA P-521 (`secp521r1`) 簽名分量 `r`**（高位零填充至 66 字節） |
| `+0x46..+0x87` | `66 B` | Big-Endian UInt (`521-bit`) | `0x0000..0x01FF...` | IEEE P1363 格式 **ECDSA P-521 (`secp521r1`) 簽名分量 `s`**（高位零填充至 66 字節） |

### 3.3 內核驗簽函數鏈與內嵌 `140 B` `ECS5` 公鑰精確偏移

| 內核模塊 | 關鍵組件 / 函數 | `RVA` | `VA` (`0x140000000+`) | `FileOff` | L1 核驗細節 |
|---|---|---|---|---|---|
| `uuycinput.sys` | 調用進程門禁入口 | `0x00009fb4..0x0000a05c` | `0x140009fb4` | `0x000073b4` | 調用 `SeLocateProcessImageName` 獲取當前進程 NT 路徑並觸發 `.sig` 校驗 |
| `uuycinput.sys` | `.sig` 4B 頭解析器 | `0x0000a05c..0x0000a0b4` | `0x14000a05c` | `0x0000745c` | 校驗 `sig_len == file_size - 4 == 132`，失敗返回 `0xC000A000` |
| `uuycinput.sys` | CNG ECDSA-P521 驗簽核心 | `0x0000a0b4..0x0000a31d` | `0x14000a0b4` | `0x000074b4` | 打開 `L"ECDSA_P521"` (`RVA 0x00006378`)、導入 `BCRYPT_ECCPUBLIC_BLOB` (`L"ECCPUBLICBLOB"`, `RVA 0x00006390`)、調用 `BCryptVerifySignature` |
| `uuycinput.sys` | `<exe>.sig` 路徑拼接與讀取 | `0x0000a320..0x0000a421` | `0x14000a320` | `0x00007720` | 追加 `L".sig"` (`RVA 0x000063b0`) 並通過 `ZwCreateFile` / `ZwReadFile` 讀入 |
| `uuycinput.sys` | 64 KiB 流式 `SHA-512` 哈希器 | `0x0000a454..0x0000a6d0` | `0x14000a454` | `0x00007854` | 打開 `L"SHA512"` (`RVA 0x00006368`)，分塊計算目標 `.exe` 完整 `64 B` SHA-512 摘要 |
| `uuycinput.sys` | **140B `ECS5` 公鑰 Blob** | **`0x000062d0`** | `0x1400062d0` | **`0x000052d0`** | `.rdata` 節：`BCRYPT_ECCKEY_BLOB` (`dwMagic = 0x35534345 "ECS5"`, `cbKey = 0x42 = 66`) |
| `nevaudio.sys` | CNG ECDSA-P521 驗簽核心 | `0x0002359c..0x00023858` | `0x14002359c` | `0x00021b9c` | 於 `RVA 0x00023745` 引用內嵌 `ECS5` 公鑰，邏輯與 `uuycinput.sys` 完全同源 |
| `nevaudio.sys` | **140B `ECS5` 公鑰 Blob** | **`0x00011670`** | `0x140011670` | **`0x00010270`** | `.rdata` 節：與 `uuycinput.sys` **140 字節逐字節一致** |

- **內嵌 NIST P-521 公鑰坐標（`BCRYPT_ECCKEY_BLOB`：`45 43 53 35 42 00 00 00` + `X[66]` + `Y[66]`）**：
  - `X` (`66 B` hex)：`01718b38fdbbf246e3bde3044a39d9cb5da12871dbbdeb5ecf9690185896dbe96ebddf2ac1ff249ee4fd84ceeed884f76302685de44755e0bdb88ea9cf041c86a556`
  - `Y` (`66 B` hex)：`007b23552abcb57184171c4fc49d1c799886ff0218b0d9dc505deac727e9624664f8bf959061b0fd718901f518d835d20150fbc7540009a215ba9f91994cd08d202b`

### 3.4 Python 離線密碼學實跑驗簽結果

使用上述從 `uuycinput.sys @ fileoff 0x000052d0` 提取的 `ECS5` 公鑰與 Python `cryptography` (`ec.SECP521R1()`, `ec.ECDSA(Prehashed(hashes.SHA512()))`, `encode_dss_signature(r, s)`) 對隨包兩組目標執行檔與 `.sig` 進行離線數學驗簽，**100% 一次性通過**：

| 被保護目標 PE 文件 | 文件大小 | 實測完整文件 `SHA-512` 摘要（前 32 hex） | 對應 `.sig` (`136 B`) `r` / `s` 前綴 | `ECDSA-P521-SHA512` 驗簽結果 |
|---|---:|---|---|---|
| `GameViewerServer.exe` | `34,669,560 B` | `a1295570185d6a0abb12174694eb5c71...` | `sig_len=132`, `r=0164a852...`, `s=00a193dc...` | **PASS (`Valid Signature`)** |
| `drivers\DriverHelper.exe` | `554,488 B` | `c98d19bb7790020e7068a55cadf694fb...` | `sig_len=132`, `r=0082ad49...`, `s=00ac158c...` | **PASS (`Valid Signature`)** |

---

## 4. 跨平台 REST 簽名、`.slog` 加密日誌與本地憑證持久化保護

### 4.1 HTTPS 控制面請求簽名與下行 `RSA-2048` 響應驗簽對比

#### A. 宿主業務 REST 請求簽名（`src\shared\business\business_api\service_util.cpp`）

- **核心函數定位（以 `GameViewerServer.exe` `ImageBase = 0x140000000` 為基準）**：
  - 公共 `X-Param-*` 請求頭構造器：`RVA = 0x00c3ca70..0x00c3d5d9`（`fileoff = 0x00c3be70`）
  - 主業務請求簽名器 `request_sign`：`RVA = 0x00c3f1f0..0x00c3fda0`（`fileoff = 0x00c3e5f0`）
  - 插件請求簽名器 `plugin_request_sign`：`RVA = 0x00c3e240..0x00c3edf0`（`fileoff = 0x00c3d640`）
  - 底層 `HMAC-SHA256` + 小寫 Hex 輸出助手：`RVA = 0x0027c1c0..0x0027c310`（經跳轉樁 `0x0006e123` 調用）
- **Windows `X-Param-*` 請求頭集合與平台常量**：
  - **`X-Param-PLAT`**：在 `RVA = 0x00c3cac6` 處硬編碼寫入 `mov word ptr [rsp+0x60], 0x31` → **`"1"`**（對應 `DevicePlatform.windows = 1`；對比 iOS 為 `"3"`）。
  - **`X-Param-PKGN`**：**`"com.netease.uuremote"`**（`RVA = 0x0183a260`，與 iOS Bundle ID 完全共享同一包名標識！）。
  - **`X-Param-CHN`**：默認 **`"nochannel"`**（`RVA = 0x0183a290`，或從註冊表/配置讀取渠道號）。
  - 其餘參與簽名頭：`X-Param-VN`（版本名 `4.50.0`）、`X-Param-VC`（構建號 `6652`）、`X-Param-TS`（毫秒時間戳）、`X-Param-Nonce`（`BCryptGenRandom` 生成，降級回退計數器）、`X-Param-LANG`、`X-Param-CNT`、`X-Param-REL`、`X-Param-OPR`、`X-Param-client-id`、`X-Param-device-id`、`X-Param-system-id`、`X-Param-user-id`、`X-Param-Guest-ID`（插件請求另帶 `X-Param-Plugin-Ident`），最終輸出頭名為全大寫後綴 **`X-Param-SIGN`**（`RVA = 0x0183a458`）。
- **規範化簽名串（Canonical String）拼接規則（與 iOS Swift Moya `SignPlugin` 100% 同構）**：
  1. 遍歷存儲請求頭的紅黑樹 `std::map<std::string, std::string>`（天然按 **原始 ASCII 大小寫字節序 `operator<` 排序**，即大寫 `'X-Param-...'` 排在小寫 `'x-param-...'` 之前，與 iOS `SignPlugin` 的原始大小寫排序行為完全一致！）；
  2. 以大小寫無關前綴匹配篩選所有以 `"x-param"`（`RVA = 0x0183a368`）開頭的 Header，依次拼接 `<HeaderName>=<HeaderValue>&`，循環結束後在 `RVA = 0x00c3f749` 剝離末尾多餘的 `'&'`；
  3. 通過 `RVA = 0x0020ad00` 將 **`<HTTP_METHOD> + <PATH_WITH_QUERY> + <Sorted_X_Param_KV> + <RAW_BODY>`** 無分隔符串接，送入 `HMAC-SHA256` 計算 64 字符小寫十六進制摘要寫入 `X-Param-SIGN`。
- **密鑰存儲安全態勢差異（Windows 明文 `.rdata` vs iOS `NEShelter` 混淆）**：
  - iOS `nrd-ios-client` 使用 `NEShelter`（`0x10141b390`）將 24 字節 `apiSignKey` 經 `XOR 0x5A + Base64 + Hex` 編碼後存放，運行時動態還原。
  - **Windows 端完全未做密鑰混淆**：兩組獨立的 **24 字節 ASCII 對稱簽名密鑰**直接以明文 C 字符串暴露在 `.rdata` 節中：
    1. 主業務 `apiSignKey`（`24 B`，內容已脫敏為 `[REDACTED]`）：
       - `GameViewerServer.exe`：`RVA = 0x0183a378`（`VA = 0x14183a378`, `fileoff = 0x01838b78`，於 `RVA 0x00c3f8b9` 直接 `lea rax, [rip+0xbfaab8]` 載入，`len = 0x18`）
       - `GameViewer.exe`：`RVA = 0x0419c160`（`VA = 0x14419c160`, `fileoff = 0x0419ab60`）
    2. 插件業務 `pluginSignKey`（另一組不同的 `24 B` 密鑰，內容已脫敏為 `[REDACTED]`）：
       - `GameViewerServer.exe`：`RVA = 0x0183a488`（`VA = 0x14183a488`, `fileoff = 0x01838c88`，於 `RVA 0x00c3e909` 載入，`len = 0x18`）
       - `GameViewer.exe`：`RVA = 0x0419c268`（`VA = 0x14419c268`, `fileoff = 0x0419ac68`）

#### B. `streamer.dll` 內部遙測與網絡探測簽名（`x-param-sign`）

- `streamer.dll` 的內置 HTTPS 客戶端（`RVA = 0x00ae27a0`、`0x00b858a0`、`0x00b3cc60`、`0x00b3d020`）在訪問 `whoami-ipv4.nie.netease.com`（`RVA = 0x0123f2f0`）或回報 QoS / Echo 探測狀態時，自動注入小寫請求頭 `x-param-sv: "V4.16.1"`（`RVA = 0x00b3ccd7`）、`x-param-nonce`（`RVA = 0x00b3cde5`）、`x-report-token`（`RVA = 0x01236b48`）與 `x-param-sign`（`RVA = 0x01236b38`）。
- 與 iOS `libstreamer` 一致，`streamer.dll` **不在 DLL 內部硬編碼業務對稱密鑰**，其 `HMAC-SHA256` 簽名密鑰與 `x-report-token` 均由宿主進程通過 `UpdateConfig` JSON 動態下發至會話上下文 `[rsi + 0x20]` / `[rsi + 0x40]`。

#### C. 下行 `RSA-2048` HTTP 響應驗簽（`nrd_http_manager.cpp`，雙端 100% 同步啟用）

- **驗證結論**：iOS 端在 `RSAResponseSignatureVerifier`（`0x1022c58d0`）中啟用的下行防篡改機制在 Windows 端 **100% 同步激活**，驗證函數位於 `GameViewerServer.exe @ RVA 0x00b97540..0x00b98768`（`fileoff = 0x00b96940`）。
- **同源 450 字節 `RSA-2048` 公鑰 PEM**（`-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxFwO...`，與 iOS 逐字節相同）內嵌於 5 個 Windows 組件：
  - `GameViewer.exe`：`RVA = 0x0419bbf0`（`fileoff = 0x0419a5f0`）
  - `GameViewerServer.exe`：`RVA = 0x01833a10`（`fileoff = 0x01832210`）
  - `GameViewerHealthd.exe`：`RVA = 0x008bf7f0`
  - `Upgrade.exe`：`RVA = 0x016495e0`
  - `cleanup_utils.exe`：`RVA = 0x00832fa0`
- **驗簽邏輯與 11 個強制保護端點**（`RVA = 0x01833ee8..0x01834038`）：對 `/api/v1/security/mobile/code`、`/api/v1/login/by_mobile`、`/api/v1/login/by_mumu_token`、`/api/v1/login/by_uu_token`、`/api/v1/login/check_mumu_token`、`/api/v1/login/check_uu_token`、`/api/v1/login/by_qrcode`、`/api/v1/user/logout`、`/api/v1/user/info`、`/api/v1/member/trial`、`/api/v1/guest/create` 等敏感響應，強制校驗響應頭 `X-Param-Nonce` 與請求一致（否則報 `nonce_mismatch`）、提取 `X-Param-Sign`（缺失報 `signature_missing`）及 `X-Param-TS`，按字典序重組非 `x-param-sign` 的 `x-param-*` 響應頭與 Body 後執行 RSA-2048 驗簽（失敗報 `signature_invalid` 並拒絕解析業務數據）。

### 4.2 Windows `.slog` (`SLOG\r\n\x1a\n`) 雙公鑰混合加密日誌格式 vs iOS Mars `.xlog`

1. **Mars `.xlog` 缺席證明**：在 Windows 全量 PE 中檢索 `.xlog`、`appender_open`、`secp256k1` 與 TEA 魔數 `0x9E3779B9` 均無 Mars 日誌實現，證實 **Windows 徹底棄用了移動端的騰訊 Mars `.xlog`**，改用基於 `spdlog` 擴展的自研混合加密日誌格式 **`.slog`**（輔以內核驅動明文 `.txt` 日誌與 `/api/v1/tool/fp/token/of/log/archive` 打包上傳 `log_upload.cpp @ RVA 0x01824a60`）。
2. **雙 `RSA-3072` 公鑰隔離體系**：
   - **串流引擎日誌（`streamer.dll`）**：Key ID = **`"streamer-log-2026-08"`**（`20 B`, `RVA = 0x01263c10`, `fileoff = 0x01262410`）+ `625 B` RSA-3072 PEM（`MIIBoj...2o/do9NZ...`, `RVA = 0x01263c4b`, `fileoff = 0x0126244b`）——與 iOS `nrd-ios-client` 內嵌的 `libstreamer` 公鑰（`0x102396412`）**100% 相同**。
   - **Windows 宿主日誌（`ClientLog` / `ServerLog` / `ServiceLog` / `LauncherLog` / `UpgradeLog`）**：Key ID = **`"nrd-client-log-2026-08"`**（`22 B`, `GameViewerServer.exe @ RVA 0x01725780`, `fileoff = 0x01723f80`；`GameViewer.exe @ RVA 0x042d50a0`）+ 獨立的 `624 B` RSA-3072 PEM（`MIIBoj...4RjU...`, `GameViewerServer.exe @ RVA 0x017257a0`, `fileoff = 0x01723fa0`；`GameViewer.exe @ RVA 0x042d50c0`；亦內嵌於 `GameViewerService.exe @ 0x006068d0`、`GameViewerLauncher.exe @ 0x007eb480`、`uuyc-cli.exe @ 0x00971d10`）。
3. **`.slog` 二進位文件格式 L1 逐字節規範**（反彙編自 `streamer.dll` 文件頭生成器 `RVA = 0x00d295c0..0x00d2985f`、RSA 封裝器 `0x00d28e80`、zlib 壓縮器 `0x00d29420`、記錄加密器 `0x00d29860..0x00d2a280` 與 AES-GCM 引擎 `0x00d29130`；**所有多字節整數均為 Big-Endian `u16_be` / `u32_be` / `u64_be`**）：

#### 表 4.2-A：`.slog` 文件頭佈局（總長 `24 + key_id_len + 384` 字節：`streamer` 為 `428 B`，宿主為 `430 B`）

| 偏移 | 長度 | 類型 | 取值 / 計算規則 | L1 指令依據 (`streamer.dll`) |
|---|---:|---|---|---|
| `+0x00` | `8 B` | `char[8]` | **`"SLOG\r\n\x1a\n"`** (`53 4C 4F 47 0D 0A 1A 0A`) | `0x00d296e8` 載入 `.rdata RVA 0x012161e0` (`fileoff 0x012149e0`) |
| `+0x08` | `2 B` | `u16_be` | `0x0001` (`version = 1`) | `0x00d296fd` -> `0x00d28dc0` (`shr ax, 8` 大端寫入) |
| `+0x0A` | `2 B` | `u16_be` | `0x0001` (`cipher_suite = 1`: RSA-OAEP-SHA256 + AES-256-GCM) | `0x00d2970a` -> `0x00d28dc0` |
| `+0x0C` | `2 B` | `u16_be` | `header_total_len` (`0x01AC = 428` 或 `0x01AE = 430`) | `0x00d296c5`: `wrapped_len(384) + 0x18 + key_id_len` |
| `+0x0E` | `2 B` | `u16_be` | `key_id_len` (`0x0014 = 20` 或 `0x0016 = 22`) | `0x00d29722` |
| `+0x10` | `2 B` | `u16_be` | `wrapped_key_len = 0x0180` (`384 B`) | `0x00d2972e` |
| `+0x12` | `2 B` | `u16_be` | `reserved = 0x0000` | `0x00d29740` |
| `+0x14` | `4 B` | `uint8_t[4]` | `nonce_prefix[4]`（`RAND_bytes` 生成的 4B 會話隨機前綴） | `0x00d29679` & `0x00d2974e` |
| `+0x18` | `K B` | `char[K]` | `key_id` 明文（`"streamer-log-2026-08"` 或 `"nrd-client-log-2026-08"`） | `0x00d29760` |
| `+0x18+K` | `384 B` | `uint8_t[384]` | **`RSA-3072-OAEP(MD=SHA-256, MGF1=SHA-256)`** 封裝的 `32 B` `session_key` | `0x00d28ec1..0x00d28f34` (`RSA_PKCS1_OAEP_PADDING=4`, `EVP_sha256()`) |

*(文件頭生成完畢後，`0x00d297a8..0x00d297ea` 立即計算 `header_sha256 = SHA-256(file_header[0..header_total_len])` (`32 B`) 緩存於上下文 `[ctx + 0x3c..+0x5b]`，綁定後續每一條日誌記錄！)*

#### 表 4.2-B：`.slog` 單條加密日誌記錄佈局（緊接文件頭順序追加，單條明文上限 `64 MiB`）

| 記錄內偏移 | 長度 | 類型 | 字段語義與密碼學綁定規則 |
|---|---:|---|---|
| `+0x00` | `8 B` | `u64_be` | `seq_no`：從 `0` 開始嚴格遞增的 64 位大端記錄序號（`0x00d2a257: inc qword ptr [ctx+0x60]`） |
| `+0x08` | `1 B` | `uint8_t` | `reserved_0 = 0x00` |
| `+0x09` | `1 B` | `uint8_t` | `is_compressed`：`0x01` 表示明文先經 **zlib `compress2(..., level=1)`** 壓縮（僅當壓縮後長度 `<` 原長時置 `1`，見 `0x00d29538`）；`0x00` 表示未壓縮原始 UTF-8 |
| `+0x0A..+0x0B` | `2 B` | `uint8_t[2]` | `reserved_1 = 0x00 0x00` |
| `+0x0C` | `4 B` | `u32_be` | `payload_len` (`N`)：壓縮後明文（即緊隨其後的 AES-GCM 密文主體，不含 16B Tag）字節數 |
| `+0x10` | `4 B` | `u32_be` | `raw_uncompressed_len`：原始未壓縮日誌行字節數 |
| `+0x14` | `N B` | `uint8_t[N]` | **`AES-256-GCM` 密文**（Key = `session_key[32]`；**12B Nonce = `nonce_prefix[4] \|\| u64_be(seq_no)`**；**52B AAD = `header_sha256[32] \|\| record_header[0..19]`**） |
| `+0x14+N` | `16 B` | `uint8_t[16]` | **`AES-256-GCM` 認證標籤 (`Tag[16]`)**（防止任何記錄被篡改、重排、截斷頭或跨文件拼接） |

### 4.3 Windows 本地配置、註冊表與機器級 DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`) 憑證保護

1. **文件系統與註冊表持久化路徑矩陣**（逆向自 `product_data_root.cpp @ RVA 0x003d2170 / 0x0028c230`、環境變量解析器 `RVA 0x00e051d0..0x00e059f7`、`product_settings.cpp @ 0x0186eca0`、`business_data.cpp @ 0x0171f170`、`login_model.cpp`）：
   - **`%PROGRAMDATA%\Netease\GameViewer\`**（默認 `C:\ProgramData\Netease\GameViewer\`，由 `SYSTEM` 服務 `GameViewerService.exe` / `GameViewerServer.exe` 與桌面端共享的機器級數據根，帶 `business_data_acl` 自定義 DACL）：
     - `config.ini` / `user_info.ini`（`[General]` 節）：存放機器設備標識與登錄態 **`deviceId_v2`**、**`token_v2`**、**`userId_v2`**（以及兼容遷移前的舊鍵 `deviceId`、`token`、`userId`）、`uuid`、`auto_run`、`Channel`、`LastChannel`。
     - `user_setting.ini`（`[global]` 節）：存放 `lite_punch_enabled`（輕量打洞開關）、`auto_lock`（斷開自動鎖屏策略）。
     - `proxy_config.ini`：企業代理服務器地址與經 DPAPI 加密的代理密碼。
     - `global_config.ini`：`LanguageOption` / `global_language`。
     - 日誌目錄：`ServerLog\*.slog`、`ServiceLog\*.slog`、`LauncherLog\*.slog`、`UpgradeLog\*.slog`。
   - **`%APPDATA%\Netease\GameViewer\` & `%LOCALAPPDATA%\Netease\GameViewer\`**（當前登錄 Windows 用戶級配置、UI 偏好與緩存）：
     - `user_device_preference_store.cpp` / `cloud_device_preference_store.cpp` / `safe_lock_preference_store.cpp` / `keyboard_shortcut_store.cpp`：按遠程設備保存畫質、幀率、HDR、鼠標模式、安全鎖偏好 (`hard_lock` / `client_lock` / `auto_lock_on_remote_assist`) 與快捷鍵 `.ini` / `.json` 緩存；
     - `ClientLog\*.slog`、Sentry Crashpad 崩潰庫 `settings.dat` 與 `fcount.data`。
   - **Windows 註冊表鍵**：
     - `HKLM\SOFTWARE\Netease\GameViewerSetup`（安裝根目錄、渠道號 `LastChannel`、卸載與升級元數據）
     - `HKCU\Software\Netease\GameViewer` & `HKCU\Software\Netease\GameViewerServer`（文件接收目錄 `FileRecvPath`、用戶會話狀態）
     - `HKCU\SOFTWARE\Netease\%s\login\%s`（`GameViewer.exe` `login_model.cpp @ RVA 0x0411b640` 多實例/用戶登錄態鏡像）
     - `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`（開機自啟項）
2. **憑證加密原語：機器級 DPAPI (`dwFlags = 0x5`) + Base64**：
   - 對 `GameViewerServer.exe` 的 `business_data_encrypt`（`RVA = 0x00188b60..0x00188d90`）、`business_data_decrypt`（`RVA = 0x00188730..0x00188a84`）及其底層 DPAPI 封裝 **`RVA = 0x0027b060..0x0027b1ff`**（`fileoff = 0x0027a460`）反彙編確認：
     - 在 `RVA = 0x0027b116..0x0027b123` 處執行 `mov esi, 1; mov eax, 5; cmp r14d, esi; cmove esi, eax`，當 `scope_mode == 1`（`business_data_encrypt` 於 `0x0027b2ae` 固定傳入 `edx = 1`）時，向 `CRYPT32.dll!CryptProtectData` 傳入 **`dwFlags = 0x00000005`（`CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE`）**，`pOptionalEntropy = NULL`（而 `proxy_config.ini` 封裝 `RVA = 0x004bf6c0` 同樣使用 `dwFlags = 0x5`，但支持傳入自定義 `pOptionalEntropy`）。
     - `CryptProtectData` 輸出的二進位 DPAPI `DATA_BLOB` 隨後在 `RVA = 0x00188d32`（`call 0x140005961`）編碼為 **Base64 字符串**，寫入 `token_v2` / `userId_v2` / `deviceId_v2`。
   - **跨平台安全模型對比**：
     - iOS 端將 `Authorization` Token 存入受硬件 SEP 保護的 iOS Keychain，並用 `CryptoKit.AES.GCM`（Keychain 256-bit Key + UID AAD）保護會員權益快照，但把整個 `UserInfo` 與設備列表明文落在無密鑰的 `MMKV` 中；
     - Windows 端為了讓運行在 `NT AUTHORITY\SYSTEM` (Session 0) 的 `GameViewerServer.exe` 與運行在普通桌面用戶會話的 `GameViewer.exe` 共享同一套無人值守遠控登錄憑證，必須選用 **`CRYPTPROTECT_LOCAL_MACHINE`**。這意味著該憑證綁定當前 Windows 主機的 `DPAPI_SYSTEM` 機器主密鑰（拷貝到其他電腦無法解密），但在本機範圍內依賴 `%PROGRAMDATA%\Netease\GameViewer` 的文件系統 ACL (`business_data_acl`) 阻擋非授權本地進程讀取並調用 `CryptUnprotectData` 解密。

---

## 5. Frida 動態插樁 Hook 靶點與離線取證速查表

> **ASLR 提示**：以下 `RVA` 均相對於各 PE 模塊運行時實際加載基址 `Module.findBaseAddress("<module>")`（Frida 中請使用 `base.add(RVA)`，切勿直接硬編碼默認 `ImageBase`）。Windows x64 調用約定前四個整數/指針參數依次為 `rcx, rdx, r8, r9`。

### 5.1 `streamer.dll` (`streamer/V4.16.1`, `20,453,368 B`) 高價值 Hook 靶點

| 觀測目標 | 導出名 / 內部函數語義 | `RVA` | `FileOff` | 參數簽名 / 插樁提取要點 |
|---|---|---|---|---|
| C ABI 主控端入口 | **`ExchangeControllerInterface`** (Export `Ord 3`) | `0x00a2a950` | `0x00a29d50` | `const Controller* (const ControllerCallback* cb)`：`rcx` 為宿主傳入的 18 槽回調表，返回值 `rax` 為 21 槽 `Controller*` |
| C ABI 被控端入口 | **`ExchangeControlledInterface`** (Export `Ord 2`) | `0x00a2a9e0` | `0x00a29de0` | `const Controlled* (const ControlledCallback* cb)`：`rcx` 為宿主傳入的 16 槽回調表，返回值 `rax` 為 23 槽 `Controlled*` |
| 引擎動態配置注入 | `Controller::UpdateConfig` / `Controlled::UpdateConfig` | `0x00a2d6f0` / `0x00a2e0a0` | `0x00a2caf0` / `0x00a2d4a0` | 攔截宿主下發的完整 `config_json`（含 TURN/信令憑證、`x-report-token` 與動態探測簽名密鑰） |
| 4 條業務 DataChannel 發送 | `Controller::Send{Control,Text,Binary,File}Data` | `0x00a2d450` / `0x00a2d4a0` / `0x00a2d4f0` / `0x00a2d540` | `0x00a2c850..0x00a2c940` | 在進入 KCP / QUIC 封裝前直接捕獲明文 `gv_pb` Protobuf、57B `DataBuffer` 與 16B `"TERM"` 幀（被控端 `Controlled` 對應 `0x00a2dd70..0x00a2de60` 槽 `8..11`） |
| P2P QUIC 握手與流發送 | `QuicConnectionInternal::InitSettings` / `QuicTransport::SendData` | `0x00530d1e` / `0x003714b6` | `0x0053011e` / `0x003708b6` | 觀測 BBR 參數與 `[u32_be len(N+4)] + payload + [u16_le sid] + [u16_le type]` 明文流幀 |
| P2P QUIC 單端口收包分流 | `QuicTransport::OnReadPacket` | `0x0036faa0` | `0x0036eea0` | 觀測 ICE/STUN 與 QUIC Long/Short Header（含 v1 / v2 Early Initial 緩存）分流 |
| Mix-KCP + RS-FEC 啟動與編解碼 | `DcKcpTransport::Start` / `'V'` 編碼 / `'W'` 反饋 | `0x0052a5ee` / `0x0073716b` / `0x00737288` | `0x005299ee` / `0x0073656b` / `0x00736688` | 驗證 `conv=0x00023356`、CM256 冗餘塊生成與自適應丟包率查表 (`0x00737ff7`) |
| 進程外硬編解碼探測器調度 | `CodecDetector::RunBatchProbe` | `0x00a7aa90` | `0x00a79e90` | 觀測 `--batch` 子進程命令行與 `RESULT,%d,%d,%d,%d,%d,%d` 硬件能力矩陣 |
| `.slog` 加密日誌明文截獲 | `EncryptedLogSink::EncryptRecord` | `0x00d29860` | `0x00d28c60` | `r8` 為 `std::string_view*` 原始未壓縮 UTF-8 日誌明文（在進入 zlib + `AES-256-GCM` 之前直接落盤明文！） |

### 5.2 `GameViewerServer.exe` / `GameViewer.exe` 控制面與憑證 Hook 靶點

| 模塊名 | 內部函數語義 | `RVA` | `FileOff` | 插樁與離線分析用途 |
|---|---|---|---|---|
| `GameViewerServer.exe` | `service_util::buildCommonXParamHeaders` | `0x00c3ca70` | `0x00c3be70` | 觀測 `X-Param-PLAT="1"`、`X-Param-PKGN`、`X-Param-device-id` 等全套公共頭生成 |
| `GameViewerServer.exe` | `service_util::request_sign` / `plugin_request_sign` | `0x00c3f1f0` / `0x00c3e240` | `0x00c3e5f0` / `0x00c3d640` | 觀測 `HMAC-SHA256` 簽名前的完整 Canonical String 與輸出 `X-Param-SIGN` |
| `GameViewerServer.exe` | `NrdHttpManager::verifyResponseSignature` | `0x00b97540` | `0x00b96940` | 觀測 11 個敏感端點的 `RSA-2048` 響應頭 `X-Param-Sign` / `X-Param-Nonce` 校驗過程 |
| `GameViewerServer.exe` | `business_data::encryptValue` / `decryptValue` | `0x00188b60` / `0x00188730` | `0x00187f60` / `0x00187b30` | 觀測 `user_info.ini` / `config.ini` 中 `token_v2`、`userId_v2`、`deviceId_v2` 解密後的明文憑證 |
| `GameViewerServer.exe` | `dpapi::protectBytes` (`dwFlags = 0x5`) | `0x0027b060` | `0x0027a460` | 統一攔截所有 `CRYPTPROTECT_LOCAL_MACHINE` 機器級 DPAPI 加解密調用 |
| `GameViewerServer.exe` | `security_win::verifyPeerExecutable` | `0x01726a30` *(源路徑引用)* | `0x01725230` | 用戶態進程間 Authenticode / Catalog 簽名校驗點 |

### 5.3 離線工件魔數與快速識別速查

| 離線工件類型 | 典型路徑 | 首字節魔數 / 特徵 | 解析與驗證方法 |
|---|---|---|---|
| 內核白名單簽名信封 (`.sig`) | `GameViewerServer.exe.sig`、`drivers\DriverHelper.exe.sig` (`136 B`) | `84 00 00 00` (`u32_le = 132`) + `66B r` + `66B s` | 計算目標 `.exe` 完整 `SHA-512`，使用 `uuycinput.sys @ fileoff 0x52d0` 的 `ECS5` P-521 公鑰驗簽 |
| 混合加密日誌 (`.slog`) | `%PROGRAMDATA%\Netease\GameViewer\*Log\*.slog`、`%APPDATA%\...\ClientLog\*.slog` | `53 4C 4F 47 0D 0A 1A 0A` (`"SLOG\r\n\x1a\n"`) | `+0x08` 讀取 `ver=1, suite=1, hdr_len, kid_len, wrap_len=384`；無 RSA-3072 私鑰時可解析全部記錄元數據（`seq_no`、`is_compressed`、`payload_len`、`raw_uncompressed_len`），實時明文由 Frida Hook `0x00d29860` 獲取 |
| 機器級 DPAPI 憑證 (`*_v2`) | `%PROGRAMDATA%\Netease\GameViewer\user_info.ini` / `config.ini` | Base64 解碼後以 `01 00 00 00 D0 8C 9D DF 01 15 D1 11 8C 7A 00 C0 4F C2 97 EB` 開頭 | 在原主機具有該文件讀取權限的上下文中調用 `CryptUnprotectData(..., CRYPTPROTECT_UI_FORBIDDEN)` 即可離線還原明文 |
