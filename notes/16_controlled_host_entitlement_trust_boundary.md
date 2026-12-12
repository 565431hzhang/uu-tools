# 16 — 被控宿主 `GameViewerServer.exe` `ControllerUserEntitlementState` 权限状态机与 RPC 执行矩阵（Phase 7 / `WI-026`）

- **分析对象**：
  - Windows 被控端核心服务进程：`scratch/win_extract/$_38_/GameViewerServer.exe`（产品版本 `4.50.0.6652`，默认 `ImageBase = 0x140000000`，`.text FileOff = RVA - 0xC00`，`.rdata FileOff = RVA - 0x1800`）
  - iOS 主控端对照基线：`scratch/ipa_extract/Payload/nrd-ios-client.app/nrd-ios-client`（版本 `4.50.1` build `213`，详见 `notes/07_deeplink_rpc_and_storage_internals.md` 与 `notes/08_p2p_quic_and_media_pipeline.md`）
  - 权威线格式定义：`notes/gv_pb.proto`（`ConnectOptions` Tags `13..14`、`RpcRequest` Tag `30` `UserEntitlementSyncRequest`）

---

## 1. 真机现象归因与双端权限处理架构对比

在个人证书重签安装 iOS `4.50.1` 客户端并登录非会员账号连接 Windows `4.50.0.6652` 被控主机时，`30帧 / 高清 8M / 常规 (4:2:0)` 远控串流工作正常，而画质面板中的 **`60/90/144帧 VIP`、`超清 14M / 原画 30M VIP`、`真彩 VIP`** 处于锁定状态。静态溯源表明：重签名与 Entitlements 完全有效，UI 锁定由 **iOS 主控端本地 `MemberPermissionCenter` 门控** 与 **iOS 硬件着色器 `4:2:0` 渲染边界** 决定；而在被控宿主 `GameViewerServer.exe` 一侧，权限状态机采用了与主控端截然不同的处理路径。

```mermaid
flowchart LR
    subgraph Cloud["控制面 REST (api.nrd.nie.163.com)"]
        API["GET /api/v1/member/entitlements<br/>RSA-2048 响应签名 + current_server_time"]
    end

    subgraph Controller["iOS 主控端 (nrd-ios-client 4.50.1)"]
        VER["RSAResponseSignatureVerifier<br/>RSA-2048 PKCS#1 v1.5 + Nonce + 单调时钟<br/>Keychain AES-GCM (UID AAD)"]
        UI["MemberPermissionCenter + 画质 UI 门控<br/>非 VIP 锁定 60/90/144FPS、14M/30M、真彩<br/>MTLB @ 0x10214df28 仅含 SDR 4:2:0 着色器"]
        API --> VER --> UI
    end

    subgraph Wire["P2P DataChannel (gv_pb 明文 Protobuf 字段)"]
        CO["ConnectOptions (Tag 13/14)<br/>UserEntitlementSyncRequest (RpcRequest Tag 30)<br/>明文 JSON entitlement_data"]
        RPC["FpsSettingRequest (Tag 3)<br/>VideoQualitySettingReqeust (Tag 4)<br/>CaptureSettingRequest (Tag 2)"]
        UI --> CO
        UI --> RPC
    end

    subgraph Host["Windows 被控宿主 (GameViewerServer.exe 4.50.0.6652)"]
        STATE["ControllerUserEntitlementState (VideoSession+0x2b8)<br/>updateFromJson @ 0x140442120 (nlohmann::json)<br/>无 RSA/HMAC 验签 · 无服务端二次拉取"]
        FREE["fallbackToBuiltInFree @ 0x140441fa0<br/>buildBuiltInFreeFeature @ 0x140af7ab0<br/>fallback_policy=fail_open (23 项无上限/默认允许)"]
        ENF["宿主侧 12 处 lookup 调用点<br/>覆盖 Auto 画质 / 副屏 / 同步态虚拟屏&隐私屏 / 文件限速<br/>显式 FPS / 显式画质 / 桌面码率仅受硬件与本机设置约束"]
        CO --> STATE
        STATE -->|"空串 / 非法 JSON / 异常时间戳"| FREE
        STATE --> ENF
        FREE --> ENF
        RPC --> ENF
    end
```

### 1.1 主控端与被控宿主权限处理机制对比

| 维度 | iOS 主控端 (`nrd-ios-client 4.50.1`) | Windows 被控宿主 (`GameViewerServer.exe 4.50.0.6652`) |
|---|---|---|
| 权限源获取 | 主动请求 `GET /api/v1/member/entitlements` | 不请求控制者权限 REST 接口；仅接收主控端通过 DataChannel 发送的 `entitlement_data` 字符串 |
| 密码学校验 | `RSAResponseSignatureVerifier` 校验 `RSA-2048` 响应签名、请求 `Nonce` 与 `clock_gettime` 单调时钟（`notes/07` §3–§4） | 无密码学验签：`updateFromJson`（`0x140442120`）直接调用 `nlohmann::json::parse` 解析明文 JSON |
| 本地存储 | `CryptoKit.AES.GCM` + Keychain 随机密钥 + UID `AAD` 绑定 | 内存对象 `VideoSession + 0x2b8`（会话级生命周期） |
| 缺省/异常回退 | 验签失败或无缓存时保持免费档 UI 门控 | `fallback_policy=fail_open`：空字符串、解析失败或无有效周期时回退 `built_in_free`（`0x140af7ab0`），23 项特性均置为无上限或 `true` |

### 1.2 被控宿主未调用 `/api/v1/member/entitlements` 的静态穷举证明

1. **字符串与全局对象定位**：
   - `.rdata` 字符串 `"/api/v1/member/entitlements"` 位于 `RVA 0x18311f0`（`VA 0x1418311f0`），仅被动态初始化函数 `0x140159090` 构造为全局 `std::string`（`.bss RVA 0x1f98d00`）。
2. **全映像交叉引用穷举**：
   - 除初始化器 `0x140159090` 外，全映像唯一引用 `.bss 0x1f98d00` 的函数为 `RVA 0xb7af40`（编译自共享业务库 `src\shared\business\business_api\nrd_business.cpp`，日志锚点 `"GET /api/v1/member/entitlements"`）。
   - 对全 `.text` 段（含 `0x1000..0x8FFFF` 全部 `45,683` 个 MSVC ILT `E9 <rel32>` 跳板）扫描指向 `0xb7af40` 或其跳板的 `E8`/`E9` 相对调用，并在全 `.rdata` 段扫描 `0x140b7af40` 虚表函数指针，结果均为 **0 处调用者**（系与主控端 `GameViewer.exe` 共用静态库带入的未引用代码）。
3. **唯一数据入口（2 处 DataChannel 入口）**：
   - 被控端权限状态机源码路径为 `src\server_core\business\video\controller_user_entitlement_state.cpp`（`.rdata RVA 0x17437e0`），实例内嵌于 `host::VideoSession + 0x2b8`。
   - 更新入口 `VideoSession::onEntitlementSyncData`（`RVA 0x461c90..0x461ee9`，ILT `0x7455`）在全程序中**仅有 2 处调用点**：
     1. `VideoSession::handleConnectOptions`（`RVA 0x4571e0`，调用点 `0x1404574b1`）：读取建连首包 `ConnectOptions.entitlement_data`（Tag `13`）与 `ConnectOptions.current_server_time`（Tag `14`）。
     2. `VideoModule` RPC 分发函数（`RVA 0x477630`，调用点 `0x1404777ef`）：处理 `RpcRequest.which == 30`（`0x1e`，`UserEntitlementSyncRequest`：`string entitlement_data = 1; int64 current_server_time = 2;`），处理完毕后回传 `UserEntitlementSyncResponse`（`RpcResponse` Tag `27`）。

---

## 2. `ControllerUserEntitlementState` 状态机、23 项权限表与 `built_in_free` 回退规格

### 2.1 核心方法与单调时钟锚定（`.pdata` 精确边界）

| 函数职责 / 还原符号 | `.pdata` RVA 范围 | ILT 跳板 | 关键行为与二进制证据 |
|---|---|---|---|
| `ControllerUserEntitlementState::ctor` | `0x440360..0x44042e` | `0x472f8` | 初始化互斥锁与红黑树映射，默认调用 `fallbackToBuiltInFree` |
| `ControllerUserEntitlementState::nowServerTime` | `0x4404a0..0x44053a` | `0x1fe06` | 以传入的 `current_server_time` 为基准叠加本机 `GetTickCount64` 毫秒差值计算当前时间 |
| `ControllerUserEntitlementState::lookup` | `0x440d30..0x441068` | `0x4ab7e` | 若 `source == built_in_free (1)` 直接委派 `0xaf7ab0`；否则按 `nowServerTime` 在该特性 `periods` 数组中选取当前生效周期约束 |
| `ControllerUserEntitlementState::isFeatureAllowed` | `0x441ba0..0x441c4a` | `0x1c11b` | 调用 `lookup(id)`：仅当命中显式 `BoolConstraint == false` 时返回 `0`，未配置、无活跃周期或其他类型均返回 `1 (true)` |
| `ControllerUserEntitlementState::fallbackToBuiltInFree` | `0x441fa0..0x44210d` | `0x2a522` | 清空服务端特性树，置 `source = 1 (built_in_free)`，打印 `"source=built_in_free fallback_policy=fail_open"` |
| `ControllerUserEntitlementState::updateFromJson` | `0x442120..0x442ee4` | `0x37d26` | 调用 `nlohmann::json::parse`（`0xdb4e60`）解析顶层 `"features"` 对象，逐项调用 `parseFeaturePeriods`（`0xafaa20`：解析 `"periods"` 内的 `"start_time"`、`"end_time"`、`"grant_type"`、`"limit"`） |
| `mapFeatureKeyToId` | `0xaf5080`（叶函数） | `0x4e7d8` | 线性扫描 `.rdata 0x1825170..0x1825398` 的 23 项静态特征表，将 JSON 键名映射为枚举 `ID 0..22` |
| `buildBuiltInFreeFeature` | `0xaf7ab0..0xaf7cc4` | `0x41eac` | 基于 `0xaf7cac` 索引表与 `0xaf7c94` 6 分支跳转表构造 `built_in_free` 回退权限对象 |

### 2.2 `updateFromJson` 触发 `fallbackToBuiltInFree` 的四类条件

在 `updateFromJson`（`0x140442120`）中，以下任一条件会调用 `fallbackToBuiltInFree`（`0x140441fa0`）切入 `built_in_free` 状态：
1. **`empty_data`（`0x140442166`）**：`entitlement_data` 长度为 `0`，调用 `fallbackToBuiltInFree` 后返回 `al = 1`。
2. **`invalid_server_time`**：传入 `current_server_time <= 0`。
3. **`invalid_json`**：`nlohmann::json::parse` 抛出语法异常或根节点非 JSON Object。
4. **`missing_features` / `empty_features`**：缺少 `"features"` 字典或解析后无任何已知特性项。

### 2.3 23 项权限主表（`.rdata 0x1825170..0x1825398`）与 `built_in_free` 逐分支默认值

静态表位于 `.rdata RVA 0x1825170`，共 23 项，每项 `24 Bytes`（`{uint32 feature_id, uint32 pad, const char* key_ptr, uint64 key_len}`）。在 `built_in_free` 模式下，`0x140af7ab0` 按 `byte [0x140af7cac + id]` 分发至 6 个构造分支：

| ID | JSON 特性键名 (`key`) | 字符串 RVA | `0xaf7cac` 分支 | 约束变体类型 (`limit` 结构) | `built_in_free` (`0xaf7ab0`) 实际构造值 |
|---:|---|---|---:|---|---|
| `0` | `screen_quality` | `0x18253b8` | Case `0` (`0xaf7b16`) | `QualityConstraint` (`optional<vector<string>> quality`：`fast=1, general=2, hd=3, bluray=4` @ `0x1743f00`) | `allowed_qualities = std::nullopt`（无画质档位上限） |
| `1` | `screen_refresh_rate` | `0x18253c8` | Case `1` (`0xaf7bd3`) | `RefreshRateConstraint` (`optional<vector<int>> fps`) | `allowed_fps = std::nullopt`（无帧率档位上限） |
| `2` | `screen_custom_bitrate` | `0x18253e0` | Case `2` (`0xaf7c00`) | `NumericLimitConstraint` (`optional<int64> max_bitrate`) | `has_value = 0` / `std::nullopt`（无自定义码率上限） |
| `3` | `keymapping` | `0x18253f8` | Case `3` (`0xaf7c58`) | 未配置占位 (`status = 1`) | `status = NotConfigured`（`isFeatureAllowed` 返回 `true`） |
| `4` | `device_keyboard` | `0x1825408` | Case `3` (`0xaf7c58`) | 未配置占位 (`status = 1`) | `status = NotConfigured`（`isFeatureAllowed` 返回 `true`） |
| `5` | `device_mouse` | `0x1825418` | Case `3` (`0xaf7c58`) | 未配置占位 (`status = 1`) | `status = NotConfigured`（`isFeatureAllowed` 返回 `true`） |
| `6` | `device_gamepad` | `0x1825428` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `7` | `multi_window` | `0x1825438` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `8` | `screensaver` | `0x1825448` | Case `5` (`0xaf7c1b`) | `ScreensaverConstraint` (`preset_ids`, `bool allow_custom`) | `preset_ids = std::nullopt`, `allow_custom = true` |
| `9` | `screen_wall` | `0x1825458` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `10` | `relay_connection` | `0x1825468` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `11` | `file_transport` | `0x1825480` | Case `2` (`0xaf7c00`) | `NumericLimitConstraint` (`optional<int64> max_total_speed`) | `has_value = 0` / `std::nullopt`（不限速） |
| `12` | `clipboard_file_transport` | `0x1825490` | Case `2` (`0xaf7c00`) | `NumericLimitConstraint` (`optional<int64> max_total_speed`) | `has_value = 0` / `std::nullopt`（不限速） |
| `13` | `international_connect` | `0x18254b0` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `14` | `multi_channel` | `0x18254c8` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `15` | `screen_true_color` | `0x18254d8` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `16` | `screen_hdr` | `0x18254f0` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `17` | `screen_virtual` | `0x1825500` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `18` | `second_screen` | `0x1825510` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `19` | `screen_super` | `0x1825520` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `20` | `privacy_enhanced` | `0x1825530` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `21` | `viewing_mode` | `0x1825548` | Case `4` (`0xaf7c47`) | `BoolConstraint` (`bool allowed`) | `allowed = true` |
| `22` | `port_mapping` | `0x1825558` | Case `2` (`0xaf7c00`) | `NumericLimitConstraint` (`optional<int64>`) | `has_value = 0` / `std::nullopt` |

---

## 3. 被控宿主 RPC / `Setting` 实际执行矩阵与物理硬件解码边界

全 `GameViewerServer.exe` 中对 `ControllerUserEntitlementState::lookup`（`RVA 0x440d30` / ILT `0x4ab7e`）的调用共计 **12 处**，各设置路径的实际执行逻辑如下：

| 业务能力 / RPC 消息 (`gv_pb.proto`) | 被控宿主处理函数 (RVA) | 是否查询 `ControllerUserEntitlementState` | 实际约束条件与二进制反汇编结论 |
|---|---|---|---|
| **显式帧率设置** `FpsSettingRequest` (`RpcRequest` Tag `3`: `FPS_60/90/144`) | `0x476269` -> `VideoSession::setCaptureFps` (`0x45e870`) -> `VideoCaptureSettings::validateAndClampFps` (`0x54b1d0`) | 否（未查 `ID 1`） | `0x54b1d0` 仅将请求帧率钳制于 **被控显示器物理刷新率**（`[rdx+0x38]`）及 **编解码器硬件上限**（`[r13+0xc0..0xc8]`，超限返回 `-3` `0xfffffffd`） |
| **显式画质档位设置** `VideoQualitySettingReqeust` (`RpcRequest` Tag `4`: `HD/Bluray/Auto`) | `0x47629f` -> `setCaptureFrameQuality` (`0x45f000`) -> `applyCaptureParams` (`0x45c810`) | 仅 `Auto` 档查询 `ID 0` | 在 `0x14045cbf8` 处判断 `cmp dword [rax+0x2c], 0`（内部 `Auto` 档）：非 `Auto` 档（显式请求 `HD` / `Bluray` / `Custom`）跳过 `0x4595d0` (`resolveAutoQualityEntitlementLimit`) |
| **综合采集与自定义码率 / 真彩 / HDR** `CaptureSettingRequest` (`RpcRequest` Tag `2`) | `0x475fe0` -> `setCaptureConfigEx` (`0x45da50`) / `capture_params_apply` (`0x454af0`) | 桌面模式 (`CT_DESKTOP`) 未查 `ID 2/15/16` | 查询 `ID 0, 1, 2, 15` 的 `0x45a040`（`0x45af90`）仅在 `CT_SECOND_SCREEN`（副屏模式 `0x462c80`）中被调用；常规桌面串流受被控本机 `BitrateSettingManager`（`0x5698d0`，`0..500 Mbps`）与编解码硬件能力 `0x54d130` 约束 |
| **虚拟屏 / 超清屏 / 增强隐私屏** (`CreateVirtualDisplayRequest` Tag `12` / `EnterSuperScreenRequest` Tag `26` / `PrivateScreenSettingRequest` Tag `7`) | 同步态检查：`resolveDisplayRuntimePolicy` (`0x459c40`)<br/>RPC 执行：`0x4659e0` / `0x4662b0` / `0x467b80` | 建连与权限同步时检查 (`ID 17, 19, 20, 8`) | `0x459c40` 在 `handleConnectOptions` (`0x4579c9`)、`onEntitlementSyncData` (`0x461e12`) 与会话恢复 (`0x451ba1`) 时检查并回收未授权显示模式；会中 RPC 处理函数 `0x4659e0`、`0x4662b0`、`0x467b80` 入口本身未重复调用 `isFeatureAllowed`（`0x467b80` 仅拦截 `rdp_active` `507` 与 `second_screen_active` `508`） |
| **文件传输与剪贴板文件限速** (`FileTransferFtpRequest` Tag `8` / `ClipboardRequest` Tag `9`) | 虚表方法 `0x3ee6e0..0x3f3dc0`（`.rdata 0x173e598 / 0x173e5e0`） | 是（查询 `ID 11` / `ID 12`） | 读取 `max_total_speed` 实施宿主侧吞吐限速（`built_in_free` 模式下为 `std::nullopt` 不限速） |
| **TCP 端口映射隧道** `PortMappingFrame` (`Message` Tag `27`) | `PortMappingService::onFrame` (`0x65e9a0`) | 否（全程序 0 处 `lookup(22)`） | `ID 22` `port_mapping` 仅登记于 23 项主表，`PortMappingService` 未查询该状态机 |

### 3.1 iOS `v4.50.1` 客户端「真彩 (`ChromaFormat_444`)」的物理硬件解码边界

1. 如 `notes/08_p2p_quic_and_media_pipeline.md` §3 与 `notes/12_windows_ios_protocol_and_crypto_parity.md` §1 所证，iOS `v4.50.1` 主程序仅内嵌唯一 Metal 着色器库 `MTLB @ 0x10214df28`，其中仅实现单套 SDR BT.601 Limited-Range **双平面（`NV12` 8-bit / `P010` 10-bit `4:2:0`）** 采样管线，且 `VideoToolBox` `IOSurface` 绑定写死双平面纹理。
2. 被控端 `VideoCaptureSettings::updateCodecCapabilities`（`0x14054d130`）在检测本地编码器支持 `ChromaFormat_444 (3)`（`[r13+0xd8] = encoder_supports_true_color`）后，会与主控端 `ConnectOptions.decoder_cap_list`（Tag `4`）求交集（`0x14054d3d2..0x14054d3e1` 校验 `[rdi+0x10] == ChromaFormat_444 (3)`）。iOS `v4.50.1` 硬解能力列表不包含 `ChromaFormat_444`。
