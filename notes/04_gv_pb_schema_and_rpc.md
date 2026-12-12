# 04 — `package gv_pb` 全量 Protobuf 协议重构与双轨 RPC 调度总线

- **目标二进制**：`Payload/nrd-ios-client.app/nrd-ios-client`（`46,957,792 B`，`arm64`，`UUID: ca76b1b7-9fd8-3f42-9e11-826ce910ab37`）
- **关联产物**：
  - 机器可读完整协议定义：`notes/gv_pb.proto`（`syntax = "proto3"; package gv_pb;`，`1,850` 行，已与 Windows 14 份内嵌 `FileDescriptorProto` 交叉校准至 0 偏差，含 `Client_LINUX = 5` 与 6 个 `proto3_optional` 字段）
  - 结构化反射与标签映射索引：`scratch/triage/gv_pb_schema_exact.json`
  - 确定性提取器脚本：`python -B scripts/export_gv_pb_proto.py`
- **证据等级**：全部消息字段类型、嵌套关系、Protobuf 线格式 Tag 编号、`oneof` 分支与枚举常量均由 `__TEXT.__swift5_fieldmd` 与 `__DATA` / `__DATA_CONST` 静态 `SwiftProtobuf._NameMap` 连续数组交叉核验（`L1` 直接二进制实证）。

---

## 1. 静态重构方法论与 100% 线格式标签还原验证

### 1.1 双源交叉提取机制（`__swift5_fieldmd` + `__DATA` `_NameMap`）

SwiftProtobuf 生成的编译期代码将消息反射结构与线格式字段号拆分存储在两个不同段中：

1. **类型拓扑与字段签名源（`__TEXT.__swift5_fieldmd` + `__TEXT.__swift5_typeref` + `LC_DYLD_CHAINED_FIXUPS`）**：
   - 遍历 `__TEXT.__swift5_fieldmd` 中所有前缀为 `nrd_ios_client.GvPb_` 的类型描述符，递归解析上下文描述符（`ContextDescriptor`）与 `DYLD_CHAINED_IMPORT_ADDEND64`（`imp_fmt = 3`，符号名偏移 `(val >> 32) & 0xFFFFFFFF`）外部类型导入表（`Swift.Int32`、`Swift.Int64`、`Swift.UInt32`、`Swift.UInt64`、`Swift.Bool`、`Foundation.Data`、`Swift.Array`、`Swift.Dictionary` 等）。
   - 对字段数较多、由 SwiftProtobuf 自动堆化的消息（含 `_storage: _StorageClass` 间接引用，如 `GvPb_CaptureSettingRequest`、`GvPb_FeatureFlag`、`GvPb_SystemMetrics`），自动合并其内部嵌套 `_StorageClass` 的真实存储字段。
2. **精确线格式 Tag 源（`__DATA_CONST` / `__DATA` 静态 `_NameMap` 字面量存储块）**：
   - Swift 编译器将 `static let _protobuf_nameMap: SwiftProtobuf._NameMap = [...]` 优化为静态 `_ContiguousArrayStorage` 块（主要分布于 `__DATA` `0x10280c000`–`0x1029f8000`）。
   - 每个存储块包含 `32 B` 数组头（`+0x10` 为元素数 `count`，`+0x18` 为 `capacity == 2 * count`），随后紧跟 `count` 个 `56 B`（`0x38`）元素槽位：
     - `+0x00`：`int64 wire_tag`（Protobuf 字段号或枚举整型常量值）
     - `+0x08`：`chained_ptr cstring_name`（指向 `__TEXT.__cstring` 中的原始 `.proto` `snake_case` 字段名或枚举项名）
     - `+0x10`：`uint64 byte_length`（UTF-8 字节长度）
   - 对 SwiftProtobuf 为规避保留字冲突追加的 `_p` 后缀（如 `hasSame_p` → `has_same`、`id_p` → `id`）归一化后做二分图精确匹配，还原出原始 `.proto` 的字段名与非连续字段编号。

### 1.2 重构覆盖率统计（`scripts/export_gv_pb_proto.py` 实测）

| 指标项 | 实测计数 | 核验结论 |
|---|---:|---|
| `GvPb_*` `__swift5_fieldmd` 记录总数 | **249** | 含顶层消息、嵌套消息、`_StorageClass`、`OneOf_*` 及枚举 |
| 独立 Protobuf `message` 定义数 | **178** | 含顶层与嵌套消息（已折叠内部 `_StorageClass` 辅助类） |
| 非空 `message` 精确命中 `_NameMap` 数 | **172 / 172 (100%)** | 其余 **6** 个均为 0 字段空消息（无字段故编译器不生成 `_NameMap`） |
| 独立 Protobuf `enum` 定义数 | **51 / 51 (100%)** | 全部 51 个枚举 100% 命中静态 `_NameMap`（含 `FileType { 0, 2, 3, 4 }` 等非连续枚举值） |
| `oneof` 联合体分支组数 | **15** | 包括顶层 `Message.which`（26 分支）、`RpcRequest.which`（29 分支）、`RpcResponse.which`（25 分支） |

6 个确认无字段的空消息结构及其 `__swift5_fieldmd` 虚拟地址如下：
- `CheckEnvReq`（`0x1024e5744`）
- `ClipboardFormatListResponse`（`0x1024e7688`）
- `QuickLaunchScanRequest`（`0x1024e56e4`）
- `QuitSuperScreenRequest`（`0x1024e5570`）
- `TerminalSessionChanged`（`0x1024c9290`）
- `UpdateScreenSaverRequest`（`0x1024e5728`）

---

## 2. 顶层信封 `gv_pb.Message` 与 WebRTC DataChannel 承载拓扑

### 2.1 五条 WebRTC DataChannel 与 `SentProtoBufMessageChannel` 映射

在原生 C++ 引擎的 PeerConnection 通道创建函数（`0x1015a9a58`–`0x1015aa200`）中，客户端按固定顺序初始化 5 条命名 DataChannel，并分别绑定独立的 `webrtc::DataChannelObserver` 状态与消息回调实例：

| DataChannel 名称 (`__cstring` 地址) | C++ 创建点 | C++ Observer 构造点 | Swift `SentProtoBufMessageChannel` (`0x1024da5f8`) | 承载负载与职责 |
|---|---|---|---|---|
| `CONTROL_DATA_CHANNEL` (`0x10239f288`) | `0x1015a9ac8` | `0x1015c67e0` | `.control` | 高频低延迟键鼠/多点触控/手柄二进制控制帧（可选 KCP+RS-FEC 无序封装）及控制类 `gv_pb.Message` |
| `TEXT_DATA_CHANNEL` (`0x10239f924`) | `0x1015a9c44` | `0x1015c7030` | `.text` | **默认主业务信令与 `PbRpcManager` RPC 通道**，承载序列化 `gv_pb.Message` |
| `STREAMER_DATA_CHANNEL` (`0x10239f9ca`) | `0x1015a9da4` | `0x1015c8964` | （C++ 引擎内部独占） | 原生 `libstreamer` 内部 JSON QoS / 码率自适应 / RTT 探测帧，不暴露给 Swift `SentProtoBufMessageChannel` |
| `FILE_DATA_CHANNEL` (`0x10239fa23`) | `0x1015a9f48` | `0x1015c7880` | `.file` | 跨端文件传输（FTP / FTP2 滑动窗口分块确认与断点续传）及剪贴板大文件流 |
| `BINARY_DATA_CHANNEL` (`0x10239f975`) | `0x1015aa0c0` | `0x1015c80d0` | `.binary` | 二进制大负载扩展帧（端口映射 `PortMappingFrame`、终端数据流与图标二进制响应） |

### 2.2 顶层帧 `gv_pb.Message`（`fieldmd @ 0x1024dad44`, `_NameMap @ 0x10298dd78`）

所有经由 `.text` / `.control` / `.file` / `.binary` 通道收发的业务 Protobuf 帧均统一封装为 `gv_pb.Message`，由单调递增序号 `seq = 1`、毫秒时间戳 `timestamp = 2` 及 26 分支 `oneof which`（Tag `3..28`）组成：

| Wire Tag | 字段名 (`snake_case`) | 消息类型 | 方向与子系统归属 |
|---:|---|---|---|
| `1` | `seq` | `int64` | 帧级递增序列号 |
| `2` | `timestamp` | `int64` | 发送端时间戳 |
| `3` | `simple_action` | `SimpleAction` | 快捷系统控制（锁屏、静音、任务管理器、组合热键、注销/关机等） |
| `4` | `launch_app` | `LaunchApp` | 远端桌面应用快速启动（`dapp_id`, `target_path`, `args`, `app_key`） |
| `5` | `show_app` | `ShowApp` | 激活或前置指定远端窗口 |
| `6` | `mumu_operate` | `MumuOperate` | MuMu 安卓模拟器多开列表、启停/克隆与性能分辨率设置 |
| `7` | `screens` | `ScreenSources` | 被控端物理/虚拟显示器拓扑列表与当前激活屏幕同步 |
| `8` | `capture_change` | `CaptureChange` | 采集源切换（桌面 / 单窗口 / MuMu / Hook / 全局） |
| `9` | `capture_config` | `CaptureConfig` | 采集参数下发 |
| `10` | `rom_message` | `RomMessage` | Android/ROM 通道通用键值与二进制消息 |
| `11` | `send_to_rom` | `SendToRom` | Android 被控虚拟输入、文本注入、截图、旋转与音量控制 |
| `12` | `report_error` | `ReportError` | 被控端采集异常上报（桌面/窗口/MuMu/Hook 失败码） |
| `13` | `system_metrics` | `SystemMetrics` | 被控端系统状态指标与隐私屏/自动锁屏/权限状态定期推送 |
| `14` | `report_qos_stats` | `ReportQosStats` | 编码器/采集类型、探测带宽与各画质档位推荐码率上报 |
| `15` | `system_state_change` | `SystemStateChange` | 安全桌面（UAC / 锁屏 SAS `SecureDesktopState`）及远控状态变更事件 |
| `16` | `query_system_state` | `QuerySystemState` | 主动查询安全桌面状态（`SS_ID_SECURE_DESKTOP_STATE = 1`） |
| `17` | `clipboard_change` | `ClipboardChange` | 远端剪贴板变更主动通知 |
| `18` | `codec_negotiation` | `CodecNegotiation` | 编解码能力（H.264/H.265、色度采样 `4:2:0`/`4:4:4`、HDR）与 `FeatureFlag` 特性集协商 |
| `19` | `capture_config_response` | `CaptureConfigResponse` | 采集配置变更应答 |
| `20` | `input_event` | `InputEvent` | Protobuf 封装输入事件（与 `CONTROL_DATA_CHANNEL` 原生紧凑二进制帧互补） |
| **`21`** | **`rpc_request`** | **`RpcRequest`** | **异步请求-响应 RPC 调用帧（携带 `RequestHeader.request_id`）** |
| **`22`** | **`rpc_response`** | **`RpcResponse`** | **异步请求-响应 RPC 应答帧（携带 `ResponseHeader.request_id`）** |
| `23` | `active_window_change` | `ActiveWindowChange` | 被控端当前焦点窗口进程/标题变更通知 |
| `24` | `launch_cloud_pc_app` | `LaunchCloudPcApp` | 云电脑专属游戏/应用启动指令（含 `cpc_app_id`） |
| `25` | `capture_setting_sync` | `CaptureSettingSync` | 多控端/被控端采集设置实时同步（由 `ControlPanelViewModel.handleRemoteCaptureSettingSync` @ `0x1001d5db4` 消费） |
| `26` | `remote_download_path` | `RemoteDownloadPath` | 被控端文件下载落盘目录同步 |
| `27` | `port_mapping_frame` | `PortMappingFrame` | DataChannel 内嵌端口映射 TCP 隧道帧（`SYN=0, FIN=1, DATA=2, SYN_ACK=3, DATA_ACK=4`） |
| `28` | `terminal_session_changed` | `TerminalSessionChanged` | 远程终端 PTY 会话列表状态变更触发器 |

---

## 3. 应用层 Protobuf RPC 引擎（`PbRpcManager` / `PbApi.swift`）

### 3.1 核心组件反射模型与调度链路

从 `__TEXT.__swift5_fieldmd`（`0x1024dc96c`–`0x1024dcd00`）与 `nrd_ios_client/PbApi.swift`（`0x100857800`–`0x10085a200`）反汇编可完整还原 Swift 层异步 RPC 引擎的内部状态机：

```mermaid
sequenceDiagram
    participant Caller as "业务层 (ControlPanel / FileTransfer / Terminal)"
    participant Api as "PbApi (31 cases @ 0x1024dcab8)"
    participant IdMgr as "PbRpcRequestIdManager (@ 0x100859f8c)"
    participant RpcMgr as "PbRpcManager (@ 0x1008581c8)"
    participant DC as "StreamerManager DataChannel (.text/.file/.control/.binary)"

    Caller->>Api: 构造 PbRpcRequest (timeout, politic, needCompatibilityVersion, channel)
    Api->>RpcMgr: sentPbRequest(inputRequest:seal:)
    RpcMgr->>RpcMgr: 校验本机网络、isReady 与 serverFeatureList 兼容版本
    RpcMgr->>IdMgr: NSLock 加锁递增获取 Int64 request_id
    RpcMgr->>RpcMgr: waitingCallBackMap[request_id] = (PromiseKit.Resolver, PbRpcRequest)
    RpcMgr->>RpcMgr: DispatchQueue.main.asyncAfter(timeoutInterval) 注册超时淘汰闭包
    RpcMgr->>DC: sentPbRpcMessageBlock(GvPb_Message(rpc_request), pbMessageChannel)
    DC-->>RpcMgr: channelResultBlock(status) (@ 0x100859004)
    DC-->>RpcMgr: 收到 GvPb_Message.rpc_response(request_id)
    RpcMgr->>Caller: 匹配 waitingCallBackMap[request_id] -> Resolver.fulfill(GvPb_RpcResponse)
```

各核心类的职责与关键门控逻辑如下：

1. **`PbRpcRequestIdManager`（`fieldmd @ 0x1024dca68`, 方法 `getPbRpcRequestId()` @ `0x100859f8c`）**：
   - 进程级单例，持有 `pbRpcRequestId: Int64` 与 `lock: NSLock`（`0x100859df8` 分配锁，`0x100859e7c` / `0x100859ea0` 加解锁），每次请求原子递增并写入 `GvPb_RequestHeader.request_id = 1`。
2. **`PbRpcRequestConfig`（`fieldmd @ 0x1024dc9c4`）与 `PbRpcRequestPolitic`（`0x1024dca90`）**：
   - 每个 `PbApi`（`0x1024dcab8`，共 31 个业务枚举分支，涵盖 `captureSetting`、`fileTransfer`、`fileTransfer2`、`enterSuperScreen`、`drawStroke`、`terminalRpc`、`userEntitlementSync`、`wowPluginSwitch` 等）各自声明：
     - `pbMessageChannel: SentProtoBufMessageChannel`（指定走 `.text`、`.file`、`.control` 或 `.binary`）
     - `timeoutInterval: Double`（通过 `DispatchQueue.main.asyncAfter` @ `0x100857f80` 挂载超时定时器，超时抛出 `PbApiError.requestTimeout`）
     - `needCompatibilityVersion: Int32?` 与 `politic`（`.normal` vs `.nonsupportForceRequest`）：发送前比对 `channelDidReady(serverFeatureList:)`（`0x100859968`）缓存的被控端 `GvPb_FeatureFlag`（对应 `FF_CaptureSetting`、`FF_Clipboard`、`FF_FileTransfer_FTP`、`FF_FileTransfer_FTP2`、`FF_PrivateScreenSetting`、`FF_SimpleAction`、`FF_SystemMetrics` 等版本枚举）；若被控端特性版本不满足且策略非强制，则直接本地短路返回 `PbApiError.nonsupportFeature` 或 `.noncompatibilityFeature`（`0x1024dcc3c`）。
3. **连接生命周期容错（`sentPbRequest` @ `0x1008582bc`、`reset()` @ `0x100859494`）**：
   - 若本机网络断开或 DataChannel 尚未就绪（`isReady == false`），立即拒绝请求并记录 `PB RPC - 发送 - 本机网络不可用，取消请求`（`0x100858dfc`）或 `通道未就绪，取消请求`（`0x100858d68`）。
   - 当远控退房或 ICE 重连触发 `channelReset`（`0x100859734`）时，同步清空 `waitingCallBackMap` 并向所有挂起的 Promise 注入 `PbApiError.channelUnavailable`，防止悬空回调泄漏（另见 `AppDirectTransferService` 弱引用保护 @ `0x100adfa28`）。
4. **双向对等调用（被控端 → 控制端入站 `RpcRequest`）**：
   - 不仅 iOS 控制端可发起 `RpcRequest`，被控端同样可主动向 iOS 端发送 `GvPb_RpcRequest`（例如游戏插件状态推送 `PluginEnableNotificationRequest` / `PluginNotificationRequest`），由 `ControlPanelViewModel+PbRpc.swift` 中的 `receivedPbRpcRequest(request:messageType:)`（`0x1001d5748`）分发并广播 `NSNotificationCenter` 事件（`0x1001d5b64`、`0x1001d5be4`）。

### 3.2 `gv_pb.RpcRequest`（29 项）与 `gv_pb.RpcResponse`（25 项）完整指令对照表

通过对比 `RpcRequest`（`fieldmd @ 0x1024e5124`, `_NameMap @ 0x10299fbc8`）与 `RpcResponse`（`fieldmd @ 0x1024e52bc`, `_NameMap @ 0x1029a0360`）的精确 Wire Tag，发现两者**并非 1:1 对称编号**（前期的 `fps_setting`、`video_quality_setting`、`cursor_setting`、`resolution_setting` 4 个单向/复用应答请求在 `RpcResponse` 中无独立响应分支，且 **`RpcResponse` 跳过了 Tag `25`**）：

| 功能域 | `RpcRequest` 字段名与 Tag | 请求消息类型 | `RpcResponse` 字段名与 Tag | 响应消息类型 |
|---|---|---|---|---|
| 采集综合设置 | `capture_setting = 2` | `CaptureSettingRequest` | `capture_setting = 2` | `CaptureSettingResponse` |
| 帧率档位切换 | `fps_setting = 3` | `FpsSettingRequest` | *（单向 / 复用状态同步，无独立分支）* | — |
| 画质码率切换 | `video_quality_setting = 4` | `VideoQualitySettingReqeust` | *（单向 / 复用状态同步，无独立分支）* | — |
| 远端光标采集 | `cursor_setting = 5` | `CursorSettingReqeust` | *（单向 / 复用状态同步，无独立分支）* | — |
| 分辨率切换 | `resolution_setting = 6` | `ResolutionSettingRequest` | *（单向 / 复用状态同步，无独立分支）* | — |
| 隐私屏开关 | `private_screen_setting = 7` | `PrivateScreenSettingRequest` | `private_screen_setting = 3` | `PrivateScreenSettingResponse` |
| 文件传输控制 | `file_transfer_ftp_request = 8` | `FileTransferFtpRequest` | `file_transfer_ftp_response = 4` | `FileTransferFtpResponse` |
| 剪贴板文件/格式 | `clip_request = 9` | `ClipboardRequest` | `clip_response = 5` | `ClipboardResponse` |
| 剪贴板文本同步 | `text_change_request = 10` | `ClipboardTextChangeRequest` | `text_change_response = 6` | `ClipboardTextChangeResponse` |
| 虚拟鼠标开关 | `mouse_switch_request = 11` | `VirtualMouseSwitchRequest` | `mouse_switch_response = 7` | `VirtualMouseSwitchResponse` |
| 创建虚拟显示器 | `create_virtual_display_req = 12` | `CreateVirtualDisplayRequest` | `create_virtual_display_rsp = 8` | `CreateVirtualDisplayResponse` |
| 移除虚拟显示器 | `remove_virtual_display_req = 13` | `RemoveVirtualDisplayRequest` | `remove_virtual_display_rsp = 9` | `RemoveVirtualDisplayResponse` |
| 退出超屏模式 | `quit_super_screen = 14` | `QuitSuperScreenRequest` *(空)* | `quit_super_screen = 10` | `QuitSuperScreenResponse` |
| 多屏视频轨订阅 | `send_video_track_req = 15` | `SendVideoTrackRequest` | `send_video_track_rsp = 11` | `SendVideoTrackResponse` |
| 游戏插件查询 | `query_plugin_setting_req = 16` | `QueryPluginSettingRequest` | `query_plugin_setting_rsp = 12` | `QueryPluginSettingResponse` |
| 游戏插件开关 | `update_plugin_setting_req = 17` | `UpdatePluginSettingRequest` | `update_plugin_setting_rsp = 13` | `UpdatePluginSettingResponse` |
| 插件下载安装 | `start_download_and_install_plugin_req = 18` | `StartDownloadAndInstallPluginRequest` | `start_download_and_install_plugin_rsp = 14` | `StartDownloadAndInstallPluginResponse` |
| 插件可用通知 | `plugin_enable_notification_req = 19` | `PluginEnableNotificationRequest` | `plugin_enable_notification_rsp = 15` | `PluginEnableNotificationResponse` |
| 插件事件通知 | `plugin_notification_req = 20` | `PluginNotificationRequest` | `plugin_notification_rsp = 16` | `PluginNotificationResponse` |
| 虚拟声卡策略 | `virtual_audio_driver_policy_req = 21` | `VirtualAudioDriverPolicyRequest` | `virtual_audio_driver_policy_rsp = 17` | `VirtualAudioDriverPolicyResponse` |
| 屏幕旋转方向 | `flip_screen_req = 22` | `SendFlipScreenRequest` | `flip_screen_rsp = 18` | `SendFlipScreenResponse` |
| 快捷启动扫描 | `quick_launch_scan_req = 23` | `QuickLaunchScanRequest` *(空)* | `quick_launch_scan_rsp = 19` | `QuickLaunchScanResponse` |
| 应用图标拉取 | `quick_launch_app_icon_req = 24` | `QuickLaunchAppIconRequest` | `quick_launch_app_icon_rsp = 20` | `QuickLaunchAppIconResponse` |
| 隐私屏保资源更新 | `update_screen_saver_req = 25` | `UpdateScreenSaverRequest` *(空)* | `update_screen_saver_rsp = 21` | `UpdateScreenSaverResponse` |
| 进入超屏模式 | `enter_super_screen_req = 26` | `EnterSuperScreenRequest` | `enter_super_screen_rep = 22` | `EnterSuperScreenResponse` |
| 远控屏幕涂鸦批注 | `draw_req = 27` | `DrawRequest` | `draw_resp = 23` | `DrawResponse` |
| 远程终端环境探针 | `terminal_check_env_req = 28` | `CheckEnvReq` *(空)* | `terminal_check_env_resp = 24` | `CheckEnvResp` |
| *(保留空缺槽位)* | — | — | *(Tag `25` 未分配)* | — |
| 远程终端会话改名 | `terminal_rename_session_req = 29` | `RenameSessionReq` | `terminal_rename_session_resp = 26` | `RenameSessionResp` |
| 会员权益令牌同步 | `user_entitlement_sync_req = 30` | `UserEntitlementSyncRequest` | `user_entitlement_sync_rsp = 27` | `UserEntitlementSyncResponse` |

> **关键发现（`UserEntitlementSyncRequest` Tag `30`）**：当用户在远控会话期间变更会员状态或进入依赖高阶权益的功能（如超屏、4:4:4 色度、高速文件传输）时，控制端通过 `PbApi.userEntitlementSync(entitlementData:currentServerTime:)` 将服务端签发的权益凭证通过 DataChannel 直接推送给被控端校验，避免被控端仅凭未签名布尔开关放行高阶采集特性。

---

## 4. 控制面 HTTP JSON Transport RPC 与流内 Protobuf RPC 的边界辨析

在 Phase 1 API 扫描中发现的 REST 端点 `/api/v1/transport/rpc/response`（字符串位于 `0x10233ef80`，Moya `TargetType.path` 路由分支位于 `0x1009cdb90`）容易被误认为 `PbRpcManager` 的 HTTP 回退通道。经对 `nrd_ios_client/TransportRequestHandler.swift`（`0x1022e5360`）及其关联模型（`0x1024cfa80`–`0x1024cfc00`）反汇编核实，客户端实际采用**严格隔离的双轨 RPC 架构**：

1. **会话外控制面 JSON Transport RPC（`TransportRequestHandler` + `/api/v1/transport/rpc/response`）**：
   - **数据结构**：`TransportReceiveData<T>`（`0x1024cfaa0`：`{ operation: String, needResponse: Bool, requestId: String, data: T? }`）与 `TransportRequestData<T>`（`0x1024cfb8c`）。
   - **用途**：在**尚未建立 WebRTC 媒体房间前**（或跨设备协同握手阶段），由中心信令/长连通道向客户端下发控制指令，目前已注册两类 `ApiTransportResponseType`（`0x1024cfaf0`）：
     - `request_second_screen`（`0x1022e5420`）→ 处理副屏建连请求并通过 `POST /api/v1/transport/rpc/response` 回传 `second_screen_result`（`0x1022e52f0`）；
     - `android_control_result`（`0x1022e5440`）→ 接收 Android 远控建连状态通知（`0x1022e54d0`）。
2. **会话内数据面 Protobuf RPC（`PbRpcManager` + WebRTC DataChannels）**：
   - **数据结构**：`gv_pb.Message` → `gv_pb.RpcRequest` / `gv_pb.RpcResponse`（`int64 request_id`）。
   - **用途**：WebRTC 入房并完成 `CodecNegotiation`（携带 `FeatureFlag`）后，所有低延迟媒体控制、文件分块调度、剪贴板同步、虚拟屏管理与远程终端控制**纯走端到端加密的 WebRTC SCTP/QUIC DataChannel**，不经过中心 HTTP API 转发。
