# WI-007：实时输入数据面线级协议还原（`CONTROL_DATA_CHANNEL`、`KCP + RS-FEC` 与 `libinput` 跨平台状态机）

> **基线二进制**：`Payload/nrd-ios-client.app/nrd-ios-client`（ARM64 Mach-O，`46,957,792` 字节，`UUID: ca76b1b7-9fd8-3f42-9e11-826ce910ab37`，`cryptid = 0`）
> **段地址与文件偏移映射**：
> - `__TEXT`：`vmaddr = 0x100000000..0x1026c8000` $\rightarrow$ `fileoff = vmaddr - 0x100000000`（`0x0..0x26c8000`）
> - `__DATA_CONST`：`vmaddr = 0x1026c8000..0x10280c000` $\rightarrow$ `fileoff = vmaddr - 0x100000000`（`0x26c8000..0x280c000`）
> - `__DATA`：`vmaddr = 0x10280c000..0x102b88000` $\rightarrow$ `fileoff = vmaddr - 0x100000000`（`0x280c000..0x29f8000`，`0x1029f8000` 起为 zero-fill `__bss`/`__common`）
>
> **证据等级说明**：本文所有虚拟地址（`vmaddr`）、文件偏移（`fileoff`）、结构体字节偏移、线级包头布局、状态机阈值表与数学公式均直接从 `nrd-ios-client` 指令字节与只读数据段核实（**L1 二进制事实**）；少量基于上下文的语义归类均显式标注依据。

---

## 0. 核心结论速览与端到端分层架构

1. **`CONTROL_DATA_CHANNEL` 无额外应用层二进制包头，采用“单消息单帧 + 双模载荷”设计**：
   - `ControllerSessionManager::SendControlData`（`0x10144e8bc`）在将字节送入 WebRTC `SctpDataChannel::Send` 时，**不会**在载荷前拼接私有魔数或长度头，而是将单条控制报文 1:1 封装进定制扩展的 **57 字节 `webrtc::DataBuffer`**（标准 WebRTC 仅 25 字节），在其中打上单调递增 `packet_seq`（`+0x20`）、毫秒时间戳 `timestamp_ms`（`+0x30`，用于 `dc_monitor` 统计 `p90/p99_input_delay_ms`）以及 **`use_kcp = true`（`+0x38 = 1`，唯独控制通道开启）**，并将 `binary` 标志统一置为 `true`（`+0x18 = 1`）。
   - 控制通道上承载两类应用载荷：
     - **UTF-8 JSON / 文本指令帧**（经 `-sendControlData:size:toHandle:` `@ 0x100cd2778`，共 27 处 Swift 调用点）：承载经 `libinput` 转换后的键鼠/虚拟按键/宏按键 JSON、手柄 XInput 状态 JSON（`gpd_connect`/`gpd_update`/`gpd_disconnect`）及 MuMu 模拟器冒号分隔触控/按键指令（`"<display_id>:SLOTMULTIPRESS:...\n"`）。
     - **`gv_pb.InputEvent` SwiftProtobuf 二进制帧**（经 `-sendProtoBufControlData:size:toHandle:` `@ 0x100cd292c`，共 2 处 Swift 调用点）：承载原生多指触控直通消息 `gv_pb.TouchEvent`（含 `event_type` 与 `TouchEventPoint` 归一化坐标、椭圆接触半径、旋转角与压力值）。
2. **`DcSctpTransportWrapper` 在同一 DTLS 连接上按 `"PCK" + version` 魔数分流 `dcSCTP` 与 `KCP + CM256 RS-FEC`**：
   - 当两端 SDP 均携带 `mix_kcp` 且协商版本 `kcp_version = min(local, remote) >= 1`（`0x101ac0b20`）时，`CONTROL_DATA_CHANNEL`（`use_kcp == 1`）绕过 `dcSCTP` 队头阻塞队列，直入 `DcKcpTransport`（`0x101a1640c`）；其余通道（`TEXT`/`BINARY`/`FILE`）继续走 `DcSctpTransport`。
   - KCP 数据段采用定制 **28 字节小端包头**（`0x101a1ca2c`：前 4 字节为 `"PCK"` + `uint8_t ver`，固定 `conv = 0x00023356`，扩展出 `0x51` `'Q'` 至 `0x58` `'X'` 共 **8 种 `cmd` 操作码**），并在完整消息末尾追加 **4 字节尾部元数据**（`uint16_t sid` + `uint16_t msg_type`）。
   - 当 `kcp_version >= 2` 时启用 `KcpRsFecWorker`：基于 **CM256 Cauchy Reed-Solomon GF($2^8$)** 算法（`0x101919654`）生成 `cmd = 0x56`（`'V'`）的 **32 字节头校验包**（输入组上限 `max_k = 20`，区别于视频 RTP RS-FEC 的 `max_k = 109`），并由接收端周期回传 `cmd = 0x57`（`'W'`）的 **37 字节丢包反馈包**，驱动发送端 EWMA 丢包率估计与 `__DATA.__data @ 0x1029eb288` 处 **210 字节三角阈值表**动态查表调整冗余块数 $m$ 与组包等待窗口（`10..30 ms`）。
3. **`libinput`（`0x1029f6ab0`–`0x1029f6c58`）以“平台标准键名标签（Canonical Label）二跳枢纽 + 4×2 转换器矩阵”统一跨端输入**：
   - 内置 `{Windows(0), Android(1), iOS(2), Mac(3)}` 四套 `LabelKeycodeConverter`（32 字节表项数组，分别对应 Win32 `VK_*`、Android `AKEYCODE_*`、iOS USB HID Usage `0x07`、macOS Carbon `CGKeyCode`）与 8 个 `{IOS,Mac,Android,Windows}To{Windows,Mac}Transformer` 单例，配合管理 `26..31` 号专用多指槽位的 `MultiPointSlotManager` 与 `MuMuManager` 完成全平台输入归一化。

```mermaid
flowchart TD
    subgraph SwiftUI["Swift 输入采集与外设层 (nrd_ios_client)"]
        Touch["原生直通触控View<br/>GvPb_InputEvent / TouchEvent"]
        KbdMouse["键鼠 / 触控板模拟鼠标 / 虚拟按键<br/>default_plan.txt"]
        Macro["宏按键调度器<br/>MacroKeyComponent @ 0x100620780"]
        GamePad["物理/虚拟手柄 GameController<br/>GamePadControlViewModel @ 0x100349c04"]
    end

    subgraph LibInput["C++ libinput 跨平台转换引擎 (0x101faa000..0x101fc1000)"]
        ObjCInput["ObjC++ InputManager.transformEvent:<br/>@ 0x100cca0a8"]
        CppInput["libinput::InputManager::TransformEvent<br/>@ 0x101fb240c (0x1029f6ab0)"]
        Trans["4x2 Transformer 矩阵<br/>IOSToWin @ 0x101fbdc94 / IOSToMac @ 0x101fbbb80"]
        KeyConv["4x LabelKeycodeConverter<br/>HID / CGKeyCode / AKEYCODE / VK"]
        MultiSlot["MultiPointSlotManager (槽 26..31) & MuMuManager<br/>SLOTMULTIPRESS / KBDPR / TEXT_CONTROL"]
    end

    subgraph Bridge["StreamerCore C++ 会话与 DataChannel 封装层"]
        SM_Str["StreamerManager<br/>-sendControlData:size:toHandle: @ 0x100cd2778"]
        SM_PB["StreamerManager<br/>-sendProtoBufControlData:size:toHandle: @ 0x100cd292c"]
        CSM["ControllerSessionManager::SendControlData<br/>@ 0x10144e8bc (57B DataBuffer: use_kcp=1, seq, ts)"]
        SDC["webrtc::SctpDataChannel::SendDataMessage<br/>@ 0x101a68390 (CONTROL_DATA_CHANNEL)"]
    end

    subgraph Transport["DTLS 混合传输层 DcSctpTransportWrapper @ 0x101a10684"]
        Demux{"params.use_kcp &&<br/>enable_mix_kcp_ ?"}
        KCP["DcKcpTransport @ 0x101a1640c<br/>28B 'PCK'+ver 头 + 4B(sid,type) 尾<br/>conv=0x23356, interval=5ms, nodelay=1"]
        FEC["DcKcpFecGenerator / Receiver (ver >= 2)<br/>CM256 GF(2^8) RS-FEC: 'V'(32B 头) / 'W'(37B 反馈)<br/>max_k=20, 210B 三角阈值表 @ 0x1029eb288"]
        SCTP["DcSctpTransport (dcSCTP)<br/>常规 SCTP DATA chunk (回退或非控制通道)"]
        DTLS["WebRTC DTLS Transport (UDP / ICE)"]
    end

    Touch -->|"SwiftProtobuf serializedData()"| SM_PB
    KbdMouse --> ObjCInput
    Macro --> ObjCInput
    ObjCInput --> CppInput --> Trans --> KeyConv
    CppInput -.->|"云手机 / MuMu 实例"| MultiSlot
    CppInput -->|"转换后 UTF-8 JSON (可选注入 interrept:true)"| SM_Str
    GamePad -->|"gpd_connect / gpd_update JSON (直通)"| SM_Str

    SM_Str --> CSM
    SM_PB --> CSM
    CSM --> SDC --> Demux
    Demux -->|"Yes (实时输入快轨)"| KCP
    KCP --> FEC --> DTLS
    Demux -->|"No"| SCTP --> DTLS
```

---

## 1. `CONTROL_DATA_CHANNEL`（`0x10239f288`）线级帧格式与双模载荷架构

### 1.1 通道创建参数与 `webrtc::DataChannelInit` 布局

在主控端连接初始化函数 `0x1015a9a80`–`0x1015a9bfc`（`fileoff = 0x15a9a80`）中，引擎使用常量字符串 `"CONTROL_DATA_CHANNEL"`（`vmaddr = 0x10239f288`，`fileoff = 0x239f288`）调用 `PeerConnectionInterface::CreateDataChannelOrError`。栈上构造的 `webrtc::DataChannelInit` 结构体实测字段如下：

| `DataChannelInit` 偏移 | 大小 | 字段名 | 实测写入值 | 反汇编指令依据（`@ 0x1015a9a8c..0x1015a9b14`） | 线级协议语义 |
|---|---|---|---|---|---|
| `+0x00` | `1 B` | `reliable` | `false` (`0`) | `mov w8, 0x100` + `strh w8, [sp, 0x70]`（低字节 `+0x00 = 0`） | 非完全可靠模式（配合无重传上限或 KCP 快轨） |
| `+0x01` | `1 B` | `ordered` | `true` (`1`) | 同上 `strh w8, [sp, 0x70]`（高字节 `+0x01 = 1`） | 通道级按序投递标志 |
| `+0x04..+0x0b` | `8 B` | `maxRetransmitTime` | `absl::nullopt` | `strb wzr, [sp, 0x74]` | 未显式限制 SCTP 生存时间 |
| `+0x0c..+0x13` | `8 B` | `maxRetransmits` | `absl::nullopt` | `strb wzr, [sp, 0x7c]` | 未显式限制 SCTP 重传次数 |
| `+0x18..+0x2f` | `24 B` | `protocol` | `""` (空 `std::string`) | `stp xzr, xzr` / SSO 零长初始化 | 子协议字符串为空 |
| `+0x30` | `1 B` | `negotiated` | `false` (`0`) | `strb wzr, [sp, 0xa0]` | 通过 DCEP（DataChannel Establishment Protocol）动态协商 `sid` |
| `+0x34` | `4 B` | `id` | `-1` (`0xffffffff`) | `mov w8, -1; str w8, [sp, 0xa4]` | 由 WebRTC 自动分配 SCTP Stream ID |
| `+0x38` | `8 B` | `priority` | `{engaged=1, val=3}` | `mov x8, 0x300000001; str x8, [sp, 0xa8]` | `webrtc::Priority::kHigh`（最高传输优先级 `3`） |

### 1.2 发送与接收全链路虚表与函数调用栈

从 `GetController` 返回的 21 槽 C ABI 控制器虚表（`vmaddr = 0x1029ea710`，`fileoff = 0x29ea710`）向下追踪，`CONTROL_DATA_CHANNEL` 的收发链路完全闭环：

1. **下行（iOS 主控端 $\rightarrow$ 被控端）发送调用栈**：
   - **Swift 业务层**：
     - 文本/JSON 控制路径（共 **27 处** `__objc_stubs @ 0x10206bd80` 调用点）：核心统一入口为 `0x100a4f024`（通用键鼠/虚拟按键发送器）、`0x100265d80`、`0x100620a00`（`MacroKeyComponent`）与 `0x100349ec0`/`0x10034a3e0`（`GamePadControlViewModel`）。
     - Protobuf 触控路径（仅 **2 处** `__objc_stubs @ 0x10206bda0` 调用点）：`0x100a4efbc` 与 `0x1007a71b4`（日志符号 `sentProtoBufControlMessage(pbMessage:logLevel:)` `@ 0x1023289c0`）。
   - **ObjC++ 桥接层（`StreamerManager`）**：
     - `-[StreamerManager sendControlData:size:toHandle:]`（`0x100cd2778`，`fileoff = 0xcd2778`）：接收 `NSString*`，调用 `[str UTF8String]` 并通过 `strlen()` 重新计算实际 UTF-8 字节长度（**忽略传入的 `size:` 参数，且不包含末尾 `\0`**），随后读取 `[self + 0x08]`（`_controller` 指针）调用虚表槽 `slot[10]`（`+0x50`）。
     - `-[StreamerManager sendProtoBufControlData:size:toHandle:]`（`0x100cd292c`，`fileoff = 0xcd292c`）：接收序列化后的 `NSData*` 与字节长度 `size`（`< 1` 时返回错误码 `3005` / `0xbbd`），调用 `[data bytes]` 后同样进入 `_controller` 虚表槽 `slot[10]`（`+0x50`）。
   - **C++ 会话与通道层**：
     - `ControllerImpl::SendControlData(handle, const char* data, size_t len)`（虚表槽 `+0x50` `@ 0x10141c6dc`）：校验参数非空后转发至 `ControllerSessionManager::SendControlData`（`0x10144e8bc`）。
     - `ControllerSessionManager::SendControlData`（`0x10144e8bc`–`0x10144eb80`）：校验 `len <= 0x80000`（单帧上限 **512 KB**，超限返回错误码 `3015` / `0xbc7`），查找会话对象并构造 **57 字节扩展 `webrtc::DataBuffer`**，调用会话控制通道发送接口（`vtable + 0x70` $\rightarrow$ `webrtc::SctpDataChannel::Send` $\rightarrow$ `SctpDataChannel::SendDataMessage` `@ 0x101a68390` $\rightarrow$ `DcSctpTransportWrapper::SendData` `@ 0x101a10684`）。

2. **上行（被控端 $\rightarrow$ iOS 主控端）接收调用栈**：
   - `DcSctpTransportWrapper::OnPacketRead`（`0x101a107f8`）$\rightarrow$ `DcKcpTransport::OnPacketRead`（`0x101a1697c`）或 `DcSctpTransport::OnPacketRead`（`0x101a1a6d4`）完成重组并触发 `SignalDataReceived`。
   - `ControlDataChannelObserver::OnMessage(const webrtc::DataBuffer&)`（`0x1015c6bc4`，`fileoff = 0x15c6bc4`）：提取缓冲区首地址与长度，回调 `[StreamerManager + 0x28]` 注册的 C 函数指针 `OnReceiveControlData(handle, data, size)`（`0x100ccc4b8`）。
   - `OnReceiveControlData`（`0x100ccc4b8`）：将原始字节拷贝为 `NSData*`，通过 `dispatch_async` 派发至主线程闭包 `0x100ccc5c8`，在 `[StreamerManager + 0x120]`（`ThreadSafeWeakMapTable`）中按 `handle` 检索会话代理并调用 Objective-C 选择子 `-streamerDidReceiveControlData:length:`（`0x1025981c8`，`__objc_selrefs @ 0x1028cad18`）。
   - **Swift 会话接收器**（`__objc_methlist` 实测共 3 个业务实现类）：
     - `ControllerConnectRoom.streamerDidReceiveControlData:length:`（`0x1007a9e14` $\rightarrow$ `0x1007a9e20`）：先调用 `0x1007a3af0` 尝试按 Protobuf 控制帧解析；若非 Protobuf 帧，则将 `NSData` 按 UTF-8 解码为 `String`（`0x1007a9ecc`），以 `channelType = 1` 向房间内注册的所有控制监听器广播（`[x20 + 0x328]`）。
     - `RemoteConnectionSession.streamerDidReceiveControlData:length:`（`0x10032ee80`）与 `AssistanceConnector.streamerDidReceiveControlData:length:`（`0x10020842c`）：统一汇聚至 `0x1002079f8` 分发器处理被控端回传的鼠标指针形态切换（case `12` `@ 0x1005eb78c` $\rightarrow$ `CursorModeViewModel`）及手柄震动指令（case `15` `@ 0x1005eb784` $\rightarrow$ `GamePadControlViewModel.vibration(index:leftMotor:rightMotor:)` `@ 0x10034ab40`）。

### 1.3 定制扩展 57 字节 `webrtc::DataBuffer` 结构体布局

对比 `ControllerSessionManager::SendControlData`（`0x10144e8bc`）与同类的 `SendTextData`（`0x10144ebfc`）及 `SctpDataChannel::SendDataMessage`（`0x101a68390`），网易定制版 WebRTC 将上游 25 字节的 `webrtc::DataBuffer` 扩展到了 **57 字节（`0x39 B`，栈对齐分配 `0x40 B`）**：

| 偏移 | 大小 | C++ 类型 | 字段名 | `SendControlData` (`0x10144e8bc`) 赋值 | 其它 DataChannel 赋值 | 用途与二进制验证依据 |
|---|---|---|---|---|---|---|
| `+0x00` | `24 B` | `rtc::CopyOnWriteBuffer` | `data` | 原始 UTF-8 或 Protobuf 字节 | 原始载荷字节 | 无任何前置私有包头 |
| `+0x18` | `1 B` | `bool` | `binary` | **`true` (`1`)** (`mov w8, 1; strb w8, [sp, 0x38]`) | `TEXT` 为 `0`，`BINARY`/`FILE` 为 `1` | **即使发送 UTF-8 JSON 字符串，控制通道在线级也标记为 Binary 消息（`msg_type = 1`）** |
| `+0x1c` | `1 B` | `bool` | `packet_seq.engaged_` | **`true` (`1`)** (`0x10144ea48`) | `false` (`0`) | 启用输入包序号跟踪 |
| `+0x20` | `4 B` | `uint32_t` | `packet_seq.value_` | `atomic_fetch_add([mgr + 0x110], 1)` | 未初始化 | 会话级单调递增控制帧序号 |
| `+0x28` | `1 B` | `bool` | `timestamp_ms.engaged_` | **`true` (`1`)** (`0x10144ea54`) | `false` (`0`) | 启用端到端输入排队延迟遥测 |
| `+0x30` | `8 B` | `int64_t` | `timestamp_ms.value_` | `rtc::TimeMillis()` (`bl 0x1018588f8`) | 未初始化 | 在 `SctpDataChannel` (`[this+0x180]` `@ 0x101a67844`) 中计算 `avg/p90/p99_input_delay_ms` |
| **`+0x38`** | **`1 B`** | **`bool`** | **`use_kcp`** | **`true` (`1`)** (`strb w8, [sp, 0x58]` `@ 0x10144ea4c`) | **`false` (`0`)** | 在 `0x101a6844c` 拷贝至 `cricket::SendDataParams + 0x20`，驱动 `DcSctpTransportWrapper` 切入 KCP+RS-FEC 快轨 |

### 1.4 `CONTROL_DATA_CHANNEL` 线级双模载荷规范

由于 `SendControlData` 不添加中间帧头，DTLS 解密并经 KCP（或 SCTP）重组出的每条 DataChannel 消息载荷即为以下两种格式之一：

#### 模式 A：UTF-8 JSON 与 MuMu 文本命令帧（`-sendControlData:size:toHandle:`）
1. **桌面被控端（Windows / macOS）通用 JSON 控制帧**：
   - 在 Swift 核心输入管线 `0x100a4f024`–`0x100a4f4a0` 中，输入事件首先由 `Foundation.JSONEncoder` 编码为源端 JSON 字符串，随后调用 `[[InputManager sharedInstance] transformEvent:srcJson]`（`0x100cca0a8`）由 C++ `libinput` 转换为目标 OS 的 JSON 字符串。
   - **中断注入字段 `"interrept"`**：当输入事件带有中断标志（`0x100a4f2bc`）时，Swift 层调用 `NSJSONSerialization` 将 `libinput` 返回的 JSON 反序列化为可变字典，写入键值对 **`"interrept": "true"`**（注：二进制常量池实测拼写即为 `"interrept"`，而非 `"interrupt"`），重新序列化为紧凑 UTF-8 JSON 后发送。
   - 典型线级 JSON 载荷结构（由 `libinput` 序列化器 `0x101fb06cc`–`0x101fb1200` 生成）：
     - 键盘单键：`{"action":"kbd_press","input_code":65}` / `{"action":"kbd_release","input_code":65}`
     - 组合键：`{"action":"combination_keys_press","input_keys":[{"input_device":"keyboard","input_code":162},{"input_device":"keyboard","input_code":67}]}`
     - 鼠标移动（绝对归一化）：`{"action":"mouse_move_absolute","abs_x":0.512500,"abs_y":0.384259}`
     - 鼠标移动（相对归一化 / 原始增量）：`{"action":"mouse_move_variety_relative","rel_x":0.012500,"rel_y":-0.008333}` / `{"action":"mouse_move_relative","delta_x":12.0,"delta_y":-8.0}`
     - 鼠标按键与滚轮：`{"action":"mouse_press","button":1}` / `{"action":"mouse_scroll","delta_x":0,"delta_y":-120}`
     - 手柄直通（绕过 `libinput`）：`{"action":"gpd_connect","index":0}` / `{"action":"gpd_update","index":0,"buttons":4096,"left_trigger":0,"right_trigger":255,"left_thumb_x":0,"left_thumb_y":0,"right_thumb_x":1240,"right_thumb_y":-512}`
2. **云手机 / MuMu Android 模拟器文本命令帧**（由 `MuMuManager` `@ 0x101fb6d90` 生成）：
   - 采用换行符 `\n` 结尾、冒号 `:` 分隔的紧凑 ASCII 指令：`<display_id>:<OPCODE>[:<arg1>:<arg2>...]\n`（详见 §3.2）。

#### 模式 B：`gv_pb.InputEvent` SwiftProtobuf 二进制触控帧（`-sendProtoBufControlData:size:toHandle:`）
由 `__TEXT.__swift5_fieldmd` 反射描述符（`0x1024c7eb8`–`0x1024c7fdc`）与 SwiftProtobuf 序列化调用点（`0x100a4eef4` / `0x1007a6f80` $\rightarrow$ `0x1010e122c`，witness table `0x102701418`）精确还原的线级 Protobuf 定义如下：

```protobuf
syntax = "proto3";
package gv_pb;

// Swift 类型: GvPb_InputEvent (fieldmd @ 0x1024c7fdc)
message InputEvent {
  oneof which {
    TouchEvent touch_event = 1; // 实测唯一激活分支
  }
}

// Swift 类型: GvPb_TouchEvent.TouchEventType (fieldmd @ 0x1024c7f38)
enum TouchEventType {
  TOUCH_TYPE_BEGIN       = 0;
  TOUCH_TYPE_END         = 1;
  TOUCH_TYPE_MOVE        = 2;
  TOUCH_TYPE_CANCEL      = 3;
  TOUCH_TYPE_RESET_FORCE = 4;
}

// Swift 类型: GvPb_TouchEvent (fieldmd @ 0x1024c7fa4)
message TouchEvent {
  TouchEventType          event_type   = 1; // wire tag 0x08 (varint)
  repeated TouchEventPoint touch_points = 2; // wire tag 0x12 (length-delimited)
}

// Swift 类型: GvPb_TouchEventPoint (fieldmd @ 0x1024c7eb8)
message TouchEventPoint {
  int32 id       = 1; // wire tag 0x08 (varint): 触控点唯一跟踪 ID
  float x        = 2; // wire tag 0x15 (fixed32): 归一化 X 坐标 [0.0, 1.0]
  float y        = 3; // wire tag 0x1d (fixed32): 归一化 Y 坐标 [0.0, 1.0]
  float radius_x = 4; // wire tag 0x25 (fixed32): 接触椭圆 X 轴半径
  float radius_y = 5; // wire tag 0x2d (fixed32): 接触椭圆 Y 轴半径
  float angle    = 6; // wire tag 0x35 (fixed32): 接触椭圆倾角
  float pressure = 7; // wire tag 0x3d (fixed32): 触控压力值
}
```

---

## 2. `KCP + RS-FEC`（`dc_pro_kcp_rsfec_*`）无序低延迟传输封装

### 2.1 SDP 混合传输协商与 `DcSctpTransportWrapper` 多路分流

在标准 WebRTC DataChannel 栈中，底层 DTLS 之上通常仅运行单一 `dcSCTP` 实例。网易定制版 WebRTC 引入了 `webrtc::DcSctpTransportWrapper`（源码标识与监控指标前缀 `dc_pro_kcp_rsfec_*`），在同一条 DTLS 连接上并行承载 **`DcSctpTransport`** 与 **`DcKcpTransport`**：

1. **SDP 启用条件（`SdpOfferAnswerHandler` `@ 0x101ac0b20`–`0x101ac0b60`）**：
   - 本地与远端 SDP `ContentInfo` 描述结构在偏移 `+0x9b` 携带 `bool mix_kcp`，在 `+0x9c` 携带 `int32_t kcp_version`。
   - 协商计算逻辑（`0x101ac0b20`）：
     $$\text{enable\_mix\_kcp} = \text{local.mix\_kcp} \land \text{remote.mix\_kcp} \land (\text{local.kcp\_version} > 0) \land (\text{remote.kcp\_version} > 0)$$
     $$\text{kcp\_version} = \min(\text{local.kcp\_version},\ \text{remote.kcp\_version})$$
   - 版本能力分级：
     - `kcp_version == 1`：仅启用定制 KCP 传输，不开启 RS-FEC 冗余与丢包反馈；
     - **`kcp_version >= 2`**（`0x101a16280` `cmp w8, 1; b.le`）：额外创建 `"KcpRsFecWorker"` 任务队列，实例化 `DcKcpFecGenerator`（`[DcKcpTransport + 0x210]`）与 `DcKcpFecReceiver`（`[DcKcpTransport + 0x218]`），全面开启 CM256 RS-FEC 前向纠错、单包主动双发（`cmd = 'X'`）与重传标记（`cmd = 'U'`）。
2. **发送路由分流（`DcSctpTransportWrapper::SendData` `@ 0x101a10684`）**：
   - 检查 `[SendDataParams + 0x20]`（即 `DataBuffer.use_kcp`）与 `[this + 0x50]`（`enable_mix_kcp_`）：仅当两者同时为 `true` 时调用 `DcKcpTransport::SendData`（`0x101a1640c`）；其余所有消息均落入 `DcSctpTransport::SendData`。
3. **接收包级魔数分流（`DcSctpTransportWrapper::OnPacketRead` `@ 0x101a107f8` $\rightarrow$ `IsKcpPacket` `@ 0x101a1ccd8`）**：
   - 从 DTLS 收到的每个明文 UDP 数据报，若长度 $\ge 28$ 字节（或 $\ge 32/37$ 字节扩展帧）且首 4 字节小端 `uint32_t` 满足：
     $$\text{u32\_le}(\text{pkt}[0..3]) == \texttt{0x004B4350} \mid (\text{kcp\_version} \ll 24)$$
     （即字节 `0..2` 为 ASCII **`"PCK"`** = `0x50, 0x43, 0x4B`，字节 `3` 为当前协商的 `kcp_version`），则交由 `DcKcpTransport::OnPacketRead`（`0x101a1697c`）处理；否则交由 `DcSctpTransport::OnPacketRead`（`0x101a1a6d4`）按标准 SCTP Common Header 解析。

### 2.2 定制 `ikcp` 会话参数、28 字节段头与 4 字节尾部元数据

#### 1. `DcKcpTransport::Start`（`0x101a1605c`）固化极速参数

| 参数项 | 实测二进制常量 | 反汇编地址 | 说明 |
|---|---|---|---|
| `conv` | `0x00023356` (`144,214`) | `0x101a16150` (`mov w0, 0x3356; movk w0, 2, lsl 16`) | KCP 会话标识固定常量 |
| `snd_wnd` / `rcv_wnd` | `256` / `256` | `0x101a16178` (`mov w1, 0x100; mov w2, 0x100`) | 发送/接收滑动窗口大小 |
| `nodelay` | `1`（开启） | `0x101a16188` | 无延迟 RTO 增长（1.5x 替代 2x） |
| `interval` | `5 ms` | `0x101a1618c` (`mov w2, 5`) | 内部 `ikcp_update` 刷新步进周期 |
| `resend` | `2` | `0x101a16190` (`mov w3, 2`) | 跨越 2 次 ACK 立即触发快速重传 |
| `nc` | `1`（关闭拥塞控制） | `0x101a16194` (`mov w4, 1`) | 禁用慢启动与拥塞窗口退避，保障实时控制流 |
| `rx_minrto` | `10 ms` | `0x101a161a4` (`mov w8, 0xa; str w8, [x0, 0x38]`) | 最小重传超时下限压至 10 ms |
| `mss` | `mtu - 28` (`mtu - 0x1c`) | `ikcp_setmtu` `@ 0x101a1c83c` | 扣除 28 字节定制 KCP 段头 |
| 单消息最大长度 | `0x40080` (`262,272 B`) | `0x101a16470` | 加上 4B 尾部元数据后最大缓冲 `0x40084 B` |

#### 2. 定制 28 字节（`0x1c B`）KCP 段头线级格式（`ikcp_encode_seg` `@ 0x101a1ca2c` / `ikcp_input` `@ 0x101a1bd4c`）

标准开源 KCP 段头为 24 字节；网易定制版在头部最前方插入了 **4 字节 `"PCK" + version` 多路复用魔数**，总长 **28 字节（全部采用 Little-Endian 小端序）**，同一 DTLS 数据报内可连续拼接多个 KCP 段（compound packet）：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    'P' (0x50) |    'C' (0x43) |    'K' (0x4B) |  kcp_version  | +0x00
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     conv = 0x00023356 (LE)                    | +0x04
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      cmd      |      frg      |            wnd (LE)           | +0x08
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            ts (LE)                            | +0x0C
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            sn (LE)                            | +0x10
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           una (LE)                            | +0x14
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           len (LE)                            | +0x18
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     KCP Segment Payload ...                   | +0x1C
|     (末片末尾 4 字节为: uint16_t sid + uint16_t msg_type)      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| 字节偏移 | 长度 | 类型 (LE) | 字段名 | 二进制指令核实（`@ 0x101a1ca2c` & `0x101a1bd4c`） | 说明 |
|---|---|---|---|---|---|
| `+0x00..0x02` | `3 B` | `char[3]` | `magic` | `0x50, 0x43, 0x4B` (`"PCK"`) | `"KCP"` 倒序小端魔数 |
| `+0x03` | `1 B` | `uint8_t` | `version` | `bfi w9, w8, 24, 8` (`[kcp + 0xd8]`) | 协商后的 `kcp_version`（`1` 或 `2+`） |
| `+0x04..0x07` | `4 B` | `uint32_t` | `conv` | `str w9, [x0, 4]` | 会话 ID，固定为 `0x00023356` |
| `+0x08` | `1 B` | `uint8_t` | `cmd` | `strb w9, [x0, 8]` | 段类型操作码（`0x51` `'Q'` .. `0x58` `'X'`，见下表） |
| `+0x09` | `1 B` | `uint8_t` | `frg` | `strb w9, [x0, 9]` | 倒序分片剩余计数（`0` 表示最后一个分片或未分片） |
| `+0x0A..0x0B` | `2 B` | `uint16_t` | `wnd` | `strh w9, [x0, 0xa]` | 发送方当前剩余接收窗口大小 |
| `+0x0C..0x0F` | `4 B` | `uint32_t` | `ts` | `ldr q0, [x1, 0x10]; stur q0, [x0, 0xc]` | 发送毫秒时间戳 |
| `+0x10..0x13` | `4 B` | `uint32_t` | `sn` | 同上 16B 向量写出 | 数据段序列号（或 ACK 确认的目标 `sn`） |
| `+0x14..0x17` | `4 B` | `uint32_t` | `una` | 同上 16B 向量写出 | 此序号之前的所有段均已收齐 |
| `+0x18..0x1B` | `4 B` | `uint32_t` | `len` | 同上 16B 向量写出 | 紧随其后的段载荷字节数 |

#### 3. 8 种 `cmd` 操作码全集（`0x51`–`0x58`）

| `cmd` 十六进制 | ASCII | 名称 | 触发与处理逻辑（附反汇编地址） |
|---|---|---|---|
| `0x51` (`81`) | `'Q'` | `IKCP_CMD_PUSH` | 首次发送的原始 KCP 数据段（`xmit == 1` 或 `kcp_version <= 1`，`0x101a1c4cc`）。参与接收端原始丢包统计与 RS-FEC 恢复池缓存。 |
| `0x52` (`82`) | `'R'` | `IKCP_CMD_ACK` | 选择性确认段（`sn` 为被确认包序号，`ts` 为其时间戳，`0x101a1bf30`）。 |
| `0x53` (`83`) | `'S'` | `IKCP_CMD_WASK` | 远端接收窗口探测请求（`0x101a1bf44`）。 |
| `0x54` (`84`) | `'T'` | `IKCP_CMD_WINS` | 接收窗口大小通告应答（`0x101a1bf4c`）。 |
| `0x55` (`85`) | `'U'` | `IKCP_CMD_PUSH_RESEND` | **定制扩展**：当 `kcp_version > 1` 且 `segment.xmit > 1`（超时重传或快速重传）时，`ikcp_flush` 在 `0x101a1c4cc` 将 `cmd` 从 `0x51` `'Q'` 改写为 `0x55` `'U'`，使接收端 `DcKcpFecReceiver` 能精确区分“首传到达”与“ARQ 重传到达”，避免污染信道原始丢包率统计。 |
| `0x56` (`86`) | `'V'` | `KCP_EXT_RSFEC_PARITY` | **定制扩展**：CM256 RS-FEC 冗余校验包（32 字节专用头，不进入 `ikcp_input`，在 `DcKcpTransport::OnPacketRead` `@ 0x101a169d4` 直接路由至 `DcKcpFecReceiver::OnFecPacket` `@ 0x101a131f4`）。 |
| `0x57` (`87`) | `'W'` | `KCP_EXT_LOSS_FEEDBACK` | **定制扩展**：接收端周期回传的 37 字节丢包/FEC 恢复统计反馈包（`0x101a16a7c` 解析并驱动发送端自适应 FEC 状态机）。 |
| `0x58` (`88`) | `'X'` | `KCP_EXT_DUP_OR_RECOVERED` | **定制扩展**：具有双重用途：① 发送端 `DcKcpFecGenerator` 在单包超时（`k == 1`）主动双发时，将副本首部 `+0x08` 改写为 `0x58` `'X'`（`0x101a11490`）；② 接收端 `DcKcpFecReceiver` 用 RS-FEC 成功恢复出丢失的 `'Q'` 包后，也将恢复包的 `cmd` 标记为 `'X'` 再注入 `ikcp_input`（`0x101a1bf38` 将 `'Q'`/`'U'`/`'X'` 等价视为数据段入队，但计入 `fec_recover` 计数）。 |

#### 4. 重组消息末尾 4 字节 DataChannel 尾部元数据（`0x101a164c8` & `0x101a16ca0`）
- **发送端（`DcKcpTransport::SendData` `@ 0x101a164c8`）**：在调用 `ikcp_send` 分片之前，将原始 DataChannel 载荷拷贝到工作缓冲区，并在末尾追加 **4 字节小端元数据**：
  - `payload[N .. N+1]`：`uint16_t sid`（DataChannel Stream ID）；
  - `payload[N+2 .. N+3]`：`uint16_t msg_type`（`webrtc::DataMessageType`：`0 = kText`，`1 = kBinary`；对于 `CONTROL_DATA_CHANNEL` 恒为 `1`）。
- **接收端（`DcKcpTransport::ReadLoop` `@ 0x101a16ca0`）**：`ikcp_recv`（`0x101a1b860`）按 `frg` 倒序拼合完一整条消息（总长 $L \ge 4$）后，从 `buf[L-4 .. L-3]` 读出 `sid`、从 `buf[L-2 .. L-1]` 读出 `msg_type`，将真实载荷长度截断为 $L - 4$，回调上层 `ControlDataChannelObserver::OnMessage`。

### 2.3 CM256 RS-FEC 冗余校验包（`cmd = 0x56` `'V'`）32 字节线级头

当 `kcp_version >= 2` 时，所有首传 `'Q'` KCP 数据报（含其 28 字节 `"PCK"` 头）在发出前同时送入 `DcKcpFecGenerator::GenerateFecPackets`（`0x101a11184`）。当累计包数达到当前网络状态的触发阈值（`6 / 8 / 12 / 16` 包，上限 **`max_k = 20`** `@ 0x101a11400`）或组包等待时间达到 `max_wait_time_ms`（`10..30 ms`）时：
- 若组内仅有 $k = 1$ 个包：不运行矩阵编码，直接克隆该包并将 `+0x08` 处 `cmd` 置为 `0x58`（`'X'`）主动双发（`0x101a11490`）。
- 若组内有 $k \in [2, 20]$ 个包：按组内最长包长度 `block_size` 对不足长度的源包末尾补零对齐，查表取得冗余块数 $m \in [1, k]$，调用 **`cm256_encode`**（`0x101919654`，GF($2^8$) Cauchy Reed-Solomon 编码；接收端对应 `cm256_decode` `@ 0x101919b10`）生成 $m$ 个长度为 `block_size` 的校验块，每个校验块前封装 **32 字节（`0x20 B`）非对齐紧凑小端头**（编码函数 `0x101a1ce1c`，解码函数 `0x101a1d064`）：

| 字节偏移 | 长度 | 类型 (LE) | 字段名 | 反汇编偏移核实（`@ 0x101a1ce1c` / `0x101a1d064`） | 线级语义与约束 |
|---|---|---|---|---|---|
| `+0x00..0x02` | `3 B` | `char[3]` | `magic` | `"PCK"` (`0x50, 0x43, 0x4B`) | DTLS 层 KCP 家族识别魔数 |
| `+0x03` | `1 B` | `uint8_t` | `version` | `kcp_version` ($\ge 2$) | 协议版本号 |
| `+0x04..0x07` | `4 B` | `uint32_t` | `conv` | `0x00023356` (`stur w10, [x0, 4]`) | 会话标识 |
| `+0x08` | `1 B` | `uint8_t` | `cmd` | **`0x56` (`'V'`)** (`mov w10, 0x56; strb w10, [x0, 8]`) | RS-FEC 冗余校验包标识 |
| `+0x09..0x0C` | `4 B` | `uint32_t` | `fec_group_id` | `stur w10, [x0, 9]` | 单调递增的 FEC 编码组序号 |
| `+0x0D..0x10` | `4 B` | `uint32_t` | `start_kcp_sn` | `stur w10, [x0, 0xd]` | 本保护组内首个源 KCP 段的 `sn` 基准值 |
| `+0x11..0x18` | `8 B` | `uint64_t` | `kcp_sn_bitmask` | `stur x10, [x0, 0x11]` | 源包成员位图：第 $i$ 位（`1ULL << (sn - start_kcp_sn)`）为 `1` 表示 `start_kcp_sn + i` 属于本组（组内首尾 `sn` 跨度须 $< 64$，`0x101a11420`） |
| `+0x19..0x1C` | `4 B` | `uint32_t` | `block_size` | `stur w10, [x0, 0x19]` | 零填充对齐后的编码块字节长度（紧随 `+0x20` 后的校验块长度必须等于 `block_size`） |
| `+0x1D` | `1 B` | `uint8_t` | `original_count` ($k$) | `strb w10, [x0, 0x1d]` | 源数据块数量 $k \in [2, 20]$ |
| `+0x1E` | `1 B` | `uint8_t` | `protected_count` ($m$) | `strb w10, [x0, 0x1e]` | 本组生成的总校验块数量 $m \in [1, k]$ |
| `+0x1F` | `1 B` | `uint8_t` | `fec_index` | `strb w10, [x0, 0x1f]` | 当前校验块在 $m$ 个校验块中的索引（$0 \dots m-1$；`cm256_block` 行号为 $k + \text{fec\_index}$） |
| `+0x20..` | `block_size` | `uint8_t[]` | `fec_parity_data` | `memcpy(pkt + 0x20, ...)` | CM256 GF($2^8$) 编码产出的校验字节；恢复出的源包通过自身 KCP 头 `+0x18` 的 `len` 字段切除末尾补零（`28 + len`） |

### 2.4 接收端丢包反馈包（`cmd = 0x57` `'W'`）、自适应状态机与 210 字节三角阈值表

#### 1. 37 字节（`0x25 B`）反馈包结构（编码 `0x101a1d0fc` / 解析 `0x101a16a7c`）
接收端每统计完一个采样窗口，向发送端回传固定 **37 字节**的 `'W'` 控制包，同步 `dc_pro_kcp_rsfec_*` 遥测计数器：

| 字节偏移 | 长度 | 类型 (LE) | 字段名 | 说明（`@ 0x101a1d0fc` & `0x101a16a7c`） |
|---|---|---|---|---|
| `+0x00..0x03` | `4 B` | `char[3]+u8` | `magic + ver` | `"PCK"` + `kcp_version` |
| `+0x04..0x07` | `4 B` | `uint32_t` | `conv` | `0x00023356` |
| `+0x08` | `1 B` | `uint8_t` | `cmd` | **`0x57` (`'W'`)** |
| `+0x09..0x0C` | `4 B` | `uint32_t` | `total_expected_pkts` | 窗口内应收总包数基准（用于计算原始丢包率与残余丢包率分母） |
| `+0x0D..0x10` | `4 B` | `uint32_t` | `raw_lost_pkts` | FEC 恢复前原始丢失包数 |
| `+0x11..0x14` | `4 B` | `uint32_t` | `post_fec_lost_pkts` | 经 RS-FEC 纠错后仍未能恢复的残余丢包数 |
| `+0x15..0x18` | `4 B` | `uint32_t` | `fec_recovered_pkts` | RS-FEC 成功救回的数据包数（`dc_pro_kcp_rsfec_fec_recover_packet`） |
| `+0x19..0x1C` | `4 B` | `uint32_t` | `fec_recv_pkts` | 接收到的 `'V'` 冗余校验包数 |
| `+0x1D..0x20` | `4 B` | `uint32_t` | `dup_or_resend_pkts` | 接收到的主动双发 `'X'` / 重传 `'U'` 包计数 |
| `+0x21..0x24` | `4 B` | `uint32_t` | `feedback_seq_or_rtt` | 反馈序号 / 窗口统计周期标识 |

发送端在 `0x101a16b78` 按指数加权移动平均更新信道丢包率估计（百分比整数 `loss_pct` $\in [0, 99]$）：
$$\text{loss\_ewma}_{t} = 0.75 \times \text{loss\_ewma}_{t-1} + 0.25 \times \text{loss\_sample}_{t}$$

#### 2. `DcKcpFecGenerator::UpdateNetWorkInfo`（`0x101a10d70`）四态自适应控制器
根据平滑后的丢包率与 RTT，`DcKcpFecGenerator` 在 4 个网络状态档位（`[this + 0x5c]` = `0..3`）间迁移，协同调节组包触发阈值（`[this + 0x58]`）与最大等待超时 `max_wait_time_ms`（`[this + 0x54]`，限制在 `10..30 ms`）：
- **State 0（极佳网络）**：低丢包，组包触发阈值 `16` 包，最小冗余开销；
- **State 1（轻度抖动）**：组包触发阈值 `12` 包，`max_wait_time_ms` 适度收紧；
- **State 2（中度丢包）**：组包触发阈值 `8` 包，缩短凑包等待以加快校验包发出；
- **State 3（重度弱网）**：组包触发阈值降至 `6` 包，`max_wait_time_ms` 动态压低至 `10..30 ms` 下沿以优先保底实时性。

#### 3. `__DATA.__data @ 0x1029eb288` 210 字节 RS-FEC 三角丢包阈值表（完整二进制提取）
静态初始化函数 `0x101a10c10`–`0x101a10d68`（由 `0x101a11c58` 调用）读取 `__DATA.__data` 段 `vmaddr = 0x1029eb288`（`fileoff = 0x29eb288`）处的 **210 字节**（$\sum_{k=1}^{20} k = 210$）紧凑三角阈值表，展开填充至 `__DATA.__bss @ 0x102ab998c` 的 `20 × 100` 二维查找表 `uint8_t fec_m_table[20][100]`。
**查表规则**：给定组内源包数 $k \in [1, 20]$ 与当前丢包率百分比整数 $L \in [0, 99]$，令第 $k$ 行的阈值数组为 $T_k[0 \dots k-1]$，则选用的校验块数 $m \in [1, k]$ 为满足 $L < T_k[m-1]$ 的**最小正整数 $m$**（例如当 $k = 10$ 时：$L = 0\% \rightarrow m = 1$；$L \in [1\%, 3\%] \rightarrow m = 2$；$L \in [4\%, 6\%] \rightarrow m = 3$；……；$L \ge 25\% \rightarrow m = 10$ 全冗余）：

| 源包数 $k$ | 最大校验数 $\max m$ | `__DATA.__data @ 0x1029eb288` 实测丢包率百分比上界序列 $T_k[0 \dots k-1]$（单位：`%`） |
|---|---|---|
| `k = 1` | `1` | `[100]` |
| `k = 2` | `2` | `[6, 100]` |
| `k = 3` | `3` | `[4, 11, 100]` |
| `k = 4` | `4` | `[3, 8, 14, 100]` |
| `k = 5` | `5` | `[2, 7, 12, 17, 100]` |
| `k = 6` | `6` | `[2, 6, 11, 15, 20, 100]` |
| `k = 7` | `7` | `[2, 5, 9, 13, 17, 21, 100]` |
| `k = 8` | `8` | `[2, 5, 8, 12, 16, 19, 23, 100]` |
| `k = 9` | `9` | `[2, 4, 8, 11, 15, 18, 21, 24, 100]` |
| `k = 10` | `10` | `[1, 4, 7, 10, 13, 17, 20, 22, 25, 100]` |
| `k = 11` | `11` | `[1, 4, 6, 9, 13, 16, 18, 21, 24, 26, 100]` |
| `k = 12` | `12` | `[1, 3, 6, 9, 12, 15, 17, 20, 23, 25, 27, 100]` |
| `k = 13` | `13` | `[1, 3, 6, 8, 11, 14, 16, 19, 21, 24, 26, 28, 100]` |
| `k = 14` | `14` | `[1, 3, 5, 8, 10, 13, 15, 18, 20, 23, 25, 27, 29, 100]` |
| `k = 15` | `15` | `[1, 3, 5, 7, 10, 12, 15, 17, 19, 22, 24, 26, 28, 30, 100]` |
| `k = 16` | `16` | `[1, 3, 5, 7, 9, 12, 14, 16, 18, 21, 23, 25, 27, 28, 30, 100]` |
| `k = 17` | `17` | `[1, 2, 4, 7, 9, 11, 13, 16, 18, 20, 22, 24, 26, 27, 29, 30, 100]` |
| `k = 18` | `18` | `[1, 2, 4, 6, 8, 11, 13, 15, 17, 19, 21, 23, 25, 26, 28, 30, 31, 100]` |
| `k = 19` | `19` | `[1, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 25, 27, 29, 30, 32, 100]` |
| `k = 20` | `20` | `[1, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 21, 23, 25, 26, 28, 29, 30, 32, 100]` |

### 2.5 与视频面 RTP `call/rsfec_receive_stream_impl.cc`（`max_k = 109`）的边界对比

二进制内同时存在两套复用 `cm256` GF($2^8$) 算子的 RS-FEC 子系统，切勿混淆其组包边界：

| 维度 | 控制面 `DcKcpFecGenerator / Receiver` (`dc_pro_kcp_rsfec_*`) | 视频面 `webrtc::RsfecReceiveStreamImpl` (`call/rsfec_receive_stream_impl.cc`) |
|---|---|---|
| 核心实现地址 | 生成器 `0x101a11184` / 接收器 `0x101a131f4` | `RsfecReceiveStreamImpl` `@ 0x1016c3ee8`、`WebRTC-RsFecMaxK` 解析 `@ 0x1018cd0d8` |
| 承载协议层 | DTLS $\rightarrow$ `"PCK"` `cmd = 0x56` (`'V'`) 32B 头 | SRTP $\rightarrow$ 独立 RS-FEC SSRC RTP 包 |
| **最大源块数 `max_k`** | **`20`**（硬编码上限 `0x101a11400`，且 `sn` 位图跨度 $< 64$） | **默认 `48`**（`@ 0x1021955bc`），Field Trial `"max-k"` **硬上限 `109`**（`@ 0x1021955c0`） |
| 工程设计取舍 | 输入包稀疏且体积小，限制 $k \le 20$ 并将凑包等待压在 `10..30 ms` 以避免引入人为输入延迟 | 4K/高帧率视频单帧即可拆出数十至上百个 MTU RTP 包，大 $k$（最高 109）可显著摊薄大帧突发丢包冗余率 |

---

## 3. `libinput` 跨平台输入转换引擎（`0x1029f6ab0`–`0x1029f6c58`）

### 3.1 `libinput` 导出单例内存布局与 `InputManager` 核心架构

`nrd-ios-client` 导出符号表中保留了静态链接自 `libinput` 库的 15 个函数局部静态单例（及其 `__cxa_guard_acquire` 初始化锁），全部位于 `__DATA.__bss` 的 **`0x1029f6ab0`–`0x1029f6c58`** 连续区间：

| `__DATA.__bss` 地址 | 大小 | C++ 符号名（Demangled） | 对应构造函数 / 虚表地址 | 职责概述 |
|---|---|---|---|---|
| `0x1029f6ab0` (`+0x40` guard `0x1029f6af0`) | `64 B` | `InputManager::GetInstance()::input_manager` | 构造 `0x101fb2304`（ObjC 包装类 `InputManager` `@ 0x100cc9e9c`） | 顶层输入管理器：维护源/宿设备分辨率与可点击区域 RB-Tree（`+0x00..0x37`），聚合 `TransformerManager`（`+0x38`）、`KeycodeConverterManager`（`+0x39`）与 `ClipboardFormatConverter`（`+0x3a`） |
| `0x1029f6af8` (`+0x08` guard `0x1029f6b00`) | `8 B` | `AndroidLabelKeycodeConverter::GetInstance()::...` | 构造 `0x101fb3254` / vtable `0x1027d94e0` | `OS = 1`（Android）：标准键名 $\leftrightarrow$ `AKEYCODE_*` |
| `0x1029f6b08` (`+0x08` guard `0x1029f6b10`) | `8 B` | `IOSLabelKeycodeConverter::GetInstance()::...` | 构造 `0x101fb3ba8` / vtable `0x1027d9538` | `OS = 2`（iOS）：标准键名 $\leftrightarrow$ USB HID Usage (`UIKeyboardHIDUsage`) |
| `0x1029f6b18` (`+0x08` guard `0x1029f6b20`) | `8 B` | `WindowsLabelKeycodeConverter::GetInstance()::...` | 构造 `0x101fb5180` / vtable `0x1027d9638` | `OS = 0`（Windows）：标准键名 $\leftrightarrow$ Win32 `VK_*` |
| `0x1029f6b28` (`+0x10` guard `0x1029f6b38`) | `16 B` | `MultiPointSlotManager::GetInstance()::...` | 构造 `0x101fb5ab4` / vtable `0x1027d9690` | 32 槽触控协议中 `26..31` 号多指专用槽位分配与 `SLOTMULTIPRESS/RELEASE` 生成 |
| `0x1029f6b40` (`+0x28` guard `0x1029f6b68`) | `40 B` | `MuMuManager::GetInstance()::mumu_manager` | 方法集 `0x101fb6d90`–`0x101fb76c0` | MuMu 模拟器 / 云手机屏幕旋转坐标换算、按键与文本控制指令封装 |
| `0x1029f6b70` (`+0x08` guard `0x1029f6b78`) | `8 B` | `MACLabelKeycodeConverter::GetInstance()::...` | 构造 `0x101fb482c` / vtable `0x1027d95e0` | `OS = 3`（macOS）：标准键名 $\leftrightarrow$ Carbon `CGKeyCode` (`kVK_*`) |
| `0x1029f6b80`..`0x1029f6b90` | `24 B` | `AndroidToMacTransformer` (+ guard `0x1029f6b98`) | 构造 `0x101fb9d8c` / vtable `0x1027d98b0` | `src_os=1 -> dst_os=3` 事件转换器 |
| `0x1029f6ba0`..`0x1029f6bb0` | `24 B` | `AndroidToWindowsTransformer` (+ guard `0x1029f6bb8`) | 构造 `0x101fb9f04` / vtable `0x1027d9900` | `src_os=1 -> dst_os=0` 事件转换器 |
| `0x1029f6bc0`..`0x1029f6bd0` | `24 B` | `IOSToMacTransformer` (+ guard `0x1029f6bd8`) | 构造 `0x101fbb000` / vtable `0x1027d99f0` | `src_os=2 -> dst_os=3` 核心转换器（`TransformEvent @ 0x101fbbb80`） |
| `0x1029f6be0`..`0x1029f6bf0` | `24 B` | `IOSToWindowsTransformer` (+ guard `0x1029f6bf8`) | 构造 `0x101fbb294` / vtable `0x1027d9a40` | `src_os=2 -> dst_os=0` 核心转换器（`TransformEvent @ 0x101fbdc94`） |
| `0x1029f6c00`..`0x1029f6c08` | `8 B` | `MacToMacTransformer` (+ guard `0x1029f6c08`) | 构造 `0x101fc02d0` / vtable `0x1027d9a90` | `src_os=3 -> dst_os=3` 同构转换器 |
| `0x1029f6c10`..`0x1029f6c20` | `24 B` | `MacToWindowsTransformer` (+ guard `0x1029f6c28`) | 构造 `0x101fbbaa4` / vtable `0x1027d9ae0` | `src_os=3 -> dst_os=0` 继承自 `DeskCommonToWindowsTransformer` |
| `0x1029f6c30`..`0x1029f6c40` | `24 B` | `WindowsToMacTransformer` (+ guard `0x1029f6c48`) | 构造 `0x101fc0190` / vtable `0x1027d9c18` | `src_os=0 -> dst_os=3` 继承自 `DeskCommonToMacTransformer` |
| `0x1029f6c50`..`0x1029f6c58` | `8 B` | `WindowsToWindowsTransformer` (+ guard `0x1029f6c58`) | 构造 `0x101fc0508` / vtable `0x1027d9c68` | `src_os=0 -> dst_os=0` 同构转换器 |

**平台枚举常量（`OS Type`）**：由 `KeycodeConverterManager::GetConverter(int os)`（`0x101fb4554`）与 `Transformer::GetTransformer(int src_os, int dst_os)`（`0x101fbfdbc`）交叉核实：
- `0` = **Windows**
- `1` = **Android**
- `2` = **iOS**（ObjC 包装层 `-[InputManager init]` `@ 0x100cc9f20` 将本机 `src_device` 固定初始化为 `os = 2`）
- `3` = **macOS**

### 3.2 `MultiPointSlotManager`（32 槽触控空间与 `26..31` 多指状态机）与 `MuMuManager`

在 Android / MuMu 模拟器远控触控协议中，底层输入服务支持 **32 个并发触控槽位（Slot `0..31`）**：其中低位槽位 `0..25` 预留给单点触控、虚拟摇杆、视角旋转与预设键位映射，而 **`MultiPointSlotManager`（`0x101fb5ab4`–`0x101fb6950`，对象大小 `16 B`）专门管理高位的 6 个动态多指手势槽位 `26..31`**：

1. **槽位分配器内存结构与状态迁移**：
   - `+0x00..0x07`：vtable 指针（`0x1027d9690`）；
   - `+0x08..0x0d`：`bool slot_occupied[6]`（在构造函数 `0x101fb5ab4` 与全量复位 `0x101fb5c64` 中通过 `str wzr, [x0, 8]; strh wzr, [x0, 0xc]` 清零，对应物理槽号 `26, 27, 28, 29, 30, 31`）。
   - **按下分配（`AllocateSlot` `@ 0x101fb5af8`）**：从 `idx = 0..5` 线性扫描首个 `slot_occupied[idx] == 0` 的空槽，将其置为 `1` 并返回物理槽号 **`slot = idx + 26`**（`add w0, w8, 0x1a`）；若 6 槽全满则返回 **`-1`**（超限触点被静默丢弃）。
   - **抬起释放（`ReleaseSlot` `@ 0x101fb5bac`）**：校验 `(uint32_t)(slot - 26) < 6`，执行 `strb wzr, [x0, slot - 0x12]`（即 `slot_occupied[slot - 26] = 0`）。
2. **`SLOTMULTIPRESS` / `SLOTMULTIRELEASE` 线级报文格式**：
   - **全槽强制释放（`ResetAllSlots` `@ 0x101fb5c64`）**：清空 6 个槽位标志，直接返回静态常量指令串：
     ```text
     SLOTMULTIRELEASE:26:27:28:29:30:31
     ```
     （常量地址 `0x10242060e`，`fileoff = 0x242060e`）。
   - **多指按压/移动（`BuildMultiPressCmd` `@ 0x101fb6304`–`0x101fb66c8`）**：将同帧内处于按下或移动状态的触点拼成单条批处理指令（每个触点携带槽号与旋转缩放后的目标整数像素坐标）：
     ```text
     SLOTMULTIPRESS:<slot_1>:<slot_1>:<px_x1>:<px_y1>[:<slot_2>:<slot_2>:<px_x2>:<px_y2>...]
     ```
   - **指定槽位释放（`BuildMultiReleaseCmd` `@ 0x101fb5ea8`）**：
     ```text
     SLOTMULTIRELEASE:<slot_1>[:<slot_2>...]
     ```
3. **`MuMuManager`（`0x101fb6d90`–`0x101fb76c0`）屏幕旋转公式与指令集封装**：
   - **多显示屏前缀封装（`0x101fb6d90`）**：读取 `[MuMuManager + 0x18]` 处的 `int32_t display_id`，将所有发往 `CONTROL_DATA_CHANNEL` 的 MuMu 控制指令统一封装为：
     ```text
     <display_id>:<COMMAND_BODY>\n
     ```
   - **屏幕旋转与像素坐标换算（`0x101fb6f10` & `0x101fb6468`）**：读取目标屏幕宽高 `width = [this + 0x1c]`、`height = [this + 0x20]` 及旋转角 `rotation = [this + 0x24]`，对输入归一化坐标 $(x, y) \in [0, 1]^2$ 执行旋转并用 `fcvtas`（四舍五入至最近整数）换算为像素坐标：
     $$(x_{\text{rot}},\ y_{\text{rot}}) = \begin{cases} (1.0 - y,\ x) & \text{if } \text{rotation} == 90^\circ\ (\texttt{0x5a}) \\ (y,\ 1.0 - x) & \text{if } \text{rotation} == 270^\circ\ (\texttt{0x10e}) \\ (x,\ y) & \text{otherwise } (0^\circ) \end{cases}$$
     $$\text{px\_x} = \text{round}(x_{\text{rot}} \times \text{width}), \quad \text{px\_y} = \text{round}(y_{\text{rot}} \times \text{height})$$
   - **键盘、文本与特殊控制指令（`0x101fb6ffc`–`0x101fb7550`，静态常量初始化 `@ 0x102025a4c`）**：
     - 按键按下：`<display_id>:KBDPR:<android_keycode>:1\n`
     - 按键抬起：`<display_id>:KBDRL:<android_keycode>:0\n`
     - UTF-8 文本注入：`<display_id>:TEXT:<utf8_string>\n`
     - 编辑控制键（`0x101fb7418`）：`keycode == 14 (0x0e)` $\rightarrow$ `TEXT_CONTROL:BACKSPACE`；`keycode == 28 (0x1c)` $\rightarrow$ `TEXT_CONTROL:ENTER`。

### 3.3 `{IOS,MAC,Android,Windows}LabelKeycodeConverter` 键码映射表结构

四套平台键码转换器共享完全一致的内存表项结构与线性扫描虚函数表布局：

1. **表项内存布局（每项固定 `32 B` / `0x20 B`）**：
   - `+0x00..+0x17`（`24 B`）：libc++ `std::string label`（SSO 短字符串直接内联存储于前 23 字节，`+0x17` 字节存放长度；$\ge 23$ 字节长字符串在 `+0x17` 最高位置 `1` 并堆分配，如 `TV_AUDIO_DESCRIPTION_MIX_DOWN`）。
   - `+0x18..+0x1b`（`4 B`）：`int32_t code`（目标平台原生虚拟键码或鼠标按键掩码）。
   - `+0x1c..+0x1f`（`4 B`）：对齐填充。
2. **双表分离与未命中哨兵值**：
   - 每个平台维护两张独立静态表：**鼠标按键表**（固定 **5 项** = `160 B`）与**键盘按键表**（如 iOS 键盘表位于 `0x102b51130`..`0x102b51f30`，共 **`0xe00 / 32 = 112` 项**；Windows 键盘表位于 `0x102b52e78`..`0x102b54a38`，共 **`0x1bc0 / 32 = 222` 项**；Android 键盘表位于 `0x102b4eee0`；macOS 键盘表位于 `0x102b52018`）。
   - 虚表槽位与错误码：
     - `vtable[2]` (`+0x10`) `MouseCodeToLabel(int code) -> std::string`（未命中返回 `""`）
     - `vtable[3]` (`+0x18`) `KeycodeToLabel(int code) -> std::string`（未命中返回 `""`）
     - `vtable[4]` (`+0x20`) `LabelToKeycode(const std::string& label) -> int`（未命中返回 **`-10001` / `-0x2711`**）
     - `vtable[5]` (`+0x28`) `LabelToMouseCode(const std::string& label) -> int`（未命中返回 **`-10000` / `-0x2710`**）
3. **四平台代表性键名到原生键码实测对照表**（由静态构造器 `0x10201ed08`–`0x1020259f0` 逐项核实）：

| 标准键名标签 (`label`) | iOS (`OS=2`, USB HID `0x07`) | macOS (`OS=3`, `CGKeyCode`) | Android (`OS=1`, `AKEYCODE_*`) | Windows (`OS=0`, Win32 `VK_*`) |
|---|---|---|---|---|
| `MOUSE_PRIMARY` (左键) | `1` (`0x01`) | `1` (`0x01`) | `1` (`0x01`) | `1` (`0x01`, `VK_LBUTTON`) |
| `MOUSE_SECONDARY` (右键) | `2` (`0x02`) | `2` (`0x02`) | `2` (`0x02`) | `2` (`0x02`, `VK_RBUTTON`) |
| `MOUSE_TERTIARY` (中键) | `4` (`0x04`) | `4` (`0x04`) | `4` (`0x04`) | `16` (`0x10`, `VK_MBUTTON` 映射标志) |
| `MOUSE_BACK` (侧键后退) | `8` (`0x08`) | `8` (`0x08`) | `8` (`0x08`) | `32` (`0x20`, `XBUTTON1` 标志) |
| `MOUSE_FORWARD` (侧键前进) | `16` (`0x10`) | `16` (`0x10`) | `16` (`0x10`) | `64` (`0x40`, `XBUTTON2` 标志) |
| `CTRL_LEFT` / `CTRL_RIGHT` | `0xE0` (`224`) / `0xE4` (`228`) | `0x3B` (`59`) / `0x3E` (`62`) | `113` (`0x71`) / `114` (`0x72`) | `0xA2` (`162`) / `0xA3` (`163`) |
| `SHIFT_LEFT` / `SHIFT_RIGHT` | `0xE1` (`225`) / `0xE5` (`229`) | `0x38` (`56`) / `0x3C` (`60`) | `59` (`0x3B`) / `60` (`0x3C`) | `0xA0` (`160`) / `0xA1` (`161`) |
| `ALT_LEFT` / `ALT_RIGHT` | `0xE2` (`226`) / `0xE6` (`230`) | `0x3A` (`58`, Option) / `0x3D` (`61`) | `57` (`0x39`) / `58` (`0x3A`) | `0xA4` (`164`) / `0xA5` (`165`) |
| `CAPS_LOCK` | `0x39` (`57`) | `0x39` (`57`) | `115` (`0x73`) | `0x14` (`20`, `VK_CAPITAL`) |
| `ENTER` / `ESCAPE` | `0x28` (`40`) / `0x29` (`41`) | `0x24` (`36`) / `0x35` (`53`) | `66` (`0x42`) / `111` (`0x6F`) | `0x0D` (`13`) / `0x1B` (`27`) |
| `DEL` (Backspace) / `FORWARD_DEL` | `0x2A` (`42`) / `0x4C` (`76`) | `0x33` (`51`) / `0x75` (`117`) | `67` (`0x43`) / `112` (`0x70`) | `0x08` (`8`, `VK_BACK`) / `0x2E` (`46`, `VK_DELETE`) |
| `TAB` / `SPACE` | `0x2B` (`43`) / `0x2C` (`44`) | `0x30` (`48`) / `0x31` (`49`) | `61` (`0x3D`) / `62` (`0x3E`) | `0x09` (`9`) / `0x20` (`32`) |
| `DPAD_UP` / `DOWN` / `LEFT` / `RIGHT` | `0x52` / `0x51` / `0x50` / `0x4F` | `0x7E` / `0x7D` / `0x7B` / `0x7C` | `19` / `20` / `21` / `22` | `0x26` / `0x28` / `0x25` / `0x27` |
| `PAGE_UP` / `PAGE_DOWN` | `0x4B` (`75`) / `0x4E` (`78`) | `0x74` (`116`) / `0x79` (`121`) | `92` (`0x5C`) / `93` (`0x5D`) | `0x21` (`33`) / `0x22` (`34`) |
| `'A'` / `'S'` / `'D'` / `'W'` | `0x04` / `0x16` / `0x07` / `0x1A` | `0x00` / `0x01` / `0x02` / `0x0D` | `29` / `47` / `32` / `51` | `0x41` / `0x53` / `0x44` / `0x57` |
| `'0'` / `'1'` .. `'9'` | `0x27` / `0x1E` .. `0x26` | `0x1D` / `0x12` .. `0x19` | `7` / `8` .. `16` | `0x30` / `0x31` .. `0x39` |
| `F1` / `F2` / `F3` / `F4` | `0x3A` / `0x3B` / `0x3C` / `0x3D` | `0x7A` / `0x78` / `0x63` / `0x76` | `131` / `132` / `133` / `134` | `0x70` / `0x71` / `0x72` / `0x73` |

### 3.4 `Transformer` 4×2 转换矩阵、修饰键二跳转换与鼠标坐标归一化公式

#### 1. 4×2 平台路由矩阵（`Transformer::GetTransformer` `@ 0x101fbfdbc`）
`libinput` 支持从任意端（Windows / Android / iOS / macOS）作为主控端，向桌面被控端（**Windows `dst_os = 0`** 或 **macOS `dst_os = 3`**）发起远控转换：

| 源端 `src_os` \ 目标被控端 `dst_os` | `dst_os = 0` (Windows 被控端) | `dst_os = 3` (macOS 被控端) |
|---|---|---|
| `src_os = 0` (Windows) | `WindowsToWindowsTransformer` (`0x1029f6c50`) | `WindowsToMacTransformer` (`0x1029f6c30`) |
| `src_os = 1` (Android) | `AndroidToWindowsTransformer` (`0x1029f6ba0`) | `AndroidToMacTransformer` (`0x1029f6b80`) |
| **`src_os = 2` (iOS 本机活跃路径)** | **`IOSToWindowsTransformer` (`0x1029f6be0`, `@ 0x101fbdc94`)** | **`IOSToMacTransformer` (`0x1029f6bc0`, `@ 0x101fbbb80`)** |
| `src_os = 3` (macOS) | `MacToWindowsTransformer` (`0x1029f6c10`) | `MacToMacTransformer` (`0x1029f6c00`) |

#### 2. 动作重命名、硬件键码二跳转换与修饰键处理
在 `IOSToWindowsTransformer::TransformEvent`（`0x101fbdc94`）与 `IOSToMacTransformer::TransformEvent`（`0x101fbbb80`）中：
- **触控模拟鼠标动作映射**：
  - `"finger_down"` $\rightarrow$ `"mouse_press"`；`"finger_up"` $\rightarrow$ `"mouse_release"`；`"finger_click"` $\rightarrow$ `"mouse_click"`；
  - `"finger_scroll"` $\rightarrow$ `"mouse_scroll"`；
  - `"finger_move_absolute"` $\rightarrow$ `"mouse_move_absolute"`；
  - `"finger_move_relative"` $\rightarrow$ `"mouse_move_relative"`；
  - `"finger_move_variety_relative"` $\rightarrow$ `"mouse_move_variety_relative"`。
- **二跳键码与修饰键转换（`0x101fba6f8` / `0x101fbcb54` / `0x101fbec68`）**：
  每个 `Transformer` 实例在 `+0x08` 持有 `src_converter`，在 `+0x10` 持有 `dst_converter`。收到硬件键盘 `"kbd_press"` / `"kbd_release"` / `"kbd_click"` 时，先调用 `label = src_converter->KeycodeToLabel(src_code)` 还原为平台无关标准标签（如 iPad 外接键盘 `0xE0` $\rightarrow$ `"CTRL_LEFT"`，`0xE2` $\rightarrow$ `"ALT_LEFT"`，`0xE1` $\rightarrow$ `"SHIFT_LEFT"`），再调用 `dst_code = dst_converter->LabelToKeycode(label)` 映射为目标 OS 键码（如 Windows `0xA2 VK_LCONTROL` 或 macOS `0x3B kVK_Control`）；若返回 `-10001`（`-0x2711`）则丢弃该不支持键。Swift UI 层（`KeyboardBaseView.swift`）提供 Win/Command 与 Ctrl 快捷软键切换，直接向 `libinput` 注入对应的标准标签（如 `"WINDOW_LEFT"` / `"CTRL_LEFT"`）。

#### 3. 鼠标三类坐标归一化公式与越界丢弃哨兵（`0x101fb0fb4`–`0x101fb10d0`）

ObjC 层通过 `-[InputManager setSourceDeviceResolutionWidth:height:]`（`0x100cc9fc8`）与 `-[InputManager setSourceDeviceClickableAreaLeftTopX:leftTopY:rightTopX:rightTopY:leftBottomX:leftBottomY:rightBottomX:rightBottomY:]`（`0x100cca03c`）在源设备上下文中注入视图帧尺寸 $(W_{\text{src}}, H_{\text{src}})$ 及视频画面四顶点可点击矩形（`[rect + 0x00..0x1c]`，未设置时默认填充 `INT32_MIN = -0x80000000`）：

1. **绝对坐标归一化（`mouse_move_absolute`，`@ 0x101fb0fb4`）**：
   - 对象构造时（`0x101fb0a30`）先将输出浮点坐标 `(abs_x, abs_y)`（位于 `[event + 0x30, +0x38]`）预置为越界哨兵值 **`-2147483648.0`**（IEEE-754 double `0xc1e0000000000000`）。
   - 若四顶点可点击区域均已配置（均 $\ne \texttt{-0x80000000}$），计算水平边界 $[x_{\min}, x_{\max}]$ 与垂直边界 $[y_{\min}, y_{\max}]$：
     - **黑边越界拦截**：仅当 $x_{\min} \le x \le x_{\max}$ 且 $y_{\min} \le y \le y_{\max}$ 且跨度非零时才计算归一化值：
       $$\text{abs\_x} = \frac{\text{double}(x - x_{\min})}{\text{double}(x_{\max} - x_{\min})} \in [0.0, 1.0], \qquad \text{abs\_y} = \frac{\text{double}(y - y_{\min})}{\text{double}(y_{\max} - y_{\min})} \in [0.0, 1.0]$$
     - 若触点落在视频画面外的黑边（Letterbox）区域，`abs_x` 保持哨兵值 `-2147483648.0`；在 JSON 序列化器 `0x101fb0b0c` 中检测到 `fcmp d0, d1` 命中哨兵值时，**直接输出空字符串 `""`**，从而在源头阻断无效越界点击下发。
   - 若未设置可点击子区域（任一顶点为 `INT32_MIN`，`0x101fb1020`）：回退为整屏尺寸归一化：
     $$\text{abs\_x} = \frac{\text{double}(x)}{\text{double}(W_{\text{src}})}, \qquad \text{abs\_y} = \frac{\text{double}(y)}{\text{double}(H_{\text{src}})}$$
2. **比例相对位移归一化（`mouse_move_variety_relative`，`@ 0x101fb10a0`）**：
   适用于触控板手势相对滑动，将源视图整数像素增量 $(\Delta x, \Delta y)$ 除以源视图宽高转为跨分辨率比例增量：
   $$\text{rel\_x} = \frac{\text{double}(\Delta x)}{\text{double}(W_{\text{src}})}, \qquad \text{rel\_y} = \frac{\text{double}(\Delta y)}{\text{double}(H_{\text{src}})}$$
3. **原始像素相对位移与滚轮增量（`mouse_move_relative` / `mouse_scroll`，`@ 0x101fb10d0` & `0x101fb1198`）**：
   直接执行有符号整数转双精度浮点（`scvtf d0, w8`），保留原始计数不作除法缩放：$\text{delta\_x} = \text{double}(\Delta x),\ \text{delta\_y} = \text{double}(\Delta y)$。

### 3.5 虚拟按键（`default_plan.txt`）、宏按键（`MacroKeyComponent`）与手柄（`GameController` + `NTES_gamePadShock`）调用链

#### 1. `default_plan.txt` 虚拟键鼠方案与 `libinput` 复合键拆解
随包内置的 `Payload/nrd-ios-client.app/default_plan.txt`（`5,581 B` JSON）定义了三大控件组 `keyboard`、`mouse`、`global`，其控件 `"type"` 与 `libinput` 虚拟事件处理器（macOS `@ 0x101fbc4c4` / Windows `@ 0x101fbe5d8`）严格对应：
- `"single_key"`（如 `"key": "ESCAPE"`、`"key": "MOUSE_PRIMARY"`、`"press_and_lock": true`）：Swift 按下/抬起时生成 `"action": "virtual_keys_press"` / `"virtual_keys_release"`，`libinput`（`0x101fbcc08` / `0x101fbed1c`）识别 `"MOUSE_"` 前缀自动分流生成 `"mouse_press"` 或 `"kbd_press"`。
- `"combination_key"`（如 `"key": "CTRL_LEFT+C"`、`"WINDOW_LEFT+D"`）：`libinput` 在 `0x101fbd0cc`（Mac）/ `0x101fbf1e0`（Win）调用 `SplitString(key, '+')`（`0x101fc0b70`，分隔符 `0x2b` `'+'`），将每个子键名分别映射为 `{"input_device": "keyboard"|"mouse", "input_code": code}`，输出 `"action": "combination_keys_press"` / `"combination_keys_release"` 数组帧。
- `"direction_swipehold"`（新版本兼容升级为 `"letter_wheel"`，日志 `@ 0x102346260`，如 `"key": "W+A+S+D"` 或 `"DPAD_UP+DPAD_LEFT+DPAD_DOWN+DPAD_RIGHT"`）与 `"directional_mouse_scroll"`（如 `"value": "mouse_scroll_all"` / `"oneway_mouse_scroll"`）：八向轮盘摇杆与滚轮触控控件按扇区角度实时合成为对应方向键或 `mouse_scroll` 事件。

#### 2. 宏按键组件（`MacroKeyComponent.swift` `@ 0x100620780`）
在 `0x100620780`–`0x100620a60` 的步进执行循环中，`MacroKeyComponent` 按用户配置的宏步骤序列（按键/鼠标动作 + 延时）逐步执行：
1. 将当前宏步骤模型通过 `JSONEncoder.encode`（`0x100620798`）编码为内层 JSON 字符串；
2. 封装进外层虚拟输入事件信封（类型标识 `0x0e = 14` `@ 0x100620850`，元数据 `0x1002672dc`）再次执行 `JSONEncoder.encode`（`0x100620874`）；
3. 调用 `[[InputManager sharedInstance] transformEvent:jsonStr]`（`stub 0x10207e480` `@ 0x100620944`）完成目标平台键码转换；
4. 若转换结果非空（`0x100620994`），调用 `[[StreamerManager sharedInstance] sendControlData:str size:count toHandle:handle]`（`stub 0x10206bd80` `@ 0x100620a00`）经 `CONTROL_DATA_CHANNEL`（`KCP + RS-FEC`）实时发出。

#### 3. 物理/虚拟手柄（`GameController` + `NTES_gamePadShock`）双向闭环
1. **下行状态帧（`GamePadControlViewModel.swift` `@ 0x100349b20`–`0x10034a450`）**：
   - 监听 Apple `GameController.framework`（`GCController` / `GCExtendedGamepad`）或屏幕虚拟手柄输入，维护最多 4 个手柄槽位（`index = 0..3`，未连接槽标记为 `4`/`5`）。
   - **不经过 `libinput`**（因被控端直接挂载虚拟 XInput 驱动），直接序列化为三类标准 XInput JSON 报文并通过 `StreamerManager.sendControlData:size:toHandle:` 发送：
     - 连接/断开（`0x100349ff0`）：`{"action":"gpd_connect","index":0}` / `{"action":"gpd_disconnect","index":0}`；
     - 状态更新（`0x100349c04`，`GamepadUpdateModel` `@ 0x10094b834`，字段常量 `@ 0x10233931c..0x10233938d`）：包含 `"action": "gpd_update"`、`"index"`、`"buttons"`（XInput 按键位掩码）、`"left_trigger"`、`"right_trigger"`、`"left_thumb_x"`、`"left_thumb_y"`、`"right_thumb_x"`、`"right_thumb_y"`。
2. **上行震动反馈帧（`NTES_gamePadShock` $\rightarrow$ `vibration(index:leftMotor:rightMotor:)` `@ 0x10034ab40`–`0x10034af98`）**：
   - 被控端虚拟 XInput 驱动捕获游戏双马达震动请求后，通过数据通道回传控制消息，经上行分发器 `0x1005eb780`（消息类型 `0x0f = 15` `@ 0x1005eb784`）解出 `(index, leftMotor, rightMotor)` 并调用 `GamePadControlViewModel.vibration(index:leftMotor:rightMotor:)`。
   - **双路触觉执行分支**：
     - 若槽位匹配屏幕虚拟手柄或无独立马达控制器（`0x10034ae18`）：读取用户偏好设置开关 **`NTES_gamePadShock`**（常量 `@ 0x1023116e0`，绑定 `@ 0x1005b0814`，访问器 `@ 0x10034ae6c`）；当开关开启且 `leftMotor > 0 || rightMotor >= 1` 时，调用 `AudioToolbox` 的 **`AudioServicesPlayAlertSound(0xFFF)`**（`kSystemSoundID_Vibrate = 4095`，`@ 0x10034aea0`）驱动 iPhone/iPad 机身 Taptic Engine 震动。
     - 若槽位匹配支持触觉引擎的物理外接手柄（如 Xbox / DualSense `GCController`，`0x10034af20`）：检索 `GamePadModel` 实例并调用 `GamePadModel.vibration(leftMotor:rightMotor:)`（`@ 0x100907a54`），通过 `CoreHaptics` / `GCDeviceHaptics` 驱动手柄左右高低频马达同步震动。
