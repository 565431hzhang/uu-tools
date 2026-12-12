# 02 — 原生串流核心引擎、信令状态机与远控协议栈深度解析

> **分析对象**：`Payload/nrd-ios-client.app/nrd-ios-client`（`46,957,792 B`，ARM64 Mach-O `MH_EXECUTE`，`UUID: ca76b1b7-9fd8-3f42-9e11-826ce910ab37`）及 `Frameworks/StreamerCore.framework/StreamerCore`（`35,520 B`，`UUID: 753de055-8c68-34f2-9ffe-4d2618a23e2a`）
> **版本基线**：App `4.50.1 (build 213)` / 原生串流引擎 `streamer/V5.1.3`（内部协议子版本 `1.3.2`） / 定制 WebRTC 分支 `5405.1.39`（基于 Chromium M109 深度改造）
> **证据准则**：本文所有源码路径、导出符号、Objective-C++/C ABI 虚表槽位、SwiftProtobuf 类型/字段名、Socket.IO 信令事件及虚拟地址（`vmaddr`）/ 文件偏移（`fileoff`）均直接从二进制原始字节与反汇编核实（`L1` 静态实证）；对运行时动态协商行为的归纳均显式标注依据。

---

## 1. 原生 C++ 引擎源码目录树与 Swift–C++ 桥接层

### 1.1 编译环境与历史代号特征

从包内随附的 5 份 `.xcconfig`（`Debug.xcconfig`、`Adhoc.xcconfig`、`Appstore.xcconfig` 等）及 Mach-O `LC_BUILD_VERSION` 加载命令可直接还原工程演化与工具链参数：

- **内部工程代号**：主工程名为 `nrd-ios-client`（**NRD** = *NetEase Remote Desktop*），预处理环境宏命名为 `BLINK_ENVIRONMENT`（如 `PRODUCTION APPSTORE` 或 `DEVELOPMENT DEBUG`），早期内部产品代号为 **GameViewer**（`Debug.xcconfig` 中 `APP_IDENTIFIER = com.netease.gv.debug`，`APP_PROVISIONING_PROFILE_SPECIFIER = GameViewer Debug Development`；Protobuf 包名亦沿用 `gv_pb`）。
- **工具链与目标平台**（`LC_BUILD_VERSION`）：
  - 主程序 `nrd-ios-client`（`fileoff=0x14b8`）：`platform = 2`（iOS），`minos = 15.0.0`（`0x000f0000`），`sdk = 27.2.0`（`0x001b0200`），链接器 `tool = 3 (ld)` 版本 `0x69e20100`（`27106.1.0`）；`LC_ENCRYPTION_INFO_64`（`fileoff=0x1500`）中 `cryptoff = 16384`、`cryptsize = 40,632,320`、`cryptid = 0`（已脱壳明文）。
  - `StreamerCore.framework/StreamerCore`（`fileoff=0x1f8`）：`platform = 2`（iOS），`minos = 13.0.0`（`0x000d0000`），`sdk = 27.2.0`（`0x001b0200`），同一 `ld` 版本构建。

### 1.2 `__TEXT.__cstring` 嵌入源码目录树全量还原

主程序 `__TEXT.__cstring` 节（`vmaddr=0x1022c2e90`，`fileoff=0x22c2e90`，`size=1,432,251 B`，共 `40,785` 条非空字符串）保留了 **1,938 条带目录层级的源码路径**（连同无斜杠裸文件名共 **2,068 个源文件标识**，按扩展名分布：`.swift` 936、`.c` 438、`.cc` 426、`.m` 69、`.h` 37、`.mm` 24、`.cpp` 8）。按模块边界可精确划分为四大工程树：

```text
[UU 远程 iOS 客户端静态链接源码全景树 (nrd-ios-client, __TEXT.__text = 33.81 MB)]
├── 1. iOS 宿主业务与 Swift UI 层 ([REDACTED]/nrd-ios-client/ & nrd_ios_client/*, 936 .swift)
│   ├── nrd-ios-client/
│   │   ├── Module/
│   │   │   ├── ControlPanel/          # 远控悬浮球、外设列表(GamePadListViewController.swift @ 0x1022d37c0)、MuMu多窗
│   │   │   ├── InputComponent/        # 触控/键鼠/宏组件(SignalKeyComponent.swift @ 0x1022e4c60, MouseComponent.swift @ 0x1022e4ea0, MacroKeyComponent.swift @ 0x1023188b0)
│   │   │   ├── VirtualKey/            # 虚拟按键方案与宏编辑器(MacroVirtualKeyEditTimeView.swift @ 0x1022d5f80, AddMacroKeyViewController.swift @ 0x10231daf0)
│   │   │   ├── FileTransfer/          # 远控文件传输服务与视图(FileTransferDownloadController.swift @ 0x10230db80, FileTransferConnectStatusBarProtocol.swift @ 0x1022da080)
│   │   │   ├── Terminal/              # 远控 SSH/PTY 终端面板(TerminalEditThenSendView.swift @ 0x1022d0340, 搭配 SwiftTerm)
│   │   │   └── iPadFit/               # iPad 屏幕与外接键鼠适配(iPadFitProtocol.swift @ 0x1023392c0)
│   │   ├── UIStyleSheet/Components/   # 通用 UI 组件库(MenuItemCell.swift @ 0x1022c6d50 等)
│   │   └── nrd_ios_client/*.swift     # Swift 断言/反射短路径：PiPVideoSourceProvider.swift (@ 0x1022e3e50)、GamePadControlViewModel.swift (@ 0x1022ecd00)、MemberEntitlements* 等
│   └── Pods/                          # CocoaPods 源码编译组件
│       ├── Sentry/Sources/            # 崩溃与性能监控 (SentryCrashMonitor_MachException.c @ 0x10236e7ab 等 93 个文件)
│       └── NESDK/NESDK/               # 网易账号登录 UI 组件 (AgreeProtocolPopupViewController.swift @ 0x102367a20)
│
├── 2. 自研原生串流引擎 libstreamer + libinput (streamer/V5.1.3, C++20 Coroutines + ObjC++)
│   ├── src/
│   │   ├── capture/audio/ios/audio_unit_microphone_capturer.mm  (@ 0x1023966df, fileoff=0x23966df)
│   │   ├── renderer/audio/ios/audio_unit_renderer.mm            (@ 0x10239b9ea, fileoff=0x239b9ea)
│   │   ├── device/audio_device_template.h                       (@ 0x10239a6c1, fileoff=0x239a6c1)
│   │   ├── decoder/video/h265_parser.cpp                        (@ 0x102397aeb, fileoff=0x2397aeb)
│   │   ├── decoder/video/decrypt_config.cpp                     (@ 0x1023975ed, fileoff=0x23975ed)
│   │   ├── encoder/video/video_encoder_software_fallback_wrapper.cpp (@ 0x102398dd1, fileoff=0x2398dd1)
│   │   └── util/apple/video_toolbox_util.cpp                    (@ 0x102391900, fileoff=0x2391900)
│   ├── streamer::renderer::video::*   # ObjC++ Metal 零拷贝渲染管线 (MetalView / MetalRendererPipeline @ 0x1015230a0..0x1015306b4)
│   ├── streamer::signal / session     # C++20 asio 协程信令层 (WebSocket++/0.8.2 + Socket.IO EIO=4 + GeoIP/NetworkProbeLoop)
│   └── libinput (跨平台键鼠/触控/模拟器转换器, 单例导出位于 0x1029f6ab0..0x1029f6c58)
│       ├── InputManager / MultiPointSlotManager / MuMuManager
│       ├── {IOS,MAC,Android,Windows}LabelKeycodeConverter
│       └── {IOS,Mac,Android,Windows}To{Windows,Mac}Transformer
│
├── 3. 网易深度定制 WebRTC 媒体与传输栈 (version 5405.1.39 @ 0x10238f172, 共 521 个源文件)
│   ├── arm64-ios/include/api/data_channel_interface.h           (@ 0x1023a0592, 预编译头文件导出根路径)
│   ├── api/, pc/, call/, video/, audio/, media/, stats/, rtc_base/, system_wrappers/
│   ├── call/rsfec_receive_stream_impl.cc                        (@ 0x1023a94f8, 网易自研扩展 Reed-Solomon FEC 接收流)
│   ├── p2p/base/
│   │   ├── p2p_transport_channel.cc                             (@ 0x1023abc75, ICE/STUN/TURN 打洞与候选对切换)
│   │   └── quic_{transport,base,client_connection,server_connection,connection_internal,tls_context,tls_session}.cc (@ 0x1023b01d0..0x1023b0f62, 网易扩展 P2P QUIC 传输层)
│   ├── net/dcsctp/{socket,packet,tx,rx,timer}/                  (dcsctp_socket.cc @ 0x1023db2db, 用户态 SCTP DataChannel 协议栈)
│   ├── modules/
│   │   ├── rtp_rtcp/source/ (58 文件), congestion_controller/{goog_cc,rtp,pcc}/ (25 文件), pacing/
│   │   ├── video_coding/{codecs,svc,timing,utility}/ (34 文件, 含 H.264/HEVC/VP8/VP9/AV1 封装与抖动缓冲)
│   │   └── audio_coding/{acm2,codecs,neteq}/ (26 文件), audio_processing/{aec3,agc2}/ (16 文件)
│   └── sdk/objc/{native,components,api}/                        (audio_device_ios.mm @ 0x1023be23b, RTCCVPixelBuffer 等 31 个 ObjC 类)
│
└── 4. 静态链接第三方原生基础设施库
    ├── OpenSSL + QuicTLS (crypto/* 323 文件 + ssl/* 46 文件, 含 ssl/d1_srtp.c @ 0x1023f6e7d, ssl/ssl_quic.c @ 0x1023fe03d, crypto/sm2/*)
    ├── ngtcp2 QUIC 协议栈 (ngtcp2_conn.c @ 0x1024191d8, ngtcp2_bbr.c @ 0x10241ead7, quictls.c @ 0x10241eff4 等 29 文件)
    ├── Opus 音频编解码器 (third_party/opus/src/{celt,silk,src}/*, 59 文件) & Abseil (third_party/abseil-cpp/absl/*, 19 文件)
    ├── Asio / WebSocket++ 0.8.2 / spdlog / fmt v12 / RapidJSON / nlohmann::json / libyuv
    ├── Tencent Mars xlog (/tmp/nrd-secure-log-xlog-xcframework.z9m4rK/mars/*, 9 文件, branch release/2024-t2.1 rev 38eea3ee)
    ├── Tencent MMKV (MMKV.cpp @ 0x102366317, CodedInputDataCrypt.cpp @ 0x102365aca, MiniPBCoder.cpp @ 0x10236624c 等 10 文件)
    └── WeChatSDK ([REDACTED]/WeChatSDK/*, 7 文件)
```

> **注**：`libstreamer` 核心业务代码广泛采用 `spdlog`（配合 `fmt::v12` `{}` 格式化模板），在 Release 编译配置下关闭了普通日志宏的 `__FILE__` 展开，仅在含 `RTC_CHECK` / `DCHECK` 断言的 7 个音视频与硬件加速翻译单元中留下了 `src/...` 相对路径，而其完整模块拓扑可通过 `0x10238f0d0`–`0x1023a5ffd` 区间内连续排列的 `2,453` 条引擎专属日志字符串与 ObjC++ 类型编码精确还原。

---

### 1.3 `StreamerCore.framework` 空壳机制核实

对 `Frameworks/StreamerCore.framework/StreamerCore`（`35,520 B`）与主程序 `nrd-ios-client` 的 Mach-O 加载命令逐项比对，确认如下 L1 事实：

| 核查维度 | `StreamerCore.framework/StreamerCore` 实测值 | `nrd-ios-client` 实测值 |
|---|---|---|
| Mach-O 类型与旗标 | `MH_DYLIB` (`filetype=6`), `flags=0x100085` (`NOUNDEFS\|DYLDLINK\|TWOLEVEL\|NO_REEXPORTED_DYLIBS`) | `MH_EXECUTE` (`filetype=2`), `ncmds=98` |
| 代码段 `__TEXT.__text` | `vmaddr=0x4000`, `fileoff=0x4000`, **`size = 0 B`** | `vmaddr=0x100004000`, `fileoff=0x4000`, **`size = 33,813,376 B`** |
| 符号与导出字典 | `LC_SYMTAB.nsyms = 0`；`LC_DYLD_INFO_ONLY` 导出字典仅 `8 B` 空根节点 (`exports = 0`) | `LC_SYMTAB.nsyms = 5,513`；`LC_DYLD_EXPORTS_TRIE` (`fileoff=0x2a3f600`, `866,936 B`) 含 **`973` 个导出符号** |
| 动态库依赖 (`LC_LOAD_DYLIB`) | `LC_ID_DYLIB` (`fileoff=0x100`): `@rpath/StreamerCore.framework/StreamerCore`；仅依赖 `/usr/lib/libSystem.B.dylib` (`fileoff=0x240`) | `@rpath` 下仅加载 `NGUFoundation` (`0x1e28`)、`NGPush` (`0x1ec0`)、`PurchaseKit` (`0x1f48`) —— **完全不存在 `StreamerCore` 加载项** |
| 全包二进制交叉引用 | — | 主程序及其余 3 个动态库内搜索 `"StreamerCore"` / `"streamer-core"` 命中数为 **`0`** |

**空壳成因结论**：
`StreamerCore`（`CFBundleIdentifier: com.netease.streamer-core`，`Info.plist` 版本 `1.0.0`）在组件化构建阶段将全部 C++ 引擎（`libstreamer.a`、`libinput.a`、定制 `libwebrtc.a`、`libopenssl.a`、`libngtcp2.a`）与 Objective-C++ 桥接层（`StreamerManager.mm`、`InputManager.mm`、`MetalView.mm`）以**静态库（Static Archive / Static XCFramework）**方式直接链接进了主程序 `nrd-ios-client`（代码落于 `0x100cc9b48`–`0x100cd439c` 及 `0x101400000`–`0x102043380`）。但 Xcode / CocoaPods 的 `Embed Frameworks` 打包脚本仍保留了无源文件编译产物的空伞状动态库 `StreamerCore.framework` 并对其执行了签名；由于主程序未引用该空动态库任何符号（配合 `ld` 未绑定/无引用剔除行为），主程序 `LC_LOAD_DYLIB` 中未生成对该库的加载命令，运行时 `dyld` 根本不会加载 `StreamerCore.framework/StreamerCore`。

---

### 1.4 973 个导出符号构成与 Swift–ObjC++–C ABI 三层桥接架构

#### （1）主程序 973 个导出符号精确分类

解析 `nrd-ios-client` 的 `LC_DYLD_EXPORTS_TRIE`（`fileoff=0x2a3f600`，`size=866,936 B`），973 个导出符号并非对外提供插件 SDK，而是**静态库编译时未统一施加 `-fvisibility=hidden` 且主程序链接未指定 `-exported_symbols_list` 所致符号外露**，其精确构成如下：

1. **Swift 修饰符号（`682` 个）**：全部来自静态链接的 3 个第三方 Swift Pod 的 `public` 接口：
   - `SwiftTerm`（`600` 个，远控终端仿真器与 `MetalTerminalRenderer`）
   - `Lottie`（`42` 个，动画视图，如 `0x100bc0c08`）
   - `ListKit`（`40` 个，`IGListKit` Swift 包装层）
2. **C++ Itanium ABI 修饰符号（`283` 个）**：
   - **自研 `libinput` 跨平台输入引擎的 15 个单例静态局部变量（`__ZZN...`）及其初始化守护变量（`__ZGVZN...`），共 `30` 个符号**（位于 `__DATA.__data` / `__DATA.__swift51_hooks` 前夕 `0x1029f6ab0`–`0x1029f6c58`）：
     - `InputManager::GetInstance()::input_manager`（对象 `0x1029f6ab0`，guard `0x1029f6af0`）
     - `MuMuManager::GetInstance()::mumu_manager`（对象 `0x1029f6b40`，guard `0x1029f6b68`）
     - `MultiPointSlotManager::GetInstance()::manager`（对象 `0x1029f6b28`，guard `0x1029f6b38`）
     - 4 个平台键码表转换器：`IOSLabelKeycodeConverter`（`0x1029f6b08`）、`MACLabelKeycodeConverter`（`0x1029f6b70`）、`AndroidLabelKeycodeConverter`（`0x1029f6af8`）、`WindowsLabelKeycodeConverter`（`0x1029f6b18`）
     - 8 个跨端输入事件矩阵转换器：`IOSToWindowsTransformer`（`0x1029f6bb0`）、`IOSToMacTransformer`（`0x1029f6c30`）、`MacToWindowsTransformer`（`0x1029f6bd0`）、`MacToMacTransformer`（`0x1029f6c50`）、`AndroidToWindowsTransformer`（`0x1029f6b80`）、`AndroidToMacTransformer`（`0x1029f6bf0`）、`WindowsToWindowsTransformer`（`0x1029f6ba0`）、`WindowsToMacTransformer`（`0x1029f6c10`）
   - **基础设施内联模板静态成员与 RTTI/VTable（`253` 个）**：`asio::detail::*` 及 `asio::ssl::detail::openssl_init` 服务 ID/守护变量（如 `0x1029ea8d0`）、`spdlog::sinks::*` 的 `__ZTI`/`__ZTS`/`__ZTV`、`mars::comm::Thread::*`（`0x1013b9828` 等 3 个）、`fmt::v12::basic_memory_buffer::grow`（`0x101f85614`）、`rapidjson::GenericValue::operator[]::buffer`（`0x1029f7198`）、`std::__1::piecewise_construct`（`0x10211a980`）。
3. **C 符号与异常运行时符号（`7` 个）**：
   - `___cxa_throw`（`0x100f8a420`，Sentry C++ 异常栈回溯重绑定拦截点）
   - `_asio_detail_posix_thread_function`（`0x101425018`，Asio POSIX 工作线程入口）
   - Tencent Mars `xlog` 底层 C 接口 5 个：`___xlogger_SetLevel_impl`（`0x1013baa04`）、`___xlogger_IsEnabledFor_impl`（`0x1013baa14`）、`___xlogger_Write_impl`（`0x1013baa38`）、`___xlogger_Assert_impl`（`0x1013baaf8`）、`___xlogger_Level_impl`（`0x1013bab10`）。
4. **Mach-O 可执行头符号（`1` 个）**：`__mh_execute_header`（`0x100000000`）。

#### （2）Swift ↔ Objective-C++ ↔ C ABI 虚表桥接层

Swift 业务层并不直接启用 Swift-C++ Interop，而是通过一组静态编译在 `0x100cc9b48`–`0x100cd439c`（以及 Metal 渲染层 `0x1015230a0`–`0x1015306b4`）的 **Objective-C++ 桥接类**，再由 Objective-C++ 通过**纯 C 函数指针结构体（C ABI VTable）**进入 `libstreamer` C++ 核心：

```mermaid
flowchart LR
    subgraph Swift["Swift 业务与协议层 (nrd_ios_client)"]
        SW_Room["远控会话 / Room 控制器"]
        SW_PB["SwiftProtobuf (GvPb_* 249 类型)"]
        SW_Input["触控手势 / 虚拟键鼠 / GamePadControlViewModel"]
    end

    subgraph ObjCpp["Objective-C++ 桥接层 (0x100cc9b48..0x100cd439c)"]
        SM["StreamerManager (+share @ 0x100cd094c)"]
        IM["InputManager (+share @ 0x100cc9b78)"]
        SD["@protocol StreamerDelegate (@ 0x10280c0c0)"]
        MV["MetalView / MetalRendererPipeline (@ 0x101526200)"]
    end

    subgraph CABI["C ABI 双向函数表 (__DATA.__data)"]
        CT["struct Controller (21 槽 @ 0x1029ea710)"]
        CD["struct Controlled (23 槽 @ 0x1029ea7b8)"]
        CB["ControllerCallback (17 槽) / ControlledCallback (15 槽)"]
    end

    subgraph Cpp["C++20 原生引擎 (streamer/V5.1.3 + WebRTC 5405.1.39)"]
        SIG["Socket.IO / WebSocket++ 信令协程"]
        PC["IceConnection / WebRTC PeerConnection"]
        DEC["VideoToolbox 解码 + AudioUnit 采集渲染"]
        INP["C++ InputManager / *Transformer 单例"]
    end

    SW_Room --> SM
    SW_PB --> SM
    SW_Input --> IM
    IM --> INP
    INP -->|序列化控制帧| SM
    SM -->|blr 槽位调用| CT
    SM -->|被控模式| CD
    CB -->|C 回调转派| SM
    SM -->|异步派发| SD
    SD --> SW_Room
    CT --> SIG
    CT --> PC
    PC --> DEC
    DEC -->|CVPixelBuffer + FramePresentationTicket| MV
```

- **核心桥接类清单**（均由 `__DATA_CONST.__objc_classlist` 与 `__DATA.__objc_const` 实证）：
  - `StreamerManager`（类对象 `0x102941fa8`，`ro=0x10285d528`，实例大小 `344 B`，`44` 个方法，`12` 个 ivar）：
    - `-[StreamerManager init]`（`0x100cd0b68`）先向偏移 `+0x10` 写入 17 个 C 回调函数构成的 `_controller_callback`（`136 B`，函数落于 `0x100ccbc2c`–`0x100cceb04`），调用 C ABI 工厂函数 `GetController(&callback)`（`0x10141b860`）获取全局 `const struct Controller*` 函数表指针（`vmaddr=0x1029ea710`，`fileoff=0x29ea710`）存入 `_controller`（`+0x08`）；随后向偏移 `+0xa0` 写入 15 个 C 回调函数构成的 `_controlled_callback`（`120 B`），调用 `GetControlled(&callback)`（`0x10141b87c`）获取 `const struct Controlled*` 函数表指针（`vmaddr=0x1029ea7b8`，`fileoff=0x29ea7b8`）存入 `_controlled`（`+0x98`）。
  - `InputManager`（类对象 `0x102941d78`，`+share` @ `0x100cc9b78`，`35` 个方法）：封装底层 C++ `InputManager::GetInstance()`，暴露 `-registerDevice:`（`0x100cc9c14`）、`-transformEvent:`（`0x100cca0a8`）、`-onTouchStartInitSize:appRotation:displayId:`（`0x100cca4b0`）、`-onTouchUpdateTouchPoints:`（`0x100cca6b4`）、`-mumuOnKeyActionWithAction:isPress:displayId:`（`0x100ccad3c`）及跨平台剪贴板 UTI/Win32 格式号互转 `-convertType:Formats:`（`0x100cca450`）。
  - 状态与画面模型桥接类：`StreamerScreenSourceModel`（`0x102941f58`）、`StreamerScreenRect`（`0x102941eb8`）、`StreamerScreenDpiScale`（`0x102941f08`）、`ConnectionStats`（`0x102941e18`）、`NewConnectionStats`（`0x102941e68`）、`ConnectionMediaStats`（`0x102941dc8`）、`PasteBoardFormatInfo`（`0x102941d28`）、`NRDStreamerCrashLogIntegration`（`0x1028ebf78`）。
  - Metal 渲染桥接类簇：`MetalView`（`0x10295f178`）、`MetalRendererPipeline`（`0x10295f2b8`，实例大小 `624 B`，内嵌 C++ 模板 `MetalRenderScheduler<streamer::renderer::video::UnlimitedPresent>` 与 `FrameMailbox`）、`MetalFrameTextureInput`（`0x10295f1c8`）、`MetalRenderEncoder`（`0x10295f218`）、`MetalRendererOutput`（`0x10295f268`）、`IOSMetalRendererOutput`（`0x10295f0d8`）、`MetalDisplayLinkTarget`（`0x10295f128`）。

- **`struct Controller`（`vmaddr=0x1029ea710`，`fileoff=0x29ea710`，21 槽 = 168 B）反汇编核实映射表**：

| 槽位 (偏移) | C++ 目标函数 `vmaddr` | `StreamerManager` 调用方方法 (`vmaddr`) | C++ 引擎语义 |
|---|---|---|---|
| `slot[0]` (`+0x00`) | `0x10141c2e8` | `-initialize:controlledLogPath:configPath:logSuffix:` (`0x100cd0dfc`) | `Controller::Initialize`（初始化日志、SSL、`streamer-config.json`、IO 协程池） |
| `slot[1]` (`+0x08`) | `0x10141c35c` | `-deleteSelf` (`0x100cd1020`) | `Controller::Finalize`（销毁全部会话与协程池） |
| `slot[2]` (`+0x10`) | `0x10141c3a0` | `-loginRoomWithToken:serverList:sniRequiredServerList:...` (`0x100cd17e0`) | `Controller::LoginRoom`（分配 `session_handle` 并启动信令登录协程） |
| `slot[3]` (`+0x18`) | `0x10141c43c` | `-exitRoomForHandle:` (`0x100cd1e20`) | `Controller::ExitRoom`（发送 `leave` 并清理会话） |
| `slot[4]` (`+0x20`) | `0x10141c498` | `-connectForHandle:appData:controlId:` (`0x100cd1f00`) | `Controller::Connect`（携带 `ConnectOptions` 发起远控请求与 ICE 建连） |
| `slot[5]` (`+0x28`) | `0x10141c500` | `-disconnectForHandle:` (`0x100cd20d8`) | `Controller::Disconnect`（断开当前 ICE PeerConnection） |
| `slot[6]` (`+0x30`) | `0x10141c55c` | `-startVideoRenderInView:renderMode:forHandle:videoTrackIndex:` (`0x100cd2210`) | `Controller::StartVideoRender`（绑定 `UIView`/`MetalView` 与 `video_track`） |
| `slot[7]` (`+0x38`) | `0x10141c5c4` | `-startAudioRenderForHandle:audioTrackIndex:` (`0x100cd24b0`) | `Controller::StartAudioRender`（启动远端音频播放轨） |
| `slot[8]` (`+0x40`) | `0x10141c62c` | `-stopVideoRenderForHandle:videoTrackIndex:` (`0x100cd25a8`) | `Controller::StopVideoRender` |
| `slot[9]` (`+0x48`) | `0x10141c684` | `-stopAudioRenderForHandle:audioTrackIndex:` (`0x100cd2690`) | `Controller::StopAudioRender` |
| `slot[10]` (`+0x50`) | `0x10141c6dc` | `-sendControlData:...` (`0x100cd2778`) & `-sendProtoBufControlData:...` (`0x100cd292c`) | `Controller::SendControlData`（经 `CONTROL_DATA_CHANNEL` 发送键鼠/触控帧） |
| `slot[11]` (`+0x58`) | `0x10141c738` | `-sendTextData:...` (`0x100cd2ac4`) & `-sendPbTextData:...` (`0x100cd2c60`) | `Controller::SendTextData`（经 `TEXT_DATA_CHANNEL` 发送 `gv_pb.Message` / JSON） |
| `slot[12]` (`+0x60`) | `0x10141c794` | `-sendBinaryData:...` (`0x100cd2df8`) & `-sendBinaryRawData:...` (`0x100cd2e8c`) | `Controller::SendBinaryData`（经 `BINARY_DATA_CHANNEL` 发送原始二进制帧） |
| `slot[13]` (`+0x68`) | `0x10141c7f0` | `-sendFileData:size:toHandle:` (`0x100cd305c`) | `Controller::SendFileData`（经 `FILE_DATA_CHANNEL` 发送文件传输数据块） |
| `slot[14]` (`+0x70`) | `0x10141c84c` | `-getConnectionStatsForHandle:` (`0x100cd3208`) | `Controller::GetConnectionStats`（采集 RTT/帧率/丢包/编解码器实现名） |
| `slot[15]` (`+0x78`) | `0x10141c8a8` | `-getDecodeCapability` (`0x100cd331c`) | `Controller::GetDecodeCapability`（探测本机 VideoToolbox 420/444 解码上限） |
| `slot[16..17]` (`+0x80..0x88`) | `0x10141c9ec` / `0x10141cab8` | （C ABI 扩展预留 / 信号通道直发 `SendSignalData` & ICE 配置更新） | `SendSignalData` / `UpdateIceConnectionConfig` |
| `slot[18]` (`+0x90`) | `0x10141cad4` | `-switchIceNetworkForHandle:isEnable:` (`0x100cd37c0`) | `Controller::SwitchIceNetwork`（手动触发 P2P ↔ TURN Relay 切换与 `restart_ice`） |
| `slot[19]` (`+0x98`) | `0x10141cb3c` | `-startAudioCaptureForHandle:audioIndex:` (`0x100cd38bc`) | `Controller::StartAudioCapture`（开启本机麦克风上行推流） |
| `slot[20]` (`+0xa0`) | `0x10141cba4` | `-stopAudioCaptureForHandle:audioIndex:` (`0x100cd39c4`) | `Controller::StopAudioCapture`（停止本机麦克风上行推流） |

- **反向回调表 `ControllerCallback`（17 个函数指针，由 `__DATA.__objc_const` 类型签名完整保留）**：
  `OnReceiveMediaTrack`、`OnRemoveMediaTrack`、`OnFrameChange`、`OnReceiveControlData`、`OnReceiveTextData`、`OnReceiveFileData`、`OnReceiveBinaryData`、`OnRoomState`、`OnSignalPush`、`OnQosStats`、`OnNatInfo`、`OnPeerConnectionState`、`OnConnectionStateCode`、`OnEventReport`、`OnDualNegotiateCapability`、`OnReceiveDataChannel`、`OnSignalData`。

---

## 2. Protobuf 协议模型与信令状态机

### 2.1 二进制 Protobuf 存储形态核查结论（无 C++ `FileDescriptorProto`，全量 `SwiftProtobuf` 反射还原）

对 `nrd-ios-client` 全部 `46,957,792` 字节（涵盖 `__TEXT.__const`、`__TEXT.__cstring`、`__DATA_CONST.__const`、`__DATA.__data`）执行 `*.proto` 字面量与 `FileDescriptorProto` 线格式头（`0x0A <varint_len> <name.proto>`）扫描，确认：

1. **C++ 侧无内嵌 `FileDescriptorProto` 描述符块**：全二进制仅存在 54 处 `.proto` 子串命中，全部为 `SwiftProtobuf` 运行时内置的 `google.protobuf.*` 标准类型名字符串（`0x10237bfc0`–`0x10237d660`）及 4 条 UI 文案键（`Mine.closeAccount.*.protocol`），**不存在任何 C++ `protoc` 序列化的 `FileDescriptorProto` 二进制块**。C++ `libstreamer` 信令层与内部 `STREAMER_DATA_CHANNEL` 统一使用 JSON（`nlohmann::json` / `rapidjson`）。
2. **业务控制协议全量采用 `SwiftProtobuf`（包名 `gv_pb`，Swift 前缀 `GvPb_`）**：
   - `protoc-gen-swift` 不嵌入 `.proto` 原始文件描述符，而是生成：
     - `__TEXT.__cstring` 中的 **`160` 条 `gv_pb.<MessageName>`** `protoMessageName` 字符串（`0x1022d3d50`–`0x10234cd30`）及紧邻排列的 `_NameMap` snake_case 字段名与大写枚举名字符串；
     - `__TEXT.__swift5_fieldmd`（`vmaddr=0x1024c391c`，`size=253,708 B`）与 `__TEXT.__swift5_reflstr` 中的 **`249` 个 `GvPb_*` 类型反射描述符**（含 `178` 个结构体/存储类与 `71` 个枚举/`OneOf_*` 联合体，另有 `58` 个 `SwiftProtobuf.Google_Protobuf_*` 标准类型，合计 `236` 个 `SwiftProtobuf.Message` 结构体）。

### 2.2 `package gv_pb` 核心协议消息与 `oneof` 路由树精确还原

以下定义由 `__TEXT.__swift5_fieldmd` 字段反射表（字段名 + Swift 符号化类型引用 + `_StorageClass` 堆存储展开）与 `__TEXT.__cstring` 中的 `_NameMap` 原始字段名字面量交叉核实还原（注：字段名与类型均为 `L1` 二进制实证；`SwiftProtobuf` 在初始化函数内以代码/紧凑表构建字段号，下表按源码编译期声明顺序给出精确结构）：

#### （1）顶层多路复用信封 `gv_pb.Message` 与 RPC 总线 `gv_pb.RpcRequest` / `RpcResponse`

`TEXT_DATA_CHANNEL`（经 `-sendPbTextData:size:toHandle:` 发送）承载顶层信封 `gv_pb.Message`（反射元数据 `@ 0x1024dabfc`），通过 26 路 `OneOf_Which` 分发全部业务指令；其中请求-响应型操作进一步封装于 `gv_pb.RpcRequest`（29 路 `oneof` `@ 0x1024e4f90`）与 `gv_pb.RpcResponse`（25 路 `oneof` `@ 0x1024e5158`），由 `PbRpcRequestIdManager`（`@ 0x10232fd70`）维护自增 `request_id`：

```protobuf
syntax = "proto3";
package gv_pb; // Swift 命名空间前缀: GvPb_

// 顶层业务控制信封 (GvPb_Message, OneOf_Which @ 0x1024dabfc)
message Message {
  oneof which {
    SimpleAction            simple_action             = ...; // 系统动作/锁屏/静音/重启/回显探测
    LaunchApp               launch_app                = ...; // 启动远端应用 (dapp_id, name, target_path, args, app_key)
    ShowApp                 show_app                  = ...; // 置顶远端应用
    MumuOperate             mumu_operate              = ...; // MuMu 模拟器实例管理与配置
    ScreenSources           screens                   = ...; // 被控端多显示器列表与当前屏幕同步
    CaptureChange           capture_change            = ...; // 采集源变更通知 (capture_type, type_value, desc)
    CaptureConfig           capture_config            = ...; // 画质/帧率/光标/分辨率采集配置
    CaptureConfigResponse   capture_config_response   = ...;
    RomMessage              rom_message               = ...; // 通用键值/字节扩展消息 (name, value, index, byte_value)
    SendToRom               send_to_rom               = ...;
    ReportError             report_error              = ...;
    SystemMetrics           system_metrics            = ...; // 被控端 OS/声音/触控/隐私屏状态度量
    ReportQosStats          report_qos_stats          = ...; // 编码器/采集器类型与四档推荐码率同步
    SystemStateChange       system_state_change       = ...; // 安全桌面(UAC)/鼠标形状/权限/隐私屏/UI就绪变更
    QuerySystemState        query_system_state        = ...;
    ClipboardChange         clipboard_change          = ...; // 剪贴板变更通知
    CodecNegotiation        codec_negotiation         = ...; // 编解码能力二次协商 (encoder_cap_list)
    InputEvent              input_event               = ...; // 多点触控输入事件 (TouchEvent)
    RpcRequest              rpc_request               = ...; // 29 路异步 RPC 请求总线
    RpcResponse             rpc_response              = ...; // 25 路异步 RPC 响应总线
    ActiveWindowChange      active_window_change      = ...; // 远端活动窗口焦点切换
    LaunchCloudPcApp        launch_cloud_pc_app       = ...; // 云电脑应用启动
    CaptureSettingSync      capture_setting_sync      = ...; // 采集设置双向同步
    RemoteDownloadPath      remote_download_path      = ...; // 远端文件接收保存路径通知
    PortMappingFrame        port_mapping_frame        = ...; // 远控端口映射数据帧 (@ 0x10234cd30)
    TerminalSessionChanged  terminal_session_changed  = ...; // 远端终端会话变更 (@ 0x1022d5b20)
  }
}

// RPC 请求总线 (GvPb_RpcRequest @ 0x1024e5124, OneOf_Which @ 0x1024e4f90)
message RpcRequest {
  RequestHeader request_header = ...; // 含 request_id (@ 0x1024e50fc)
  oneof which {
    CaptureSettingRequest               capture_setting                       = ...;
    FpsSettingRequest                   fps_setting                           = ...;
    VideoQualitySettingReqeust          video_quality_setting                 = ...; // 注：原协议拼写即为 Reqeust (@ 0x1023471d0)
    CursorSettingReqeust                cursor_setting                        = ...; // 注：原协议拼写即为 Reqeust (@ 0x102347200)
    ResolutionSettingRequest            resolution_setting                    = ...;
    PrivateScreenSettingRequest         private_screen_setting                = ...; // 隐私屏开关与模式(psNormalPrivacy/psEnhancedPrivacy)
    FileTransferFtpRequest              file_transfer_ftp_request             = ...; // 13 路文件传输与目录管理指令 (@ 0x102347e20)
    ClipboardRequest                    clip_request                          = ...; // 8 路富格式/文件剪贴板与拖拽指令 (@ 0x102348440)
    ClipboardTextChangeRequest          text_change_request                   = ...; // 纯文本剪贴板同步 (@ 0x1023483e0)
    VirtualMouseSwitchRequest           mouse_switch_request                  = ...;
    CreateVirtualDisplayRequest         create_virtual_display_req            = ...; // 创建虚拟显示器 (@ 0x1023473d0)
    RemoveVirtualDisplayRequest         remove_virtual_display_req            = ...; // 移除虚拟显示器 (@ 0x102347450)
    EnterSuperScreenRequest             enter_super_screen_req                = ...; // 开启超屏/扩展屏模式 (@ 0x102347910)
    QuitSuperScreenRequest              quit_super_screen                     = ...;
    SendVideoTrackRequest               send_video_track_req                  = ...; // 多屏独立视频轨启停 (@ 0x1023474f0)
    SendFlipScreenRequest               flip_screen_req                       = ...; // 屏幕旋转/翻转 (@ 0x1023477a0)
    QuickLaunchScanRequest              quick_launch_scan_req                 = ...; // 快捷启动应用扫描 (@ 0x1023477e0)
    QuickLaunchAppIconRequest           quick_launch_app_icon_req             = ...;
    UpdateScreenSaverRequest            update_screen_saver_req               = ...;
    VirtualAudioDriverPolicyRequest     virtual_audio_driver_policy_req       = ...; // 虚拟声卡驱动策略 (@ 0x102347740)
    QueryPluginSettingRequest           query_plugin_setting_req              = ...;
    UpdatePluginSettingRequest          update_plugin_setting_req             = ...;
    StartDownloadAndInstallPluginRequest start_download_and_install_plugin_req = ...;
    PluginEnableNotificationRequest     plugin_enable_notification_req        = ...;
    PluginNotificationRequest           plugin_notification_req               = ...;
    DrawRequest                         draw_req                              = ...; // 远程协助画笔标注 (stroke/clear/toggle @ 0x10232e9e0)
    CheckEnvReq                         terminal_check_env_req                = ...; // 远端终端环境检查 (@ 0x1023479b0)
    RenameSessionReq                    terminal_rename_session_req           = ...; // 远端终端会话重命名 (@ 0x1023479f0)
    UserEntitlementSyncRequest          user_entitlement_sync_req             = ...; // 会员权益状态同步 (@ 0x102347270)
  }
}
```

#### （2）建连握手与编解码/多屏协商消息（`ConnectOptions` / `DecoderCap` / `Screen`）

控制端调用 `-[StreamerManager connectForHandle:appData:controlId:]`（`0x100cd1f00`）时，`appData` 携带序列化后的 `gv_pb.ConnectOptions`（`@ 0x1022fb7a0`，反射 `@ 0x1024d1a68`），一次性向被控端声明会话通道类型、硬件解码能力表、虚拟屏参数与会员权益签名：

```protobuf
// 会话通道类型 (GvPb_ConnectOptions.TypeEnum @ 0x1024d1868 & __cstring @ 0x1022fb8f0)
enum ConnectCaptureType {
  CT_UNKNOWN       = 0;
  CT_DESKTOP       = 1; // 远程桌面主控
  CT_WINDOW        = 2; // 单应用窗口捕获
  CT_MUMU          = 3; // MuMu 安卓模拟器专控
  CT_HOOK          = 4; // 游戏进程 Hook 捕获
  CT_FILETRANSFER  = 5; // 独立文件传输会话
  CT_SECOND_SCREEN = 6; // 副屏/扩展屏会话
  CT_QUICKLAUNCH   = 7; // 快捷应用启动会话
  CT_TERMINAL      = 8; // 远程命令行终端会话
  CT_PORTMAPPING   = 9; // 端口映射隧道会话
}

enum CodecType    { CODEC_UNKNOWN = 0; H264 = 1; H265 = 2; }                      // @ 0x1024d2174
enum ChromaFormat { CHROMA_UNKNOWN = 0; CHROMA_FORMAT_420 = 1; CHROMA_FORMAT_422 = 2; CHROMA_FORMAT_444 = 3; CHROMA_FORMAT_400 = 4; } // @ 0x1024d211c

message DecoderCap { // gv_pb.DecoderCap @ 0x1022fb720, fieldmd @ 0x1024d199c
  int32        fps               = ...;
  CodecType    codec_type        = ...;
  int32        resolution_width  = ...;
  int32        resolution_height = ...;
  ChromaFormat chroma_format     = ...;
}

message ConnectOptions { // gv_pb.ConnectOptions @ 0x1022fb7a0, _StorageClass 14 字段 @ 0x1024d1a68
  ConnectCaptureType           capture_type                    = ...;
  int32                        type_value                      = ...;
  CaptureParams                capture_params                  = ...;
  repeated DecoderCap          decoder_cap_list                = ...;
  bool                         force_virtual_display           = ...;
  repeated VirtualDisplayMode  virtual_display_modes           = ...;
  VirtualDisplayInitResolution virtual_display_init_resolution = ...;
  ClientType                   client_type                     = ...; // clientIos / clientAndroid / clientWindows / clientMac
  string                       device_id                       = ...;
  ControlConnectType           control_connect_type            = ...; // normal / assistance (远程协助)
  FeatureFlag                  feature_flag                    = ...;
  string                       client_version                  = ...;
  string                       entitlement_data                = ...; // 会员高帧率/4:4:4/隐私屏/超屏签名凭据
  int64                        current_server_time             = ...;
}

message Screen { // gv_pb.Screen, _StorageClass 13 字段 @ 0x1024c8dc8
  int32                id                  = ...;
  int32                fps                 = ...;
  repeated WinRect     resolutions         = ...; // left, top, width, height, pixel_width, pixel_height (@ 0x1024c8bd4)
  WinRect              current_resolution  = ...;
  ScreenType           screen_type         = ...; // physics / virtual / super (@ 0x1024d1eb0)
  WinRect              init_resolution     = ...;
  bool                 is_primary_screen   = ...;
  double               dpr                 = ...;
  DpiScale             dpi_scale           = ...; // current_dpi, recommended_dpi, repeated dpis (@ 0x1024c8c38)
  string               display_name        = ...;
  ChooseResolutionType resolution_type     = ...; // Default / FollowLocal / FollowRemote / Resolution (@ 0x1024d1ef0)
  uint32               video_track_index   = ...; // 对应 WebRTC 多视频轨索引
  BuiltinScreenType    builtin_screen_type = ...; // bsBuiltin / bsNotBuiltin (@ 0x1024d1f48)
}
```

---

### 2.3 远控连接建立全流程与 22 态信令状态机

结合 `0x10238f844`–`0x1023a5ffd` 连续引擎日志字符串，C++ `libstreamer` 基于 **C++20 无栈协程（`co_await` @ `0x10238f962`）+ `asio` + `WebSocket++/0.8.2`（`@ 0x1023a4f89`）+ `Socket.IO v4 (EIO=4)`** 实现信令与 ICE 状态机。

#### （1）完整建连时序图（从预检探针到首帧渲染）

```mermaid
sequenceDiagram
    participant App as iOS Swift / StreamerManager
    participant Geo as GeoIP & NetworkProbeLoop
    participant Sig as 信令服务器 (Socket.IO WSS)
    participant Peer as 被控端 (Controlled Host)
    participant Turn as STUN / TURN (UDP & TLS Relay)

    App->>Geo: Initialize() 启动双路由(physical_route/default_route) 探测
    Geo->>Geo: HTTPS 查询 whoami-ipv4.nie.netease.com/v7 & /api/v1/ip
    Geo->>Geo: 拉取 /api/v1/echo_server 并发 UDP 测速 -> 上报 /api/v1/network_state

    App->>Sig: LoginRoom() -> WSS 握手 /socket.io/?EIO=4&transport=websocket<br/>Headers: X-Param-Auth, X-Param-Controlling, X-Param-Reconn-Key
    Sig-->>App: Engine.IO Handshake {sid, pingInterval, pingTimeout}
    App->>Sig: Socket.IO emit "room_info" / "update_geo_ip"
    Sig-->>App: ACK room_info (room_id, room_version, publisher)
    Note over App,Sig: 启动后台协程 RefreshSignalTokenLoop ("refresh_reconnect_key")

    App->>Sig: Connect(controlId, ConnectOptions) -> emit 控制请求
    Sig->>Peer: 转发 "be-controlled" (携带 ConnectOptions & 控制端 geo_ip)
    Peer-->>Sig: 校验权限并返回双端协商结果 + Capture/Encoder 能力
    Sig-->>App: control_result_msg {client_id, iceServers, credential, force_relay, auto_switch_*}

    Note over App,Peer: 创建 IceConnection / PeerConnection，启动 12s 打洞倒计时 ("start 12s countdown")
    App->>App: 主动创建 5 条 DataChannel (CONTROL/TEXT/BINARY/STREAMER/FILE)
    App->>Sig: emit "soac" {type:"offer", ice_id, gzip_sdp(压缩+Base64), sdp_flags}
    Sig->>Peer: 转发 "soac" (offer)
    Peer->>Sig: emit "soac" {type:"answer", ice_id, gzip_sdp}
    Sig-->>App: 转发 "soac" (answer) -> SetRemoteAnswer
    App<<->>Sig: 双向 trickle 交换 "soac" {type:"candidate", candidate, sdpMLineIndex}

    App<<->>Turn: STUN Binding / TURN Allocate + P2P ICE Connectivity Check
    App<<->>Peer: DTLS 1.2/1.3 握手 ("state: dtls connected") -> 导出 SRTP 密钥 + 建立 dcSCTP
    App<<->>Peer: "state: control data channel opened" -> RTP 媒体流 + 首帧 Metal 渲染
```

#### （2）关键协议机制与二进制证据锚点

1. **信令传输层与双列表 SNI 直连机制**：
   - 端点路径拼接：强制走 WebSocket 传输 `wss://<server>/socket.io/?EIO=4&transport=websocket`（`0x1023a446f`、`0x1023a44a3`、`0x1023a44b1`），重连时附加 `&sid=`（`0x1023a44cc`）与时间戳 `&t=`（`0x1023a44d2`），并支持 HTTP `CONNECT`（`0x10239dbf9`）与 `SOCKS5`（`0x10239dd8f`）代理穿透。
   - **IP 直连与 TLS SNI 分离**：`loginRoomWithToken:serverList:sniRequiredServerList:...` 同时接收普通域名列表与需显式注入 SNI 的 IP/调度节点列表（日志 `[session:{}] signal server[{}] url:{} sni_enabled:{} tls_verify_host:{}` @ `0x1023a3af8`），底层通过 OpenSSL `SSL_set_tlsext_host_name`（`failed to set tlsext host name {}` @ `0x10239d869`）与自定义域名校验解决 HTTPDNS / IP 直连下的证书校验。
   - **重连密钥热刷新**：登录成功后启动 `RefreshSignalTokenLoop`（`0x102390978`），周期性通过 Socket.IO 事件 `refresh_reconnect_key`（`0x102390ac5`）换取新 `reconnect_key`（`0x102390bb1`）并更新请求头 `X-Param-Reconn-Key`（`0x102390c0f`），断线闪断时无需重新走完整业务鉴权即可恢复房间归属。

2. **双路由 GeoIP 与 UDP 预检探针（`geo_detect` & `NetworkProbeLoop`）**：
   - 引擎内置 Base64 编码的网易 GeoIP 服务端点与凭据（位于 `0x10239d6c6`–`0x10239d6f9`）：
     - `d2hvYW1pLWlwdjQubmllLm5ldGVhc2UuY29t` → `whoami-ipv4.nie.netease.com`（路径 `/v7` @ `0x10239d74f`）
     - `YTU2` → `X-AUTH-PRODUCT: a56`（`0x10239d753`）
     - `emhfQ04=` → `X-IPDB-LOCALE: zh_CN`（`0x10239d76f`）
     - `[REDACTED_B64]` → `X-AUTH-TOKEN: [REDACTED]`（`0x10239d762`）
   - 同时在物理网卡绑定路由（`physical_route` @ `0x10238f949`，利用 `getifaddrs` 过滤 `vmnet`/`vnic`/`vboxnet`/APIPA 回环地址直接绑定物理接口 fd @ `0x1023995b2`–`0x10239977f`，绕过系统 VPN 虚拟网卡分流）与系统默认路由（`default_route` @ `0x10238f93b`）上探测出口 IP，并请求 `/api/v1/echo_server`（`0x1023a2f46`）做并发 UDP Ping 测速，将往返时延与丢包率上报 `/api/v1/network_state`（`0x1023a36ea`）以指导就近分配 TURN 中继节点。

3. **统一媒体协商事件 `soac` 与 `gzip_sdp` 压缩**：
   - Socket.IO 层将 WebRTC 四类协商载荷合并为单一事件名 **`soac`**（`0x102390608`，即 *SDP Offer / Answer / Candidate*）：内部子类型涵盖 `offer`（`0x10239b6e5`）、`answer`（`0x10239b6eb`）、`candidate`（`0x10239e2b0`）、`restart_ice`（`0x10239e26b`）。
   - 为降低多音视频轨与扩展属性导致的大体积 SDP 握手耗时，`soac` 支持 **`gzip_sdp`** 字段（`0x1023a4109`，日志 `sdp successfully compressed data: {} -> {} bytes cost={}us` @ `0x1023a4116`），经 zlib/gzip 压缩后 Base64 编码传输。
   - 房间外带控制转发事件为 `forward_setting`（`0x102390629`），承载 `sender_para_info`（`0x1023a1ed6`）、`switch_network_notify`（`0x1023a1ee7`）及预连接二进制透传 `signal_app_data`（`0x1023a1469`）。

4. **引擎 22 态精细状态机与 P2P → UDP Relay → TLS Relay 三级回退**：
   - 在 `0x10239619b`–`0x10239637a` 连续定义了 22 个标准状态码描述：`state: signal connecting` → `signal reconnecting` → `signal connected` → `room logging in` → `room logged in` → `controlling` / `controlled` → `offer` → `answer` → `exchanging candidate` → `ice connecting` → `ice connected` → `dtls connected` → `control data channel opened` → `video call capture` → `video recv frame` → `video call render` → `video rendered`（异常/终态：`ice disconnected`、`peer closed`、`signal closed`、`video render failed`）。
   - **NAT 类型识别与 12 秒打洞保护**：引擎将双端 NAT 划分为 `None`、`Cone`、`LinearSymmeric`、`RandomSymmeric`（`0x102393f7e`–`0x102393f97`），并发起 12 秒连接倒计时（`start 12s countdown` @ `0x1023a18b1`）及防火墙阻断检测（`OnPunchStoppedByFirewall` @ `0x10239feca`）。
   - **会话期动态中继切换（`filter_network_monitor`）**：信令下发阈值 `force_auto_switch_pkt_loss`、`force_auto_switch_latency`、`possible_auto_switch_pkt_loss`、`possible_auto_switch_latency`（`0x1023a4025`–`0x1023a4095`）。当 P2P 直连丢包率或延迟越界时，网络监控器首先触发 **UDP TURN 中继回退**（`filter_network_monitor loss rate is too high, try to switch to relay, prefer udp` @ `0x10239b7af`）；若 UDP 仍受运营商 QoS 限速或高丢包影响，进一步升级为 **TLS over TCP TURN 中继**（`try to switch to tls relay` @ `0x10239b815`），通过 `restart_ice: true` 无缝重建媒体通路而不中断远控会话。

---

## 3. 音视频编解码与媒体传输流水线

### 3.1 视频解码、色彩空间、硬件兼容规则与 Metal 渲染链路

#### （1）支持编码格式、色度采样与位深矩阵

- **五种视频编码标识**（`0x10239fa74`–`0x10239fad2` & `0x102393f72`）：
  - **H.264 / AVC**（`video/H264`、`video/avc`）
  - **H.265 / HEVC**（`video/H265`，配备自研比特流解析器 `src/decoder/video/h265_parser.cpp` @ `0x102397aeb` 与 `src/util/apple/video_toolbox_util.cpp` @ `0x102391900`，负责解析 VPS/SPS/PPS 并将 Annex-B 起始码流封装为 4 字节长度前缀 AVCC/HVCC `CMBlockBuffer` / `CMSampleBuffer`：`H265AnnexBBufferToCMSampleBuffer` @ `0x102397d80`）
  - **AV1**（`video/AV1`、`video/av01`）
  - **VP8**（`video/VP8`、`video/x-vnd.on2.vp8`）与 **VP9**（`video/VP9`、`video/x-vnd.on2.vp9`，含 SVC 分层结构 `svc_config.cc`）
- **真彩 YUV 4:4:4 与 10-bit HDR 硬件解码**：
  - 启动或查询能力时，`GetDecodeCapability`（`0x10141c8a8`）逐项探测 iOS `VideoToolbox` 四组硬件能力组合：`current device support decoder: h264_420_vtb:{} h254_444_vtb:{} h265_420_vtb_:{} h265_444_vtb:{}`（`@ 0x10239adec`）。
  - 针对生产力桌面文字边缘防彩边场景，在 iOS 14+ 上启用 VideoToolbox 原生 **YUV 4:4:4** 硬解（`only support yuv444 decode after ios 14` @ `0x102397fc2`、`video tool box yuv 444 chroma bit_depth {}` @ `0x102397fea`），并支持 **10-bit HDR** 动态元数据切换（`frame config change hdr {} -> {} ... chroma_samping {} -> {} ... pixel_format {} -> {} color_encoding {} -> {} hdr_meta {} -> {}` @ `0x1023973ef`）。
  - **硬件解码容错与软解兜底**：外层由 `VideoDecoderSoftwareFallbackWrapper`（`@ 0x10239870b`）包裹；当收到关键帧发现分辨率/色度/位深变化时执行无缝重启（`chroma format {} -> {} bit_depth {} -> {} ... restart decoder` @ `0x102398791`），若硬解连续超时或吞帧不产出（`decoder accepted frames without producing output; requesting software fallback` @ `0x1023984e9`），自动请求关键帧并回退至软解。

#### （2）`streamer-config.json` 跨端硬件编解码风控规则

包内 `Payload/nrd-ios-client.app/streamer-config.json`（`590 B`）由引擎 `ConfigUtils`（`@ 0x1023925a8`）在 `Initialize` 阶段加载，引擎支持的完整规则键集合位于 `0x102392355`–`0x1023924e6`（含 `disable_h265_codec`、`disable_nvenc_encoder`、`disable_amf_encoder`、`disable_qsv_encoder`、`disable_dxva`、`disable_nvdec_decoder`、`disable_amf_decoder`、`disable_onevpl_decoder`、`set_max_decoder_cap`、`force_software_decoder`、`force_software_encoder`、`nv_realtime_hags`，可按 `platforms`、`graphic_cards`、`graphic_drivers`、`driver_date_year_upper`、`cpu_infos`、`board_platforms` 正则匹配）：

- **规则 1（`disable_h265_codec`）**：当本端角色为 `controller` 且对端被控平台为 `windows`，若对端显卡匹配正则 `GTX\s*7`、`GT\s*7`、`GTX\s*9`、`GT\s*9`（NVIDIA Kepler / 第一代 Maxwell 架构，缺乏完整或稳定的低延迟 HEVC 4:2:0/4:4:4 NVENC 硬件编码能力），强制在协商阶段剔除 H.265，回退至 H.264 编码。
- **规则 2（`set_max_decoder_cap`）**：针对 `android` 平台 `Lenovo` `TB371FC` 平板限制最大解码规格（跨端共用同一份配置模版下发）。

#### （3）`VideoToolbox` → `CVMetalTextureCache` → `CAMetalLayer` 零拷贝渲染管线

iOS 端视频渲染完全摒弃 OpenGL ES（`-releaseOpenglesInView:forHandle:` @ `0x100cd33c0` 已退化为空桩兼容接口），采用自研低延迟 Metal 管线（`0x1015230a0`–`0x1015306b4`）：

1. **双平面纹理零拷贝映射（`MetalFrameTextureInput` @ `0x10295f1c8`）**：`VTDecompressionSession` 输出的 `CVPixelBufferRef`（要求双平面 `NV12` 8-bit 或 `P010` 10-bit，`bi-planar buffer required` @ `0x10239c3c1`）直接送入 `CVMetalTextureCache`，分别映射为亮度平面 `m_texture_y` 与色度平面 `m_texture_uv`，全程无 CPU 内存拷贝。
2. **无阻塞最新帧邮箱调度（`MetalRendererPipeline` @ `0x10295f2b8`）**：内部 `MetalRenderScheduler<UnlimitedPresent>` 维护单槽 `FrameMailbox`（若新解码帧到达而旧帧尚未上屏，直接替换旧帧：`pixel frame mailbox replaced stale frame` @ `0x102398599`，彻底消除渲染队列积压延迟），由 `CADisplayLink`（`MetalDisplayLinkTarget` @ `0x10295f128`）按屏幕刷新率（支持 ProMotion 120Hz / 144fps 档位）驱动绘制。
3. **内嵌预编译 Metal 着色器库（`MTLB`）**：主程序 `__TEXT.__const` 偏移 `fileoff=0x214df28`（`vmaddr=0x10214df28`，大小 `7,208 B` = `0x1c28`）内嵌了预编译的 Apple Metal AIR 二进制库（魔数 `4d 54 4c 42` `MTLB`），导出顶点着色器 `VS`（`@ 0x10239c90d`，处理 4x4 MVP 缩放/平移/旋转矩阵 `float4x4` 与 `texcoord`）和片元着色器 `FS`（`@ 0x10239c910`，执行 YUV → RGB 色彩空间矩阵变换并输出至 `CAMetalLayer`）。*（注：包内另一文件 `SwiftTerm_SwiftTerm.bundle/default.metallib` 为 `27,204 B`，包含 `terminal_text_vertex` 等着色器，专供远控终端仿真器 GPU 渲染字符网格使用。）*
4. **多屏切换与画中画（PiP）**：每个远端物理屏或虚拟屏可分配独立 `video_track` 索引（`SendVideoTrackRequest`），支持自由缩放平移锚点矩阵（`-setTransformOnVideoQueueFor:forHandel:scale_x:scale_y:trans_x:trans_y:pivot_x:pivot_y:` @ `0x100cd35c8`）以及后台画中画（`StreamerPiPSourceProvider` @ `0x1028eec88`，遵循 `AVPictureInPictureControllerDelegate`）。

#### （4）码率/帧率自适应与抗弱网传输定制（WebRTC Field Trials + RS-FEC）

`0x10238f1bd` 处硬编码了长达 `1,638 B` 的定制 WebRTC Field Trials 策略串，揭示了网易针对远控低延迟高画质场景对标准 WebRTC 的四大底层改造：

- **默认高起点带宽与零播放缓冲**：`WebRTC-PcFactoryDefaultBitrates/min:300,start:8100,max:8100/`（初始探测码率直接拉至 `8.1 Mbps`），开启 `WebRTC-VideoPlayoutDelayZero/Enabled/` 与 `WebRTC-FrameDropper/Disabled/`（禁止编码前 WebRTC 默认丢帧器造成桌面静态模糊，改由自研动态/静态帧率控制器 `moving_fps` / `still_fps` @ `0x10239750e` 接管）。
- **自研 Reed-Solomon 前向纠错（RS-FEC）+ FlexFEC-03 双层抗丢包**：新增 `call/rsfec_receive_stream_impl.cc`（`@ 0x1023a94f8`），开启 `WebRTC-RsFecEnabled/Enabled/WebRTC-RsFecMaxK/109/WebRTC-RsFecRtxAsSource/Enabled/`，将保护冗余度区间设为 `5%`–`35%`（`ProtectionMinThreshold/0.05/ProtectionMaxThreshold/0.35/`），并允许将 RTX 重传包作为 RS-FEC 解码源，大幅降低高帧率大帧（4K/144Hz）尾包丢失导致的卡顿与关键帧请求风暴（同时限制 `min_keyframe_send_interval_ms:600`）。
- **链路压力感知与突发平滑发送（Burst-AIMD Pacer V2）**：启用 `WebRTC-LinkPressureDetection/Enabled/`、`WebRTC-BweRandomLossNoBackoff/Enabled/`（随机轻度丢包不盲目降码率）及 `WebRTC-PacerV2-BurstAimd/Enabled/`。
- **多档画质与自动降档（Auto-Tier）**：支持 `fast`（流畅）、`general`（标清）、`hd`（高清）、`bluray`（蓝光/原画）、`auto`、`custom` 六种画质档位与 `30 / 60 / 90 / 144` FPS（`@ 0x1024d2054`–`0x1024d20ac`），网络恶化时 `auto_tier` 自动下调帧率与质量档位并记录 `auto_tier_last_switch_reason`（`@ 0x1023932fd`）。

---

### 3.2 音频编解码、麦克风回传与后台静音保活链路

1. **Opus 动态双声道/单声道编解码**：
   - 静态链接完整 `libopus`（`third_party/opus/src/{celt,silk,src}/*`，59 个源文件），根据被控端与本机输出能力动态增删 SDP `stereo=1` 参数（`stereo supported, add opus stereo decoder support` @ `0x10239758e`；`add opus stereo encoder support` @ `0x1023989f0`），接收端配合 WebRTC `NetEq` 自适应抖动缓冲与舒适噪声生成（`comfort_noise.cc`）。
2. **基于 Apple `Voice-Processing I/O` AudioUnit 的双向音频设备层**：
   - **远端系统声音播放（`AudioUnitRenderer`）**：实现于 `src/renderer/audio/ios/audio_unit_renderer.mm`（`@ 0x10239b9ea`），优先按立体声初始化 Voice-Processing I/O AudioUnit；若硬件采样率或声道不兼容，按 **`请求采样率立体声 → 请求采样率单声道 → 48,000 Hz 单声道`** 三级回退（`EnsureStreamOpened: stereo initialize failed at {}Hz, fallback to mono` @ `0x10239ba9d` → `fallback to 48000Hz mono` @ `0x10239bb2c`）。
   - **本机麦克风语音回传（`MicrophoneAudioCapturer`）**：实现于 `src/capture/audio/ios/audio_unit_microphone_capturer.mm`（`@ 0x1023966df`），失败时自动回退至 `48,000 Hz`（`@ 0x1023968f0`），直接调用 iOS 硬件级回声消除（`EnableBuiltInAEC`）、自动增益（`EnableBuiltInAGC`）与降噪（`EnableBuiltInNS` @ `0x10239a566`–`0x10239a588`），叠加软件侧 WebRTC `AEC3`（`block_processor.cc`）与 `AGC2`，并监听 `AVAudioSession` 耳机插拔/蓝牙切换（`Rebuilding iOS microphone AudioUnit after route change` @ `0x102396aae`）与来电中断自动重连。
3. **后台保活机制（`backgroudSound.wav`）**：
   - `Info.plist` 声明了 `UIBackgroundModes = ["audio", "remote-notification"]`。
   - 对包内 `Payload/nrd-ios-client.app/backgroudSound.wav`（`18,056 B`）解析 RIFF WAV 头与全部采样帧：该文件为 **单声道（1 ch）、8-bit 无符号 PCM、采样率 `6,000 Hz`、共 `18,000` 采样帧（精确时长 `3.000 秒`），且全文件最大绝对振幅 `max_abs_sample = 0`（纯零静音波形）**。当用户将 UU 远程切入 iOS 后台时，客户端循环播放该零振幅音频以维持 `AVAudioSession` 活跃态，防止 iOS 挂起 WebRTC DataChannel、文件传输任务与 Socket.IO 信令心跳。

---

## 4. 远控输入控制、文件传输与会话安全通道

### 4.1 五通道 WebRTC DataChannel 架构与 KCP + RS-FEC 低延迟加速

连接建立阶段，控制端在 `PeerConnection`（底层基于 `net/dcsctp/socket/dcsctp_socket.cc` @ `0x1023db2db`，此外 `p2p/base/quic_transport.cc` @ `0x1023b02bb` 亦集成了基于 `ngtcp2` + `quictls` 的 P2P QUIC 流式传输实现）上创建 **5 条职责隔离的命名 DataChannel**（标签定义位于 `0x10239f288`–`0x10239fa23`）：

| DataChannel 标签名 (`vmaddr`) | 桥接层发送入口 (`Controller` 槽位) | 承载载荷与协议格式 |
|---|---|---|
| `CONTROL_DATA_CHANNEL` (`0x10239f288`) | `-sendControlData:` / `-sendProtoBufControlData:` (`slot[10]` `0x10141c6dc`) | 高频实时控制流：C++ `InputManager` 转换后的键鼠/滚轮/手柄/多点槽位指令，以及 `gv_pb.InputEvent`（多点触控 `TouchEvent`）。引擎统计指标 `dc_msg_bytes_proto_kcp_sent/recv` 与 `dc_pro_kcp_rsfec_*`（`0x102392d79`–`0x102392e1c`）表明引擎支持在该控制通路上叠加 **KCP 快速重传 + Reed-Solomon FEC** 以规避标准可靠 SCTP 的队头阻塞。 |
| `TEXT_DATA_CHANNEL` (`0x10239f924`) | `-sendTextData:` / `-sendPbTextData:` (`slot[11]` `0x10141c738`) | 可靠业务信令与 RPC 总线：承载 `SwiftProtobuf` 序列化的顶层 `gv_pb.Message`（含 29 路 `RpcRequest`、25 路 `RpcResponse`、多屏配置、系统动作、文本剪贴板、MuMu 控制等）。 |
| `BINARY_DATA_CHANNEL` (`0x10239f975`) | `-sendBinaryData:` / `-sendBinaryRawData:` (`slot[12]` `0x10141c794`) | 原始二进制流通道（`sendBinaryData(_:)` @ `0x102328c20`）：承载远端终端 PTY 字节流、端口映射隧道帧及高频二进制扩展块。 |
| `FILE_DATA_CHANNEL` (`0x10239fa23`) | `-sendFileData:size:toHandle:` (`slot[13]` `0x10141c7f0`) | 大体积文件传输与富格式剪贴板/拖拽分块通道，隔离大流量 I/O 对键鼠控制通道的排队干扰。 |
| `STREAMER_DATA_CHANNEL` (`0x10239f9ca`) | C++ 引擎内部 `StreamerDataChannelEventLoop` (`0x1023a1152`) | 引擎层端到端内部 JSON 遥测与同步通道，传输 `connection_period_stats_event`（`0x1023a1134`）、`connection_ending_stats_event`（`0x1023a1263`）与双端媒体入站/出站统计（单包上限 `512 KB` @ `0x1023a27fa`）。 |

---

### 4.2 键鼠、多点触控、虚拟按键（`default_plan.txt`）、手柄、宏与剪贴板/文件传输协议细节

#### （1）跨平台键鼠转换矩阵、多点触控与虚拟键鼠方案（`default_plan.txt`）

- **`libinput` 跨系统坐标与键码归一化**：
  Objective-C++ `InputManager` 通过 `-registerDevice:` 注册本端（iOS）与远端（Windows / macOS / Android / MuMu）设备 ID，结合当前视频渲染视口尺寸与缩放比（`-setDisplayFrameSize:contentSize:zoomScale:` @ `0x100cc9db0` 及有效点击区 `_clickableRegion`），调用底层 `IOSToWindowsTransformer`（`0x1029f6bb0`）或 `IOSToMacTransformer`（`0x1029f6c30`）将输入事件实时转换为目标 OS 原生键码/鼠标事件。`0x10241f9a0`–`0x102420635` 内置完整虚拟键名映射表（含 `MOUSE_PRIMARY`、`MOUSE_SECONDARY`、`MOUSE_TERTIARY`、`MOUSE_BACK`、`MOUSE_FORWARD`、`TEXT_CONTROL:` 及 32 槽位并发多指状态指令 `SLOTMULTIPRESS` / `SLOTMULTIRELEASE:26:27:28:29:30:31` @ `0x1024205e0`–`0x10242060e`）。
- **多点触控协议（`gv_pb.InputEvent` → `gv_pb.TouchEvent`）**：
  在支持原生 Windows 触控注入（`GeneralMetric.supportTouch = true`）或指针模式下，触控采样点封装为 `gv_pb.TouchEventPoint`（`@ 0x1022d3d50`，含 `id`、归一化坐标 `x`/`y`、接触椭圆半径 `radius_x`/`radius_y`、旋转角 `angle`、压感 `pressure`），按生命周期状态 `TOUCH_POINT_START`、`TOUCH_POINT_MOVE`、`TOUCH_POINT_END`、`TOUCH_POINT_CANCEL`（`@ 0x1022d3dc0`–`0x1022d3e30`）批量打包进 `gv_pb.TouchEvent` 发送；另有 `RightClickTwoTouchGestureRecognizer`、`MouseScrollGestureRecognizer`、`PCMultiTouchGestureRecognizer`（`@ 0x102513630`–`0x102513b10`）处理本地手势转鼠标动作。
- **虚拟按键方案 `default_plan.txt`（`5,605 B` JSON）与宏按键（Macro）**：
  - `default_plan.txt` 定义了默认 iOS 游戏/桌面虚拟按键布局（`config_info: {"name": "默认方案", "source": "iOS"}`），顶层数组 `virtual_keys` 中每个控件包含 `label`（绑定 `IOSLabelKeycodeConverter` 键名，如 `"W+A+S+D"`、`"MOUSE_PRIMARY"`、`"ALT_LEFT"`、`"CTRL_LEFT"`、`"ESCAPE"`、`"SPACE"`、`"ENTER"`）、`type`（轮盘滑动锁定 `direction_swipehold` / 新版 `letter_wheel` @ `0x102346260`、单键 `single_key`、滚轮 `directional_mouse_scroll`）、全局百分比坐标 `icon.position.{rel_x, rel_y, layout: "global"}` 及扩展行为 `extra.{press_can_be_dragged, press_and_lock, sensitivity}`。
  - **宏按键（`MacroKeyComponent.swift` @ `0x1023186d0`）**：在本地按用户编辑的时间轴序列（`MacroVirtualKeyEditTimeView` + `MacroVirtualKeyEditKeyItemView`）依次展开为带精确毫秒延时的底层键鼠按下/抬起指令流，无需远端理解宏脚本语法。

#### （2）外接蓝牙手柄（`GameController.framework` + 震动回传）

客户端链接系统 `GameController.framework`（`fileoff=0x23b8`）与 `CoreHaptics`（`CHHapticPatternPlayer` @ `0x102510ed0`），由 `GamePadControlViewModel.swift`（`@ 0x1022ecd00`）管理手柄热插拔与状态同步：
- 连接生命周期：调用 `sendGamepadConnectedControl(model:)`（`@ 0x1022ecda0`）、`sendGamepadUpdateControl(model:)`（`@ 0x1022ecdd0`，模型 `GamepadUpdateModel` @ `0x10230e350`）与 `sendGamepadDisconnectControl(model:)`（`@ 0x1022ecd50`），映射标准 Xbox / PlayStation 控制器键位（`gamepad_a/b/x/y`、`gamepad_lb/rb/lt/rt`、`gamepad_ls/rs`、`gamepad_start/back`、`gamepad_xbox/ps` @ `0x1022e49f0`–`0x1022e4a82`）。
- 双向震动反馈：支持远端 XInput 震动指令下发至 iOS 手柄马达/触觉引擎（配置项 `NTES_gamePadShock` @ `0x1023116e0` / `Control.GameMode.Menu.gamepadShock`）。

#### （3）双向剪贴板/拖拽同步与分块断点续传文件传输

1. **双模式剪贴板与跨系统格式映射（`gv_pb.ClipboardRequest` / `ClipboardTextChangeRequest`）**：
   - 纯文本复制直接触发轻量 RPC `ClipboardTextChangeRequest`（`@ 0x1023483e0`）。
   - 富文本、图片（TIFF）、HTML 及跨端文件复制/OLE 拖拽则走 8 路状态机 `gv_pb.ClipboardRequest`（`@ 0x1024e6a64`）：`formatList` → `formatDataAsk` → `dataBlock`（分块传输，配对 `dataBlockConfirm` 流量控制）以及虚拟文件描述符流 `fileDescListRequest` → `descSegment` → `fileContentsRequest` → `autoSaveComplete`（支持 `DragDropAutoSave` 与 Windows `DragDropOleDrop`）。
   - C++ `InputManager` 在 `0x10242063b`–`0x1024206db` 内置了 Windows 剪贴板格式与 Apple UTI 的精确双向翻译表：`CF_UNICODETEXT` ↔ `public.utf16-plain-text` / `public.utf8-plain-text` / `public.plain-text`、位图 ↔ `public.tiff`、`HTML Format` ↔ `public.html`、`FileGroupDescriptorW` + `FileContents` ↔ `public.file-url`。
2. **远控文件传输协议（`gv_pb.FileTransferFtpRequest` / `FILE_DATA_CHANNEL`）**：
   - 由 `FileTransferManager.swift`（`@ 0x1022d2fe0`）、`FileTransferUploadOperation.swift`（`@ 0x10231bfc0`）与 `FileTransferDownloadOperation.swift`（`@ 0x1022fd120`）驱动，包含 13 类请求（`@ 0x1024e64a0`）：远程目录浏览与管理（`readDir`、`dirSizeRead`、`fileExist`、`rename`、`dirCreate`、`removeFile`、`removeDir`、`clearSendTemp`）及传输流水线：
     `sendRequest` / `receiveRequest` → `fileAsk`（携带 `TaskId`、`file_size`、`last_modified` @ `0x1024e6438`）→ 对端回复 `fileConfirm`（协商冲突与续传策略 `GvPb_FileOperationStrategy` @ `0x1024d22b4`：覆盖 `fosOverride`、重命名保留 `fosDuplicate`、跳过 `fosSkip`、**断点续传 `fosResume`**）→ 循环发送 `FileTransferBlock`（`task_id`、`block_id`、`bytes data` @ `0x1024e5ff4`）并接收 `blockConfirm` 滑动窗口确认 → `complete` / `FileTransferResult`（含 13 种精细错误码如 `ftOutOfDiskSpace`、`ftFileNotResumable`、`ftPermissionAuthorizationPending` @ `0x1024d23c8`）。

---

### 4.3 会话安全与加密传输机制核查

通过全二进制密码学模块、函数符号与协议状态字符串交叉核验，UU 远程原生串流引擎在**信令面、媒体面、数据通道面及本地诊断日志面**采用以下分层加密与认证架构：

| 安全平面 | 采用协议与密码学组件 | 关键二进制实证锚点 (`vmaddr` / `fileoff`) |
|---|---|---|
| **1. 信令与探测控制面** | **TLS 1.2 / 1.3 (`asio::ssl` + OpenSSL/QuicTLS)** + 动态重连令牌 + HTTP 请求签名 | 信令 `wss://` 强制启用 TLS 证书链与主机名校验（`TLS handshake done, version: {} cipher: {}` @ `0x1023a4f23`；`TLS certificate verification failed` @ `0x10239d9d7`；IP 直连时通过 `tls_verify_host` 绑定域名校验 @ `0x1023a475d`）。握手携带 `X-Param-Auth`（`signal_token`）与周期性轮换的 `X-Param-Reconn-Key`（`0x102390c0f`）；统计与日志上报接口（`/api/v1/streamer_event_log`）附加 `x-report-token`、`x-param-nonce`、`x-param-sv` 与 `x-param-sign` 请求签名头（`0x10239d77d`–`0x10239d7af`）。 |
| **2. 音视频媒体传输面** | **WebRTC 标准 DTLS-SRTP**（禁止明文 SDES） | 静态链接 `pc/dtls_srtp_transport.cc`（`@ 0x1023dca00`）、`ssl/d1_srtp.c`（`@ 0x1023f6e7d`）与 `libsrtp`（`srtp_protect_aead` @ `0x1023de2cf`）。两端在 SDP (`soac`) 中交换临时自签名证书指纹，通过 ICE 通道完成 DTLS 握手导出 SRTP 主密钥，协商套件支持 **`SRTP_AEAD_AES_256_GCM`**（`0x1023b2087`）、**`SRTP_AEAD_AES_128_GCM`**（`0x1023b2071`）、`SRTP_AES128_CM_SHA1_80`（`0x1023b2043`）与 `SRTP_AES128_CM_SHA1_32`（`0x1023b205a`）。 |
| **3. 远控指令与文件通道面** | **DTLS-SCTP (`dcSCTP` over DTLS)** 及 **P2P QUIC TLS 1.3 (`ngtcp2` + `quictls`)** | 五条 WebRTC DataChannel（键鼠、Protobuf RPC、二进制、文件传输、内部遥测）均运行于同一 DTLS 安全关联之上（引擎状态严格先达 `state: dtls connected` @ `0x10239637a`，随后才触发 `state: control data channel opened` @ `0x102396357`）。此外，扩展的 P2P QUIC 通道通过 `p2p/base/quic_tls_context.cc`（`@ 0x1023b0e73`）与 `p2p/base/quic_tls_session.cc`（`@ 0x1023b0f62`）实施 QUIC TLS 1.3 加密及会话期密钥更新（`ngtcp2_conn_initiate_key_update` @ `0x1023b0bf5`）。 |
| **4. 视频帧级解密抽象与本地日志加密** | `DecryptConfig` 帧解密配置结构 + **RSA-3072 公钥加密日志落盘** | ① `src/decoder/video/decrypt_config.cpp`（`@ 0x1023975ed`）保留了源于 Chromium 媒体层的帧级对称解密元数据类 `DecryptConfig`（校验 `m_key_id.size() > 0u` @ `0x102397612` 与 `m_iv.size() == DecryptConfig::kDecryptionKeySize` @ `0x102397627`，常规串流处于 `'Unencrypted'` @ `0x10239766d`，由底层 DTLS-SRTP 统一加密）；<br>② 引擎本地诊断日志（`.slog` @ `0x1023957d2`，标识 `streamer-log-2026-08` @ `0x1023963fd`）通过 `spdlog` 加密 Sink 使用内嵌于 `0x102396412`（`fileoff=0x2396412`）的 **RSA-3072 公钥**（`MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA2o/do9NZ0ISGM8y5dILt...`）封装对称文件头密钥落盘；宿主层同时启用 Tencent Mars `xlog` 椭圆曲线公钥加密日志（`NRDSecureLog.SecureLogger` @ `0x10251e280`）与 `ResponseSignatureVerifier.swift`（`@ 0x1022c57d0`）服务端响应验签。 |
