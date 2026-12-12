# 03 — 内置 Frameworks 深度拆解与包体安全基线报告

- **分析范围**：`Payload/nrd-ios-client.app/Frameworks/{StreamerCore,NGUFoundation,NGPush,PurchaseKit}.framework`、`Info.plist`、`PrivacyInfo.xcprivacy`、`ngpush.data` 及随包发布的 5 份 `.xcconfig`
- **复现命令**：`python -B scripts/triage_ipa_bundle.py`、`python -B scripts/extract_macho_metadata.py`

---

## 1. 四大内置 Framework 架构与职责拆解

### 1.1 总览对比表

| Framework | 文件大小 | SHA-256（前 16 位） | `__TEXT.__text` | 导出符号 | ObjC/Swift 类 | 主程序 `LC_LOAD_DYLIB` 状态 | 实质定位 |
|---|---:|---|---:|---:|---:|---|---|
| `StreamerCore.framework` | 35,520 B | `aa5dcfcb0b518331` | **0 B** | 0 | 0 | **未链接**（不在主程序依赖表中） | 空壳伞状动态库产物（核心 C++ 串流引擎已静态编译进主程序） |
| `NGUFoundation.framework` | 2,370,064 B | `891baf7326e72219` | 1,487,660 B | 32 | 16（2 原生 + 14 Swift） | `required`（`@rpath/...`） | 网易 UniSDK 基础底座（v2.8.3）：插件总线、SQLite、HTTP、DRPF 遥测、HUD |
| `NGPush.framework` | 2,624,112 B | `58d2808660c4d36e` | 1,611,732 B | 82 | 25（17 原生 + 8 Swift） | `required`（`@rpath/...`，且依赖 `NGUFoundation`） | 网易推送 SDK（v1.0）：APNs 注册、Live Activity、自建长连接 `NiePush`（Protobuf over TLS Socket） |
| `PurchaseKit.framework` | 910,768 B | `c1ea1dd2313e1446` | 496,604 B | 20 | 52（18 原生 + 34 Swift） | `required`（`@rpath/...`） | 基于开源 `RevenueCat`（`purchases-ios`）定制封装的 StoreKit 1/2 内购与票据解析框架 |

---

### 1.2 `StreamerCore.framework`（空壳原因核实）
- `Info.plist`：`CFBundleIdentifier = com.netease.streamer-core`，版本 `1.0.0`（Build `1`），`MinimumOSVersion = 13.0`。
- Mach-O 结构：仅链接 `/usr/lib/libSystem.B.dylib`，`__TEXT.__text` 长度为 `0`，符号表 `nsyms = 0`，且主程序 `nrd-ios-client` 的 81 条 `LC_LOAD_DYLIB` 中**根本未引用 `StreamerCore.framework`**。
- 结论：构建流水线将原生串流引擎作为静态库直接链接进了 `nrd-ios-client`（造就了主程序 33.81 MB 的 `__TEXT.__text`），而 Xcode Embed Frameworks 阶段仍保留了空的 `StreamerCore.framework` 壳目录。

### 1.3 `NGUFoundation.framework`（网易 UniSDK 基础组件库 v2.8.3）
- `Info.plist`：`CFBundleIdentifier = com.unisdk.NGUFoundation`，`CFBundleShortVersionString = 2.8.3`，源码路径前缀 `/Users/Shared/UniSDK/NGUFoundation/Source/`。
- 核心导出与模块：
  - **插件与调度中心**：`NGUFoundationManager`、`NGUFoundationAdapter`、`NGUFoundationPlugin`、`NGUPluginDispatch`
  - **网络与日志抓取**：`NGUFoundation.HTTP` / `HTTPRequest` / `HTTPResult`、`NGULogCatch` / `NGULogAdapter`（含 `https://filecatch.nie.` 异常日志回传前缀）
  - **遥测与数据库**：`NGUDRPF`（网易 DRPF 数据上报通道，`https://impression.update.`）、`NGUDatabase.swift`（链接 `libsqlite3.dylib`）、`CryptoKit.framework` 与 `LocalAuthentication.framework`。

### 1.4 `NGPush.framework` + `ngpush.data`（APNs 与自建 TLS 长连接双通道推送）
- `Info.plist`：`CFBundleIdentifier = com.unisdk.NGPush`，源码路径前缀 `[REDACTED]/UniSDK/Git/NGPush/`。
- 随包明文配置 `Payload/nrd-ios-client.app/ngpush.data`（165 Bytes）：
  ```json
  {
      "product_id":"a56_1",
      "client_key":"[REDACTED]",
      "use_simpleAPI": true,
      "support_foregroundmode": false,
      "auto_register": true
  }
  ```
- 双通道架构：
  1. **系统 APNs + 灵动岛实时活动（Live Activity）**：链接 `UserNotifications.framework` 与 `ActivityKit.framework`（`NGPushLiveActivity.swift`，反射字段含 `activityID`、`startToken`、`updateToken`），用于在云电脑排队或远控后台驻留时实时更新锁屏/灵动岛状态。
  2. **自建 `NiePush` 长连接通道**：内置重命名版 `CocoaAsyncSocket`（`NGCDAsyncSocket`，支持自定义 TLS 设置 `_NGCDAsyncSocketManuallyEvaluateTrust`、ALPN 与密码套件）+ 内置 `SwiftProtobuf` 编解码器（`NiePushSocketPacket.swift`、`NiePushPacketHandler.swift`，网关域名模板 `https://sdkgate.pushv3.`），读取 `ngpush.data` 中的 `productID`（`a56_1`）与 `clientKey` 完成设备注册（`regid`）和账号绑定（`bindAccount` / `unbindAccount`），向主程序投递 `RoomPushMessageData`、`EntitlementUpdatedPushModel`、`CloudPcQueueInfoChangedPushModel` 等实时服务端事件。

### 1.5 `PurchaseKit.framework`（StoreKit 1 + StoreKit 2 内购框架）
- `Info.plist`：`CFBundleIdentifier = purchasekit.PurchaseKit`，`MinimumOSVersion = 15.0`。
- 同源性验证：二进制 `__cstring` 保留了 `https://docs.revenuecat.com/docs/user-ids` 与 `https://errors.rev.cat/configuring-products` 等文档链接，且类层次（`Purchases`、`PurchasesOrchestrator`、`StoreKit1Wrapper`、`ProductsFetcherSK1`、`ProductsFetcherSK2`、`StoreKit2TransactionListener`、`PurchasesReceiptParser`、`ASN1ContainerBuilder`、`BundleSandboxEnvironmentDetector`）与开源 `RevenueCat` SDK 架构一致，模块命名空间重编译为 `PurchaseKit`。
- **客户端与服务端信任边界**：
  - `PurchaseKit.framework` 在客户端负责拉取商品（SK1/SK2）、监听购买队列、构建/解析本地 ASN.1 Receipt 或 StoreKit 2 Transaction；
  - 真正的权益发放**不在本地闭环**，而是由主程序的 `PurchaseService.ReceiptVerifyAdaptor` / `PurchaseNetworkAdapter` 将苹果交易凭证提交至后端 `/api/v1/member/order/apple_iap/create_and_verify`（会员订阅）或 `/api/v1/coin/order/apple_iap/create_and_verify`（代币充值）完成服务端验单，再通过 `/api/v1/member/entitlements` 与 `EntitlementUpdatedPushModel` 下发权威会员状态。

---

## 2. 包体安全配置与二进制加固基线（MASVS 视角）

### 2.1 随包泄露的 5 份 `.xcconfig` 构建配置对比

生产 IPA 根目录未过滤 Xcode 构建配置文件，直接暴露了研发/测试与生产两套签名团队及历史工程标识：

| 配置文件 | `APP_IDENTIFIER` | `DEVELOPMENT_TEAM` | `BLINK_ENVIRONMENT` | Provisioning Profile 名称 | 神策 Scheme |
|---|---|---|---|---|---|
| `Debug.xcconfig` | `com.netease.gv.debug` | `CE9TF75G59` | `DEVELOPMENT DEBUG` | `GameViewer Debug Development` | `sa5ce6b5ba` |
| `Adhoc.xcconfig` | `com.netease.gv.debug` | `CE9TF75G59` | `DEVELOPMENT DEBUG` | `GameViewer Beta AdHoc` | `sa5ce6b5ba` |
| `Appstore_TF.xcconfig` | `com.netease.uuremote` | `9699UND7H5` | `PRODUCTION TEST_FLIGHT` | `uuremote AppStore 20250303` | `saabdb3396` |
| `Appstore.adhoc.xcconfig` | `com.netease.uuremote` | `9699UND7H5` | `PRODUCTION APPSTORE` | `uuremote AdHoc 20250303` | `saabdb3396` |
| `Appstore.xcconfig` | `com.netease.uuremote` | `9699UND7H5` | `PRODUCTION APPSTORE` | `uuremote AppStore 20250303` | `saabdb3396` |

> 注：由此确认 UU远程的前身/内部跨平台工程代号为 **GameViewer (`gv.163.com`)**，底层引擎环境宏为 **`BLINK_ENVIRONMENT`**。此外主程序还保留了 `InAppURLTesterViewController` 与 `URLSchemeTestViewController` 两个调试视图控制器。

### 2.2 传输层安全（ATS）与权限配置
- **全局放宽的 ATS 策略（中风险配置项）**：`Info.plist` 中同时开启了 `NSAllowsArbitraryLoads = true`、`NSAllowsArbitraryLoadsInWebContent = true`、`NSAllowsLocalNetworking = true`，并在 `NSExceptionDomains` 下配置了通配网段 **`0.0.0.0/0`**（`NSExceptionAllowsInsecureHTTPLoads = true`、`NSExceptionRequiresForwardSecrecy = false`、`NSExceptionMinimumTLSVersion = TLSv1.2`）。虽然局域网发现/本地回环（如 `http://localhost:8969/stream` 或局域网设备直连）需要本地网络明文/自签支持，但 `NSAllowsArbitraryLoads = true` 叠加 `0.0.0.0/0` 实际上在全网范围禁用了系统默认 HTTPS 强制门禁。
- **签名 Entitlements（提取自 `nrd-ios-client` `LC_CODE_SIGNATURE` Blob）**：
  - `application-identifier`: `9699UND7H5.com.netease.uuremote`
  - `com.apple.developer.team-identifier`: `9699UND7H5`
  - `aps-environment`: `production`
  - `com.apple.developer.associated-domains`: `["applinks:uuyc-dp.webapp.163.com"]`
  - 未申请 Keychain Sharing 自定义 `keychain-access-groups` 或 App Groups（多进程 MMKV 无需跨进程共享目录）。

### 2.3 五大 Mach-O 编译加固与运行时检查定量核查

| 二进制 | `MH_PIE` (随机基址) | Stack Canary (`___stack_chk_fail`) | ObjC ARC (`_objc_retain`) | `cryptid` | 备注 |
|---|---|---|---|---:|---|
| `nrd-ios-client` | `True`（可执行文件） | `True` | `True` | 0 | 含 973 导出符号与大量 Swift/C++ 反射路径，未做混淆加固 |
| `StreamerCore` | `False`（`MH_DYLIB` 默认 PIC） | `False`（无代码段） | `False` | 0 | `__TEXT.__text = 0` 空壳动态库 |
| `NGUFoundation` | `False`（`MH_DYLIB` 默认 PIC） | `True` | `True` | 0 | 保留完整 Swift 反射与 `/Users/Shared/UniSDK/` 路径 |
| `NGPush` | `False`（`MH_DYLIB` 默认 PIC） | `True` | `True` | 0 | 含 `_NGCDAsyncSocketManuallyEvaluateTrust` 等导出项 |
| `PurchaseKit` | `False`（`MH_DYLIB` 默认 PIC） | `True` | `True` | 0 | 保留完整 Swift 类与方法签名 |

- **有界导入表与特征扫描说明**（仅陈述静态导入与字符串观测范围，不外推未观测分支）：
  - **反调试 API**：5 个二进制的导入符号表中均**未导入** `_ptrace` 或 `_isatty`；`nrd-ios-client` 与 `NGUFoundation` 导入了 `_sysctl` / `_sysctlbyname`（常用于 `DeviceKit` / `Sentry` / `FCount` 读取机型 `hw.machine` 与内存信息）及 `__dyld_image_count` / `__dyld_get_image_name`（`Sentry` 崩溃栈符号化镜像枚举）。
  - **环境特征字符串**：`nrd-ios-client` 的 `__cstring` 含有 `/etc/ssh/sshd_config`、`/usr/sbin/sshd` 等路径，结合 `Pods/Sentry` 模块确认属于 `Sentry` 崩溃上下文的环境标记逻辑（用于遥测字段 `jailbroken`），未见独立商业壳（如网易易盾移动端加固壳）特征段。
  - **证书校验（TLS Trust）**：主程序导入了 `_SecTrustEvaluateWithError`、`_SecTrustSetAnchorCertificates` 等标准 TLS 评估接口（存在于静态编译的 `Alamofire` `ServerTrustManager`、WebRTC/OpenSSL 及 `NGPush` `NGCDAsyncSocket` 中）。
