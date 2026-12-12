# 01 — 主程序 `nrd-ios-client` 应用层架构、API 拓扑与存储模型

- **目标二进制**：`Payload/nrd-ios-client.app/nrd-ios-client`（`46,957,792` Bytes，`sha256:1fa50abc0c671ec6...`，`arm64`，`LC_ENCRYPTION_INFO_64.cryptid = 0`）
- **Bundle 标识与版本**：`com.netease.uuremote`（显示名 `UU远程`，内部工程代号 `nrd-ios-client` / `GameViewer` / `Blink`），版本 `4.50.1`（Build `213`），最低系统要求 `iOS 15.0`
- **复现数据索引**：`python -B scripts/triage_ipa_bundle.py`、`python -B scripts/extract_macho_metadata.py`

---

## 1. Swift / Objective-C 模块组成与业务分层

`nrd-ios-client` 主二进制包含 **2,277** 个 Objective-C 运行时可见类（其中 **1,373** 个 `_TtC...` Swift 类、**904** 个原生 ObjC 类）、**20,205** 个 ObjC 方法选择器、**14,714** 个 Swift 反射字段及 **39,123** 条 C 字符串，静态链接了 **23 个 Swift 模块**：

| Swift 模块名 | 类数量 | 职责分层与代表类 |
|---|---:|---|
| `nrd_ios_client` | 937 | 核心业务层：设备列表、远控房间编排、云电脑（CloudPC）、远控控制面板、远程协助、文件传输、远程终端、虚拟按键、会员中心 |
| `Lottie` | 154 | 矢量动画渲染（云排队 `cloud_queue_waiting_animation.json`、触控手势与宏按键动效） |
| `Sentry` | 61 | 崩溃监控、性能追踪与会话回放（`SentrySessionReplay`、`SentryMXManager`） |
| `NESDK` | 48 | 网易账号登录 UI 组件（`LoginManager`、`CodeInputView`、`HistoryPhoneView`） |
| `Alamofire` + `Moya` | 37 + 9 | HTTP/HTTPS/WebSocket 网络栈与声明式 REST 路由、拦截器（`MoyaRequestInterceptor`） |
| `SwiftTerm` | 33 | 集成 Metal 着色器（`default.metallib`）与 `JetBrainsMono` 字体的 VT100/Sixel 远程终端模拟器 |
| `FCount` + `FlerkenSDK` | 21 + 10 | 网易终端设备标识（TDID）、崩溃与埋点上报（`fcount-api.webapp.163.com`） |
| `FeedbackSDK` + `Filepicker` | 11 + 8 | 用户反馈 WebView、日志归档与多媒体凭证上传 |
| `PMTool` + `TouchTracker` | 9 + 6 | 内置 CPU/FPS/内存实时监控浮窗与触控轨迹调试画布 |
| `PurchaseService` | 3 | 应用内购业务桥接层（`PurchaseService`、`ReceiptVerifyAdaptor`、`PurchaseConfiguration`），向下调用 `PurchaseKit.framework` |
| `NRDSecureLog` | 1 | `SecureLogger`，封装腾讯 Mars `xlog`（`nrd-secure-log-xlog-xcframework`）加密滚动日志 |
| `KeychainAccess` / `NETKit` / `Zip` / `SwiftProtobuf` | 1 / 1 / 2 / 3 | 钥匙串访问、网络测速（`SpeedometerPromise`）、日志压缩与 Protobuf 编解码支撑 |

### 1.1 主业务模块源码树还原（基于二进制保留的 363 个 `.swift` 路径）

从 `__cstring` 段中的编译期源码路径断言可完整还原 `nrd-ios-client/Module/` 下的 **16 个一级业务子模块**：

1. **`Module/ControlPanel`（68 文件）**：远控会话内悬浮控制面板，涵盖 Windows / macOS（`+MacControlled.swift`）/ Android（`+AndroidControl.swift`）/ 云电脑（`+CloudPC.swift`、云盘挂载 `+CloudDisk.swift`）多端差异化控制、**MuMu 模拟器多开窗口管理**（`MuMuMultipleWindowsViewController.swift`、`MumuSettings/*`）、鼠标指针模式（`CursorMode/*`）、隐私屏保（`PrivacyScreensaver/*`）及 FaceID 快速解锁（`BiometricAuthManager`）。
2. **`Module/CloudPc`（39 文件）**：云电脑与云游戏业务线，含云桌面主页（`CloudPCHomeViewController`）、云盘管理（`CloudDiskManageViewController`）、排队调度（`CloudPcQueuingCase`）及 AI 助手交互（`CloudPcAiChatViewController`）。
3. **`Module/VirtualKey`（26 文件）+ `InputComponent`（7 文件）+ `KeyBoard`（6 文件）+ `InputAction`（1 文件）**：虚拟键鼠与手柄映射编辑器（对应包内默认方案 `default_plan.txt`，支持轮盘 `direction_swipehold`、组合键、宏按键 `AddMacroKeyViewController`、官方与分享键位云同步）。
4. **`Module/Mine`（17 文件）+ `Business`（2 文件）**：个人中心、手机号绑定、实名认证、会员权益卡片与内购 WebView（`PurchaseWebViewController`）。
5. **`Module/FileTransfer`（16 文件）**：跨设备文件双向传输管理（`FileTransferViewController`、`FileTransferStoreManager`）。
6. **`Module/Common`（15 文件）**：通用能力与路由入口，含扫码（`QrCodeScanViewController`）、画中画（`PiPTransitionOverlayView` / `StreamerPiPSourceProvider`）、DeepLink 设备绑定（`BindDeviceViewController`），以及**未在生产包剥离的两个内部调试控制器**：
   - `Module/Common/Debug/OpenWebView/InAppURLTesterViewController.swift`
   - `Module/Common/Debug/OutsideUrl/URLSchemeTestViewController.swift`（`_TtC14nrd_ios_client27URLSchemeTestViewController`）
7. **`Module/AssistanceControl`（10 文件）**：远程协助（验证码连接 `AssistancePassCodeView`、收藏与最近连接设备）。
8. **`Module/Terminal`（10 文件）**：被控端远程命令行终端会话（`TerminalViewController`、`TerminalControlSession`、`TerminalDirectInputSink`、`TerminalAutoUnlockAdapter`）。
9. **`Module/Home`（7 文件）+ `DeviceList`（5 文件）+ `AndroidControl`（4 文件）+ `Login`（6 文件）+ `UserNotice`（2 文件）+ `iPadFit`（1 文件）**：主页被控设备列表、局域网唤醒（WoL `RemoteDeviceDetailsWolDataManager`）、Android 被控等待页与扫码/手机号/一键登录。

---

## 2. 网络域名、环境路由与 REST API 接口全表

### 2.1 核心服务端域名矩阵

| 类别 | 域名 / 端点 | 用途说明 |
|---|---|---|
| 核心业务 API（主 / 多活 / IPv4） | `https://api.nrd.nie.163.com`<br>`https://api-dcdn.nrd.nie.163.com`<br>`https://api-ipv4.nrd.nie.163.com` | 账号登录、设备管理、远控房间创建、云电脑、键位同步、Apple IAP 服务端验单（类名 `ProductionAPIRouteState` 管理路由状态） |
| 事件与串流质量日志 | `https://api-event.nrd.nie.163.com` | `/api/v1/streamer_event_log`、`/api/v1/event/report/batch` |
| H5 门户与 Universal Links | `https://uuyc.webapp.163.com`<br>`https://uuyc-dp.webapp.163.com`<br>`https://uuyc.163.com` / `https://gv.163.com` | 会员充值页（`/recharge/member/ios`）、消息中心、网络唤醒页（`/netwaker`）、Associated Domains（`applinks:uuyc-dp.webapp.163.com`）与微信 SDK 跳板（`/wxsdk/`） |
| 客服与 IM 会话 | `https://uuyc-aide-customer.webapp.163.com`<br>`https://nrd-nim-web-chat.webapp.163.com/?device_obf_id=` | 智能客服与基于云信（NIM）的在线支持 |
| 易盾风控与运营商一键登录 | `https://ye.dun.163yun.com`（`/v1/oneclick/preCheck`, `/v2/collect`）<br>`https://da.dun.163.com/sn.gif` | 网易易盾号码认证（联动天翼 `e.189.cn` / 移动 `cmpassport.com` / 联通 `wosms.cn`）与设备风控采信 |
| 终端统计（FCount） | `https://fcount-api.webapp.163.com`<br>`https://fcount-api-regtest.webapp.163.com` | 生产与回归测试环境埋点（TDID 归因） |
| 本地回环流入口 | `http://localhost:8969/stream` | 本地调试或本地回环串流端点 |

### 2.2 `/api/v1` 与 `/api/v2` 业务 REST 接口分类清单

- **认证与账号体系**：
  - `/api/v1/login/by_mobile`、`/api/v1/login/by_oneclick`、`/api/v1/login/by_qrcode`
  - `/api/v1/qrcode/gen/login`、`/api/v1/qrcode/scanned`、`/api/v1/qrcode/login/action`、`/api/v1/qrcode/login/status`
  - `/api/v1/user/mobile/code`、`/api/v1/security/mobile/code`、`/api/v1/user/info`、`/api/v1/user/logout`
  - `/api/v1/user/ticket/for/wvlogin`（WebView 免登票据）、`/api/v1/user/ticket/for/wxmp`（微信小程序票据）、`/api/v1/user/uni/link`、`/api/v1/user/verify/realname`
- **设备管理、WoL 与云电脑（Cloud PC）**：
  - `/api/v1/device/ios/init`、`/api/v1/device/list`、`/api/v1/device/groups/of/my`、`/api/v1/device/preferences`
  - `/api/v1/device/wake_on_lan/info`、`/api/v1/device/share/saved/favorites`
  - `/api/v1/device/cloud_pc/list`、`/api/v1/cloud_pc/create`、`/api/v1/cloud_pc/disks`、`/api/v1/cloud_pc/features`、`/api/v1/cloud_pc/goods/pc`、`/api/v1/cloud_pc/network/speed`、`/api/v1/cloud_pc/ui_switch`
- **远控房间与传输层 RPC**：
  - `/api/v1/room/create`、`/api/v1/room/app_flag`、`/api/v1/room/join/refetch`
  - `/api/v1/room/join/share/by_code`、`/api/v2/room/join/share/by_confirmation`、`/api/v2/room/share/cancel_remote_assist`、`/api/v2/room/share/control_mode`
  - `/api/v1/room/notify/user_device/upload_log`、`/api/v1/transport/rpc/response`（配合 `PbRpcRequestConfig` 实现 Protobuf RPC 响应回传）
- **会员权益与 Apple IAP 订单核验**：
  - `/api/v1/member/entitlements`、`/api/v1/member/trial`
  - `/api/v1/member/order/apple_iap/create_and_verify`
  - `/api/v1/coin/order/apple_iap/uuid`、`/api/v1/coin/order/apple_iap/create_and_verify`
- **键位云同步与运维支撑**：
  - `/api/v1/keymapping/{add,add/by/shared,delete,list,official/list,official/list_with_version,recommend,selected,share,shared/info,update}`
  - `/api/v1/tool/configures_with_version`、`/api/v1/tool/fp/token`、`/api/v1/tool/fp/token/of/log/archive`、`/api/v1/release/fetch/update/force`

### 2.3 URL Scheme 与 DeepLink 路由

- 注册 URL Schemes（`Info.plist`）：
  1. `uuremote://`（`CFBundleURLName: com.ios.uu`）
  2. `wxfc07d1fa84a4b3c7://`（微信开放平台回调）
- 白名单探测 Schemes（`LSApplicationQueriesSchemes`）：`miwifi`（小米路由器联动）、`uu-mobile`（UU 加速器）、`uu-router-mobile`（UU 路由器插件）、`weixin` / `weixinULAPI` / `weixinURLParamsAPI`。
- DeepLink 处理链路：`DeepLinkHandler`（`_TtC14nrd_ios_client15DeepLinkHandler`）+ `LocalRouter` + `UUYCDeeplinkQueueManager`。在远控唤起分支中会对传入的 `anonymous_device_id` 执行对称解密校验（日志常量：`DeepLink - 远控 - anonymous_device_id 解密失败，判定设备关联失效`）。

---

## 3. 认证鉴权头、密码学依赖与本地存储架构

### 3.1 HTTP 认证请求头与票据流转
- 网络层基于 `Moya`（`MoyaRequestInterceptor`、`CredentialsPlugin`）统一注入自定义鉴权请求头：
  - `X-AUTH-TOKEN`：用户会话登录态凭证
  - `X-AUTH-PRODUCT`：产品线标识（与 `nrd` / `uuremote` 绑定）
- WebView 免登与跨端跳转通过 `/api/v1/user/ticket/for/wvlogin` 换取短期一次性登录票据，避免在 URL 查询串直接裸露长期 `X-AUTH-TOKEN`。
- 密码学原语链接：主程序同时动态导入 Apple `CommonCrypto`（`_CCCrypt`、`_CCHmac`、`_CC_MD5`、`_CC_SHA1`、`_CC_SHA256`、`_CC_SHA512`）与 `Security.framework`（`_SecKeyEncrypt`、`_SecKeyDecrypt`、`_SecKeyRawSign`、`_SecKeyVerifySignature`、`_kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA1`），并在二进制内部静态编译了完整 **OpenSSL**（见 `__cstring` 中的 `v3_*.c` X.509/TLS 源码断言）。

### 3.2 四层本地持久化模型

| 存储介质 | 核心管理类 / 键命名空间 | 存储内容与安全属性 |
|---|---|---|
| **iOS Keychain** | `KeychainAccess.Keychain`、`_TtC14nrd_ios_client8Keychain`、`KeychainMemberPermissionCacheKeyProvider`、`FCount.KeychainHelper`、`FlerkenSDK.KeychainHelper`、`EAccountKeyChainStoreManager`、`WeChatIdentityHandler` | 持久化设备唯一标识（TDID）、登录凭证、运营商一键登录上下文、以及**用于加密本地会员权限缓存的密钥**（`KeychainMemberPermissionCacheKeyProvider`） |
| **MMKV（高性能 mmap KV）** | `+[MMKV mmkvWithID:cryptKey:rootPath:mode:expectedCapacity:]`、`DeviceAppListStore`（`Device_AppList_MMKV`）、`AppControlConfigStore`（`last_fetched_at`）、按 `UID` 隔离的实例、`$__lazy_storage_$_pageEventSentMMKV` | 按用户 `UID` 与被控 `deviceId` 分库缓存被控端置顶应用列表、全局远程控制动态配置开关（`IosDynamicSwitchConfig`）及已发送埋点去重队列；支持传入 `cryptKey` 做 AES CFB 加密存储 |
| **NSUserDefaults** | `UserDefaultsMemberPermissionStore`、`NTES_hasShownInternationalMemberPaywall`、`NTES_hasShownScreenSwitchGuide`、`NTES_isShowResidentRemoteDetails` | UI 引导状态标记，以及配合 Keychain 密钥提供器的本地会员权限快照缓存（离线/弱网快速渲染，启动后由 `MemberPermissionCenterEntitlementsRefreshTrigger` 触发 `/api/v1/member/entitlements` 刷新） |
| **沙盒文件系统** | `NRDSecureLog.SecureLogger`（腾讯 Mars `xlog`）、`FileTransferStoreManager`、`FeedbackLogFile` | `xlog` 采用流式压缩与非对称公钥加密落盘（通过 `/api/v1/tool/fp/token/of/log/archive` 获取上传凭证归档上报）；传输文件缓存于应用沙盒目录 |
