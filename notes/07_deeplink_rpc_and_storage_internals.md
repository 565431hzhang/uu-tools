# 07 — DeepLink 设备关联密码学、双层请求/响应签名体系与本地加密存储内部机制

- **目标二进制**：`Payload/nrd-ios-client.app/nrd-ios-client`（`46,957,792 B`，`arm64`，`LC_ENCRYPTION_INFO_64.cryptid = 0`）
- **核心覆盖域**：
  1. `UUYCDeeplinkHandler` / `ThirdPartyControlRequest` 的 `anonymous_device_id` 对称加解密机制与 `nrd_ios_client.AES`（`_CCCrypt`）本地凭据派生链；
  2. 原生 C++ 信令层 `HMAC-SHA256`（`x-param-sign`）请求参数签名、Swift `Moya` 鉴权拦截器，以及针对关键业务接口的 **RSA-2048 服务端响应验签 + 单调时钟防重放体系**（`RSAResponseSignatureVerifier` + `MonotonicTimeSource`）；
  3. 会员权益本地快照的 **`CryptoKit.AES.GCM` + Keychain 随机主密钥 + 上下文绑定 AAD** 认证加密信封（`MemberPermissionEnvelopeCodec`）；
  4. 多命名空间 `MMKV` 存储实例初始化参数（`objc_msgSend$mmkvWithID:...`）与四类本地持久化机制的安全水位对比。

---

## 1. DeepLink 跨应用远控唤起与 `anonymous_device_id` 加密绑定机制

### 1.1 路由入口与排队门控链路

外部应用（如 UU 加速器 `uu-mobile`、路由器插件或 Web 跳板）通过 `uuremote://` URL Scheme 或 Universal Links（`applinks:uuyc-dp.webapp.163.com`）唤起客户端时，经过以下三级路由与状态门控：

1. **参数提取与动作构造（`nrd_ios_client/UUYCDeeplinkHandler.swift` @ `0x10231b320`）**：
   - `makeAction(feature:url:params:reporter:)`（`0x10067139c`）在 `.deviceControl` 分支读取必选查询参数 `"anonymous_device_id"`（字符串 `0x10231b5e0`，读取点 `0x100671444`；缺失时在 `0x1006719c8` 记录 `缺少必选参数 anonymous_device_id，判定参数非法`）与窗口形态参数 `window_type`（校验全屏或画中画 PiP 小窗）。
2. **登录态延迟队列（`nrd_ios_client/UUYCDeeplinkQueueManager.swift` @ `0x102312b70`）**：
   - 调用 `0x10066366c` → `saveDeeplink(_:timestamps:timeOut:triggerCondition:onDiscarded:action:)`（`0x100663b70`），配置 `DeepLinkDispatchPolicy.loginThenResume(timeout:)`（`fieldmd @ 0x1024c57a0`）。若超时仍未完成账号登录或未就绪首页，则在 `0x1006645b4` 触发 `login_timeout` 丢弃回调。
3. **执行期身份绑定校验（`UUYCDeeplinkHandler+UIService.swift` @ `0x10231a0e0` & `ThirdPartyControlRequest.swift` @ `0x10231ac20`）**：
   - 登录就绪后进入 `executeDeviceControl(deviceId:windowType:callback:)`（`0x10066891c`），在 `0x100668af0` 调用 `sub_0x100b88d18` 对 `anonymous_device_id` 执行格式核验与对称解密还原真实 `deviceId`。

### 1.2 `anonymous_device_id` 密码学实现与 `nrd_ios_client.AES` 原语拆解

跟踪 `0x100b88d18` → `0x100667f5c` → `0x10066926c` → `0x100891668` → `0x1008912a0` 反汇编指令流，完整还原其编码格式、密钥来源与底层算法参数：

```mermaid
flowchart LR
    A["URL 参数 anonymous_device_id"] --> B["0x100b88d18: Base64 解码<br/>校验 len > 0 且 len % 16 == 0"]
    B -- "格式非法 (0, 0)" --> E1["0x100664604: 判定参数非法"]
    B -- "16B 整数倍" --> C["0x100667f5c -> 0x10066926c:<br/>注入解密闭包 0x100891668"]
    U["用户会话单例 0x102b5c310 (+0x40)<br/>当前登录账号 uid"] --> C
    C --> D["0x1008912a0: nrd_ios_client.AES<br/>_CCCrypt(Decrypt, AES128, PKCS7, key=uid16, iv=uid16)"]
    D -- "解密失败或空串 (0, 1)" --> E2["0x100664684: 判定设备关联失效"]
    D -- "UTF-8 明文 realDeviceId" --> F["resolveDeviceAndJoinRoom()<br/>匹配设备列表并发起入房"]
```

- **预校验规则（`0x100b88d18`–`0x100b88db8`）**：
  - 调用 `Foundation.Data(base64Encoded:options: .ignoreUnknownCharacters)`（`0x100b88d34`）；
  - 检查解码字节长度非零且满足 **`(length & 0xF) == 0`**（`0x100b88d74: tst x8, 0xf`、`0x100b88d90: tst x8, 0xf`），即密文必须对齐 16 字节 AES 分组块；不满足时返回状态 `(0, 0)`，触发日志 `anonymous_device_id 无法解析，判定参数非法`（`0x100664604`）。
- **密钥绑定源（`0x100667f5c` & `0x10066926c`–`0x10066935c`）**：
  - `0x100667f5c` 将 `nrd_ios_client.AES` 解密入口 `0x100891668` 作为函数指针（`x2`）注入 `0x10066926c`（便于单元测试替换桩函数）；
  - `0x1006692a0`–`0x1006692c8` 读取全局用户会话单例（`0x102b5c310` 偏移 `+0x40`）中**当前已登录用户的 `uid` 字符串**，并以 `w4 = 0x10`（`16` 字节，即 **AES-128**）调用解密函数。
- **`nrd_ios_client.AES` 的 `_CCCrypt` 参数（`fieldmd @ 0x1024dda5c`，核心实现 `0x1008912a0`–`0x100891408`）**：
  - 将传入密钥字符串的 UTF-8 字节定长规整后，连续两次调用 `Data.subdata(in: 0..<16)` 分别提取 **16 字节 Key**（`0x1008912a4` → `x19` → `x3`）与 **16 字节 IV**（`0x1008912c8` → `x25` → `x5`），即 **`Key == IV`**；
  - 在 `0x1008913b0`–`0x1008913d0` 设置寄存器并调用 `CommonCrypto` `_CCCrypt`：
    - `w0 = 1`（解密时 `kCCDecrypt = 1`；加密时 `kCCEncrypt = 0`）
    - `w1 = 0`（`kCCAlgorithmAES128 = 0`）
    - `w2 = 1`（`kCCOptionPKCS7Padding = 1`，未置 `kCCOptionECBMode = 2`，即 **AES-128-CBC + PKCS#7 填充**）
    - `x4 = 0x10`（`keyLength = 16`）
- **设计意图与复用范围**：
  - 在第三方授权流程 `device/authorize`（`0x10231aba0`）中，客户端生成用当前 `uid` 加密的 `anonymous_device_id` 并通过 `callbackDeviceAuthorizeSuccess(callback:anonymousDeviceId:nonce:)`（`0x100b89860`）回传给外部合作应用。这样既避免了向第三方应用直接暴露底层设备真实 ID，又能在用户切换 UU 远程登录账号（`uid` 改变导致 PKCS#7 去填充或 UTF-8 解码失败）时自动令旧关联失效（`0x100664684: 判定设备关联失效`）。
  - 同一套 `nrd_ios_client.AES`（AES-128-CBC，`Key == IV`）还被另外两处本地凭据持久化模块复用：
    1. **远程协助验证码缓存 `AssistVerifyCodeStore.swift`（`0x1022e5580`，调用点 `0x1002d93e0`–`0x1002d9438`）**：以 `<connectId>_nrd_assist_verify_code`（常量 `0x1022e55b0`）派生 16 字节密钥，加密保存历史远程协助验证码；
    2. **设备免密快速解锁码缓存 `QuickUnlockCore.swift`（`0x102323060`，调用点 `0x100725e18` / `0x100726c84`）**：结合当前 `uid` 与 `deviceID` 构造 `NSUserDefaults` 键名与 16 字节 AES-128-CBC 密钥，在 `standardUserDefaults` 中读写 `storageDeviceUnlockCode(deviceID:unlockCode:)`。

---

## 2. 双层 HTTP 鉴权、参数签名（`x-param-sign`）与服务端响应 RSA 验签机制

客户端同时存在 **Swift 业务网络栈（`Moya` / `FixedIPHTTPTransport`）** 与 **原生 C++ 串流信令网络栈（`libstreamer` Asio HTTP）**，并在高敏业务响应侧引入了非对称数字签名校验：

### 2.1 上行请求头注入与 C++ `HMAC-SHA256` 参数签名（`0x101536e00`–`0x10153c890`）

1. **会话身份鉴权头（Swift `MoyaRequestInterceptor` @ `0x1024f4718` / `SignPlugin` @ `0x1024cfc88` & C++ `/v7` 信令请求 @ `0x101536ec0`）**：
   - `X-AUTH-PRODUCT`（`0x10239d753`，注入点 `0x101536ed8`）：标识产品线；
   - `X-AUTH-TOKEN`（`0x10239d762`，注入点 `0x101536fb0`）：承载登录态会话 Token；
   - `X-IPDB-LOCALE`（`0x10239d76f`，注入点 `0x101537008`）：GeoIP 区域协商头；
   - Swift 层另在 `0x1004749cc` 与 `0x1009380bc` 调用 `CommonCrypto` `_CCHmac` 完成业务 API 插件签名（`SignPlugin`），并通过 `FixedIPHTTPTransport.swift`（`0x102355d10`，`fieldmd @ 0x1024e84ec`）支持按会话身份隔离的直连 IP HTTP 容灾传输。
2. **原生 C++ 探针与上报接口参数签名（`x-param-sign`）**：
   - 在 `/api/v1/ip` 出口探测（`0x1015371dc`–`0x1015373cc`）及串流事件上报请求（`0x1015e4d34`、`0x101613f1c`、`0x10161acac`、`0x10161bc60`）中，C++ 引擎构造四个配套防篡改头：
     - `x-param-sv`（`0x10239d7a4`）：签名算法版本标识；
     - `x-param-nonce`（`0x10239d7af`，由 `sub_0x10153c8f0` 生成）：请求随机串；
     - `x-report-token`（`0x10239d78a`）：上报鉴权令牌；
     - `x-param-sign`（`0x10239d77d`）：请求参数消息认证码。
   - **`x-param-sign` 计算原语核实（`0x10153c1e0`–`0x10153c450`）**：
     - `0x10153c210` 与 `0x10153c2a8` 将规范化待签请求串拼接到 `std::string` 缓冲区；
     - `0x10153c2e4` 调用 `sub_0x101ea6360` 返回静态 `EVP_MD` 描述符 `0x1027bf350` —— 核对原始字节 `struct.unpack('<iiii', data[0x27bf350:]) == (672, 668, 32, 0)`，对应 OpenSSL **`NID_sha256 = 672`**、摘要长度 **`32` 字节**（即 `EVP_sha256()`）；
     - `0x10153c304`–`0x10153c31c` 加载静态内置的 `24` 字节（`mov w2, 0x18`）客户端签名密钥常量（位于 `__TEXT.__cstring` `0x10239d7bd`，同时被 URL 主机正则提取分支 `0x101537c98` 引用），调用静态链接的 OpenSSL `HMAC()`（`sub_0x101eae800`，内含源码断言 `'crypto/hmac/hmac.c'` @ `0x102408fa6`），再经 `std::ostringstream` 编码输出至 `x-param-sign`。

### 2.2 下行响应 RSA-2048 数字签名校验与单调时钟防重放（`ResponseSignatureVerifier.swift`）

为防止客户端在非受控网络或本地代理环境下被伪造高权限响应（如会员权益 `/api/v1/member/entitlements` 响应注入），主程序实现了完整的**下行 HTTP 响应非对称验签机制**：

- **核心组件与反射字段**：
  - `RSAResponseSignatureVerifier`（`fieldmd @ 0x1024c4648`，源码路径 `nrd_ios_client/ResponseSignatureVerifier.swift` @ `0x1022c57d0`）：支持 `injectedPublicKey: SecKey?`（默认从硬编码 PEM `0x1022c58d0` 加载 **2048-bit RSA 公钥** `MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxFwOA5SFhnnn3AbEa9IJ...GwIDAQAB`，并在 `makeKey(fromPEM:)` @ `0x1022c5aa0` 中强制核验公钥模长位数 `公钥位数不符，expected=`）。
  - `ResponseSignatureError`（`fieldmd @ 0x1024c45e4`）：精细定义了 7 类失败原因：
    1. `nonceGenerationFailed(Int32)`
    2. `nonceMissing`
    3. `nonceMismatch`（请求端生成的随机 Nonce 与响应回显 Nonce 不一致，阻断跨请求重放）
    4. `missingSignatureHeaders`
    5. `signatureDecodeFailed`
    6. `publicKeyUnavailable`
    7. `signatureMismatch`
- **验签执行流（`verifyIfNeeded(target:statusCode:httpResponse:body:)` @ `0x100038e80`–`0x100039150`）**：
  1. 提取响应签名头（日志记录 `signedHeaders=` @ `0x1022c5870`）及请求期绑定的 Nonce；
  2. 使用 `CryptoKit.SHA256`（`0x100038ec8` / `0x100038efc`）对规范化签名原文与 HTTP `body`（记录 `payloadBytes=` @ `0x1022c5850`）计算 SHA-256 摘要；
  3. 调用 iOS Security 框架 `_SecKeyVerifySignature`（`0x1000390cc`）校验 RSA 签名；不匹配时直接抛出 `ResponseSignatureError.signatureMismatch` 并拒绝采信响应（`0x1022c5890: 网络 - 响应验签 - 签名不匹配，拒绝响应`）。
- **单调时钟防篡改（`MonotonicTimeSource.swift` @ `0x1022c5710`）**：
  - `MemberPermissionCenter`（`fieldmd @ 0x1024c4040`）的有效期与刷新间隔判定不依赖用户可随意拨改的系统墙钟 `Date()`，而是通过 `MonotonicTimeSource.uptimeSeconds`（`0x10003726c` 直接调用底层 Darwin `_clock_gettime`）获取内核单调运行时间；若 `_clock_gettime` 异常则返回 `MemberPermissionRepositoryError.clockUnavailable`（`0x1024c3fe4`）。

---

## 3. 会员权限本地缓存的 `CryptoKit.AES.GCM` + Keychain 认证加密信封

针对离线启动与弱网首屏门控（`MemberPermissionCenter+LaunchGate.swift` @ `0x1022c5070`），`nrd_ios_client/MemberPermissionStore.swift`（`0x1022c5340`，代码区间 `0x10003198c`–`0x100035c90`）采用了高标准的 **AEAD（带关联数据的认证加密）** 架构，完全规避了静态硬编码密钥：

### 3.1 密钥生成与 Keychain 托管（`KeychainMemberPermissionCacheKeyProvider`）

- **结构布局**（`fieldmd @ 0x1024c4420`）：持有 `keychain: KeychainAccess.Keychain` 与互斥锁 `lock: NSLock`。
- **设备独占随机主密钥生命周期（`0x10003198c`–`0x100031e40`）**：
  1. `lock.lock()`（`0x1000319c8`）加锁后，以固定账户键名 **`"NTES#memberPermissionCacheDeviceSecret"`**（`0x1022c5540`）查询本机 Keychain（`sub_0x100e48ea8`）；
  2. 若已有密钥则校验密钥字节长度（长度不符抛出 `MemberPermissionCacheKeyError.invalidKeyLength` @ `0x1024c4518`，并用 `_memset` @ `0x100035a00` 擦除临时缓冲）；
  3. 若首次运行不存在，则调用系统密码学安全随机数发生器 **`_SecRandomCopyBytes(_kSecRandomDefault, ...)`**（`0x100031ab0` / `0x100031d84`）生成对称密钥并写入 Keychain（`sub_0x100e4a820`），失败则抛出 `MemberPermissionCacheKeyError.randomGenerationFailed(OSStatus)`。

### 3.2 `MemberPermissionCacheEnvelope` 密封与解封流程（`MemberPermissionEnvelopeCodec`）

| 要素 | 二进制实测参数与实现地址 | 安全语义 |
|---|---|---|
| 外层持久化介质 | `NSUserDefaults`（`defaults: So14NSUserDefaultsC` @ `0x1024c4464`） | 存储 JSON 编码的 `MemberPermissionCacheEnvelope` 二进制 `Data` |
| `NSUserDefaults` 存储键 | `"member_permission_snapshot_" + userIDHash`（前缀 `0x1022c5420`，拼接点 `0x100033c0c` / `0x1000341d0`） | 按账号哈希分桶隔离，不泄露明文 `userID` |
| `userIDHash` 算法 | `Base64URL(CryptoKit.SHA256(UTF8(userID)))`（`sub_0x1000354c8` @ `0x1000354f4`–`0x100035844`，执行 3 次 `replacingOccurrences` 替换 `+`/`/`/`=`） | 同时写入信封 JSON 字段 `userIDHash` 与 `NSUserDefaults` 键后缀 |
| 信封 JSON 结构 (`0x1024c44d8`) | `{ "userIDHash": String, "nonce": Data, "ciphertext": Data, "tag": Data }` | 标准分离式 AES-GCM 96-bit Nonce + 密文 + 128-bit GCM Tag |
| 关联认证数据（`AAD`） | 快照缓存：`"nrd_member_permission_cache|" + userID`（`0x1022c55f0` @ `0x100035bc4`）<br>启动门控：`"nrd_member_launch_gate|" + userID`（`0x1022c5610` @ `0x10003586c`） | 绑定业务域与明文 `userID`，阻止跨账号或跨用途密文移植（Cut-and-Paste） |
| 加密（`save` @ `0x1000343b4`） | `CryptoKit.SymmetricKey(data:)`（`0x100034480`）→ `AES.GCM.seal(_:using:nonce:authenticating:)`（`0x1000344f0`） | 每次保存生成全新随机 Nonce 并输出独立 Authentication Tag |
| 解密与自愈清理（`load` @ `0x100032524`） | 校验 `envelope.userIDHash == expectedHash`（`0x100032628`）→ `AES.GCM.SealedBox(nonce:ciphertext:tag:)`（`0x100032750`）→ `AES.GCM.open(_:using:authenticating:)`（`0x100032b78`） | 任一环节校验失败立即调用 `removeObjectForKey:`（`0x1000327bc`）自愈清除脏密文 |

---

## 4. `MMKV` 多实例持久化拓扑与客户端本地存储安全水位评估

### 4.1 `MMKV` 实例初始化与加密开关核查

尽管静态链接的腾讯 `MMKV` 库编译了完整的 AES-CFB 加密存储接口 `+[MMKV mmkvWithID:cryptKey:rootPath:mode:expectedCapacity:]`（`0x100e6a904`）及 `CodedInputDataCrypt.cpp`（`0x102365aca`），但通过解析 `__TEXT.__objc_stubs` 全部 `MMKV` 选择器调用点核实，**Swift 业务层创建的 4 类 MMKV 实例均调用了不带 `cryptKey:` 的无加密重载**（`cryptKey == nil`）：

| 业务存储类 | 源码文件与初始化点 | 调用的 ObjC 选择器 (`__objc_stubs`) | `mmapID` 与目录隔离策略 | 存储内容与加密状态 |
|---|---|---|---|---|
| `DeviceAppListStore` (`0x1024e6d9c`) | `DeviceAppListStore.swift` (`0x100adaff0`–`0x100adb060`) | `+[MMKV mmkvWithID:rootPath:]` (`0x102063d80`) | `mmapID = "Device_AppList_MMKV"` (`0x102349720`)；`rootPath` 由 `sub_0x1000e2b68` 按 `UID + deviceId` 生成独立沙盒目录并设置排除 iCloud 备份 (`0x1000e2a40`) | 被控设备快捷启动/置顶应用列表 JSON (`[APPModel]`)；**明文 mmap** |
| 文件传输映射表 | `0x1001dcfa8`–`0x1001dd014` | `+[MMKV mmkvWithID:]` (`0x102063d20`) | `mmapID = "fileTransferMap_<uid>..."` (`0x1022d78e0`) | `NSKeyedArchiver` 归档的跨端文件传输任务映射 (`0x1001dd2b8`)；**明文 mmap** |
| `AppControlConfigStore` (`0x1024cbc2c`) | `AppControlConfigStore.swift` (`0x10029c694`–`0x10029cce0`) | `+[MMKV mmkvWithID:]` (`0x102063d20`) | 默认全局 `MMKV` 根目录，键含 `last_fetched_at` (`setInt64:forKey:` @ `0x102071d40`) | 远控启动参数配置表 `LaunchParamList` 与拉取时间戳；**明文 mmap** |
| 云电脑特性与埋点去重 | `loadFeaturesFromMMKV()` (`0x1003d9a44`)、`saveFeaturesToMMKV(_:)` (`0x1003de42c`)、`pageEventSentMMKV` | `+[MMKV mmkvWithID:]` | 按特性域 / 页面事件命名空间分库 | 云电脑 UI/功能开关快照与已上报页面事件集合；**明文 mmap** |

### 4.2 客户端应用层密码学与存储设计水位总结

综合上述 L1 反汇编证据，主程序内部呈现出鲜明的**新旧两代密码学工程演进对比**：

1. **高水位现代安全设计（会员权益与响应验签子系统）**：
   - `MemberPermissionCenter` + `MemberPermissionEnvelopeCodec` + `RSAResponseSignatureVerifier` + `MonotonicTimeSource` 构成了纵深防御闭环：上行 Nonce 绑定 + 下行 **RSA-2048 响应验签**（防代理篡改）+ 内核 `clock_gettime` 单调计时（防拨表续期）+ 本机 Keychain CSPRNG 随机密钥 + **`AES-GCM` 带业务域 `AAD` 认证加密**（防离线篡改与跨账号移植）+ 远控流内 `UserEntitlementSyncRequest` 被控端二次核验。
2. **传统兼容设计（`nrd_ios_client.AES` 与 C++ `x-param-sign`）**：
   - `ThirdPartyControlRequest`（`anonymous_device_id`）、`QuickUnlockCore`（设备快速解锁码）与 `AssistVerifyCodeStore`（远程协助验证码）使用的 `nrd_ios_client.AES` 采用确定性派生密钥（基于 `uid` / `deviceID` / `connectId` 字符串切片填充至 16 字节）且固定 **`Key == IV`** 的 AES-128-CBC 模式，缺乏随机 IV 与消息认证标签（MAC），主要承担跨应用标识混淆与防误读职责，在已取得沙盒读写权限且已知 `uid`/`deviceID` 的本地威胁模型下不具备机密性隔离能力。
   - 原生 C++ 层 `/api/v1/ip` 等接口的 `x-param-sign` 使用静态内嵌在 `__TEXT.__cstring`（`0x10239d7bd`）中的 24 字节对称密钥计算 `HMAC-SHA256`，属于防常规脚本枚举的接口完整性校验，不应视作强客户端身份认证边界。
