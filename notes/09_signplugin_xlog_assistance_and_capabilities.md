# 09 — Swift `SignPlugin` 请求元数据签名、Mars `xlog` 安全日志格式、远程协助状态机与跨平台能力/端口映射规范

- **目标二进制**：`Payload/nrd-ios-client.app/nrd-ios-client`（`46,957,792 B`，`arm64` thin Mach-O，`LC_ENCRYPTION_INFO_64.cryptid = 0`；`__TEXT`、`__DATA_CONST` 与文件映射段 `__DATA` 满足恒等关系 `vmaddr = 0x100000000 + fileoff`）
- **关联前置文档**：本文档与 `notes/04_gv_pb_schema_and_rpc.md`（`gv_pb` 双轨 RPC 架构）及 `notes/07_deeplink_rpc_and_storage_internals.md`（C++ 信令层小写 `x-param-sign`、`RSAResponseSignatureVerifier` 服务端 RSA-2048 响应验签与本地存储体系）形成互补闭环，聚焦以下四个此前未展开的子系统工程规范：
  1. **Swift Moya `SignPlugin` 请求元数据管线**：16 项业务请求头（含 ARM64 寄存器内联 `SmallString` 构造与 LLVM 算术常量折叠）、`X-Param-Nonce` 按需注入、原始大小写键名排序规则、规范化待签串拼接公式、3 处 `_CCHmac` 调用点全集及与 `MoyaRequestInterceptor` / `RSAResponseSignatureVerifier` 的协同边界；
  2. **`NRDSecureLog.SecureLogger` 与腾讯 Mars `xlog` 二进制日志架构**：静态链接 Mars `release/2024-t2.1`（`rev 38eea3ee`）C++ 内核、73 字节块头 + 1 字节块尾二进制布局、8 种 `magic_start`（`0x06`–`0x0D`）模式矩阵、`uECC_secp256k1` ECDH + 16 轮 TEA 流式分组加密与尾字节明文规则、Raw Deflate / Zstd 压缩参数、`NEShelter.xlogPublicKey` 与 `libstreamer` RSA-3072 PEM 公钥的职责区分，以及双触发日志归档上传协议；
  3. **远程协助子系统（`Module/AssistanceControl/*` 与 `AssistanceConnector`）**：反射元数据布局、4 项核心控制面接口、三种连接控制模式（密码直连、免密确认、密码后二次确认升级）状态机、60 秒倒计时自动取消、`GvPb_RemoteAssistFileTransferState` 动态权限门控与功能裁剪策略；
  4. **内嵌跨平台能力矩阵（`abilitys` JSON）与 `gv_pb.PortMappingFrame` 隧道协议规范**：`DevicePlatform` 与 `GvPb_ClientType` 平台枚举编号映射、内嵌 10,950 字节 JSON 中全部 62 项功能在四类被控宿主平台上的 SemVer 门控矩阵，以及 `PortMappingFrame`（`Message.port_mapping_frame = 27`）线格式与全二进制交叉引用核验。

---

## 1. Swift Moya `SignPlugin` 与 HTTP 请求元数据签名管线

与 `notes/07_deeplink_rpc_and_storage_internals.md` §2.1 所记录的原生 C++ 信令层（`libstreamer` 内部构造全小写 `x-param-*` 请求头并输出 `x-param-sign`）不同，iOS 宿主 App 的全部 Swift REST 业务请求（`API` 与埋点 `EventAPI`）均通过 `Moya` 插件管线完成元数据装配与 **`X-Param-SIGN`**（HMAC-SHA256）请求签名。

### 1.1 `SignPlugin` 类型元数据、`Moya.PluginType` 见证表与 Provider 挂载顺序

- **反射与类型描述符**：
  - `nrd_ios_client.SignPlugin` 为零字段空值结构体（`NominalTypeDescriptor @ 0x102435248`，`__swift5_fieldmd @ 0x1024cfc88`，`fileoff = 0x24cfc88`）。
  - 其对 `Moya.PluginType` 的协议遵循描述符位于 `ProtocolConformanceDescriptor @ 0x1020d3dbc`，指向 **`__DATA_CONST` 协议见证表（Witness Table）`@ 0x1026e71f8`**：

| 见证表槽位 | `vmaddr` (`fileoff`) | `Moya.PluginType` 协议方法 | 目标实现地址 | 行为语义 |
|------------|----------------------|----------------------------|--------------|----------|
| `+0x00` | `0x1026e71f8` (`0x26e71f8`) | Conformance Descriptor | `0x1020d3dbc` | 关联 `SignPlugin : PluginType` |
| `+0x08` | `0x1026e7200` (`0x26e7200`) | `prepare(_:target:) -> URLRequest` | `0x1003f7420` → `b 0x1003f6a1c` | 核心请求改写：按需注入 `X-Param-Nonce`、规范化待签串并写入 `X-Param-SIGN`（`0x1003f6a1c`–`0x1003f73e0`，`2,500 B`） |
| `+0x10` | `0x1026e7208` (`0x26e7208`) | `willSend(_:target:)` | `0x100006bc8` | 空操作桩（单条 `ret`） |
| `+0x18` | `0x1026e7210` (`0x26e7210`) | `didReceive(_:target:)` | `0x100006bc8` | 空操作桩（单条 `ret`） |
| `+0x20` | `0x1026e7218` (`0x26e7218`) | `process(_:target:) -> Result<Response, MoyaError>` | `0x10038027c` | Moya 默认透传实现（原样返回 `Result`） |

- **挂载 `SignPlugin` 的两处 `MoyaProvider` 单例**：
  1. **主业务 `API` Provider（初始化函数 `0x1009d6fac`，全局单例槽 `@ 0x10299b790`）**：`nrd_ios_client.API`（`NominalTypeDescriptor @ 0x102456f04`，`__swift5_fieldmd @ 0x1024e277c`，共 127 个枚举分支；`TargetType` 遵循描述符 `@ 0x1020f3068`，见证表 `@ 0x102711da8`）按严格数组顺序挂载 **4 个插件**：
     1. `LogPlugin`（见证表 `@ 0x1027015d0`）
     2. `UpdatePlugin`（见证表 `@ 0x10270e120`）
     3. **`SignPlugin`**（见证表 `@ 0x1026e71f8`）
     4. `ConifgureTimeOutPlugin`（见证表 `@ 0x1026e3d20`，源码拼写保留 `Conifgure`）
  2. **统计埋点 `EventAPI` Provider（初始化函数 `0x100254394`，Base URL `"https://api-event.nrd.nie.163.com"` `@ 0x1022dc070`）**：仅挂载单一插件 `[SignPlugin (@ 0x1026e71f8)]`。

### 1.2 请求头预装载清单与 Swift `SmallString` 寄存器内联常量

在 `SignPlugin.prepare(_:target:)` 执行前，`Moya` 先通过 `TargetType.headers`（`API.headers` 位于 `0x1009ce498`–`0x1009ced90`，见证表跳板 `0x1009d6858`；`EventAPI.headers` 位于 `0x10008ef3c`–`0x10008f768`）生成基础 HTTP 头字典。

静态检索 `__TEXT.__cstring` 仅能看到 3 个大于 15 字节的 `X-Param-*` 键名（`X-Param-client-id`、`X-Param-System-ID`、`X-Param-device-id`）。其余 **12 个长度 `<= 15` 字节的 `X-Param-*` 键名**均被 Swift 编译器编码为 16 字节内联 **`SmallString`**（低 64 位寄存器固定装载 `"X-Param-"` 的小端十六进制 `0x2d6d617261502d58`，高 64 位装载剩余 ASCII 字节并在最高字节写入 `0xE0 | total_len`）。此外，LLVM 对相邻键名执行了寄存器算术常量折叠——以 `"VC"`（`0x4356`）为基准，分别通过 `+ 0x0b00`（`= 0x4e56` `"VN"` @ `0x1009ce6e8`）和 `+ 0x0ffe`（`= 0x5354` `"TS"` @ `0x1009ce9c8`）合成目标键名：

| 序号 | 精确 HTTP Header 键名 | 长度 | 存储形态 / 二进制锚点 | 取值来源与语义 | 是否参与签名 |
|------|-----------------------|------|-----------------------|----------------|--------------|
| 1 | `X-Param-PLAT` | 12 | `SmallString` (`x_hi = 0xec00000054414c50`) @ `0x1009ce6c4` | 固定常量 `"3"`（对应 `DevicePlatform.iOS = 3`） | 是 |
| 2 | `X-Param-VN` | 10 | `SmallString` (`0x4356 + 0x0b00 -> 0x4e56`) @ `0x1009ce6e8` | `CFBundleShortVersionString`（`"4.50.1"`，缓存于 `0x102b5d4b8`） | 是 |
| 3 | `X-Param-VC` | 10 | `SmallString` (`x_hi = 0xea00000000004356`) @ `0x1009ce70c` | `CFBundleVersion`（`"213"`，缓存于 `0x102b5d4a8`） | 是 |
| 4 | `X-Param-PKGN` | 12 | `SmallString` (`x_hi = 0xec0000004e474b50`) @ `0x1009ce738` | `CFBundleIdentifier`（`"com.netease.uuremote"`，缓存于 `0x102b5d4c8`） | 是 |
| 5 | `X-Param-CHN` | 11 | `SmallString` (`x_hi = 0xeb000000004e4843`) @ `0x1009ce788` | 固定渠道号 `"appstore"`（内联 `0x65726f7473707061`） | 是 |
| 6 | `X-Param-LANG` | 12 | `SmallString` (`x_hi = 0xec000000474e414c`) @ `0x1009ce7c0` | 语言区域 `<lang>-<region>`（由 `Locale.current` 与应用语言设置合成，回退 `"None"`） | 是 |
| 7 | `X-Param-CNT` | 11 | `SmallString` (`x_hi = 0xeb00000000544e43`) @ `0x1009ce8d8` | `NSLocale.countryCode`，缺失时回退 `"None"` | 是 |
| 8 | `X-Param-REL` | 11 | `SmallString` (`x_hi = 0xeb000000004c4552`) @ `0x1009ce94c` | 发布环境常量 `"prod"`（内联 `0x646f7270`） | 是 |
| 9 | `X-Param-client-id` | 17 | `__cstring @ 0x1022c83e0`（引用点 `0x1009ce960`） | 客户端实例 UUID（`sub_0x10091f838`） | 是 |
| 10 | `X-Param-System-ID` | 17 | `__cstring @ 0x1022c8400`（引用点 `0x1009ce97c`） | 系统 Vendor 标识（`sub_0x100836e64`） | 是 |
| 11 | `X-Param-TDID` | 12 | `SmallString` (`x_hi = 0xec00000044494454`) @ `0x1009ce998` | 可信/匿名设备标识（`sub_0x100836fe4`） | 是 |
| 12 | `X-Param-OPR` | 11 | `SmallString` (`x_hi = 0xeb0000000052504f`) @ `0x1009ce9bc` | 运营商字段，当前固定填 `"None"`（`0x656e6f4e`） | 是 |
| 13 | `X-Param-TS` | 10 | `SmallString` (`0x4356 + 0x0ffe -> 0x5354`) @ `0x1009ce9c8` | Unix 秒级时间戳十进制串 `String(Int(Date().timeIntervalSince1970))`（`0x1009cea50`） | 是 |
| 14 | `Authorization` | 13 | `SmallString` @ `0x1009ceabc`（仅 `API.headers`） | 登录态存在时写入 `"Bearer " + token`；`EventAPI` 不携带 | **否**（无 `X-Param-` 前缀） |
| 15 | `X-Param-user-id` | 15 | `SmallString` (`x_hi = 0xef64692d72657375`) @ `0x1009ceb6c` | 条件携带：`UserManager.userId != nil` 时写入当前用户 UID | 是（存在时） |
| 16 | `X-Param-device-id` | 17 | `__cstring @ 0x1022c8420`（引用点 `0x1009cebf8`） | 条件携带：本地注册设备 ID（`0x102990a70`）非空时写入 | 是（存在时） |
| 17 | `X-Param-Nonce` | 13 | `SmallString` (`x_hi = 0xed000065636e6f4e`) @ `0x1003f6d9c` | 条件注入：仅 `SignPlugin.prepare` 对 `API` `case 0x1c` / `0x63` 注入 | 是（存在时） |
| 18 | `X-Param-SIGN` | 12 | `SmallString` (`x_hi = 0xec0000004e474953`) @ `0x1003f72f4` | `SignPlugin.prepare` 计算出的 64 字符小写十六进制 HMAC-SHA256 摘要 | 输出字段（计算后写入） |

### 1.3 `SignPlugin.prepare(_:target:)` 规范化待签串拼装与签名算法

反汇编 `0x1003f6a1c`–`0x1003f73e0` 及两个闭包辅助函数（前缀过滤 `0x1003f73e0` / `0x1003f76b0`、字典序比较 `0x1003f7424` / `0x1003f7758`），其完整计算步骤如下：

1. **按需注入 `X-Param-Nonce`（`0x1003f6ad0`–`0x1003f6e20`）**：
   - 将传入的 `Moya.TargetType` 存在体尝试动态转型为 `Moya.MultiTarget` 或直接匹配 `nrd_ios_client.API`（`0x102456f04`）。
   - 提取枚举 tag 并仅匹配两个高敏受保护接口：
     - **`case 0x1c`（十进制 `28`）**：`API.getUserInfoSigned(nonce: String)`（`GET /api/v1/user/info`）
     - **`case 0x63`（十进制 `99`）**：`API.memberEntitlements(nonce: String)`（`GET /api/v1/member/entitlements`）
   - 若命中上述任一分支，提取关联值 `nonce` 并在 `0x1003f6d9c`–`0x1003f6e18` 将 `"X-Param-Nonce": nonce` 写回 `URLRequest.allHTTPHeaderFields`（在计算请求签名前完成注入，使 `x-param-nonce=<nonce>` 一并进入请求 HMAC 保护范围）。
2. **`X-Param-` 前缀筛选与「原始大小写」ASCII 升序排序（`0x1003f6e30`–`0x1003f6ea4`）**：
   - 读取 `request.allHTTPHeaderFields` 的全部键，调用 `0x1003f76b0` 执行大小写敏感的 `key.hasPrefix("X-Param-")` 过滤（因此 `Authorization`、`Content-Type`、`User-Agent` 等均被排除）。
   - **关键排序细节**：调用 `0x1003f7758`（`String.<` 标准字典序）对**尚未转小写的原始键名**进行升序排列。由于大写字母 ASCII 码（`'C'=0x43`..`'V'=0x56`）小于小写字母（`'c'=0x63`..`'u'=0x75`），混合大小写键 `X-Param-Nonce`（第 9 字节 `'N'=0x4e`）与 `X-Param-System-ID`（第 9 字节 `'S'=0x53`）会排在全大写键区间内，而全小写后缀键 `X-Param-client-id`、`X-Param-device-id`、`X-Param-user-id` 恒排在末尾：
     1. `X-Param-CHN` → `x-param-chn=...`
     2. `X-Param-CNT` → `x-param-cnt=...`
     3. `X-Param-LANG` → `x-param-lang=...`
     4. `X-Param-Nonce`（仅 `case 0x1c` / `0x63`）→ `x-param-nonce=...`
     5. `X-Param-OPR` → `x-param-opr=...`
     6. `X-Param-PKGN` → `x-param-pkgn=...`
     7. `X-Param-PLAT` → `x-param-plat=...`
     8. `X-Param-REL` → `x-param-rel=...`
     9. `X-Param-System-ID` → `x-param-system-id=...`
     10. `X-Param-TDID` → `x-param-tdid=...`
     11. `X-Param-TS` → `x-param-ts=...`
     12. `X-Param-VC` → `x-param-vc=...`
     13. `X-Param-VN` → `x-param-vn=...`
     14. `X-Param-client-id` → `x-param-client-id=...`
     15. `X-Param-device-id`（存在时）→ `x-param-device-id=...`
     16. `X-Param-user-id`（存在时）→ `x-param-user-id=...`
   - 若第三方实现先对键名调用 `lowercased()` 再排序，则 `x-param-client-id`（`'c'`）与 `x-param-device-id`（`'d'`）会排到 `x-param-lang`（`'l'`）之前，导致待签串失配。
3. **规范化待签串（`canonicalString`）拼接公式（`0x1003f6ea8`–`0x1003f7254`）**：
   - 提取 `METHOD = request.httpMethod ?? ""`（如 `"GET"`、`"POST"`，保留大写）；
   - 提取 `PATH = target.path`（以 `"/"` 开头的接口路径，不含 scheme 与 host）；
   - 通过 `URLComponents(url: request.url, resolvingAgainstBaseURL: false)?.percentEncodedQuery`（`0x1003f6f70`–`0x1003f7058`）提取 URL 查询串 `QUERY`：若非空则拼接 `"?" + QUERY`，否则拼空串 `""`；
   - 遍历第 2 步排好序的键列表，将每个键转为全小写 `k.lowercased()`，格式化为 `"\(k.lowercased())=\(headers[k] ?? "")"` 并以 `"&"` 连接为 `JOINED_HEADERS`（`0x1003f7074`–`0x1003f71a8`）；
   - 读取 `request.httpBody`：若存在且能以 UTF-8 解码（`String(data: body, encoding: .utf8)`），取解码字符串 `UTF8_BODY`，否则取 `""`（`0x1003f71c0`–`0x1003f7240`）；
   - **四段无分隔符直连**：
     ```text
     canonicalString = METHOD + PATH + (QUERY.isEmpty ? "" : "?" + QUERY) + JOINED_HEADERS + UTF8_BODY
     ```
4. **密钥加载与 HMAC-SHA256 计算（`0x1003f7258`–`0x1003f7348`）**：
   - 通过 `swift_once`（token `@ 0x102977b00`，初始化器 `sub_0x1003f69c8` → 全局槽 `@ 0x102977b08`）获取 `NEShelter.Shelter.shared.apiSignKey`；
   - 以算法索引 `w0 = 3` 调用 `sub_0x100474840`（内部在 `0x1004749cc` 调用 `_CCHmac`，对应 `kCCHmacAlgSHA256 = 2`），生成 32 字节摘要并编码为 **64 字符小写十六进制字符串**；
   - 在 `0x1003f72f4`–`0x1003f733c` 调用 `URLRequest.setValue(_:forHTTPHeaderField: "X-Param-SIGN")` 写回请求头并返回改写后的 `URLRequest`。

### 1.4 二进制内全部 `_CCHmac` 调用点与 `NEShelter.Shelter` 混淆槽位架构

#### 1.4.1 `_CCHmac`（`__stubs @ 0x102046ee4`）全量交叉引用核验

全二进制对 CommonCrypto `_CCHmac` 共有且仅有 **3 处调用点**：

| 调用地址 (`vmaddr`) | 所属函数范围 | 封装层与输入签名 | 算法映射与 `CCHmacAlgorithm` 常量 | 实际调用方 |
|---------------------|--------------|------------------|-----------------------------------|------------|
| `0x1004749cc` | `0x100474840`–`0x100474ad4` | Swift `String.hmac(algorithm:key:) -> String` | 查静态表 `0x1020d5778`（`CCHmacAlgorithm`: `[1, 0, 3, 2, 4, 5]`）与摘要长度表 `0x1020d57a8`（`[16, 20, 28, 32, 48, 64]`），将枚举 `0..5` 映射为 `[MD5, SHA1, SHA224, SHA256, SHA384, SHA512]`，输出小写 Hex | **唯一调用方为 `SignPlugin.prepare`（`0x1003f7284`）**，固定传 `alg = 3` → **`kCCHmacAlgSHA256` (`2`)**，摘要 32B → 64 字符 Hex |
| `0x1009380bc` | `0x100937f68`–`0x100938104`（外层便捷包装 `0x100937ce0`–`0x100937f64`） | Swift 通用 `Data` HMAC 扩展工具类 | 支持同一 6 种摘要算法枚举（MD5/SHA1/SHA224/SHA256/SHA384/SHA512），支持输出原始 `Data`、小写 Hex 或 Base64 | 通用基础库代码，**未被 `SignPlugin` 或信令层调用** |
| `0x10130c40c` | `0x10130c35c`–`0x10130c478` | ObjC `+[EAccountAPIParasUtil hmacSha1WithKey:text:]` | 硬编码 `w0 = 0`（**`kCCHmacAlgSHA1`**，`20 B` 摘要） | 天翼账号一键登录第三方 SDK 内部参数签名 |

#### 1.4.2 `NEShelter.Shelter` 常量保护模块（`fieldmd @ 0x1025017b8`）

`NEShelter` 为编译进主二进制的独立 Swift 静态模块，用于避免敏感配置串以明文出现在 `__TEXT.__cstring` 中：

- **解码流水线（初始化器 `0x10141ad54`，单槽解码函数 `0x10141b390`）**：
  ```text
  rawValue = UTF8Decode(Base64Decode(HexDecode(obfuscatedHexString) XOR 0x5A))
  ```
- **8 个属性槽位映射（`0x10238ecd0`–`0x10238ef70`）**：
  - Slot 0（`0x10238ecd0`，64 hex chars → 32B Base64 → **24 字节 ASCII 密钥 `[REDACTED]`**）：`apiSignKey`，供 `SignPlugin.prepare` 作为 HMAC-SHA256 对称密钥；
  - Slot 1–6（`0x10238ed20`–`0x10238ef10`）：依次为 `quickLoginAuthIdDev`、`quickLoginAuthIdPro`、`sentryDsn`、`fcountAppKeyDev`、`fcountAppkeyPro`、`wxChatAppKey`；
  - Slot 7（`0x10238ef70`，344 hex chars → 172B Base64 → **128 字符十六进制公钥串**）：`xlogPublicKey`（用于 §2 `NRDSecureLog` Mars `xlog` 日志非对称协商加密）。

### 1.5 与 `MoyaRequestInterceptor`、`RSAResponseSignatureVerifier` 及 C++ `x-param-sign` 的协同边界

```mermaid
sequenceDiagram
    participant Caller as "业务调用方 (API.performRequest @ 0x1009d7180)"
    participant NonceReg as "Barrier Nonce 登记表 (0x1009d5a34 / 0x1009dae90)"
    participant Target as "API.headers (@ 0x1009ce498)"
    participant Adapt as "MoyaRequestInterceptor.adapt (@ 0x100e8941c)"
    participant Sign as "SignPlugin.prepare (@ 0x1003f6a1c)"
    participant Server as "HTTPS API 服务端"
    participant Verifier as "RSAResponseSignatureVerifier (@ 0x100038e80)"

    Caller->>Caller: 若为 getUserInfoSigned(0x1c) 或 memberEntitlements(0x63)<br/>SecRandomCopyBytes 生成 16B 随机 Nonce
    Caller->>NonceReg: barrier 队列登记 outbound nonce
    Caller->>Target: 生成 13~15 项 X-Param-* 基础头 + Authorization
    Target->>Adapt: Alamofire RequestAdapter 触发插件链
    Adapt->>Sign: 依次调用 [LogPlugin, UpdatePlugin, SignPlugin, ConifgureTimeOutPlugin]
    Sign->>Sign: 1. case 0x1c/0x63 注入 X-Param-Nonce<br/>2. 过滤 X-Param-* 并按原始大小写 ASCII 排序<br/>3. 拼接 METHOD + path[?query] + lower(k)=v + body<br/>4. HMAC-SHA256(Shelter.apiSignKey) -> X-Param-SIGN
    Sign->>Server: 发送携带 X-Param-SIGN 的 HTTPS 请求
    Server-->>Caller: 返回 HTTP 响应 (含 X-Response-Sign / X-Response-Timestamp / X-Response-Nonce)
    Caller->>Verifier: verifyIfNeeded(target:response:expectedNonce:)
    Verifier->>NonceReg: 消费并核对 expectedNonce == X-Response-Nonce + RSA-2048 验签
```

- **`MoyaRequestInterceptor` 执行时机**：`Moya` 内部生成的 `MoyaRequestInterceptor`（`NominalTypeDescriptor @ 0x1024829c8`，`adapt(_:for:completion:) @ 0x100e8941c` → `0x100e896a0`）作为 `Alamofire.RequestInterceptor` 挂载在底层 `Session` 上，在每次构建或重试 `URLRequest` 时按注册顺序遍历 `plugins` 数组调用 `prepare(_:target:)`。由于 `SignPlugin` 排在第 3 位、早于 `ConifgureTimeOutPlugin`（仅修改 `timeoutInterval`，不改动 Header/Body），`X-Param-SIGN` 锁定了最终发出的全部 `X-Param-*` 元数据与请求体。
- **与 `RSAResponseSignatureVerifier` 的双向绑定**：对 `API.getUserInfoSigned`（`0x1c`）与 `API.memberEntitlements`（`0x63`），`API.performRequest`（`0x1009d7180`）在发起请求前将随机生成的 `nonce` 存入并发字典（由 `dispatch_sync_f` / barrier 队列保护，`0x1009d5a34`–`0x1009d5e00`、`0x1009dae90`–`0x1009db080`）。上行阶段由 `SignPlugin` 将 `X-Param-Nonce` 纳入 HMAC-SHA256 请求签名；下行阶段由 `RSAResponseSignatureVerifier.verifyIfNeeded`（`0x100038e80`，详见 `notes/07` §2.2）校验服务端返回的 `X-Response-Nonce` 与登记值一致，并用内置 RSA-2048 公钥验证 `timestamp + "\n" + nonce + "\n" + rawBody` 的 PKCS#1 v1.5 SHA-256 签名，防止中间人重放或篡改会员权益响应。
- **Swift `SignPlugin` 与 C++ `libstreamer` 信令签名的差异对照**：
  - Swift `SignPlugin` 发送混合大小写请求头（如 `X-Param-PLAT`、`X-Param-System-ID`、`X-Param-client-id`、`X-Param-SIGN`），**按转小写前的原始键名做 ASCII 排序**，然后再将键名转小写拼入待签串；
  - C++ `libstreamer`（`notes/07` §2.1）在构造阶段即全部使用小写键名（`x-param-*`、`x-param-sign`），故其排序等价于全小写字典序。

---

## 2. `NRDSecureLog.SecureLogger` 与腾讯 Mars `xlog` 二进制日志架构

客户端使用静态编译进主 Mach-O 的 `NRDSecureLog` Swift 封装层驱动定制编译的腾讯开源 **Mars `xlog`** C++ 高性能日志引擎（编译路径指纹 `/tmp/nrd-secure-log-xlog-xcframework.z9m4rK/mars/mars/xlog/*` @ `0x10238dc18`，版本标识 **`MARS_PATH: release/2024-t2.1`** @ `0x10238e7f7` / **`MARS_REVISION: 38eea3ee`** @ `0x10238e814`）。

### 2.1 `NRDSecureLog` Swift 封装层元数据与生产环境配置参数

- **反射类型清单（`__swift5_fieldmd @ 0x1024e91c4`–`0x1024e937c`）**：

| Swift 类型 | `fieldmd vmaddr` | 核心字段 / 枚举分支 |
|------------|------------------|---------------------|
| `NRDSecureLog.SecureLogger` | `0x1024e937c` (`desc @ 0x10245e65c`) | `configuration: Configuration`, `handle: OpaquePointer`, `consoleLogger: os.Logger`, `consoleLock: NSLock`, `consoleLoggingEnabled: Bool` |
| `SecureLogger.Configuration` | `0x1024e91c4` | `writeMode: WriteMode`, `logDirectory: URL`, `fileNamePrefix: String`, `publicKey: String`, `compressionMode: CompressionMode`, `compressionLevel: Int`, `cacheDirectory: URL?`, `cacheDays: Int`, `maxFileSize: UInt64`, `maxAliveDuration: Double` |
| `SecureLogger.Level` | `0x1024e924c` | `.verbose (0)`, `.debug (1)`, `.info (2)`, `.warning (3)`, `.error (4)`, `.fatal (5)`, `.none (6)` |
| `SecureLogger.WriteMode` | `0x1024e92b0` | `.async (0)`, `.sync (1)` |
| `SecureLogger.CompressionMode` | `0x1024e92d8` | `.zlib (0)`, `.zstd (1)` |
| `SecureLogger.Error` | `0x1024e9300` | `.duplicateFileNamePrefix(String)`, `.invalidDirectory`, `.invalidFileNamePrefix`, `.invalidPublicKey`, `.invalidCompressionLevel`, `.invalidCacheDays`, `.invalidMaxFileSize`, `.invalidMaxAliveDuration`, `.initializationFailed` |

- **`SecureLogger.init(configuration:)` 参数校验门禁（`0x100bb3994`–`0x100bb4310`）**：
  1. `logDirectory`（及非空时的 `cacheDirectory`）必须满足 `isFileURL == true` 且非空路径；
  2. `fileNamePrefix` 非空、不含 `'/'`（`0x2f`）或 `'\\'`（`0x5c`），且 UTF-8 字节长度 `<= 128`（`0x100bb3b30: cmp x8, 0x80`），同时在同一进程内通过全局前缀集合做唯一性互斥（冲突抛 `.duplicateFileNamePrefix`）；
  3. `publicKey` 允许为空串（不加密），或经空白裁剪后**精确等于 128 个十六进制字符**（`0x100bb4184: cmp x0, 0x80` 且逐字节校验 `[0-9a-fA-F]`，代表未压缩 `secp256k1` 公钥除去 `0x04` 前缀后的 64 字节 `X || Y` 坐标）；
  4. `compressionLevel` 必须位于闭区间 `0...9`（`0x100bb3b4c: cmp x21, 0xa`）。
- **App 生产环境实例化参数（`Log.swift` `0x1005fbb58` → `0x1005fbdc4`，全局实例槽 `@ 0x102982678`）**：
  - `writeMode = .async`（`0`）
  - `fileNamePrefix = "UURemote"`（内联 `0x65746f6d65525555`）
  - `publicKey = NEShelter.Shelter.shared.xlogPublicKey`（见 §2.4）
  - `compressionMode = .zlib`（`0`），`compressionLevel = 6`
  - `cacheDirectory = nil`，`cacheDays = 0`
  - `maxFileSize = 0x500000`（**`5,242,880 B` = 5 MiB**，单日单文件上限）
  - `maxAliveDuration = 864000.0`（IEEE-754 `0x412a5e0000000000` = **`10` 天**；同时在 C++ `XloggerAppender` 清理线程与 Swift 层启动清理函数 `cleanupLegacyLogFiles() @ 0x1005f9494` 双重执行）

### 2.2 Mars `xlog` 二进制块结构、8 种 `magic_start` 矩阵与崩溃恢复机制

C++ 核心 `mars::xlog::XloggerAppender` 位于 `0x1013bf494`–`0x1013ca4e8`（桥接入口 `0x1013be790`）：

- **`.mmap3` 内存映射环形缓冲（`XloggerAppender::Open @ 0x1013bf494`）**：
  - 在日志目录创建/打开 `"%s/%s.mmap3"`（格式串 `@ 0x10238e769`，实际路径 `<logDir>/UURemote.mmap3`），固定映射大小 **`kBufferBlockLength = 0x25800`（`153,600 B` = `150 KiB`）**。
  - 若上次进程崩溃导致 `.mmap3` 残留未落盘块，`Open` 启动时直接调用 `LogCrypt::Fix`（`0x1013c7aa4`）校验首字节魔数与记录长度并将有效残块刷入磁盘 `.xlog` 文件，随后后台启动两个守护定时任务：启动延迟 2 分钟（`120,000 ms`）执行过期文件清理（`__DelTimeoutFile @ 0x1013c0f18`），延迟 3 分钟（`180,000 ms`）执行缓存迁移检查（`__MoveOldFiles @ 0x1013c1378`）。

- **全量 8 种 `magic_start` 块起始魔数验证（L1 指令级核实）**：
  通过反汇编 `LogZlibBuffer`（vtable `@ 0x102770b90`，魔数虚函数 `0x1013c647c` / `0x1013c6494`）与 `LogZstdBuffer`（vtable `@ 0x102770bf0`，魔数虚函数 `0x1013c668c` / `0x1013c66a0`）对成员变量 `is_crypt_`（`[this + 0x38]`）的条件选择指令（`csel`），还原全部 8 个块起始魔数常量（`LogCrypt::GetLogLen @ 0x1013c7794` 与 `Fix @ 0x1013c7aa4` 亦通过 `(uint8_t)(magic - 6) <= 7` 验证 `0x06..0x0D` 连续区间）：

| `magic_start` | Mars 符号名 | 写入模式 | 压缩算法 | 是否启用 ECDH+TEA (`is_crypt_`) | 魔数获取函数 `vmaddr` | 在 `nrd-ios-client 4.50.1` 中的状态 |
|---------------|-------------|----------|----------|----------------------------------|-----------------------|-------------------------------------|
| **`0x06`** | `kMagicSyncZlibStart` | Sync | Zlib (Raw Deflate) | `true`（仅携带公钥头，见 §2.3） | `0x1013c647c` (`w8=6`) | 备用模式 |
| **`0x07`** | `kMagicAsyncZlibStart` | **Async** | **Zlib (Raw Deflate)** | **`true`（16 轮 TEA 加密）** | `0x1013c6494` (`w8=7`) | **生产环境默认激活模式（`UURemote_*.xlog`）** |
| **`0x08`** | `kMagicSyncNoCryptZlibStart` | Sync | Zlib (Raw Deflate) | `false` | `0x1013c647c` (`w9=8`) | 备用模式 |
| **`0x09`** | `kMagicAsyncNoCryptZlibStart` | Async | Zlib (Raw Deflate) | `false` | `0x1013c6494` (`w9=9`) | `publicKey == ""` 时回退模式 |
| **`0x0A`** | `kMagicSyncZstdStart` | Sync | Zstandard | `true` | `0x1013c668c` (`w8=0xa`) | 备用模式 |
| **`0x0B`** | `kMagicSyncNoCryptZstdStart` | Sync | Zstandard | `false` | `0x1013c668c` (`w9=0xb`) | 备用模式 |
| **`0x0C`** | `kMagicAsyncZstdStart` | Async | Zstandard | `true`（16 轮 TEA 加密） | `0x1013c66a0` (`w8=0xc`) | 备用模式 |
| **`0x0D`** | `kMagicAsyncNoCryptZstdStart` | Async | Zstandard | `false` | `0x1013c66a0` (`w9=0xd`) | 备用模式 |

- **`.xlog` 单块（Log Block）精确字节布局**：
  `LogCrypt::GetHeaderLen()`（`0x1013c773c`）固定返回 **`0x49`（`73` 字节）**；`LogCrypt::GetTailerLen()`（`0x1013c7744`）固定返回 **`0x01`（`1` 字节）**。每个 `.xlog` 文件由若干个下述紧邻的数据块顺序拼接而成：

| 字节偏移 | 字段宽度 | 类型与字节序 | 字段名 | 生成与更新规则（`SetHeaderInfo @ 0x1013c77c0` / `SetTailerInfo @ 0x1013c7874`） |
|----------|----------|--------------|--------|--------------------------------------------------------------------------------|
| `+0x00` | `1 B` | `uint8_t` | `magic_start` | `0x06`–`0x0D`；生产环境恒为 **`0x07`** |
| `+0x01` | `2 B` | `uint16_t` LE | `seq` | 块序列号：Sync 模式固定写 `0`；Async 模式对静态计数器 `@ 0x102ab5040` 自增，若回绕至 `0`（`0xFFFF + 1`）则跳过 `0` 置为 `1`（`0x1013c7808`），用于检测丢块 |
| `+0x03` | `1 B` | `uint8_t` | `begin_hour` | 本块创建时的本地小时数（`localtime_r` `tm_hour`，`0..23`） |
| `+0x04` | `1 B` | `uint8_t` | `end_hour` | 本块最后一次追加写入/刷盘时的本地小时数（`UpdateLogHour @ 0x1013c774c` 原地更新 `+0x04` 字节） |
| `+0x05` | `4 B` | `uint32_t` LE | `length` | 紧随块头之后的负载字节数（每次流式追加压缩加密数据后累加更新 `+0x05`） |
| `+0x09` | `64 B` | `uint8_t[64]` | `client_pubkey` | 客户端临时 `secp256k1` 未压缩公钥坐标 `X (32B) || Y (32B)`（不含 `0x04` 前缀）；未启用加密时填零 |
| `+0x49` | `length B` | `uint8_t[length]` | `payload` | 经 Raw Deflate 或 Zstd 流式压缩、并在 Async+Crypt 模式下经 16 轮 TEA 分组加密的字节流 |
| `+0x49 + length` | `1 B` | `uint8_t` | `magic_end` | 块结束魔数 **`0x00`**（`kMagicEnd`，见 `0x1013c792c: strb wzr`、`0x1013c5fe0`、`0x1013c607c`） |

### 2.3 ECDH `secp256k1` + 16 轮 TEA 密码学细节与压缩/滚动策略

1. **密钥协商（`LogCrypt::LogCrypt @ 0x1013c75a8` & `micro-ecc @ 0x1013c7ae4`–`0x1013ca4e8`）**：
   - 曲线参数：`uECC_secp256k1()`（`0x1013c7ae4` 返回静态曲线描述符 `@ 0x102770d18`，约减常数 `0x1000003d1` 见 `0x1013c9584`），熵源读取 `/dev/urandom`（回退 `/dev/random` @ `0x1013c8f5c`）。
   - `Hex2Buffer`（`0x1013c7508`）将配置的 128 字符十六进制服务端公钥解码为 64 字节 `svr_pubkey`；随后调用 `uECC_make_key`（`0x1013c7af0`）生成每个 `LogCrypt` 实例独立的客户端临时密钥对 `(client_pubkey[64], client_pri[32])`。
   - 调用 `uECC_shared_secret(svr_pubkey, client_pri, ecdh_key)`（`0x1013c7d14`）计算 32 字节 ECDH 共享秘密，**截取前 16 字节按小端解释为 4 个 `uint32_t`** 存入 `this->tea_key_[0..3]`（偏移 `+0x44..+0x50`，`0x1013c76e8`），同时置 `this->is_crypt_ = true`（偏移 `+0x54`）。
2. **16 轮变体 TEA 分组加密与尾字节明文特性（`LogCrypt::CryptAsyncLog @ 0x1013c795c`）**：
   - **重要边界**：仅 `CryptAsyncLog`（对应 `magic_start` 为 `0x07` 或 `0x0C`）执行实际 TEA 加密；`CryptSyncLog`（`0x1013c7894`）即使 `is_crypt_ == true`（`0x06`/`0x0A`）也仅将压缩字节原样拷入块体。
   - 在 `CryptAsyncLog` 中，每次流式刷入长度为 `N` 的新压缩片段时：
     - 对前 `floor(N / 8)` 个 8 字节对齐分组（小端 `[v0, v1]`），在 `__TeaEncrypt` 循环（`0x1013c79c0`–`0x1013c7a38`）中以黄金分割常数 **`delta = 0x9E3779B9`**（`mov w12, 0x79b9; movk w12, 0x9e37, lsl 16`）执行 **`16` 轮**（`0x1013c79d8: mov w14, 0x10`，而非标准 TEA 的 32 轮）Feistel 迭代（无跨分组链接，等价于 8B ECB 模式）：
       ```c
       uint32_t sum = 0, delta = 0x9E3779B9;
       for (int i = 0; i < 16; ++i) {
           sum += delta;
           v0 += ((v1 << 4) + k0) ^ (v1 + sum) ^ ((v1 >> 5) + k1);
           v1 += ((v0 << 4) + k2) ^ (v0 + sum) ^ ((v0 >> 5) + k3);
       }
       ```
     - **尾余字节不加密**：末尾不足 8 字节的余数 `N & 7`（`0..7` 字节）通过 `memcpy`（`0x1013c79a4`、`0x1013c7a44`）**以原始压缩态明文直接追加**到该片段末尾。离线解析器在解密单个 Async 刷入片段（或整块单次刷盘负载）时，仅对 `8 * (len / 8)` 前缀执行 16 轮 TEA 逆运算，保留末尾 `len % 8` 字节原样拼接后再送入解压器。
3. **流式压缩参数**：
   - **`LogZlibBuffer`（`Reset @ 0x1013c640c`，`Flush @ 0x1013c6370`）**：调用 `deflateInit2_(strm, level=9, method=Z_DEFLATED(8), windowBits=-15, memLevel=9, strategy=0, "1.2.12", 0x70)`——注意 `windowBits = -15`（`0x1013c6444: mov w3, -0xf`）生成**无 2B zlib 头、无 4B Adler-32 尾的纯 Raw Deflate 比特流**（且内部硬编码 `Z_BEST_COMPRESSION = 9`），每次写入以 `Z_SYNC_FLUSH`（`2` @ `0x1013c63c0`）对齐字节边界并增量加密。
   - **`LogZstdBuffer`（`0x1013c64ac`）**：调用 `ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel=100, level)` 与 `ZSTD_CCtx_setParameter(cctx, ZSTD_c_windowLog=101, 16)`（64 KiB 滑动窗口），单条刷入用 `ZSTD_e_flush (1)`，块闭合时发 `ZSTD_e_end (2)`（`0x1013c6560`）。
4. **文件命名与 5 MiB 滚动规则（`__MakeLogFileName @ 0x1013c1fa8`）**：
   - 基础文件名：`<logDirectory>/<prefix>_<YYYYMMDD>.xlog`（如 `UURemote_20261208.xlog`，日期格式 `@ 0x1013c16fc`）。
   - 当当日文件大小达到 `max_file_size_`（生产配置 `5 MiB`）时，`__GetNextFileIndex` 扫描同日前缀并递增后缀序号，滚动创建 `<prefix>_<YYYYMMDD>_1.xlog`、`<prefix>_<YYYYMMDD>_2.xlog`（格式串 `"_%ld"` @ `0x10238e902`）。

### 2.4 两套日志相关公钥的精确区分：`NEShelter.xlogPublicKey` vs `0x102396412`

二进制内同时存在两套服务于不同日志组件的非对称公钥，切勿混用：

| 维度 | App 层 Mars `.xlog` 加密公钥 | 原生 `libstreamer` 串流日志公钥 |
|------|------------------------------|---------------------------------|
| 寻址锚点 | `NEShelter.Shelter` Slot 7 `@ 0x10238ef70`（运行时解码） | `__TEXT.__cstring @ 0x102396412`（静态指针表 `@ 0x1027729c8..0x102772a00`） |
| 密钥标识 (`key_id`) | 无独立 Key ID（绑定 `fileNamePrefix = "UURemote"`） | `"streamer-log-2026-08"`（`@ 0x1023963fd`，长度 `0x14 = 20 B`） |
| 算法与格式 | **`secp256k1` 未压缩椭圆曲线公钥**（128 hex chars = 64B `X \|\| Y`） | **RSA-3072 公钥**（625 B 标准 `-----BEGIN PUBLIC KEY-----` SPKI PEM） |
| 公钥内容 / 指纹 | `X = 4b5ff6ba42f2216b9a377f347b31ccca1864b0c28d2cbfb27c8fa0207621a7ef`<br/>`Y = 3d81b4467465b9b255b673ea2c34d5a7248f8739e0dee13233b4f55020ea4d41` | 3072-bit RSA Modulus（起于 `MIIBojANBgkqhkiG9w0BAQEFAAOCAY8A...`） |
| 消费代码 | `Log.swift` (`0x1005fbdc4`) → `SecureLogger.init` (`0x100bb3994`) → `LogCrypt` (`0x1013c75a8`) | `libstreamer` C++ 日志加密模块（`0x1014ade58`、`0x1014a8384`） |

### 2.5 日志归档打包与 `/api/v1/tool/fp/token/of/log/archive` 双触发上传流程

结合 `AppDelegate+ThirdPard.swift`（`0x100258e00`–`0x100260ee0`）与房间推送处理器（`0x1009aba88`、`0x1009c00f8`），日志归档上传支持两条触发链路：

```mermaid
flowchart TD
    T1["用户主动反馈触发<br/>feedback(_:didStartUploadLogFileModels:) @ 0x10025b4f4"] --> FLUSH
    T2["服务端远程推送 trigger_upload_log @ 0x1009c00f8<br/>解码 TriggerUploadLogRespon (fieldmd @ 0x1024e1d04)<br/>校验 deviceId 非本机回环 @ 0x1009aba88"] --> FLUSH

    FLUSH["1. 刷盘与收集 (0x10025b7a0..0x10025be90)<br/>SecureLogger.flush(isSync:) @ 0x1005faf6c<br/>getLatestFiles(count: 10) @ 0x1005fb184"] --> STAGE
    STAGE["2. 临时归档暂存 (<NSTemporaryDirectory>/UURemoteFeedbackLog/<UUID>/)<br/>拷贝最近 10 个 UURemote_*.xlog<br/>压缩 C++ 串流日志 (排除 connection_log*) 为<br/>streamer_log_controller.zip & streamer_log_controlled.zip (@ 0x1011a712c)"] --> TOKEN
    TOKEN["3. 申请文件直传凭据 (@ 0x100259928)<br/>API.getFilepickerLogConfig -> GET /api/v1/tool/fp/token/of/log/archive<br/>(API.path @ 0x1009cd634, cstr @ 0x10233f540)"] --> PUT
    PUT["4. 对象存储直传与本地清理 (@ 0x1002595c4 / 0x10025d320)<br/>上传归档包并删除临时目录"] --> REPORT
    REPORT["5. 私有跳转封装与事件回执 (@ 0x10025fa58..0x10025fe78)<br/>包装 /api/v1/tool/fp/private/url/jump?url=<encodedURL><br/>上报 EventAPI: log_file_event & client_upload_log<br/>远程收集场景额外回调 POST /api/v1/room/notify/user_device/upload_log (collectId)"]
```

- **关键协议细节**：
  - 采集范围限定为 `SecureLogger` 最近 **10 个** `.xlog` 文件（`0x10025b7bc: mov w0, 0xa` → `0x1005fb184`），以及 C++ 串流引擎的主控/被控日志目录（在 `0x10025be2c` 显式过滤排除前缀为 `"connection_log"` 的高频连接跟踪文件），通过内置 Zip 工具 `0x1011a712c` 分别打包为 `"streamer_log_controller.zip"`（`0x1022dbe50`）与 `"streamer_log_controlled.zip"`（`0x1022dbe70`）。
  - 上传凭据接口 `API.getFilepickerLogConfig`（`API` 无负载分支第 12 项，路径映射 `@ 0x1009cd634` → `"/api/v1/tool/fp/token/of/log/archive"` `@ 0x10233f540`）专用于日志归档桶鉴权，区别于通用文件选择器凭据 `API.getFilepickerToken(filetype:)`（`case 0x2f` → `"/api/v1/tool/fp/token"` `@ 0x1009cd020`）。
  - 上传成功后，客户端将返回的对象存储原始 URL 拼接到私有鉴权跳板前缀 `"/api/v1/tool/fp/private/url/jump?url="`（`0x1022dbc90` @ `0x10025faf0`）之后，通过 `EventAPI` 上报 `"log_file_event"`（`0x10025fc6c`）与 `"client_upload_log"`（`0x1022dbcc0` @ `0x10025fdd8`）；若由服务端推送 `"trigger_upload_log"`（`TriggerUploadLogRespon` 含 `collectId`、`userDeviceId`、`deviceId`）发起，还会调用 `API.roomUploadLog(collectId:)`（`case 0x1a` → `"/api/v1/room/notify/user_device/upload_log"` `@ 0x1009cdea8`）回传 `collectId` 完成工单闭环。

---

## 3. 远程协助子系统（`Module/AssistanceControl/*` 与 `AssistanceConnector`）

区别于登录同一账号下的自有设备远控（`ControlConnectType.normal = 0` / 专属桌面等），远程协助子系统允许主控端凭被控端生成的 `connectId`（设备协助码）与可选动态验证码或宿主弹窗确认建立跨账号临时会话（`GvPb_ControlConnectType.assistance = 2`）。

### 3.1 核心组件反射布局（`__swift5_fieldmd`）与控制面 REST 接口

#### 3.1.1 核心类型与字段元数据

| 类型名称 | `fieldmd vmaddr` | 类型种类 | 关键字段布局 |
|----------|------------------|----------|--------------|
| `AssistanceConnectorDelegate` | `0x1024ca2b8` | Protocol | 协调器生命周期回调协议 |
| `AssistanceConnector` | `0x1024ca2c8` (`desc @ 0x10242a964`) | Class (11 字段) | `presenter: UIViewController? (weak)`, `delegate`, `deviceId: String?`, `passCode: String?`, `room: ControllerConnectRoom?`, `autoStart: Bool`, `hasStart: Bool`, `pendingConnectCancelled: Bool`, `waitConfirmPopupVc: AssistanceBottomPopupViewController?`, `passCodeInpuPopupVc: AssistanceBottomPopupViewController?`, `bottomPopupViewController: AssistanceBottomPopupViewController?` |
| `AssistanceViewController` | `0x1024cf410` | Class (16 字段) | 远程协助首页：`viewModel`, `deviceIdTextField`, `clearDeviceIdTextButton`, `startButton (LoadingButton)`, `historyButton`, `recentEntryButton`, `favoriteEntryButton` 等 |
| `AssistanceViewModel` | `0x1024ddc24` | Class (1 字段) | `$__lazy_storage_$_connector: AssistanceConnector?` |
| `AssistanceBottomPopupViewController` | `0x1024d2dd0` | Class (10 字段) | `viewType: AssistanceBottomPopupViewType`（`0x1024d2e58`: `.passCodeInput = 0`, `.confirm = 1`）, `cancelBlock`, `passCodeInputBlock`, `countdownTimer: NSTimer?`, `countdownSeconds: Int`, `countdownTotalSeconds: Int`, `originalContentText: String`, `countdownFinishedBlock`, `passCodeInputView`, `confirmView` |
| `AssistancePassCodeView` | `0x1024db430` | Class (11 字段) | `cancelBlock`, `startBlock: ((String) -> Void)?`, `codeTextFieldDidChangeBlock`, `codeTextField`, `clearCodeTextButton`, `codeErrorLabel`, `startButton (LoadingButton)` 等 |
| `AssistanceConfirmView` | `0x1024dafb8` | Class (9 字段) | `cancelBlock`, `originalContentText`, `titleLabel`, `cancelButton`, `loadingImageView`, `errorImageView`, `contentLabel`, `loadingImage` |
| `ShareControlModeResponse` | `0x1024dbd3c` | Struct | `canRemoteControl: Bool`, `controlMode: ShareControlMode` |
| `ShareControlMode` | `0x1024dbd64` | Enum | `.byConfirmation`, `.byPassword`, `.passwordConfirmation` |
| `AssistNeedConfirmData` | `0x1024dbd98` | Struct | `controlId: String`, `salt: String?`（密码通过后触发二次确认时由服务端下发） |
| `AssistSavedDeviceItem` / `Page` / `Service` | `0x1024d5754` / `0x1024d581c` / `0x1024e452c` | Struct | 收藏与最近连接设备持久化模型：`publisherDeviceId`, `connectId`, `remark`, `isFavorite`, `lastConnectedAt`, `favoritedAt`, `platform` |
| `AssistFavoriteDeviceViewController` / `AssistRecentConnectionViewController` | `0x1024e0d64` / `0x1024e6ba0` | Class | 收藏设备页（支持游标分页与 `AssistFavoriteEditPopupViewController @ 0x1024e0afc` 增删改备注/验证码）与最近连接记录页 |

#### 3.1.2 远程协助 REST 控制面端点矩阵

| `API` 枚举分支 (`fieldmd @ 0x1024e277c`) | 枚举 Tag | HTTP 路径 (`__cstring vmaddr`) | 调用函数 `vmaddr` | 请求语义与响应载荷 |
|------------------------------------------|----------|--------------------------------|-------------------|--------------------|
| `joinShareRoomByConnectID(_:code:)` | `0x15` (`21`) | `POST /api/v1/room/join/share/by_code` (`0x10233f9f0`) | `0x100201c18` (`joinShareByPassCode`) | 提交 `connectId` 与验证码 `code` 请求入房；成功返回房间信令凭据，若需宿主二次确认则返回业务错误映射为 `APIError.assistConfirmRequired(AssistNeedConfirmData)`（`tag == 0x1a`） |
| `getShareControlMode(connectId:)` | `0x5a` (`90`) | `GET /api/v2/room/share/control_mode` (`0x10233ef60`) | `0x1001fda6c` (`getShareControlMode`) | 未预填验证码时先行查询被控端当前协助准入模式，返回 `ShareControlModeResponse { canRemoteControl, controlMode }` |
| `joinShareByConfirmation(connectId:controlId:)` | `0x5b` (`91`) | `POST /api/v2/room/join/share/by_confirmation` (`0x10233ef30`) | `0x1001fefec` (`joinShareByConfirmation`) | 发起或轮询等待被控端宿主交互确认（纯免密模式 `controlId == nil`；密码后二次确认携带 `AssistNeedConfirmData.controlId`） |
| `cancelRemoteAssist(connectId:)` | `0x5c` (`92`) | `POST /api/v2/room/share/cancel_remote_assist` (`0x10233ef00`) | `0x100200ddc` (`cancelJoinShareByConfirmation`) | 主控端点击取消、离开页面或 60 秒倒计时耗尽时通知服务端撤销挂起的确认请求 |
| `getAssistSavedDevices` / `saveAssistFavorites` / `deleteAssistSavedDevice` | `0x5d`–`0x5f` (`93`–`95`) | `/api/v1/room/share/*` 收藏与历史管理接口 | `AssistSavedDeviceService` | 云端同步收藏设备与最近协助列表；本地历史验证码经 `AssistVerifyCodeStore`（`notes/07` §1.2，`AES-128-CBC` `<connectId>_nrd_assist_verify_code`）独立加密缓存 |

### 3.2 三模式远程协助状态机（密码直连 / 免密确认 / 密码+二次确认混合升级）

反汇编 `AssistanceConnector` 全套方法族（`0x1001fcb98`–`0x1002079b0`）与 `AssistanceBottomPopupViewController` 倒计时逻辑（`0x100565fa4`–`0x1005668fc`），还原其完整状态转换逻辑：

```mermaid
stateDiagram-v2
    [*] --> InitCheck: connect(connectId, passCode, auto) @ 0x1001fcb98
    InitCheck --> QueryMode: passCode 为空
    InitCheck --> VerifyPassCode: 已携带预存/输入 passCode

    QueryMode --> Rejected: canRemoteControl == false (弹 Toast 终止)
    QueryMode --> WaitConfirm: controlMode == .byConfirmation
    QueryMode --> PassCodeSheet: controlMode == .byPassword 或 .passwordConfirmation

    PassCodeSheet --> VerifyPassCode: 用户输入验证码提交 (AssistancePassCodeView)
    PassCodeSheet --> Cancelled: 用户关闭密码弹窗

    VerifyPassCode --> LoginRoom: POST /api/v1/room/join/share/by_code 成功
    VerifyPassCode --> PassCodeSheet: 密码错误 (@ 0x100204064 内联刷新 codeErrorLabel)
    VerifyPassCode --> EscalateConfirm: APIError tag == 0x1a (AssistNeedConfirmData @ 0x100202d98)

    EscalateConfirm --> WaitConfirm: 收起密码弹窗 (@ 0x100203a78) -> 携带 data.controlId 升级确认 (@ 0x100203dc0)

    WaitConfirm --> LoginRoom: POST /api/v2/room/join/share/by_confirmation 宿主点击同意
    WaitConfirm --> ConfirmFailed: 宿主拒绝 / 业务超时 (错误码 0x46e=1134 等 @ 0x100200110 / 0x100200c58)
    WaitConfirm --> CancelAPI: 60s NSTimer 到期 (@ 0x100207410) 或用户取消 / 页面离开 (@ 0x1001fd334)

    CancelAPI --> Cancelled: POST /api/v2/room/share/cancel_remote_assist (@ 0x100200ddc)
    LoginRoom --> ActiveSession: 实例化 ControllerConnectRoom(connectType="assistance" / enum=2) @ 0x100204eec
```

1. **前置冲突检查与入口分流（`connect(connectId:passCode:auto:) @ 0x1001fcb98`）**：
   - 若当前存在跨设备进行中的文件传输任务，最近连接/收藏入口会先拦截并提示用户确认中断（`0x100ad359c`）；
   - 重置 `pendingConnectCancelled = false`（`+0x49`），记录目标 `deviceId = connectId`。若调用方已传入非空 `passCode`（例如从本地 `AssistVerifyCodeStore` 命中历史验证码），直接跳过模式探测进入 `joinShareByPassCode`（`0x100201c18`）；否则调用 `getShareControlMode(deviceId:)`（`0x1001fda6c`）。
2. **模式分流与混合升级（`.passwordConfirmation` 二阶段跃迁）**：
   - `getShareControlMode` 返回后若 `pendingConnectCancelled == true` 或 `presenter` 已不可见（`0x1001fefa8`），立即静默中止，避免幽灵弹窗；
   - 若 `canRemoteControl == false`，弹出警告 Toast 终止流程；
   - 若 `controlMode == .byConfirmation`，调用 `showWaitConfirmView`（`0x100206938`）拉起底部确认等待弹窗，并立即请求 `joinShareByConfirmation(deviceId: connectId, controlId: nil)`（`0x1001fefec`）；
   - 若 `controlMode == .byPassword` 或 `.passwordConfirmation`，均先调用 `showPassCodeInputView`（`0x100205920`）展示 `AssistancePassCodeView`。用户提交验证码后调用 `joinShareByPassCode`（`0x100201c18`）：
     - 若被控端实际上开启了「密码 + 宿主二次确认」（`.passwordConfirmation`），`/api/v1/room/join/share/by_code` 在验证密码正确后不直接下发房间凭据，而是返回特定业务状态码，被解码为 **`APIError` 枚举 `tag == 0x1a`（`26`，携带 `AssistNeedConfirmData { controlId, salt }`）**；
     - `0x100202d98` 捕获 `tag == 0x1a` 后记录日志 `远程协助-- 密码验证失败 -- 需要二次确认：`（`0x100203a34`），先调用 `dismiss` 关闭密码弹窗（`0x100203a78`），并在动画完成回调 `0x100203dc0` 中自动切换展示 `showWaitConfirmView`，同时将服务端签发的 `controlId` 传入 `joinShareByConfirmation(deviceId:controlId:)` 完成二阶段确认绑定。
3. **60 秒本地倒计时门控（`0x100565fa4`–`0x1005668fc` & `0x100207410`）**：
   - `AssistanceBottomPopupViewController` 在 `.confirm` 模式下启动 1 秒步进 `NSTimer`（总时长 `60` 秒），每秒刷新剩余秒数文案（`0x100566504`）；
   - 倒计时归零触发 `countdownFinishedBlock`（`0x100207410: 远程协助 - 倒计时 - 60秒倒计时结束，自动取消确认`），自动调用 `cancelJoinShareByConfirmation`（`0x100200ddc`）向服务端发送 `/api/v2/room/share/cancel_remote_assist` 并收起弹窗。
4. **入房建连（`loginRoom @ 0x100204178` → `0x100204eec`）**：
   - 凭据就绪后写入本地加密验证码缓存 `AssistVerifyCodeStore`，创建 `ControllerConnectRoom` 实例，显式标记连接类型为内联 `SmallString` **`"assistance"`**（`0x10020548c`，对应 Protobuf 枚举 `GvPb_ControlConnectType.assistance = 2`），延迟 `0.25s`（`0x10020504c`）平滑完成弹窗退场与远控全屏视图压栈。

### 3.3 协助会话期的权限收敛、`RemoteAssistFileTransferState` 与退出清理

进入 `ControlConnectType.assistance == 2` 会话后，iOS 主控端在功能面与数据通道上施加了严格的最小权限收敛：

1. **动态文件传输开关 `gv_pb.RemoteAssistFileTransferState`**：
   - **Schema 定义**：`GvPb_RemoteAssistFileTransferState`（`fieldmd @ 0x1024cce20`，`_NameMap @ 0x102973708`）含单一布尔字段 `bool enabled = 1;`，挂载于 `gv_pb.SystemStateChange`（`fieldmd @ 0x1024ccd5c`，`_NameMap @ 0x102973850`）的 `oneof state` 第 **4 号字段**（`remote_assist_file_transfer_state = 4`，Swift `OneOf_State` 零基分支索引 `3`）。
   - **运行时拦截与任务熔断链路**：
     - 被控端宿主在协助工具栏实时切换「允许文件传输」开关时，通过 `CMD_DATA_CHANNEL` 下发 `Message.system_state_change`；
     - `ControllerConnectRoom+Log.swift`（`0x100860474` / `0x100861b64`）记录状态变更后，分发器 `0x100230620` 将事件路由至文件传输状态协调器 `0x100a54570`；
     - 当 `enabled == false` 时，`0x100a5478c`–`0x100a54b88` 立即遍历并取消当前队列中所有活跃的文件上传/下载 `NSOperation`，若用户正打开 `FileTransferViewController` 则触发 `exitFileTransferAfterPermissionReject()`（`0x100a16ab4`，源码路径 `@ 0x1022d9cd0`），强制退回桌面视图并展示权限拒绝提示（macOS/Windows 差异化提示词 `@ 0x1023042d0`–`0x102304340`）。
2. **远程协助模式下的静态功能裁剪**：
   - **禁用超级屏（SuperScreen / 虚拟扩展屏）**：控制面板入口检查 `0x1007030f8`（`控制面板 - 超级屏 - 远程协助/副屏模式，不展示超级屏入口`）与 `0x100321660` 隐藏入口，同时在帧率拦截器 `0x100322178` 跳过超级屏专属帧率限制；
   - **禁用被控端远程升级触发**：`0x1009e336c`（`被控端版本检查 - 远程协助模式，跳过更新检查`）阻断协助者代被控端发起客户端版本升级；
   - **跳过隐私屏/防窥屏引导弹窗**：`0x1007af5f8`（`隐私安全状态 - 云电脑或远程协助场景，跳过防窥提示`）禁止协助者开启会遮蔽被控端本地物理显示器的防窥黑屏模式（保障被控端宿主实时监督协助操作）。
3. **会话拆除（Session Teardown）**：
   - **建连前挂起态拆除**：用户主动点取消、`AssistanceViewController` 触发页面离开（`0x1001fd944` → `cancelPendingConnectIfNeeded() @ 0x1001fd334`）或 60 秒超时，均置位 `pendingConnectCancelled = true`、销毁 `NSTimer`，并调用 `/api/v2/room/share/cancel_remote_assist` 清理服务端挂起态；
   - **已入房态拆除**：任意一方结束协助时，通过信令/DataChannel 断开 `ControllerConnectRoom`（释放 WebRTC PeerConnection 与 5 条 DataChannel），`AssistanceConnector` 清空 `room` 引用并回调 `AssistanceConnectorDelegate` 恢复发起页按钮状态（`0x1003d55f8`）。

---

## 4. 内嵌跨平台能力矩阵（`abilitys` JSON）与 `gv_pb.PortMappingFrame` 隧道协议规范

### 4.1 `ControlAbilityCenter` 版本区间判定机制与双套平台编号映射

由于 iOS 主控端可连接不同操作系统、不同历史版本的被控宿主，`nrd_ios_client.ControlAbilityCenter`（`NominalTypeDescriptor @ 0x10243ec88`，`fieldmd @ 0x1024d5434`，核心实现 `0x10060f830`–`0x1006110ac`）负责在离线首包与云端配置之间维护一份跨平台功能门控表：

- **基线 JSON 载荷锚点**：`__TEXT.__cstring @ 0x102314930`（`fileoff = 0x2314930`，精确长度 **`10,950 B`**），绑定内置基线配置版本号 **`"1792069118"`**（支持登录后通过 `/api/v1/tool/configures_with_version` 增量拉取热更新覆盖 `abilityData`）。
- **数据模型（`fieldmd @ 0x1024d52ec`–`0x1024d5330`）**：顶层 `[PlatformAbilityMapModel]`，每项含 `platform: Int` 与 `abilitys: [AbilityModel]?`（保留字段拼写 `abilitys`），单条 `AbilityModel` 含 `feature: String`、`originalVersion: String`（`original_version`）与 `finalVersion: String?`（`final_version`）。
- **SemVer 区间判定器（`0x100610818`）**：按 `"."` 切分被控端上报的客户端版本号 `hostVer` 并逐段转十进制整数比较，某项 `feature` 判定为可用的充要条件为：
  ```text
  compareSemVer(hostVer, original_version) >= 0
  && (final_version.isEmpty || compareSemVer(hostVer, final_version) <= 0)
  ```

- **关键防混淆点：REST `DevicePlatform` 与 Protobuf `GvPb_ClientType` 的编号错位**
  二进制内共存两套平台整数编码，**内嵌 `abilitys` JSON 与 HTTP 头 `X-Param-PLAT` 严格采用 `DevicePlatform` 编号**，而非 `gv_pb.proto` 中的 `ClientType` 编号：

| 物理/虚拟平台 | REST / `abilitys` JSON `DevicePlatform` (`fieldmd @ 0x1024d3474`) | Protobuf `GvPb_ClientType` (`fieldmd @ 0x1024d1fbc`) | 在 `abilitys` JSON (`0x102314930`) 中的条目数 | 说明 |
|---------------|-------------------------------------------------------------------|------------------------------------------------------|-----------------------------------------------|------|
| **Windows** | **`1`** (`.windows`) | `3` (`WINDOWS`) | **59 项** | 功能最完整的桌面被控宿主 |
| **Android** | **`2`** (`.android`) | `2` (`ANDROID`) | **2 项** | 移动端被控仅开放屏幕标注 `annotation_v1`/`v2` |
| **iOS** | **`3`** (`.iOS`，即 `X-Param-PLAT: "3"`) | `1` (`Client_IOS`) | **0 项（未出现）** | iOS `4.50.1` 仅作为主控端，不支持作为被控端运行 |
| **macOS** | **`4`** (`.macOS`) | `4` (`MAC`) | **37 项** | 自 `4.6.100` 起逐步对齐桌面被控能力 |
| **TV / Linux / HarmonyOS** | `5` / `6` / `7`（或扩展映射） | 未定义 | 0 项 | 预留枚举分支 |
| **CloudPC（云电脑）** | **`51`** (`.cloudPC`) | 复用 Windows 串流端 | **36 项** | 云端托管 Windows 实例，裁剪了本地关机/锁屏/防窥墙纸等物理宿主特性 |

### 4.2 内嵌 `abilitys` 跨平台 62 项功能完整门控对照表

解析 `0x102314930` 处全部 10,950 字节 JSON，去重后共涵盖 **62 个独立功能键**（下表中区间写作 `>= original_version`；若 `final_version` 非空则写作 `[original_version, final_version]`；`—` 表示该被控平台未配置此能力）：

| 能力域 | `feature` 标识符 | Windows (`platform=1`) | macOS (`platform=4`) | CloudPC (`platform=51`) | Android (`platform=2`) |
|--------|------------------|------------------------|----------------------|-------------------------|------------------------|
| **显示、帧率与画质** | `full_screen` | `>= 1.0.0` | — | `>= 1.0.0` | — |
| | `desktop_display` | `>= 1.0.0` | `>= 4.6.100` | `>= 1.0.0` | — |
| | `windows_display` | `>= 1.0.0` | `>= 4.6.100` | `>= 1.0.0` | — |
| | `fps_90` | `>= 1.0.0` | `>= 4.6.100` | `>= 1.0.0` | — |
| | `fps_144` | `>= 2.2.0` | `>= 4.6.100` | `>= 2.2.0` | — |
| | `quality_normal` | `>= 2.0.10` | `>= 4.6.100` | `>= 1.0.0` | — |
| | `custom_bitrate` | `>= 3.4.1` | — | — | — |
| | `screen_chroma` | `>= 2.4.0` | — | `>= 2.4.0` | — |
| | `screen_hdr` | `>= 4.2.2` | — | `>= 4.2.2` | — |
| | `screen_virtual` | `>= 1.2.1` | `>= 4.35.0` | `>= 1.2.1` | — |
| | `screen_super` | `>= 4.2.3` | — | `>= 4.2.3` | — |
| | `manual_super_screen` | `>= 4.27.0` | — | — | — |
| | `fps_super_screen` | `>= 4.27.0` | — | — | — |
| | `multi_screen` | `>= 4.0.0` | `>= 4.31.0` | `>= 4.0.0` | — |
| | `screen_zoomscale` | `>= 4.0.0` | — | `>= 3.4.0` | — |
| | `screen_orientation` | `>= 4.16.0` | — | — | — |
| | `follow_local` | `>= 2.3.1` | — | `>= 2.3.1` | — |
| | `follow_remote` | `>= 3.0.0` | — | — | — |
| **隐私屏与电源/会话安全** | `screen_privacy` | `>= 1.2.5` | — | `>= 1.2.5` | — |
| | `screen_privacy_enhanced` | `>= 4.4.0` | — | — | — |
| | `privacy_wallpaper` | `>= 4.23.0` | `>= 4.25.0` | — | — |
| | `disconnect_lock` | `>= 1.1.4` | `>= 4.11.0` | — | — |
| | `auto_unlock` | `>= 1.5.2` | `>= 4.39.0` | — | — |
| | `watch_unlock` | `>= 4.3.0` | `>= 4.39.0` | — | — |
| | `device_lock` | `>= 1.0.0` | `>= 4.38.0` | — | — |
| | `device_reboot` | `>= 1.0.0` | `>= 4.38.0` | — | — |
| | `device_shutdown` | `>= 1.0.0` | `>= 4.38.0` | — | — |
| | `device_task_manager` | `>= 1.0.0` | — | `>= 1.0.0` | — |
| **外设输入与音频** | `pad_touch` | `>= 1.1.0` | — | `>= 1.1.0` | — |
| | `mouse_cursor` | `>= 1.0.0` | `>= 4.6.100` | `>= 1.0.0` | — |
| | `virtual_mouse` | `>= 1.1.0` | `>= 4.6.100` | `>= 1.1.0` | — |
| | `simulate_mouse` | **`[3.1.37, 4.8.1]`** | — | — | — |
| | `smart_mouse` | `>= 3.2.1` | `>= 4.18.0` | `>= 3.2.1` | — |
| | `device_mouse` | `>= 1.5.22` | `>= 4.6.104` | `>= 1.5.22` | — |
| | `device_keyboard` | `>= 1.5.22` | `>= 4.6.104` | `>= 1.5.22` | — |
| | `device_gamepad` | `>= 1.5.22` | — | `>= 1.5.22` | — |
| | `virtual_plan` | `>= 1.0.0` | `>= 4.6.100` | `>= 1.0.0` | — |
| | `voice_setting` | `>= 1.0.0` | `>= 4.6.100` | `>= 1.0.0` | — |
| | `remote_mute` | `>= 1.1.0` | `>= 4.11.0` | — | — |
| | `device_microphone` | `>= 4.17.1` | — | `>= 4.16.800` | — |
| **剪贴板与文件传输演进** | `remote_clipboard_v1` | `>= 1.0.12` | — | `>= 1.0.12` | — |
| | `remote_clipboard_v2` | `>= 1.3.12` | — | `>= 1.3.12` | — |
| | `remote_clipboard_v21` | — | `>= 4.16.0` | — | — |
| | `remote_clipboard_v3` | `>= 3.9.0` | `>= 4.6.100` | `>= 3.9.0` | — |
| | `remote_clipboard_v4` | — | `>= 4.19.0` | — | — |
| | `remote_clipboard_v5` | `>= 4.20.0` | `>= 4.43.0` | `>= 4.23.800` | — |
| | `file_trans_v1` | **`[2.5.0, 2.6.1]`** | `>= 4.36.0` | **`[2.5.0, 2.6.1]`** | — |
| | `file_trans_v2` | `>= 2.6.1` | `>= 4.36.0` | `>= 2.6.1` | — |
| | `file_trans_v3` | `>= 3.2.1` | `>= 4.36.0` | `>= 3.2.1` | — |
| | `file_trans_v4` | `>= 3.13.1` | `>= 4.36.0` | `>= 3.13.1` | — |
| | `manual_transfer` | `>= 4.9.0` | `>= 4.9.0` | — | — |
| **终端、隧道、游戏与协作** | `remote_connection_cli` | `>= 4.23.0` | `>= 4.23.0` | — | — |
| | `remote_connection_cli_v2` | `>= 4.39.0` | `>= 4.39.0` | — | — |
| | **`port_mapping`** | **`>= 4.21.0`** | **`>= 4.32.0`** | — | — |
| | `annotation_v1` | — | — | — | `>= 4.35.0` |
| | `annotation_v2` | `>= 4.40.0` | `>= 4.42.0` | — | `>= 4.41.0` |
| | `mumu_control` | `>= 3.13.1` | — | — | — |
| | `wow_detection` | `>= 4.14.0` | — | `>= 4.14.0` | — |
| | `remote_app_list` | `>= 4.18.0` | — | — | — |
| | `controlled_update` | `>= 2.5.0` | — | — | — |
| | `operation_guide` | `>= 2.0.0` | `>= 4.6.100` | `>= 2.0.0` | — |
| | `delay_reason` | `>= 3.1.3` | `>= 4.6.100` | `>= 3.1.3` | — |

- **演进特征解读**：
  - 全表仅有两项历史过渡能力设置了 `final_version` 上界淘汰门：`file_trans_v1` 在 Windows/CloudPC 上仅覆盖 `[2.5.0, 2.6.1]`（自 `2.6.1` 起由 `file_trans_v2`–`v4` 接替），`simulate_mouse` 在 Windows 上仅覆盖 `[3.1.37, 4.8.1]`（被 `smart_mouse` 接替）。
  - `port_mapping` 仅在 Windows（`>= 4.21.0`）与 macOS（`>= 4.32.0`）物理桌面被控端声明支持，CloudPC 与 Android 均未开放。

### 4.3 `gv_pb.PortMappingFrame` 隧道帧协议规范与 iOS `4.50.1` 角色核验

#### 4.3.1 Protobuf 线格式与元数据锚点

`GvPb_PortMappingFrame`（`NominalTypeDescriptor @ 0x10245c948`，`__swift5_fieldmd @ 0x1024e6fd4`，静态 `_NameMap @ 0x1029a6f80`；嵌套枚举 `FrameType` `fieldmd @ 0x1024e702c`）挂载于顶层信封 `gv_pb.Message`（`fieldmd @ 0x1024dabfc`）的 **`oneof which` 第 `27` 号字段**（`PortMappingFrame port_mapping_frame = 27;`）：

```protobuf
// 还原自 fieldmd @ 0x1024e6fd4 / 0x1024e702c 与 _NameMap @ 0x1029a6f80
message PortMappingFrame {
  enum FrameType {
    SYN = 0;       // 发起虚拟流建连请求
    FIN = 1;       // 关闭或重置指定 stream_id
    DATA = 2;      // 承载转发的 TCP 字节流负载
    SYN_ACK = 3;   // 被控端确认目标本地端口建连成功
    DATA_ACK = 4;  // 应用层接收窗口/流量控制确认
  }
  uint64 session_id = 1;  // 端口映射会话标识
  uint64 rule_id = 2;     // 映射规则 ID（对应一组本地监听端口 <-> 远端目标端口配置）
  uint64 stream_id = 3;   // 单条复用 TCP 连接流 ID（支持单 DataChannel 多路复用）
  FrameType type = 4;     // 帧控制类型（SYN / SYN_ACK / DATA / DATA_ACK / FIN）
  bytes payload = 5;      // 原始应用层字节负载或流控窗口参数
}
```

从协议设计上看，`PortMappingFrame` 定义了一个运行在 WebRTC DataChannel（`Message` 信封通道）之上的轻量级三级多路复用（`session_id` → `rule_id` → `stream_id`）可靠流隧道，具备完整的握手（`SYN` / `SYN_ACK`）、带流控的数据传输（`DATA` / `DATA_ACK`）与拆链（`FIN`）五态原语。

#### 4.3.2 全二进制交叉引用穷举核验：iOS `4.50.1` 为纯 Schema 兼容节点（Schema-Only Peer）

对 `GvPb_PortMappingFrame` 的类型元数据访问器 `0x100b068e0`、`NominalTypeDescriptor @ 0x10245c948`、`SwiftProtobuf.Message` 协议见证表 `@ 0x102720fb0` 以及能力串 `"port_mapping"` 执行全二进制指令与指针交叉引用扫描，命中集合严格封闭于以下 **4 处生成的编解码胶水代码**：

| 引用点 `vmaddr` | 所属函数 | 引用性质 |
|-----------------|----------|----------|
| `0x1007c3d3c` | `GvPb_Message.decodeMessage(decoder:)` | 反序列化 `Message` 时识别 tag `27` 并解码 `GvPb_PortMappingFrame` |
| `0x1007ca748` | `GvPb_Message.traverse(visitor:)` | 序列化 `Message` 时若 `which == .portMappingFrame` 则写入 tag `27` |
| `0x100abe1f0` | `GvPb_Message.OneOf_Which.==` | `Equatable` 自动生成比较分支 |
| `0x100abe218` | `GvPb_Message` 辅助访问器 | `OneOf_Which.portMappingFrame` 枚举解包存取器 |

- **L1 结论**：
  1. 在 `GvPb_Message` 的 SwiftProtobuf 自动生成编解码器之外，主二进制 Swift 业务层与静态链接的 C++ `libstreamer` 中**不存在任何构造、分发、监听本地 Socket 或转发 `GvPb_PortMappingFrame` 的业务调用者**；
  2. `"port_mapping"` 字符串在全二进制中也**仅出现于 `0x102314930` 的内嵌 `abilitys` JSON 表内**，没有任何 Swift 代码调用 `ControlAbilityCenter` 查询 `"port_mapping"` 开关，也没有对应的端口映射配置 UI 视图控制器；
  3. 因此，在 `nrd-ios-client 4.50.1`（build `213`）中，iOS 客户端既不是活跃的本地端口映射隧道端点，也不是透传转发器，而是**共享跨平台 `gv_pb.proto` 代码生成产物的纯 Schema 兼容节点（Schema-Only Peer）**（该隧道能力当前服务于桌面端主控与桌面端 Windows `>= 4.21.0` / macOS `>= 4.32.0` 被控之间的端口转发场景）。
