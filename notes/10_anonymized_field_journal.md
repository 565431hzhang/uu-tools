# 2026-12-08 iOS 静态合包远控客户端 SwiftProtobuf `_NameMap` 全量还原与混合 DTLS/KCP 协议工具化

## 场景分类
iOS 逆向 / 二进制分析 / 抓包分析 / CTF

## 目标概述
对已脱壳 iOS `arm64` 远程桌面客户端 IPA（主二进制 `46.9 MB`，静态合包 Swift 业务层、C++20 串流引擎、定制 WebRTC `dcSCTP`/`DcKcpTransport`/`ngtcp2` QUIC 及 249 个 SwiftProtobuf 类型）完成零网络接触的全量协议重构，并沉淀零 `protoc` 依赖的离线 Python 编解码 CLI 与 `tshark` 验证通过的 Wireshark Lua 解析器。

## Scope 摘要（脱敏）
- auth_basis: ctf_public (pre-signed offline research workspace)
- network_profile: offline
- asset_types: [ios_ipa, arm64_macho, embedded_frameworks, metallib]

## 角色
- lead_role: lead
- specialists: [streaming-protocol-analyst, subsystem-analyst, media-quic-analyst]

## 完整执行链路

1. **包体分诊与空壳伞状 Framework 防呆识别**：解包 IPA 并校验全部 5 个 `arm64` Mach-O 的 `LC_ENCRYPTION_INFO_64.cryptid == 0`。检查节大小与加载命令时发现 `Frameworks/StreamerCore.framework/StreamerCore`（`35.5 KB`）的 `__TEXT.__text == 0`、`LC_SYMTAB.nsyms == 0`，且根本未出现在主二进制的 `LC_LOAD_DYLIB` 中——全部 C++ 串流引擎、定制 WebRTC、OpenSSL、`ngtcp2` 与 SwiftProtobuf 均以静态库直接合包进了主执行档（`__TEXT.__text = 33.81 MB`），避免了在空壳动态库上浪费反编译算力。
2. **SwiftProtobuf `__swift5_fieldmd` + `__DATA` `_NameMap` 100% 线格式标签还原**：主程序无 C++ `FileDescriptorProto` 二进制描述符，249 个业务消息/枚举全部由 SwiftProtobuf 编译。通过递归解析 `__TEXT.__swift5_fieldmd`（折叠堆化消息的内部 `_StorageClass`）并扫描 `__DATA` / `__DATA_CONST` 段中满足 `cap == 2 * count` 的 `56 B` 槽位静态 `_ContiguousArrayStorage` 块，实现 172/172 个非空 `message`（其余 6 个确认无字段）与 51/51 个 `enum` 的 100% 精确 Wire Tag 还原（成功捕获非连续枚举值与 `RpcResponse` 跳过的 Tag `25`）。
3. **混合传输与多通道二进制帧逐字节拆解**：通过单遍 `array('I')` `ADRP+ADD` 交叉引用与 `__TEXT.__objc_stubs`（`objc_msgSend$<sel>`）全量映射，在数秒内定位并拆解 5 条命名 WebRTC DataChannel：控制通道 `57 B` 扩展 `DataBuffer`（`use_kcp = 1`）在 DTLS 层按 `"PCK" + ver` 魔数分流 **28B KCP 段头**、**32B CM256 GF($2^8$) RS-FEC 校验头**与 **37B 反馈包**（及 `__DATA` `210 B` 三角阈值表）；二进制通道承载 **16B `"TERM"` v1** 远程终端帧；文件通道采用 **`200 KiB`** 分块双模流控与断点续传。
4. **应用层双代密码学对比审计**：利用 `__objc_stubs` 与导入桩定位发现新旧两代密码学并存——会员权限子系统采用下行 **RSA-2048 响应验签**（`_SecKeyVerifySignature` + `{embedded_rsa2048_pubkey}`）+ `clock_gettime` 单调时钟 + Keychain CSPRNG 密钥 + `CryptoKit.AES.GCM`（绑定业务域 `AAD`）；而跨应用 `anonymous_device_id` 与本地快速解锁码仍复用 `Key == IV` 的确定性 `AES-128-CBC`（`_CCCrypt`），C++ 探针签名使用静态 24B 密钥 `{static_24b_hmac_secret}` 计算 OpenSSL `HMAC-SHA256`，4 类业务 `MMKV` 均未传 `cryptKey`。
5. **零 `protoc` 离线编解码器与 Wireshark Lua 插件闭环**：直接基于导出的 `.proto` 在内存中动态构建 `google.protobuf.descriptor_pb2.FileDescriptorProto` + `DescriptorPool`，配合 KCP/RS-FEC/TERM 编解码与 PCAP 生成器，在 `pytest` 中实跑 `tshark -X lua_script:...` 完成端到端自动化校验。

## Evidence 链摘要（脱敏）

| E-id | severity | status | source_type | 可复用命令模式 | 关联 Finding |
|------|----------|--------|-------------|----------------|--------------|
| E-002 | n/a_re | validated | command | `python -B scripts/triage_ipa_bundle.py` | F-001 |
| E-009 | n/a_re | validated | command | `python -B scripts/export_gv_pb_proto.py` | F-006 |
| E-013 | n/a_re | validated | command | `python -B -m pytest tests/test_phase3_wire_codec.py` | F-010 |

## Finding / Path 摘要
- top_finding: 通过 `__TEXT.__swift5_fieldmd` 与 `__DATA` 静态 `_ContiguousArrayStorage` `_NameMap` 二分图归一化匹配，无需运行时 Hook 即可 100% 无损还原大型 SwiftProtobuf 协议簇的非连续 Wire Tag，并直接驱动动态 `DescriptorPool` 与 Wireshark Lua 解析器。
- path_type: callflow
- path_one_liner: Swift/libinput 输入归一化 -> 57B `DataBuffer(use_kcp=1)` -> DTLS `"PCK"+ver` 魔数分流 -> 28B KCP + 32B CM256 RS-FEC 自适应冗余传输。

## 踩坑记录

| 问题 | 原因 | 解决方案 | 耗时 |
|------|------|---------|------|
| `DYLD_CHAINED_IMPORT_ADDEND64` (`imp_fmt=3`) 外部类型符号名乱码 | 64 位链式导入表 `name_offset` 位于高 32 位 `(val >> 32) & 0xFFFFFFFF`，而非 `imp_fmt=1/2` 的 `(val >> 9) & 0x7FFFFF` | 按 `imp_fmt` 分支解析 16 字节导入项，准确恢复 `Swift.Int32/Int64/Data` 等外部字段类型 | 10 min |
| 首批扫描 `__DATA_CONST` 仅命中少量 `_NameMap` | 含重定位字符串指针的 `_NameMap` 静态数组大多落在可写段 `__DATA`（且 SwiftProtobuf 会对保留字属性追加 `_p` 后缀如 `hasSame_p`） | 同时扫描 `__DATA_CONST` 与 `__DATA` 的 `32B header + N*56B` 数组块，并在标识符归一化时剥离末尾 `_p` | 15 min |
| Python 逐字符串全量扫描 `33.8 MB` `__TEXT.__text` 耗时 >60s | 对 50 个目标字符串重复做 `8.5M × 50` 次 `struct.unpack_from` 循环 | 改为 `array('I')` 单遍遍历 `__TEXT.__text`，按目标页哈希桶一次索引全部 `ADRP+ADD`，耗时降至 `<2s` | 5 min |
| Protobuf `upb` C 扩展 `msg.UnknownFields()` 抛 `NotImplementedError` & `tshark` Lua `<<` 失效 | Python Protobuf 5/6 `upb` 后端禁用 `UnknownFields()`；Wireshark 内嵌 Lua 5.2 的 `UInt64` 不支持 Lua 5.3 `<<` 运算符 | 改用 `DiscardUnknownFields()` 序列化长度差检测未知字段；Lua Varint 解码改用 `UInt64(...):lshift(shift)` 方法 | 8 min |
| SwiftProtobuf `_NameMap` 启发式后缀匹配导致部分同前缀短字段错位 | `pixel_width` 与 `width` 同时后缀命中 2 字段 `_NameMap` 中的 `width`，使 `precision = matched / len(items) = 2.0 > 1.0` 反超精确表 | 改为严格 **1-to-1 归一化多重集双射** + 枚举前缀亲和度评分，并用跨平台 PE 内嵌 `FileDescriptorProto` TLV 线格式扫描做 0-diff 交叉校准 | 15 min |
| 混合加密日志 v2 解密第二条记录起报 `zlib` 流错误 | 主机服务 v2 日志改用持久 `z_stream`（每条 `deflate(Z_SYNC_FLUSH=2)` 且在 `seq_no & 0x3ff == 0` 处每 1024 条重置字典），而非 v1 单条独立 `zlib.compress` | 解密器按版本号切换 `decompressobj` 持久流并在 `seq_no % 1024 == 0` 检查点自动重置 `z_stream` | 10 min |

## 工具链发现

- **Windows 离线分析 iOS 大型合包 Mach-O 的最佳组合**：`Python array('I')` 单遍指令/元数据索引（负责全局 `__swift5_fieldmd`、`_NameMap`、`__stubs`、`__objc_stubs` 与 `ADRP+ADD` 定位）+ `radare2`（`r2.cmd -q -c "s 0x...; pd N"` 负责局部函数精读；注意 `r2 -c` 中 `#` 会被当成行内注释截断后续分号命令，避免在 `echo` 中使用 `#`）+ `tshark -X lua_script:...`（自动化回归验证抓包插件）。
- **非 TTY 管道下 `frida-ls-devices.exe` 崩溃**：Windows `frida-tools` CLI 依赖 `prompt_toolkit` 初始化 Win32 Console Buffer，在重定向子进程中抛 `NoConsoleScreenBufferError`，在包装脚本中转发给 Python `frida.enumerate_devices()` 即可彻底规避。

## 关键代码/命令

```python
# 扫描 SwiftProtobuf 编译进 __DATA / __DATA_CONST 的静态 _NameMap 字面量数组:
# 32B ContiguousArrayStorage 头 (+0x10: count, +0x18: cap == 2*count) + count * 56B 元素
cnt, cap = struct.unpack_from("<QQ", data, pos + 16)
if 1 <= cnt <= 250 and cap == cnt * 2:
    for idx in range(cnt):
        tag, ptr_raw, slen, _flags = struct.unpack_from("<qQQQ", data, pos + 32 + idx * 56)
        cstr_fo = ptr_raw & 0xFFFFFFFF  # LC_DYLD_CHAINED_FIXUPS target fileoff
```

```powershell
# 零 protoc 编译回归测试 + tshark 实跑验证 Lua Dissector
python -B scripts/export_gv_pb_proto.py
python -B -m pytest tests/test_phase3_wire_codec.py
```

## 可复用的模式/脚本片段
- **Swift `@autoclosure` 日志与函数指针注入追踪**：当业务错误字符串未直接出现在主函数内时，先定位仅含 `_StringGuts.grow` + `append` 的微型 `@autoclosure` thunk 地址，再搜索对该 thunk 的 `ADRP+ADD` 引用即可直达真实业务逻辑函数；若密码学调用被设计为可测试依赖注入（如 `ADRP+ADD` 传入解密函数地址再 `BLR`），需同时扫描函数地址常量引用而非仅扫 `BL` 直调。
- **Windows x64 PE 零硬编码偏移跨版本重放（PE Export `rip+disp32` + `.pdata` 展开链回溯 + Frida 序言门禁）**：针对客户端版本迭代导致硬编码 RVA 失效的问题，静态侧对导出工厂函数扫描 `48 8D 05 <disp32>`（`lea rax,[rip+disp32]`）直接提取 C ABI 虚表 RVA，对内部非导出函数由特征字符串/常量 `RIP` 引用经 `.pdata` `RUNTIME_FUNCTION` 表回溯至 `16B` 对齐且前驱字节为 `0xCC`/`0xC3` 的顶层函数入口；动态 Frida 侧挂载前校验前 8 字节机器码序言，失配则安全跳过并输出漂移告警，杜绝在新版二进制指令中间插桩引发崩溃。
- **PE `.rdata` 内嵌 C++ `FileDescriptorProto` 免偏移 TLV 扫描**：扫描 `\x0a<len><name>.proto\x12<pkg_len><pkg>` 头部并按 `FileDescriptorProto` 合法顶层字段号（`1..12, 14`）步进 Wire TLV 直至零填充边界，无需硬编码文件偏移即可在不同体积 PE 与后续新版二进制中无损提取全部 Protobuf 描述符。

## 环境信息
- OS: Windows 10 x64 (PowerShell 5.1 / pwsh 7)
- 工具版本: Python 3.12, radare2 6.2.4, Ghidra 12.1.4, Wireshark/tshark (Lua 5.2), google-protobuf (upb)
- 目标平台/版本: iOS 15.0+ (`arm64` Mach-O `MH_EXECUTE`, Swift 5 + C++20)
