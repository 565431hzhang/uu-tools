# UU Tools — UU 远程（iOS & Windows）协议解析、日志解密与客户端机制研究工具箱

[![License: MIT](https://img.shields.io/badge/License-MIT-2563eb)](LICENSE) [![LINUX DO](https://img.shields.io/badge/Community-LINUX%20DO-18181b)](https://linux.do/)

[English Overview](README.en.md) · [安全边界与免责声明](SECURITY.md) · [MIT License](LICENSE) · [LINUX DO 社区](https://linux.do/)

一句话简介：**把「UU 远程」这个黑盒拆开看明白的开源研究工具箱**（对照基线：iOS `v4.50.1` Build `213` / Windows `v4.50.0.6652`）。

## 用大白话说：这个项目到底是干嘛的？

平时用 **UU 远程**（手机控电脑 / 电脑控电脑）时，它就像一个黑盒——连不上报奇怪的错误码、开分流软件被误判跨境、好奇某个高画质/高帧率/文件限速到底是怎么判断的，想抓包或看日志却发现全是加密乱码。本项目把它的底层原理彻底摸清，并做成了 4 类开箱即用的工具：

1. **给网络抓包当「翻译官」**：UU 远程自己设计了 7 套不公开的通信格式（含 249 种内部指令），平时用 Wireshark 抓包只能看到乱码。装上本项目的 Wireshark 插件或运行一行 Python 命令，就能直接看懂手机和电脑之间每一步在发什么指令（切画质、传文件、键鼠手柄操作、敲远程终端等）。
2. **把看不懂的本地加密日志「翻成明文」**：遇到掉线、卡顿想查原因时，手机（`.xlog`）和电脑（`.slog`）里存的日志都是加密压缩过的天书。用自带的离线小工具，不用联网就能把自持设备上的日志还原成可读文字，方便自己排障。
3. **查清各种「功能限制」与「常见坑」到底卡在哪儿**（附自持设备实验脚本）：通过核对 iOS 与 Windows 双端程序，搞清了哪些判断在客户端本地、哪些在被控电脑、哪些在云端，并破案了几个高频疑问：
   - **为什么 iPhone 怎么折腾都开不出 `4:4:4` 真彩？** 因为 iOS 版 App 底层压根没写 `4:4:4` 画面渲染代码（只写了 `4:2:0`），而 Windows 电脑版写了。
   - **为什么人明明在国内，手机开着分流/代理软件用 5G 远控会报 `900006`（跨境限制）？** 因为 iOS 版绑定蜂窝网卡时漏写了一行系统参数（`IP_BOUND_IF`），导致测地区流量误走了代理 IP。把网易相关域名设为直连（`DIRECT`）即可解决。
   - **为什么直接改 Windows 版 `.exe` 文件会导致连不上？** 因为主程序和后台服务通信时会互相检查微软数字签名，改了硬盘文件签名就失效了，在自己电脑上做实验必须走内存挂载（Frida）。
4. **官方更了小版本也能「自动对表」**：一般逆向脚本最怕软件一更新函数地址全变。本项目自带「按代码特征认脸」的比对脚本，小版本更新后跑一下即可自动定位新地址，无需重头分析。

> **研究边界与仓库声明（为什么这里下载不到安装包？）**
> - **零二进制／零私钥**：本仓库只开源协议字典、解析插件、研究笔记与自动化脚本，**不包含**任何官方安装包（`.ipa` / `.exe`）、签名证书、密钥或修改版成品包（均已通过 [`.gitignore`](.gitignore) 隔离）。
> - **离线研究与授权测试限定**：所有工具仅用于离线文件分析、自持网络抓包解码与自持实验设备验证；严禁用于未授权外部探测或公开分发修改后的二进制包（详见 [`SECURITY.md`](SECURITY.md)）。

---

## 一、底层技术能力概览（专业向）

1. **7 种私有协议离线编解码与 Wireshark 解析**
   - 免 `protoc` 编译的动态 `DescriptorPool` 编解码 CLI [`scripts/uu_wire_codec.py`](scripts/uu_wire_codec.py) 与 Wireshark Lua 插件 [`scripts/uu_remote_dissector.lua`](scripts/uu_remote_dissector.lua)。
   - 经 Windows C++ `FileDescriptorProto` 与 iOS Swift `_NameMap` 双端交叉校准的 249 个 `gv_pb` Protobuf 类型（[`notes/gv_pb.proto`](notes/gv_pb.proto)）。
   - 覆盖 WebRTC `CONTROL`（`"PCK"` KCP + CM256 RS-FEC + 反馈帧）、P2P QUIC（`ngtcp2` + QuicTLS 1.3）、`"TERM"` v1 远程终端帧、Windows `"mipc"` 命名管道、NetEase `NiePush` 推送协议与 `soac`（`gzip_sdp`）信令。
2. **本地加密日志、驱动签名与存储格式离线检查**
   - [`scripts/uu_artifact_inspector.py`](scripts/uu_artifact_inspector.py) 支持离线解析 iOS Mars `.xlog`（`73B` 块头、`secp256k1` ECDH + 16 轮 TEA + Raw Deflate/Zstd）、Windows `.slog` v1/v2（`RSA-3072-OAEP` + `AES-256-GCM`）、内核驱动 `.sig`（`ECS5` `ECDSA-P521-SHA512`）、HTTP HAR 签名核验（`X-Param-SIGN` / `RSA-2048` 响应验签）、`MMKV` / DPAPI 结构识别与 `.pcapng` 批量抽帧。
3. **双端无侵入 Frida 观测与跨版本锚点增量重放**
   - [`scripts/frida_uu_observer.js`](scripts/frida_uu_observer.js) 提供只读运行时协议帧与加密前日志明文观测，直接输出兼容 `uu_wire_codec.py --jsonl` 的 JSONL 流，内置导表动态解析与 8 字节函数序言漂移保护。
   - [`scripts/uu_update_replay.py`](scripts/uu_update_replay.py) 基于 [`notes/baseline_v450_anchors.json`](notes/baseline_v450_anchors.json) 自动审计新版组件 SHA-256、PE `.pdata` 动态 RVA 迁移与 `gv_pb` Schema 差异。
4. **客户端门控与被控宿主信任边界复现研究**
   - 基于对 Windows 被控端 `ControllerUserEntitlementState`（[`notes/16`](notes/16_controlled_host_entitlement_trust_boundary.md)）与 iOS `MemberPermissionCenter`（[`notes/20`](notes/20_central_permission_engine_fix.md)、[`notes/21`](notes/21_strict_remaining_gates_audit.md)）的静态分析，提供可复现、可回验的二进制掩码位点研究工具：
     - iOS 实验位点校验与 `scratch/` 隔离构建：[`scripts/uu_gate_replay.py`](scripts/uu_gate_replay.py)、[`scripts/patch_ios_gates.py`](scripts/patch_ios_gates.py)、[`scripts/prepare_ios_test_ipa.py`](scripts/prepare_ios_test_ipa.py)（11 处位点配置于 [`scripts/sites.json`](scripts/sites.json)）。
     - Windows PE64 签名管道边界分析与 Frida 内存验证脚本生成：[`scripts/uu_win_gate_replay.py`](scripts/uu_win_gate_replay.py)、[`scripts/patch_win_gates.py`](scripts/patch_win_gates.py)（5 处 `x86_64` 位点配置于 [`scripts/win_sites.json`](scripts/win_sites.json)）。

---

## 二、已核实的技术与硬件物理边界

| 研究对象 | 静态核实结论 | 技术详情 |
|---|---|---|
| **iOS 色彩管线 (`MTLB`)** | iOS 主程序仅内置单一 SDR `4:2:0`（`NV12`/`P010`）Metal 着色器，无 `4:4:4` 解码管线（Windows `streamer.dll` 则内置 58 个 `DXBC` 着色器支持 `AYUV`/`Y410`） | [`notes/08`](notes/08_p2p_quic_and_media_pipeline.md)、[`notes/12`](notes/12_windows_ios_protocol_and_crypto_parity.md) |
| **云端跨境信令 (`900006`)** | 跨境连接由云端 `soac` 信令根据双端 GeoIP 裁决；iOS `BindToPhysicalNetwork` 因缺失 `IP_BOUND_IF` 在 VPN 分流下易触发误判 | [`notes/23`](notes/23_geo_detect_and_physical_network_binding.md) |
| **Windows 管道签名门控** | `GameViewer.exe` 与 `GameViewerServer.exe` 间的 `"mipc"` 命名管道校验 `WinVerifyTrust` 签名；磁盘改写会破坏握手，运行时实验须使用内存钩子 | [`notes/13`](notes/13_windows_updater_mipc_and_ipc_boundaries.md)、[`notes/22`](notes/22_windows_pc_controller_and_host_gates.md) |
| **被控宿主 `fail_open` 边界** | `GameViewerServer.exe` 对显式 `FpsSettingRequest` / 非 Auto `VideoQualitySettingReqeust` 不查表，且空权益同步负载会回退至 `built_in_free` | [`notes/16`](notes/16_controlled_host_entitlement_trust_boundary.md) |

---

## 三、环境安装与快速上手

### 1. Python 环境与依赖安装

需要 **Python 3.11+**（纯 Python 协议解码、日志解析、Schema 导出与静态位点核验工具均支持 **Linux / macOS / Windows**）：

```bash
# 安装运行与开发测试依赖（包含 protobuf、cryptography、zstandard、pytest、ruff、lief）
pip install -e ".[dev]"

# 若仅需最小运行依赖（不含测试工具与 lief）：
pip install protobuf cryptography zstandard
```

### 2. 可选外部工具（按需安装）

- **Wireshark / `tshark`**：用于加载 [`scripts/uu_remote_dissector.lua`](scripts/uu_remote_dissector.lua) 图形化抓包分析或运行 Lua 回归测试（需确保 `tshark` 在 `PATH` 中）。
- **Frida (`frida-tools`)**：用于自持测试设备实时观测（`pip install frida-tools`）。
- **`zsign`**（可选，仅 iOS 真机自签测试需要）：[`scripts/prepare_ios_test_ipa.py`](scripts/prepare_ios_test_ipa.py) 会自动从 `PATH` 或 `~/Tools/` 查找 `zsign`；也可用 AltStore / SideStore / Sideloadly 对 `scratch/ios_test/` 产出的未签名实验 IPA 进行自签。

### 3. 协议编解码与离线工件解析（无需样本即可使用）

```bash
# 1. 解码十六进制协议帧（自动识别 7 种协议）
python -B scripts/uu_wire_codec.py decode --hex 5445524d010900000000000000000000

# 2. 生成示例 PCAP 并使用 Wireshark Lua 插件解析
python -B scripts/uu_wire_codec.py write-sample-pcap --include-phase5 --out scratch/sample_uu_wire.pcap
tshark -r scratch/sample_uu_wire.pcap -X lua_script:scripts/uu_remote_dissector.lua

# 3. 查看离线日志 (.xlog / .slog)、驱动签名 (.sig)、HAR 验签与 PCAPNG 抽帧帮助
python -B scripts/uu_artifact_inspector.py --help
```

### 4. 使用自备本地样本进行对比与实验验证

将你本地合法持有并已脱壳（`cryptid=0`）的基线 `.ipa` 放入 `samples/`，或使用 7-Zip 解包 Windows 安装包（`7z x samples/uuyc_4.50.0.exe -oscratch/win_extract`；亦可直接把 `--win-dir` 指向本机已安装的 UU 远程目录，脚本会自动识别平铺、`$_38_` 或 `bin` 子目录）。对照 [`samples/README.md`](samples/README.md) 核验 SHA-256 后运行（详细说明见 [`docs/METHOD.md`](docs/METHOD.md) 与 [`docs/UPDATE-REPLAY.md`](docs/UPDATE-REPLAY.md)）：

```bash
# iOS 位点核验 -> 写入隔离实验包 (仅写 scratch/) -> 回验
python -B scripts/uu_gate_replay.py --ipa samples/UU_4.50.1_decrypted.ipa
python -B scripts/patch_ios_gates.py --ipa samples/UU_4.50.1_decrypted.ipa --clean-sideload --out scratch/ios_test/UU_4.50.1_gates_sideload.ipa
python -B scripts/uu_gate_replay.py --ipa scratch/ios_test/UU_4.50.1_gates_sideload.ipa --verify-patched

# Windows 保签名 Frida 脚本导出与跨版本增量审计
python -B scripts/uu_win_gate_replay.py --win-dir scratch/win_extract --emit-frida scratch/win_test/frida_win_gates.js
python -B scripts/uu_update_replay.py audit --baseline notes/baseline_v450_anchors.json

# Windows 运行时加载（需先 pip install frida-tools；用管理员权限终端分别附加到运行中的进程，避免破坏磁盘 "mipc" 签名）
frida -n GameViewer.exe -l scratch/win_test/frida_win_gates.js
# 若本机同时作为被控电脑并需放开「PC -> 手机」下载限速，另开管理员终端附加服务端进程：
frida -n GameViewerServer.exe -l scratch/win_test/frida_win_gates.js
```

### 5. 运行代码检查与自动化测试

仓库内不含厂商二进制，直接运行 `pytest -q` 时依赖本地样本的集成测试会自动跳过，仅运行可移植的单元测试与协议回归测试：

```bash
ruff check scripts tests
pytest -q
```

若本机已按 [`samples/README.md`](samples/README.md) 就位基线样本与解包目录，可设置环境变量强制启用全量样本集成校验：

```bash
# Linux / macOS
UU_REQUIRE_SAMPLES=1 pytest -q

# Windows PowerShell
$env:UU_REQUIRE_SAMPLES = "1"; pytest -q
```

---

## 四、目录结构与技术文档导航

```text
uu-tools/
├── .github/workflows/     # GitHub Actions CI（Ubuntu + Windows ruff & pytest）
├── docs/                  # 操作与方法指南：METHOD.md、UPDATE-REPLAY.md
├── notes/                 # 23 篇底层逆向规范 + gv_pb.proto（249 类型）+ baseline_v450_anchors.json
├── scripts/               # 协议编解码器、Lua 解析器、离线取证工具、Frida 观测与位点重放脚本
├── tests/                 # 13 套 pytest 回归测试（缺省跳过本地样本测试，可移植运行）
├── samples/               # [已忽略二进制] 本地只读样本放置目录（仅含 SHA-256 清单 samples/README.md）
├── scratch/               # [已忽略二进制] 解包目录与隔离实验输出目录
├── LICENSE                # MIT License
└── SECURITY.md            # 安全研究范围与合规边界说明
```

<details>
<summary><b>展开查看：全部 23 篇底层技术规范索引（`notes/`）</b></summary>

#### A. iOS 客户端架构、签名与本地存储
- [`01_app_auth_storage.md`](notes/01_app_auth_storage.md) — iOS 23 个业务模块、REST 接口清单与四层本地存储结构
- [`03_frameworks_and_security_posture.md`](notes/03_frameworks_and_security_posture.md) — 内嵌动态库（`NGUFoundation`、`NGPush`、`PurchaseKit`、空壳 `StreamerCore`）与安全配置分析
- [`07_deeplink_rpc_and_storage_internals.md`](notes/07_deeplink_rpc_and_storage_internals.md) — DeepLink 加密、`x-param-sign` 请求签名、RSA-2048 响应验签与 Keychain `AES-GCM` 缓存
- [`09_signplugin_xlog_assistance_and_capabilities.md`](notes/09_signplugin_xlog_assistance_and_capabilities.md) — Moya 签名插件、Mars `.xlog`（`secp256k1`+TEA）日志加密与 62 项客户端能力开关

#### B. 音视频流媒体、P2P QUIC 与七大私有通信协议
- [`gv_pb.proto`](notes/gv_pb.proto) — 经双端交叉校准零偏差的 249 个 Protobuf 协议定义
- [`02_streaming_protocol_core.md`](notes/02_streaming_protocol_core.md) — `streamer/V5.1.3` 核心、定制 WebRTC、`soac` 信令与 5 条 DataChannel
- [`04_gv_pb_schema_and_rpc.md`](notes/04_gv_pb_schema_and_rpc.md) — Protobuf Schema 还原算法与 DataChannel / HTTP 双轨 RPC 机制
- [`05_control_channel_and_libinput.md`](notes/05_control_channel_and_libinput.md) — 控制通道、`"PCK"` KCP + CM256 RS-FEC 前向纠错与跨平台键鼠手柄输入矩阵
- [`06_terminal_filetransfer_cloudpc.md`](notes/06_terminal_filetransfer_cloudpc.md) — 16 字节 `"TERM"` 远程终端协议、200 KiB 滑动窗口文件断点续传与 MuMu 多开控制
- [`08_p2p_quic_and_media_pipeline.md`](notes/08_p2p_quic_and_media_pipeline.md) — `ngtcp2` BBR P2P QUIC 单端口分流、硬件解码与 Metal `4:2:0` 着色器还原
- [`14_ngpush_niepush_and_soac_signaling.md`](notes/14_ngpush_niepush_and_soac_signaling.md) — 10 字节 `NiePush` 推送帧、29 个网关类型与 `soac` `gzip_sdp` 压缩信令
- [`23_geo_detect_and_physical_network_binding.md`](notes/23_geo_detect_and_physical_network_binding.md) — `geo_detect` 三源地区探测、iOS `BindToPhysicalNetwork` 漏写 `IP_BOUND_IF` 缺陷与跨境 `900006` 信令分析

#### C. Windows 被控端服务、内核驱动与跨平台对齐
- [`11_windows_host_architecture_and_services.md`](notes/11_windows_host_architecture_and_services.md) — Windows Session-0 桌面令牌投射、`"mipc"` 签名命名管道、5 大驱动与 Rust `uuyc-mux` 终端服务
- [`12_windows_ios_protocol_and_crypto_parity.md`](notes/12_windows_ios_protocol_and_crypto_parity.md) — Windows `streamer.dll` 与 iOS 协议对齐、58 个 `DXBC` 着色器、驱动 `.sig` 验签、`.slog` 日志加密与 DPAPI
- [`13_windows_updater_mipc_and_ipc_boundaries.md`](notes/13_windows_updater_mipc_and_ipc_boundaries.md) — `Upgrade.exe` 升级验签、`"mipc"` `cmd=1..43` 消息表与 `SLOG v2` 流式压缩格式

#### D. 权限状态机、门控重放演进与跨版本自动化
- [`10_anonymized_field_journal.md`](notes/10_anonymized_field_journal.md) — 跨平台静态逆向与工具化方法论总结
- [`15_update_replay_and_subagent_discipline.md`](notes/15_update_replay_and_subagent_discipline.md) — 客户端版本更新增量审计与 PE `.pdata` 动态地址重定位规范
- [`16_controlled_host_entitlement_trust_boundary.md`](notes/16_controlled_host_entitlement_trust_boundary.md) — Windows 被控端 `ControllerUserEntitlementState` 状态机与 `fail_open` 回退机制分析
- [`17_ios_client_gate_replay.md`](notes/17_ios_client_gate_replay.md) / [`18_remaining_client_gates.md`](notes/18_remaining_client_gates.md) / [`19_unresolved_feature_gates.md`](notes/19_unresolved_feature_gates.md) — 早期 UI 位点分析与 23 项功能覆盖矩阵
- [`20_central_permission_engine_fix.md`](notes/20_central_permission_engine_fix.md) — 排除 Mixpanel 埋点误区：v2 `MemberPermissionCenter` 中央权限引擎分析
- [`21_strict_remaining_gates_audit.md`](notes/21_strict_remaining_gates_audit.md) — 全二进制严格复核：隐私屏保与文件传输横幅直查旁路记录
- [`22_windows_pc_controller_and_host_gates.md`](notes/22_windows_pc_controller_and_host_gates.md) — Windows 主控与被控共用 `client_core/entitlement` 5 处位点与签名管道边界

</details>

---

## 五、社区与致谢

本项目认可并分享于 [LINUX DO](https://linux.do/) 技术社区，欢迎在社区或通过 GitHub Issues 交流协议互操作分析、Wireshark 抓包与离线排障经验。
