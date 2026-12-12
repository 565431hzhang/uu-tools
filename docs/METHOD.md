# 客户端门控位点定位与信任边界复现方法（iOS `4.50.1` / Windows `4.50.0`）

- **对照基线**：`samples/UU_4.50.1_decrypted.ipa`（需用户自备已脱壳 `cryptid=0` 样本，`Payload/nrd-ios-client.app/nrd-ios-client`）
- **被控宿主对照**：Windows `GameViewerServer.exe` / `GameViewer.exe` `4.50.0.6652`（详见 [`notes/16`](../notes/16_controlled_host_entitlement_trust_boundary.md) 与 [`notes/22`](../notes/22_windows_pc_controller_and_host_gates.md)）
- **位点配置清单**：iOS `scripts/sites.json`（**11 处**）+ Windows `scripts/win_sites.json`（**5 处**）
- **隔离实验输出**：`scratch/ios_test/UU_4.50.1_gates_sideload.ipa`（仅允许写入 `scratch/`，严禁修改 `samples/`）

---

## 1. 研究背景：中央权限引擎与客户端/宿主信任边界

静态逆向与本地验证表明，UU 远程的控制面会员权益以 `GET /api/v1/member/entitlements`（下行 `RSA-2048` 响应验签 + Keychain `AES-GCM` AAD 缓存，见 [`notes/07`](../notes/07_deeplink_rpc_and_storage_internals.md)）为数据源。同时，被控宿主 `GameViewerServer.exe` 对显式 `FpsSettingRequest` 与非 Auto `VideoQualitySettingReqeust` 不查询 `ControllerUserEntitlementState`，并在收到空权益同步负载时回退至 `empty_data -> built_in_free`（`fail_open`，见 [`notes/16`](../notes/16_controlled_host_entitlement_trust_boundary.md) §3）。

早期对多特性调度器 `0x10001a484` 及 `BL 0x10001c330` 周边立即数的修改仅影响了 Mixpanel `paid_feature_auth_result` 埋点上报参数，并未改变真实的权限判定路径。进一步控制流审计定位出 `MemberPermissionCenter` 中央权限引擎，以及 2 条绕过 `MemberPermissionCenter.checkFeature` 的仓库直查旁路（隐私屏保 `MemberScreensaverEntitlement` 与文件传输限速提示 `FileTransferViewModel.isSpeedLimited`）。当前 `scripts/sites.json` 共记录 **11 处**确定性实验位点（详见 [`notes/20`](../notes/20_central_permission_engine_fix.md) 与 [`notes/21`](../notes/21_strict_remaining_gates_audit.md)）：

| # | 位点名称 (`scripts/sites.json`) | VA | 大小 | 指令语义与覆盖路径 |
|---|---------------------------------|----|-----:|-------------------|
| 1 | `MemberPermissionCenter.checkFeature.allow_all` | `0x1000164CC` | 20B | 返回 `(0, 0x1_0200_0100)`，覆盖 34 处功能与角标检查（自定义码率、真彩开关、键位、手柄、键鼠、屏保上传二阶检查、`privacy_enhanced`、超级屏 `super_screen`、观看模式、`relay_connection` 等） |
| 2 | `MemberPermissionCenter.resolveOptionStatuses.skip_lookup` | `0x100016130` | 20B | 跳过 `screen_refresh_rate` / `screen_quality` 空或免费权益早退分支 |
| 3 | `MemberPermissionCenter.resolveOptionStatuses.nonempty_dict` | `0x100016248` | 4B | 跳过空字典前置守卫并进入选项状态遍历循环 |
| 4 | `MemberPermissionCenter.resolveOptionStatuses.skip_dict_find` | `0x100016268` | 16B | 跳过逐项白名单键值查找，避免空字典解引用 |
| 5 | `MemberPermissionCenter.resolveOptionStatuses.force_allowed` | `0x100016280` | 12B | 对帧率与画质选项统一写入 `isAllowed=1, badgeType=2, isLimitedFree=0` |
| 6 | `FileTransferRateLimiter.unlimited` | `0x100231934` | 12B | 配置读取器直接返回 `UNLIMITED` `(0, 1)`，避免直接修改 `0x1006828B4` 循环内 `b.eq` |
| 7 | `MemberPermissionCenter.exportEntitlementPayload.empty_failopen` | `0x10000C790` | 4B | 释放临时对象后跳至 `0x10000C900` 返回空串与时间戳，用于验证被控宿主 `fail_open` 行为 |
| 8 | `PaidFeatureBadgeView.makeBadge.none` | `0x100025550` | 8B | 返回 `nil`，隐藏设置面板开关行角标 |
| 9 | `MemberScreensaverEntitlement.presetStatus` | `0x100025BC4` | 8B | 直查旁路 #1：返回 `0`，统一预设屏保状态并跳过 `'隐私屏保 - 会员降档'` 回退逻辑 |
| 10 | `MemberScreensaverEntitlement.customStatusZero` | `0x1000261A4` | 4B | 直查旁路 #1b：`orr w1, ... -> mov w1, #0`（保持 `Rd`），将 `allowCustomStatus` 置零 |
| 11 | `FileTransferViewModel.isSpeedLimited` | `0x100231CF8` | 8B | 直查旁路 #2：返回 `0`，关闭文件传输页限速提示横幅与高度占位 |

---

## 2. 实验验证流程（iOS 与 Windows 对照重放）

> **前提**：请先在本地自备已脱壳（`cryptid=0`）的 iOS `.ipa` 或已解包的 Windows 安装文件，并核对 [`samples/README.md`](../samples/README.md) 中的 SHA-256 校验和。

```bash
# 1. iOS：先核验 11 处位点与期望字节（退出码 0 方可继续）
python -B scripts/uu_gate_replay.py --ipa samples/UU_4.50.1_decrypted.ipa

# 2. iOS：生成清理嵌套 SC_Info 与未链接空壳 StreamerCore 的实验 IPA（仅写入 scratch/）
python -B scripts/patch_ios_gates.py --ipa samples/UU_4.50.1_decrypted.ipa --clean-sideload --out scratch/ios_test/UU_4.50.1_gates_sideload.ipa

# 3. iOS：确定性回验 11/11 位点已就位
python -B scripts/uu_gate_replay.py --ipa scratch/ios_test/UU_4.50.1_gates_sideload.ipa --verify-patched

# 4. Windows 对照端（5 处 x86_64 位点；--win-dir 支持 7-Zip 解包目录 `scratch/win_extract` 或本机已安装目录，自动探测 `$_38_`/`bin`）：
python -B scripts/uu_win_gate_replay.py --win-dir scratch/win_extract --emit-frida scratch/win_test/frida_win_gates.js

# 5. 在管理员终端用 Frida 附加到运行中的 Windows 进程（保留磁盘 `"mipc"` WinVerifyTrust 签名）
frida -n GameViewer.exe -l scratch/win_test/frida_win_gates.js
frida -n GameViewerServer.exe -l scratch/win_test/frida_win_gates.js
```

输出产物默认位于 `scratch/ios_test/` 与 `scratch/win_test/`；自持设备重签与可选 `FridaGadget` 注入由 `scripts/prepare_ios_test_ipa.py` 完成。

---

## 3. 硬件、密码学与云端信令边界（不可仅靠客户端改变的约束）

- **真彩 `ChromaFormat_444` 硬解边界**：iOS `4.50.1` 唯一内嵌 `MTLB @ 0x10214df28` 仅实现了 SDR `NV12`/`P010` `4:2:0` 双平面着色器；客户端能力列表与硬件管线并不支持 `4:4:4` 硬解（见 [`notes/08`](../notes/08_p2p_quic_and_media_pipeline.md)）。
- **控制面响应验签与身份分离**：`RSAResponseSignatureVerifier` 仍校验 `/api/v1/member/entitlements` 下行 RSA-2048 签名；实验脚本不伪造 `UserManager.isVip`（`0x100404760`）或服务端拒载回调 `didRequireMember`（`0x1000296e4`）。
- **文件传输限速器分支保护**：`FileTransferRateLimiter` 在 `0x1006828B4` 通过对象标志 `[x22,#0x20]`（`ldrb/cmp/b.eq`）判断限速，严禁直接 NOP 该 `b.eq`；统一通过位点 #6（`0x100231934`）处理。
- **Windows 端管道签名边界**：`GameViewer.exe`（23 项表位于 RVA `0x41A2830`）与 `GameViewerServer.exe` 间的 `"mipc"` 命名管道强制校验 `WinVerifyTrust` 签名，直接修改磁盘 PE 会破坏签名；因此实验验证采用运行时内存脚本 `scratch/win_test/frida_win_gates.js`（见 [`notes/22`](../notes/22_windows_pc_controller_and_host_gates.md)）。
- **云端跨境信令裁决（`international_connect`）**：`code: 900006 -> error 2028` 由云端 `soac` 信令根据双端 GeoIP 裁决，且 iOS `BindToPhysicalNetwork`（`0x1014f0000`）因缺失 `IP_BOUND_IF` 在蜂窝 + 代理隧道下无法绕过虚拟网卡路由（详见 [`notes/23`](../notes/23_geo_detect_and_physical_network_binding.md)）。

---

## 4. 附录：v1 历史探索与 Mixpanel 埋点误区（14 处 `Rd` 保持立即数，已由 v2 替代）

> **研究记录**：以下早期（阶段八～十）定位的 14 处 `mov wN, #0 -> mov wN, #1` 位于 `MemberEntitlementsRepository`（`0x10001a484`）及各模块 `BL 0x10001c330` 调用点。后续实证确认 `0x10001c330` 实为 Mixpanel `paid_feature_auth_result` 埋点函数，这 14 处仅作历史锚点对照保留，**已被第 1 节 v2 的 11 处方案取代**（详见 [`notes/17`](../notes/17_ios_client_gate_replay.md)、[`notes/18`](../notes/18_remaining_client_gates.md)、[`notes/19`](../notes/19_unresolved_feature_gates.md) 与 [`notes/20`](../notes/20_central_permission_engine_fix.md)）。

| 历史名称（v1 已弃用） | VA | 旧 (`mov wN, #0`) | 新 (`mov wN, #1`) |
|-----------------------|----|-------------------|-------------------|
| `refresh_rate.denied` | `0x10001A558` | `18008052` | `38008052` |
| `true_color.denied` | `0x10001A680` | `16008052` | `36008052` |
| `custom_bitrate.denied` | `0x10001A78C` | `13008052` | `33008052` |
| `quality_limit.denied` | `0x10001A81C` | `13008052` | `33008052` |
| `privacy_enhanced.denied` | `0x100342704` | `13008052` | `33008052` |
| `relay_connection.denied` | `0x100304558` | `18008052` | `38008052` |
| `privacy_screensaver.denied` | `0x1006CAB60` | `14008052` | `34008052` |
| `watch_mode.denied` | `0x100B2C71C` | `13008052` | `33008052` |
| `super_screen.denied` | `0x100017420` | `13008052` | `33008052` |
| `watch_mode.panel.denied` | `0x100017A7C` | `13008052` | `33008052` |
| `virtual_key.denied` | `0x1000F820C` | `13008052` | `33008052` |
| `picture_quality_cell.denied` | `0x100296A08` | `19008052` | `39008052` |
| `gamepad.denied` | `0x1003496FC` | `13008052` | `33008052` |
| `key_mouse.denied` | `0x100357298` | `14008052` | `34008052` |
