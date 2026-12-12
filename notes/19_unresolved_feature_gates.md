# 19 — 23 项权益未解限制穷举与剩余可重放拒绝立即数（Phase 10 / `WI-029`）

- **分析对象**：`scratch/ipa_extract/Payload/nrd-ios-client.app/nrd-ios-client`（`4.50.1` build `213`，thin `arm64`，`cryptid=0`）
- **前置**：`notes/16`（23 项表 / 宿主 `lookup`）、`notes/17`（画质四门）、`notes/18`（仓库外四门 + 档传限速器）、`docs/METHOD.md`
- **契约**：只改成对 `mov wN, #0` → `#1`（`Rd` 保持）；禁止 NOP `b.eq`/`cbz`/`tbz`；禁止写 `samples/`

---

## 1. 穷举方法（L1）

对约束应用器 `0x10001c330` 的全部 **25** 处 `BL`，向前 28 条指令匹配

```
mov wN, #0
b   <join>
mov wN, #1
…   (ADRP/ADD/BL 字符串)
BL  0x10001c330
```

12 指令遮罩窗必须全 `__text` 唯一，或与 `__cstring` 锚点联合唯一。阶段九的 12 指令回看漏掉了应用器参数 `mov w0, #imm` 写在窗尾的调用点（超级屏 `w0=#11`、观看面板 `w0=#12`）。

`FileTransferRateLimiter` 消费路径只有 `ldrb [obj,#0x20]`（`0x1006828B4` / `0x100682908` / `0x100682B78` / `0x100682BC0`），全映像没有与该对象绑定的唯一 `mov wN,#0/#1` + `strb #0x20` 拒绝立即数。全 `__text` 此类 `strb` 有 321 处，禁止当作 VIP 门。

---

## 2. 新增 6 处可重放拒绝立即数

| 名称 | VA | 旧 | 新 | 锚点 | 对应 23 项 |
|------|----|----|----|------|------------|
| `super_screen.denied` | `0x100017420` | `13008052` `mov w19,#0` | `33008052` | `checkSuperScreenMemberPermission()` `cstring_xref_range +0x9C`（n=1） | `screen_super` (19) |
| `watch_mode.panel.denied` | `0x100017A7C` | `13008052` | `33008052` | `MemberPaywall.swift` xref `+0x118`（与既有 `watch_mode` `+0x128` 区分；窗含 `mov w0,#12`） | `viewing_mode` (21) 控制面板第二路径 |
| `virtual_key.denied` | `0x1000F820C` | `13008052` | `33008052` | `downgradeSelectedPlanIfNeeded(platform:)` xref `+0x27C`（n=1） | `keymapping` (3) |
| `picture_quality_cell.denied` | `0x100296A08` | `19008052` `mov w25,#0` | `39008052` | `Control.PictureSetting.bluray` xref `+0x150` | `screen_quality` (0) `ToolsScreenSettingView` 单元格 |
| `gamepad.denied` | `0x1003496FC` | `13008052` | `33008052` | `sendGamepadUpdateControl(model:)` xref `+0x75C`（n=1）；邻近 `GamePadControlViewModel.swift` | `device_gamepad` (6) |
| `key_mouse.denied` | `0x100357298` | `14008052` `mov w20,#0` | `34008052` | `https://adl.netease.com/d/g/uuremote/c/key_mouse_guide` xref `+0x6EC` | `device_keyboard` (4) / `device_mouse` (5) |

`uu_gate_replay.RelocationIndex`：六处 `resolve_site_candidates == [site]`。`sites.json` 现 **14** 处。

阶段九未入库的 `0x1003496FC` / `0x100357298` 现有稳定符号／URL 锚，不再因缺特性键名而搁置。

---

## 3. 23 项覆盖矩阵（iOS 主控 UI）

| ID | 键 | iOS 客户端门 | 状态 |
|---:|----|--------------|------|
| 0 | `screen_quality` | 仓库 `quality_limit` + 单元格 `picture_quality_cell` | 已入 `sites.json` |
| 1 | `screen_refresh_rate` | 仓库 | 已入 |
| 2 | `screen_custom_bitrate` | 仓库 | 已入 |
| 3 | `keymapping` | `VirtualKeyPlansManager.downgradeSelectedPlanIfNeeded` | 已入 |
| 4 | `device_keyboard` | 与键鼠引导 URL 共用 `key_mouse.denied` | 已入 |
| 5 | `device_mouse` | 同上 | 已入 |
| 6 | `device_gamepad` | `GamePadControlViewModel` | 已入 |
| 7 | `multi_window` | 无 `mov wN,#0/#1` + 应用器对；无独立 `__cstring` ADRP | 无拒绝立即数 |
| 8 | `screensaver` | `privacy_screensaver` | 已入 |
| 9 | `screen_wall` | 无成对立即数 | 无拒绝立即数 |
| 10 | `relay_connection` | 仓库外应用器 | 已入 |
| 11 | `file_transport` | `FileTransferRateLimiter` 令牌桶 | **非立即数**（见 §4） |
| 12 | `clipboard_file_transport` | 同上 + 仓库键表 ADRP | **非立即数** |
| 13 | `international_connect` | 仅字符串构造 / 配置键表 | 无拒绝立即数 |
| 14 | `multi_channel` | 无 | 无拒绝立即数 |
| 15 | `screen_true_color` | 仓库 UI 立即数 | UI 已入；硬解仍 `MTLB 4:2:0` |
| 16 | `screen_hdr` | 无 ADRP、无成对立即数 | 无拒绝立即数 |
| 17 | `screen_virtual` | 无 | 无拒绝立即数 |
| 18 | `second_screen` | 无 | 无拒绝立即数 |
| 19 | `screen_super` | `checkSuperScreenMemberPermission` | 已入 |
| 20 | `privacy_enhanced` | 仓库外应用器 | 已入 |
| 21 | `viewing_mode` | `MemberPaywall` + 控制面板第二路径 | 已入（2 处） |
| 22 | `port_mapping` | iOS 纯 Schema 节点（`notes/09`） | 无业务门 |

`ControlPanelViewModel+MemberPermission.swift` 另有 9 处 ADRP 不构成成对立即数（例如 `0x1000183AC` 以 `mov w4,#2` 打开购买页，不是 deny/allow）。

---

## 4. 仍然盖不住（结构边界，不是漏扫）

1. **真彩 4:4:4**：`MTLB @ 0x10214df28` 仅 `NV12`/`P010` `4:2:0`。
2. **RSA 控制面**：`GET /api/v1/member/entitlements` 验签不变；补丁不改 JSON。
3. **文件传输高速**：客户端令牌桶 `ldrb/cmp/b.eq` @ `0x1006828B4`（禁止 NOP）+ 宿主 `lookup(11/12)` 读主控 `entitlement_data`。`entitlement_data` 无 `__text` ADRP（Protobuf 按 tag 13 编码）。空串会让宿主 `fail_open`，本次不改发射路径。
4. **PC 主控 Qt**：`GameViewer.exe` 无 4 字节拒绝立即数。
5. **无立即数的特性**：`international_connect`、`multi_window`、`screen_wall`、`multi_channel`、`screen_hdr`、`screen_virtual`、`second_screen`、`port_mapping` — UI 读服务端 `features` JSON / `abilitys` 版本门，不是 `mov wN,#0`。
6. **HDR / 虚拟屏 / 副屏**：被控宿主对部分显示模式在 `resolveDisplayRuntimePolicy` 查表（`notes/16` §3）；iOS 无对应拒绝立即数。
