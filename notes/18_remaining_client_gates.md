# 18 — 剩余 iOS 客户端门、文件传输限速器与 PC 主控 Qt UI（Phase 9 / `WI-028`）

- **分析对象**：
  - iOS：`scratch/ipa_extract/Payload/nrd-ios-client.app/nrd-ios-client`（`4.50.1` build `213`，thin `arm64`，`cryptid=0`）
  - PC 主控：`scratch/win_extract/$_38_/GameViewer.exe`（`79,692,280` B，`ImageBase = 0x140000000`）
- **前置**：`notes/16`（宿主 `lookup` 矩阵 / `fail_open`）、`notes/17`（画质四门）、`docs/METHOD.md`
- **工具**：同一套 `scripts/sites.json` + `uu_gate_replay.py` + `patch_ios_gates.py`（禁止写 `samples/`）

---

## 1. 阶段八之后还锁什么

画质四门只改 `MemberEntitlementsRepository`（`0x10001a484`）里四条 `mov wN, #0`。权威源仍是 `GET /api/v1/member/entitlements`（RSA-2048 + Keychain AES-GCM）。建连时 iOS 仍把这份免费档 JSON 放进 `ConnectOptions.entitlement_data`（Tag 13）。

`PictureSetting` 经 `0x10001aad0`（仅 4 处 `BL`：`0x100018234` / `0x100018324` / `0x1002941a4` / `0x100295c18`）读已被补丁的仓库，**不是第二套画质立即数**。`0x100295c3c` 的 `mov w24, #0` 是见证失败回退，仓库放行后走不到。

约束应用器 `0x10001c330` 在仓库外还有额外 `BL`。其中可重放的是「成对 `mov wN, #0` / `#1` + `BL` 应用器」且 12 指令遮罩窗全 `__text` 唯一命中的位点。

---

## 2. 新增可重放拒绝立即数（L1）

与阶段八相同契约：只改 `Rd` 保持的 `mov wN, #0` → `#1`，禁止 stub 调度器、禁止 NOP `cbz`/`tbz`。

| 名称 | VA | 旧 | 新 | 锚点 |
|------|----|----|----|------|
| `privacy_enhanced.denied` | `0x100342704` | `13008052` `mov w19, #0` | `33008052` | `privacy_enhanced` xref `0x100342FBC`（`+0x8B8`） |
| `relay_connection.denied` | `0x100304558` | `18008052` `mov w24, #0` | `38008052` | `relay_connection` xref `0x100304B10`（`+0x5B8`）；邻近 `handleManualTransferAction(isOn:)` |
| `privacy_screensaver.denied` | `0x1006CAB60` | `14008052` `mov w20, #0` | `34008052` | `nrd_ios_client/PrivacyScreensaverViewController.swift` xref `0x1006CADBC`（`+0x25C`）；日志「未命中会员权益，弹付费引导」 |
| `watch_mode.denied` | `0x100B2C71C` | `13008052` `mov w19, #0` | `33008052` | `nrd_ios_client/MemberPaywall.swift` xref `0x100B2C844`（`+0x128`）；`checkWatchModeMemberPermission()` |

`uu_gate_replay.RelocationIndex.scan_sig_vas`：前三处遮罩窗 1 命中；观看来源路径字符串有多处 xref，但 **sig + xref_offset 联合解析仍唯一**（`resolve_site_candidates = [site]`）。

阶段九当时未入库、阶段十已补锚点（见 `notes/19_unresolved_feature_gates.md`）：

| VA | 阶段九观测 | 阶段十 |
|----|------------|--------|
| `0x1003496FC` | 邻近 `MemberPaywall.swift` / `present(...)`，应用器 `w0=#5` | `gamepad.denied`（`sendGamepadUpdateControl`） |
| `0x100357298` | 邻近键鼠引导 | `key_mouse.denied`（`key_mouse_guide` URL） |

仍无拒绝立即数：

| VA | 观测 | 原因 |
|----|------|------|
| `0x1000242CC` / `0x100568D40` | `international_connect` ADRP | 前者是字符串构造；后者在 `signaling_server` / `publisher_device_id` 配置键表里，**没有** `mov wN, #0/#1` 对 |
| `0x100044xxx` 簇 | 各特性键小函数 `ret` | Swift 字符串仓库，不是 UI 门 |

---

## 3. 文件传输限速（无拒绝立即数）

`file_transport` / `clipboard_file_transport` **没有** 仓库外 ADRP 引用。客户端限速是 `FileTransferRateLimiter` 令牌桶（`notes/06`）：

```
0x1006828B4  ldrb w8, [x22, #0x20]
0x1006828B8  cmp  w8, #1
0x1006828BC  b.eq 0x1006823A8          ; 标志==1 → 放行（跳过等待）
0x1006828C0  ldr  d0, [x22, #0x18]     ; rate: Double
0x1006828C4  fcmp d0, #0.0
0x1006828C8  b.le 0x1006823A8          ; rate<=0 / 空 → 放行
```

日志 xref：`会员权益 - 文件传输限速 - 等待` `0x1006833AC`、`…放行` `0x100683520`（对应截图里被写成 `0x18…` 的 iOS VA `0x1006833AC` / `0x100683520`）。

这是 `b.cond` / 对象字段，不是 `mov wN, #0`。**禁止 NOP `tbz`/`b.eq`。** 宿主侧仍 `lookup(ID 11/12)` 读主控送来的免费档 JSON。要让宿主 `fail_open` 需要改 `entitlement_data` 发射（本次未做）。

---

## 4. `GameViewer.exe`（PC 主控 Qt）

| 项 | L1 |
|----|-----|
| 23 项特性表 | `.rdata` RVA `0x41A2830`，VA `0x1441A2830`，fileoff `0x41A1230`，键序与宿主 `0x1825170` 相同（截图 `0x4142830` 为笔误） |
| `mapFeatureKeyToId` | RIP-LEA 表 `0x16DBF8F` / `0x16DC030` |
| `built_in_free` | LEA `0x106CB12`，`.pdata` `0x106C9C0..0x106CC0B`（日志助手，不是宿主那份 3KiB `updateFromJson`） |
| `/api/v1/member/entitlements` | 1 处 NUL 串，**0** 处 RIP-LEA（与宿主未引用 REST 同类） |
| Qt 文案 | UTF-16 `VIP`×34、`会员`×20、`真彩`×19；QString 目录约 `RVA 0x47DB268` 起（「该功能属于会员专属权益」「开通会员后可使用」） |
| UTF-16 `VIP\0` | **0** 处 `.text` RIP-LEA |

PC 当主控时的 VIP 锁在 Qt 付费文案 + 同一份 23 项 JSON 客户端，**不是** ARM64 `mov wN, #0`。本次不把 PE 立即数写进 `sites.json`。

---

## 5. 仍然盖不住

1. **真彩 4:4:4**：`MTLB @ 0x10214df28` 只有 `NV12`/`P010` `4:2:0`。
2. **RSA 控制面**：伪造 `/api/v1/member/entitlements` 仍会被拒绝；补丁不改 JSON。
3. **文件传输高速**：客户端令牌桶 + 宿主 `lookup(11/12)`。
4. **PC 主控 Qt UI**：无唯一 4 字节拒绝立即数。
5. **`international_connect`**：无拒绝立即数。
6. **HDR / 键位 / 多窗口等**：多数键只有仓库 getter，UI 读服务端 `features` JSON。
