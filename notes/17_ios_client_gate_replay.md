# 17 — iOS `MemberEntitlementsRepository` 画质 VIP UI 拒绝立即数与客户端门重放（Phase 8 / `WI-027`）

- **分析对象**：`scratch/ipa_extract/Payload/nrd-ios-client.app/nrd-ios-client`（`4.50.1` build `213`，thin `arm64`，`cryptid=0`）
- **方法与脚本**：`docs/METHOD.md`、`docs/UPDATE-REPLAY.md`、`scripts/sites.json`、`scripts/uu_gate_replay.py`、`scripts/patch_ios_gates.py`、`scripts/macho.py`
- **前置**：`notes/07`（RSA-2048 + AES-GCM 缓存）、`notes/16`（Windows 宿主 fail-open / 显式 FPS 与非 Auto 画质不查 entitlement）

## 1. L1 位点（入口对齐反汇编）

调度函数 `sym.func.10001a484`（r2 `af` 边界 `0x10001a484`–`0x10001aa4c`，r2 标注 `MemberEntitlementsRepository`）。空特性路径把 `mov wN, #0` 送入 `0x10001c330` 约束应用器；已授权路径使用同寄存器的 `mov wN, #1`。

| 位点 | VA | 旧指令 | 新指令 | 邻近 `__cstring` |
|------|----|--------|--------|------------------|
| refresh_rate.denied | `0x10001A558` | `mov w24, #0` `18008052` | `mov w24, #1` `38008052` | `screen_refresh_rate` xref `0x10001A588` |
| true_color.denied | `0x10001A680` | `mov w22, #0` `16008052` | `mov w22, #1` `36008052` | `screen_true_color` xref `0x10001A688` |
| custom_bitrate.denied | `0x10001A78C` | `mov w19, #0` `13008052` | `mov w19, #1` `33008052` | `screen_custom_bitrate` xref `0x10001A830` |
| quality_limit.denied | `0x10001A81C` | `mov w19, #0` `13008052` | `mov w19, #1` `33008052` | 同块 `screen_custom_bitrate` xref `+0x14` |

12 指令遮罩窗在全 `__TEXT.__text`（`0x203f380`）各仅 1 处命中（`scratch/gen_sites.py`）。

## 2. 与被控宿主的分工

显式 `FpsSettingRequest`（Tag 3）与非 Auto `VideoQualitySettingReqeust`（Tag 4）在 `GameViewerServer.exe` 不查询 `ControllerUserEntitlementState::lookup`。打开 iOS UI 后门控后，主控端可发出这些 RPC，宿主只做显示器/编码器钳制。

`screen_true_color` UI 立即数可被改写，但 `MTLB @ 0x10214df28` 仍只有 `NV12`/`P010` `4:2:0`，`ConnectOptions.decoder_cap_list` 不上报 `ChromaFormat_444`。

## 3. 停机门

- `cryptid != 0`、非 thin `arm64`：`macho.parse_segments` / `patch_blob` 拒绝
- `uu_gate_replay.py` 退出 `2`：禁止沿用旧 VA
- `patch_ios_gates.py` 拒绝任何 `samples/` 输出路径
- `macho.validate_sites_config` 拒绝 4-byte `b` stub、Swift `_modify` prologue stub、`CBZ→NOP`、`MOV` `Rd` 错配

仓库外剩余门见 `notes/18_remaining_client_gates.md` 与 `notes/19_unresolved_feature_gates.md`（`sites.json` 现为 14 处拒绝立即数）。
