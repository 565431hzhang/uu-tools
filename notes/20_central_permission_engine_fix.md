# 20. 中央权限引擎修复与真实设备闭环（4.50.1 v2）

## 1. 实机验证根因定位：阶段八～十 14 处补丁为何失效

实机安装原 14 位点构建的 `scratch/ios_test/UU_4.50.1_gates_sideload.ipa`（非会员测试账号 `[REDACTED]`）后：
- 帧率与画质面板中的 `60 / 90 / 144 帧`、`超清 14M`、`原画 30M`、`真彩` 仍带灰色 `VIP` 角标，点击触发「免费领取 3 天 VIP / 领取后可享最高 144 帧率」。
- 「我的」Tab 仍显示灰色 `VIP` 与「开通会员 解锁远控新体验」。

对 `nrd-ios-client`（`4.50.1` build `213`，`cryptid=0`）重新进行 `r2`/Capstone 控制流核查，确认 **2 项根因**：
1. **`sym.func.10001c330` 不是「UI 约束应用器」，而是纯 Mixpanel 埋点日志函数**：该函数唯一职责是调用 `sym.func.1001b0cec("paid_feature_auth_result", ...)` 上报事件（`w4 == 0` 报 `"vip_allowed"`，`w4 == 1` 报 `"allowed_limited_free"`）。此前 `scripts/sites.json` 的 14 处 `mov wN, #0 -> #1` 全部位于 `bl 0x10001c330` 之前的埋点参数准备块，真实鉴权分支早已决定，故对 UI 角标、点击门控与远控策略均无任何效果。
2. **`Mine` Tab 展示与功能门控解耦**：「我的」页由账号订阅资料模型驱动（`MineHeadCell` `0x100818100`、`MineMemberCardCell` `0x10081e500`、`MineMemberCardCellModel` `0x10023ad00`），仅属会员档案外观展示；全部远控功能门控实际集中于 `MemberPermissionCenter` 与 `FileTransferRateLimiter`。

## 2. 真实中央权限引擎与 8 处重写位点

| 位点名 | VA | 字节 | 作用与寄存器/ABI 依据 |
|--------|----|------|----------------------|
| `MemberPermissionCenter.checkFeature.allow_all` | `0x1000164cc` | 20B | `mov x0, #0; mov x1, #0x100; movk x1, #0x200, lsl #16; movk x1, #1, lsl #32; ret`。直接返回 `(0, 0x1_0200_0100)`（`bit32=1` 已授权、`badgeType=2` 无角标、`isLimitedFree=0`、`bits[8..15]=1`、`bits[0..7]\|x0=0`），覆盖全二进制 **34 处调用点**（`screen_custom_bitrate` / `screen_true_color` / `keymapping` / `device_gamepad` / `device_keyboard` / `device_mouse` / `screensaver` / `privacy_enhanced` / `screen_super` / `viewing_mode` / `relay_connection` 等）。 |
| `MemberPermissionCenter.resolveOptionStatuses.skip_lookup` | `0x100016130` | 12B | `mov x27, #0; mov x28, #0; b 0x100016210`。跳过登录与权益表查找并安全清零清理寄存器，直接进入 `optionsArray` 循环。`0x100016104` 被 `0x100016a7c`（`screen_refresh_rate` 30/60/90/144fps）与 `0x100016ea0`（`screen_quality` general/hd/bluray）专有调用。 |
| `MemberPermissionCenter.resolveOptionStatuses.nonempty_dict` | `0x100016248` | 8B | `mov x8, #1; b 0x100016250`。跳过 `[x28 + 0x10]` 空字典守卫（`x28 == 0`），避免解引用空指针并确保每个选项进入后续填充。 |
| `MemberPermissionCenter.resolveOptionStatuses.skip_dict_find` | `0x100016268` | 12B | `str xzr, [sp, #0x18]; str wzr, [sp, #0x24]; b 0x100016280`。保留 `0x100016264` key `retain`，在调用 `0x1000476dc`（对 nil `x28` 查找会崩溃）前跳过查询并清零输出字段源值。 |
| `MemberPermissionCenter.resolveOptionStatuses.force_allowed` | `0x100016280` | 20B | `mov w26, #1; mov w8, #2; mov w0, #1; stp w8, w0, [sp, #0x10]; b 0x1000162c8`。写入 `w26=1`（通过 `0x10029602c` `bits[8..15]==0x100` 判断）、`badgeType=2`（`0x10029436c` 无角标）、`isAllowed=1`，配合 `x13=0, w12=0` 令 `isLimitedFree=0` 并正常写入结果字典。 |
| `FileTransferRateLimiter.unlimited` | `0x100231934` | 12B | `mov x0, #0; mov w1, #1; ret`。直接在限速器配置读取器头部返回 `UNLIMITED` 状态 `(0, 1)`，避免 NOP `0x1006828b4` 处的 `b.eq`。 |
| `MemberPermissionCenter.exportEntitlementPayload.empty_failopen` | `0x10000c790` | 4B | `b 0x10000c900`。在 `0x10000c78c` 正常释放 `x20` 后跳至时间戳分支返回 `("", server_time)`，使 `ConnectOptions` (Tag 13) / `UserEntitlementSyncRequest` (Tag 30) 在 Windows 被控端 `GameViewerServer.exe` 上命中 `empty_data -> fallbackToBuiltInFree`（`fail_open`，见 `notes/16`）。 |
| `PaidFeatureBadgeView.makeBadge.none` | `0x100025550` | 8B | `mov x0, #0; ret`。`0x100025550` 全二进制唯一调用点为 `ToolsScreenSettingView` 开关行徽标构造器 `0x100293e84`，直接返回 `nil` 隐藏开关行残留 `VIP` 胶囊。 |

## 3. 遗留硬件与外观边界

- **真彩 `ChromaFormat_444`**：仍受 iOS `MTLB @ 0x10214df28` 仅实现 SDR `NV12`/`P010` `4:2:0` 着色器限制；UI 开关与策略检查虽已放开，客户端硬解渲染上限仍为 `4:2:0`。
- **「我的」Tab 外观**：账号订阅卡片由服务器会员资料字段驱动（非权限判决逻辑），保留原状且不影响远控会话内功能使用。
