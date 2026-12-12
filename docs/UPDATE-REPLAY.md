# 跨版本位点核验与增量重放指南（iOS & Windows）

核心原则：**先通过特征码与反汇编锚点自动审计新版本二进制是否变更底层逻辑，切勿直接套用旧版本地址。**

---

## 一、iOS 端（新版 `.ipa` 锚点核验与重放）

前提：待分析的新版 `.ipa` 必须为**已脱壳**的 thin `arm64` 包（`LC_ENCRYPTION_INFO_64.cryptid = 0`）。

### 第一步：运行静态位点核验

```bash
python -B scripts/uu_gate_replay.py --ipa samples/<new-version>.ipa
```

根据命令返回的**退出码（Exit Code）**采取对应动作：

| 退出码 | 状态含义 | 处置方式 |
|:---:|---|---|
| **`0`** | **完全一致**（11 处地址与原始指令全部匹配） | 可直接进入第二步生成局部实验包 |
| **`3`** | **地址平移（`VA SLID`）**：指令模式与字符串交叉引用一致，但函数因重新编译发生偏移；脚本已通过掩码特征唯一重定位新地址 | 先更新配置文件：<br>`python -B scripts/uu_gate_replay.py --ipa samples/<new-version>.ipa --update-sites`<br>再进入第二步 |
| **`2`** | **逻辑变更（`METHOD CHANGED`）** 或样本未脱壳 | 脚本主动终止以防破坏二进制控制流，请参照下方「第三节：逻辑变更排查表」重新核对 |

### 第二步：生成隔离实验包并二次回验

```bash
# 仅写入 scratch/ 隔离目录，同时移除嵌套 SC_Info 与未链接空壳 StreamerCore
python -B scripts/patch_ios_gates.py --ipa samples/<new-version>.ipa --clean-sideload --out scratch/ios_test/UU_new_gates_sideload.ipa

# 确定性核验 11/11 位点写入完整且跳转桩未受损（退出码 0）
python -B scripts/uu_gate_replay.py --ipa scratch/ios_test/UU_new_gates_sideload.ipa --verify-patched
```

---

## 二、Windows 端（新版客户端增量审计与重放）

将自备的新版 Windows 安装包静态解包至 `scratch/` 下的独立版本目录后执行：

```bash
python -B scripts/uu_win_gate_replay.py --win-dir scratch/<unpacked-win-dir> --emit-frida scratch/win_test/frida_win_gates.js
```

- 退出码为 **`0`**：位点完全一致，已直接导出新版 `frida_win_gates.js`。
- 退出码为 **`3`（`RVA SLID`）**：追加 `--update-sites` 自动更新 `scripts/win_sites.json` 后重新导出。
- 若需同步核对 `gv_pb` Protobuf Schema 是否增删字段、校验组件 SHA-256 或更新通用观测脚本 `frida_uu_observer.js` 的 `.pdata` 偏移，可运行：

```bash
python -B scripts/uu_update_replay.py audit --baseline notes/baseline_v450_anchors.json --ios-app scratch/<ios-app> --win-dir scratch/<win-dir> --out scratch/update_audit.json
```

---

## 三、退出码 `2` 排查速查表（底层逻辑改版场景）

| 观测现象 | 可能原因 | 分析定位方向 |
|---|---|---|
| `checkFeature` 或 `resolveOptionStatuses` 报 `CHANGED` | `MemberPermissionCenter.swift` 返回值位域或签名变更 | 对照 [`notes/20`](../notes/20_central_permission_engine_fix.md) 核查返回元组的 `isAllowed` / `badgeType` 位域偏移 |
| 部分界面仍独立校验权限 | 新增或调整了绕过中央引擎的仓库直查路径 | 搜索对应底层读取函数的直接 `BL` 调用（参考 [`notes/21`](../notes/21_strict_remaining_gates_audit.md)） |
| 控制端策略变更但被控宿主拒绝 | `GameViewerServer.exe` `ControllerUserEntitlementState` 回退逻辑修改 | 对照 [`notes/16`](../notes/16_controlled_host_entitlement_trust_boundary.md) 与 [`notes/22`](../notes/22_windows_pc_controller_and_host_gates.md) 检查空负载 `fail_open` 分支 |
| iOS 端真彩开关状态改变但画面仍为 `4:2:0` | iOS `MTLB` 着色器仍仅实现 `NV12`/`P010` 管线 | 属官方渲染着色器硬编码边界，与门控位点无关 |

---

## 四、非破坏性与安全红线

1. **禁止修改未脱壳镜像**：`cryptid != 0` 的 FairPlay 加密包无法直接解析或打补丁。
2. **禁止覆写 `samples/`**：所有提取物与实验产物必须落盘至 `scratch/`。
3. **禁止误改埋点与身份标识**：不得修改 Mixpanel 埋点函数（`0x10001c330`）、`UserManager.isVip` 或服务端响应验签回调。
4. **禁止将受版权保护的二进制或私钥纳入版本库**：始终保持 `.ipa`、`.exe`、`.dll`、`.sys`、`.p12`、`.mobileprovision` 等受 `.gitignore` 忽略。
