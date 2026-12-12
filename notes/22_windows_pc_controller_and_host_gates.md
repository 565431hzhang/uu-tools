# Windows 桌面端（`GameViewer.exe` 主控 + `GameViewerServer.exe` 被控 `v4.50.0`）中央權益引擎與修補工具鏈

基線樣本：`samples/uuyc_4.50.0.exe`（NSIS-3 解包於 `scratch/win_extract/$_38_/`），PE64 `x86_64`（`ImageBase = 0x140000000`）。

---

## 1. L1 靜態架構結論：`GameViewer.exe` 與 `GameViewerServer.exe` 共用 C++ `client_core/entitlement`

1. **`GameViewer.exe`（`79.6 MB` PC Qt5 主控端）**：
   - `.rdata` 含完整 23 項特性表（RVA `0x41a2830`），主查表與內建回退來自 `src\client_core\entitlement\built_in_free_*`。
   - 所有權益檢查集中匯入 `entitlement_lookup_memory`（`0x14106c200`，由跳板 `0x1400cf35b` 轉發 7 處呼叫）：
     - 先查服務端下發的 `std::map`（`[r14 + 0x1f0]`）；若無或失敗，於 `0x14106c251` 跳至 `0x14106c6f5` → `0x14106c800: call 0x14106bae0` → `0x1412499c0` → `0x1416dd020`（`built_in_free` 6 分支規則構建器）。
   - `0x1416dd020` 內部含 **Branch 3**（`0x1416dd1c8`），對免授權基礎鍵鼠項直接寫入：
     `[rbx] = 1`（`allowed = 1`）、`[rbx + 4] = 1`、`[rbx + 0x40] = 0`（`has_constraint = false`）、`[rbx + 0xa0] = 1`（`fallback_policy = 1`）。
   - 跨端同步發包器 `user_entitlement_sync_snapshot`（`0x14106c9d0`）於 `0x14106ca37` 檢查 `hasServerEntitlements()`；若走 `false` 分支（`0x14106ca46`）則設 `r14b = 0` 並將 `[snapshot + 0xa0]` 置空。建連路徑 `user_entitlement_connect`（`0x14096b229`）與週期同步路徑共用該快照欄位，故兩者同步送出空負載觸發普通 PC 被控端 `fail_open`。
   - 註：連向雲電腦（CloudPC）設備時，`GameViewer.exe` 另走獨立的 7 分支規則表 `src\client_core\entitlement\built_in_cloud_free_entitlements.cpp`（`0x141249630`，跳轉表 `0x1412498c0`），與普通 PC `built_in_free`（`0x1416dd020`）分離。

2. **`GameViewerServer.exe`（`34.6 MB` PC 被控宿主端）**：
   - 鏡像同一套 `built_in_free` 6 分支構建器（`0x140af7ab0`，內部 Branch 3 在 `0x140af7c58`）。
   - `ControllerUserEntitlementState`（`0x140440d30..0x140442ee4`）在 `0x140440d92` 判斷非預設分支時才解析遠端控制者傳來的授權負載；否則落入 `0x140440e07`（同 `allowed = 1, has_constraint = 0`）。
   - 原生 `built_in_free` 預設把索引 `11`（`file_transport`）與 `12`（`clipboard_file_transport`）路由進 `branch 2 @ 0x140af7c00`，導致 `0x1404965d9`（`file_rate_limit result=synced direction=download feature_key=file_transport`）對「電腦 → 手機」下載產生速率限制；導入 Branch 3 後一併解除。

---

## 2. 5 處 Windows PE64 重放位點（`scripts/win_sites.json`）

| 目標模組 | 位點名 | RVA (`4.50.0`) | 原指令 | 補丁後 | 效果 |
|---|---|---|---|---|---|
| `GameViewer.exe` | `GameViewer.entitlement_lookup.skip_server_map` | `0x106c251` | `je 0x14106c6f5` (`0f849e040000`) | `jmp 0x14106c6f5; nop` (`e99f04000090`) | 略過服務端免費檔 `std::map`，直落 `built_in_free` |
| `GameViewer.exe` | `GameViewer.built_in_free.allow_all` | `0x16dd063` | `cmp edx, 0x17; ja ...` (`83fa177746`) | `jmp 0x1416dd1c8` (`e960010000`) | 跳入內部 Branch 3，全部 24 項特徵回傳 `allowed=1, has_constraint=0` |
| `GameViewer.exe` | `GameViewer.user_entitlement_sync_snapshot.empty_failopen` | `0x106ca37` | `je 0x14106ca46` (`740d`) | `jmp 0x14106ca46` (`eb0d`) | PC 主控連向遠端 PC 被控端時同步送出空負載觸發 `fail_open` |
| `GameViewerServer.exe` | `GameViewerServer.built_in_free.allow_all` | `0xaf7af3` | `cmp edx, 0x17; ja ...` (`83fa177746`) | `jmp 0x140af7c58` (`e960010000`) | 跳入內部 Branch 3，放行全部 24 項（含 `PC → 手機` `file_rate_limit` 下載限速） |
| `GameViewerServer.exe` | `GameViewerServer.controller_entitlement_lookup.force_failopen` | `0x440d92` | `jne 0x140440e31` (`0f8599000000`) | `6x nop` (`909090909090`) | 直接走 `0x140440e07` 無限制區塊，即使遇未打補丁主控端亦放行 |

---

## 3. 簽章邊界與雙模式工具鏈（Frida 記憶體掛鉤 vs `scratch/win_test/` 實驗包）

- **`WinVerifyTrust` / `"mipc"` 雙向對等端驗簽與 `runtime_product_identity` 邊界**：`GameViewer.exe`（`0x14131c7a3`）與 `GameViewerServer.exe`（`0x140b333e3`）之 `ipc_client_verify` 在接受 `"mipc"` 命名管道連線時，均對對等端 PID 映射檔呼叫 `WINTRUST.dll!WinVerifyTrust` 強制校驗簽發主體 `W"NetEase (Hangzhou) Network Co., Ltd"`（且 `GameViewer.exe` / `GameViewerLauncher.exe` / `GameViewerHealthd.exe` 另含 `runtime_product_identity` 自檢）。直接修改磁碟 PE 會使 Authenticode 摘要失效並觸發 `"mipc"` 握手拒絕（嚴禁為繞過此檢查而削弱 `SYSTEM` 服務管道驗簽）。
- **因此提供雙路徑**：
  1. **記憶體層 Frida Hook（保留磁碟 Authenticode 簽章完整）**：由 `python -B scripts/uu_win_gate_replay.py` 確認／重定位最新 RVA 後生成 `scratch/win_test/frida_win_gates.js`，以 `Module.base + rva` 與 `oldBytes` 前置校驗進行 `Memory.patchCode`。
  2. **離線實驗室 PE 修補（嚴格限制於 `scratch/win_test/`）**：`python -B scripts/patch_win_gates.py` 產出未簽章實驗副本於 `scratch/win_test/`，並以 `python -B scripts/uu_win_gate_replay.py --win-dir scratch/win_test --verify-patched` 驗證，嚴禁寫入 `samples/` 或系統目錄。
- **仍屬服務端／硬體邊界**：`international_connect`（跨境 SVIP 節點調度）、官方 TURN 中轉帶寬限速與真彩解碼硬體能力協商仍無法單靠本地客戶端繞過。
