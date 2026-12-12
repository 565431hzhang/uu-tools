# 嚴格複核：post-Phase-10（v2 8 處中央引擎）之後的剩餘受限功能與擴展修復（11 處）

基線二進位：`scratch/ipa_extract/Payload/nrd-ios-client.app/nrd-ios-client`（`4.50.1` build `213`，thin `arm64`，`LC_ENCRYPTION_INFO_64.cryptid == 0`）。

針對 `notes/20_central_permission_engine_fix.md` 的 8 處中央引擎補丁進行逐調用者、逐枚舉（`Feature` `0..22`）與直查旁路靜態逆向複核，確認原先存在 **2 條繞過 `MemberPermissionCenter.checkFeature`（`0x1000164cc`）的客戶端直查路徑（共 3 處可重放位點）**，其餘看似「可疑」的路徑均屬遠端宿主持端拒載、硬體解碼邊界或帳號概況／純 UI 外觀欄位。

---

## 1. 複核確認新增的 3 處客戶端門控與橫幅修復

| 功能面 | 原繞過路徑（繞過 `0x1000164cc`） | L1 控制流與極性證據 | `scripts/sites.json` 新增補丁 | 效果 |
|------|-------------------------------|---------------------|------------------------------|------|
| 隱私屏保預設解鎖／角標／防降檔 | `MemberScreensaverEntitlement` (`0x100025f54`) 直呼 `0x10000c224(9)` + `0x100025bc4` | 5 處調用：`0x1006ca500`（預設鎖判斷 `cmp w27,#3`）、`0x1006ca730`（`allowsMemberUse`）、`0x1006caaf8`（自定義上傳）、`0x1006cf3b0`（上傳/圖片單元）、`0x1006df264`（VM 輸出 `'隐私屏保 - 会员降档'` 強制切回 `"0"`）；`0x100025bc4` 有 4 處直接 `BL`（`0x1006ca524`/`0x1006ca750`/`0x1006d02a4`/`0x1006df284`），回傳 `0..3` 送入角標函式 `0x1006d2a9c`（`<2 -> nil`、`2 -> limited_free`、`>=3 -> vip`） | `MemberScreensaverEntitlement.presetStatus` @ `0x100025bc4`（8B `f85fbca9f65701a9` → `mov w0, #0; ret`） | 全數預設屏保判為免費可用、角標全消、停止 VM 自動降檔（零 GOT/ADRP 依賴） |
| 隱私屏保自定義上傳狀態與上傳格角標 | `0x100025f54` 尾段 `0x1000261a4` 封裝 `allowCustomStatus = w1[15:8]` | `0x1006caaf8` 與 `0x1006cf3b0` 直接讀取 `x1[15:8]` 判斷自定義屏保與上傳單元角標（`str w27, [x19, #0x20]`） | `MemberScreensaverEntitlement.customStatusZero` @ `0x1000261a4`（4B `0121152a` `orr w1, w8, w21, lsl #8` → `01008052` `mov w1, #0`，保持 `Rd=w1`） | 同時將 `presetStatus` 與 `allowCustomStatus` 歸 `0`，上傳門與上傳單元角標同步歸零（零 GOT/ADRP 依賴） |
| 檔案傳輸 VIP 限速橫幅與佈局留白 | `FileTransferViewModel.isSpeedLimited` (`0x100231cf8`) 直呼 `0x10002d488` + `0x10000b880` + `0x10000ba10(0xf)` | 3 處調用均位於 `FileTransferViewController.swift`（`0x100a120bc`/`0x100a12460`/`0x100a12580`）；`0x100a12478` 以 `bic w2, #1, w19` 設 `isHidden`（回傳 `1` 顯示限速 VIP 橫幅、回傳 `0` 隱藏），`0x100a12580` 依此預留橫幅高度 `d9` | `FileTransferViewModel.isSpeedLimited` @ `0x100231cf8`（8B `ff8301d1f44f04a9` → `mov w0, #0; ret`） | 消除檔案傳輸頁「會員不限速」橫幅與高度佔位（限速器本身由既有的 `0x100231934` 放行） |

---

## 2. 已逐項排除、**不應**盲目修補的剩餘路徑與真實邊界（L1 實證）

1. **自定義碼率曲線與出站限幅直查路徑（`0x100293a38` / `0x100293b40` / `0x10001a048`）**：
   - `CustomBitRateCurveLineMaker` 在 `0x10010fe68` 將上限欄位 `[x0, #0x3f8]` 預設為 `500`（`0x1f4`）再取對端設備硬體能力上限（`0x100292378`）。
   - L1 反組譯校準：`0x10000b880`（`isCurrentEntitlementSnapshotValid`）實際檢查當前帳號是否持有未過期之 `/api/v1/member/entitlements` 快照（`d8 <= now <= d9`）。未登入或本地無有效快照時 `0x10000b880` 回傳 `0` 並跳過降檔；但**已登入之免費檔帳號若已快取服務端免費權益快照，`0x10000b880` 會回傳 `1`**，使 `0x10001a048`（出站 bps `min(server_cap, x25)` 夾取）、`0x100293a38`（覆寫滑桿上限 `[x0, #0x3f8]`）與 `0x100293b40`（`"<cap>Mbps"` 標籤）仍讀取 `0x10000ba10(2)` 之服務端 `screen_custom_bitrate` 約束（記錄為已知直查殘差，不納入當前 11 處 `sites.json`）。
2. **遠端宿主拒絕回調 `didRequireMember` 分流器（`0x1000296e4`）與 `MemberTrial`（`0x1000263dc`）**：
   - 6 處調用（`0x1000263dc`、`0x1000df804` `appDirectTransferService(_:didRequireMember:)`、`0x10022b620`、`0x1005e12b4`、`0x100b5002c`、`0x100b7b1d0`）。
   - 當 Windows 被控端主动拒絕並上報 `didRequireMember` 時，`0x1000296e4` 檢查 `UserManager.isVip`（`0x100404760`）：非會員走付費引導（`0x10001cc38`）、會員走 `MemberPeerUnavailablePresenter`（`0x10001f278` 等「對端版本/權限不支援」）。修補該函式無法解除遠端宿主持端拒絕，只會把彈窗文案換成不可用提示，故保持不變；實際跨端放行依賴已修補的 `0x10000c790`（`empty_failopen`）。
3. **「我的」Tab／設備列表純顯示標籤（`UserManager.isVip` `0x100404760` / `0x100404bec`、`RemoteDeviceListTableViewCell` `0x100614d00`）**：
   - 核對全部 15 處 `0x100404760` 與 3 處 `0x100404bec` 調用：`0x100827a84`/`0x10082c3b8`（我的頁會員卡）、`0x10097d35c`/`0x10097f97c`（`tabbar_me_vip_normal` 底欄圖示）、`0x100615104`（僅在設備類型 `2` 且非 VIP 時顯示促銷角標 `icon_remote_device_limited_free`）。均不阻斷任何串流或遠控操作，禁止偽造 `UserManager.isVip` 以免誤導服務端狀態校驗。
4. **無本地客戶端權限閘的功能與真實硬邊界**：
   - `enable_hdr`、`second_screen`（僅畫面請求與 UI 標籤 `icon_remote_second_screen_tag`）、`port_mapping_frame`、`multi_channel`、`screen_wall`、`multi_window`、`international_connect`、`CloudPcAiChatViewController`：均未走本地 VIP 權限閘，僅受遠端主機能力／帳號狀態或服務端調度約束。
   - **真彩 `ChromaFormat_444`**：受限於 `MTLB @ 0x10214df28` 僅含 SDR `NV12`/`P010` `4:2:0` 著色器，以及 Windows 被控端 `GameViewerServer.exe @ 0x54d3d2` 對 `decoder_cap_list` 的硬體能力檢查。
   - **PC 主控端 `GameViewer.exe`**：Qt 付費牆查 RVA `0x41A2830` 表，無對應 iOS ARM64 重放位點。
   - **`GET /api/v1/member/entitlements` 下行驗簽**：`RSAResponseSignatureVerifier` 使用內嵌 RSA-2048 公鑰校驗 `x-param-sign` 與時間戳，無法離線偽造服務端會員檔案。

---

## 3. 驗證結論（11 處補丁重放全通過）

- `scripts/sites.json` 由 **8 處擴展至 11 處**，全部通過 `macho.validate_sites_config`（4B 對齊、區間互斥、`Rd` 保持、遮罩窗全文本單一命中）。
- `python -B scripts/uu_gate_replay.py --ipa samples/UU_4.50.1_decrypted.ipa` → 退出碼 `0`（11/11 `UNCHANGED`）。
- `python -B scripts/patch_ios_gates.py --ipa samples/UU_4.50.1_decrypted.ipa --clean-sideload --out scratch/ios_test/UU_4.50.1_gates_sideload.ipa` + `--verify-patched` → `PATCH VERIFIED (11/11 writable sites patched, trampolines intact)`。
