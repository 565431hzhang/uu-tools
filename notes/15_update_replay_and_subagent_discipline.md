# 跨版本軟體更新增量重放與腳本優先分析 SOP

> **定位**：本文件將雙端（iOS Mach-O + Windows NSIS/PE）靜態與運行時觀測分析能力，固化為面向後續版本迭代（如 iOS `4.51+` / `5.x` IPA 或 Windows `uuyc_4.51+.exe`）的**確定性增量重放流程**與**腳本優先工程紀律**，避免每次版本迭代重頭反編譯或誤套用漂移的硬編碼 RVA。

---

## 1. 後續軟體版本更新增量重放 SOP（「先量後刀，只重做漂移項」）

面對新版安裝包時，**嚴禁推倒重來全量反編譯，亦嚴禁將舊版硬編碼 RVA 盲目套用於新版 PE**。標準四步增量流水線如下：

```mermaid
flowchart LR
    NEW["新版樣本落地 samples/<br/>解包至 scratch/ipa_extract_vX<br/>或 scratch/win_extract_vX"] --> AUDIT["1. 自動量盤與錨點審計<br/>scripts/uu_update_replay.py audit"]
    AUDIT -->|"SHA-256 相同"| SKIP["UNCHANGED 組件<br/>100% 複用既有規格與 RVA"]
    AUDIT -->|"gv_pb has_drift=true"| PROTO["2. Protobuf 描述符重導出<br/>scripts/export_gv_pb_proto.py"]
    AUDIT -->|"RVA status=MIGRATED"| FRIDA["3. 生成新版動態 RVA Profile<br/>uu_update_replay.py emit-frida-profile"]
    AUDIT -->|"invariant_alerts 非空"| DELTA["4. 僅對告警項做局部反組譯核對<br/>(如新指令號 / 新公鑰指紋 / 新幀上限)"]
```

### 1.1 非破壞性樣本落地與獨立解包

1. 保持基線 `samples/UU_4.50.1_decrypted.ipa` 與 `samples/uuyc_4.50.0.exe` 原封不動；將新版樣本放入 `samples/` 並對照 `samples/README.md` 核對 SHA-256。
2. 解包至帶版本號之獨立子目錄（例如 `scratch/ipa_extract_4_51_0/`、`scratch/win_extract_4_51_0/`）。

### 1.2 一鍵執行跨版本重放與漂移審計（`scripts/uu_update_replay.py`）

```powershell
# 1. 對比 v4.50 權威錨點基線（notes/baseline_v450_anchors.json），輸出結構化漂移報告
python -B scripts/uu_update_replay.py audit \
  --baseline notes/baseline_v450_anchors.json \
  --ios-app scratch/ipa_extract_new/Payload/nrd-ios-client.app \
  --win-dir scratch/win_extract_new \
  --out scratch/update_audit.json

# 2. 為新版 Windows 組件自動定位 .pdata + 導出虛表 RVA，生成 Frida 預載配置
python -B scripts/uu_update_replay.py emit-frida-profile \
  --win-dir scratch/win_extract_new \
  --out scratch/frida_rva_profile.json \
  --js-out scratch/frida_rva_profile.js
```

### 1.3 各類漂移訊號之確定性處置矩陣

| `uu_update_replay.py audit` 輸出欄位 | 判定條件 | 標準處置動作 |
|---|---|---|
| `component_triage.<plat>.unchanged` | 組件 SHA-256 未變（例如隨包 `ViGEmBus.sys`、`StreamerCore`、`NGUFoundation` 未隨主程序重編） | 直接跳過重分析，沿用既有 L1 結論。 |
| `gv_pb_diff.<plat>.has_drift == true` | 新增／刪除訊息、欄位線格式 Tag 增補或枚舉擴展 | 指向新版二進位執行 `export_gv_pb_proto.py` 更新 `notes/gv_pb.proto`，免改代碼即可讓 `uu_wire_codec.py`（記憶體動態編譯器）立即支援新欄位。 |
| `rva_migrations.*.status == "MIGRATED"` | PE 重編譯導致 `streamer.dll` 或 `GameViewerServer.exe` 函數 RVA 平移，但 `.pdata` + 特徵交叉引用已自動找回新入口 | 在隔離測試環境以 `frida -l scratch/frida_rva_profile.js -l scripts/frida_uu_observer.js` 載入新版動態 RVA，無需手改 JS 源碼。 |
| `rva_migrations.*.status == "UNRESOLVED"` | 目標函數內部日誌字串或常數被重構，自動定位返回 `null` | 僅針對該單一函數用 `radare2` / Ghidra / IDA 重新定位特徵，更新 `uu_update_replay.py` 對應錨點規則。 |
| `invariant_alerts` 非空 | `cryptid != 0`、210B RS-FEC 閾值表變更、`mipc` 512 KiB 上限調整、`NiePush` 指令跳轉表新增分支或內核 `ECS5` 公鑰輪換 | 針對告警指出的單一協議面更新 `uu_wire_codec.py` / `uu_remote_dissector.lua` / `uu_artifact_inspector.py` 並補充回歸單測。 |

### 1.4 `frida_uu_observer.js` 三重跨版本防崩潰保護機制

1. **導出函數動態指令追蹤（免硬編碼虛表 RVA）**：`resolveLeaRipTableFromExport` 在運行期直接讀取 `streamer.dll!ExchangeControllerInterface` 與 `ExchangeControlledInterface` 前 192 Bytes 機器碼，解析 `48 8D 05 <disp32>`（`lea rax, [rip + disp32]`）動態定位 C ABI 虛表，不受編譯器區段重排影響。
2. **外部 Profile 熱注入（`globalThis.UU_FRIDA_PROFILE`）**：優先採用 `uu_update_replay.py emit-frida-profile --js-out` 產出之新版 RVA 與 8-Byte 函數序言（Prologue）。
3. **非導出 RVA 序言防呆校驗（`verifyPrologueOrSkip`）**：對 `EncryptedLogSink::EncryptRecord`、`IpcServerChannel::send` 與 `SLOG v2 CompressRecord` 等非導出內部偏移，掛載前先比對目標位址前 8 Bytes 機器碼序言；若版本更新但未傳入新 Profile 導致序言不符，自動跳過該內部 Hook 並輸出 JSONL 告警 `{"kind": "hook_skipped_version_drift", ...}`，**從源頭杜絕在指令中間插樁引發目標進程崩潰**。

---

## 2. 腳本優先提取工程紀律

1. **二進位讀數腳本優先**：凡屬 PE / Mach-O 的區段掃描、`.pdata` 函數定位、字串／常數交叉引用與 Protobuf 描述符提取，一律優先執行或擴展 `scripts/` 下之確定性 Python CLI（`uu_update_replay.py`、`export_gv_pb_proto.py`、`triage_win_installer.py`、`extract_macho_metadata.py`）。
2. **純離線、非破壞性原則**：只對個人持有或授權測試的靜態檔案與本地實驗輸出執行解析與驗證；所有測試產物僅寫入 `scratch/`，嚴禁覆寫 `samples/` 原樣本。
3. **確定性驗收**：任何流程、協議定義或腳本更新均須通過 `ruff check scripts tests` 與 `pytest -q`。
