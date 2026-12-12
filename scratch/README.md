# scratch/

存放本地解包二進位、結構化分診快照、隔離實驗包與 MCP 大輸出落盤檔案（整目錄除本 `scratch/README.md` 外均已由 `.gitignore` 阻斷入庫）：

- `scratch/ipa_extract/`：`samples/UU_4.50.1_decrypted.ipa` 解包之 `Payload/nrd-ios-client.app`（只讀靜態分析副本）
- `scratch/win_extract/`：`samples/uuyc_4.50.0.exe` 靜態解包之 Windows v4.50.0 PE 與驅動載荷（只讀靜態分析副本，切勿直接執行）
- `scratch/triage/`：`bundle_triage.json`、`metadata_index.json`、`meta_*.json`、`gv_pb_schema_exact.json` 與 `win_triage.json` 結構化索引
- `scratch/ios_test/`：iOS 隔離實驗包與對應 `.manifest.json`（含 `UU_4.50.1_gates_sideload.ipa`、`UU_4.50.1_prepared_unsigned.ipa`、`UU_4.50.1_frida_gadget_unsigned.ipa` 與說明 `INSTALL.txt`，全數遞迴清除 `SC_Info` 與空殼 `StreamerCore`）
- `scratch/win_test/`：Windows 運行時保簽章記憶鉤子 `frida_win_gates.js` 與未簽章隔離實驗 PE 副本
- `scratch/frida_rva_profile.{json,js}`：`scripts/uu_update_replay.py emit-frida-profile` 產出之 Windows 動態 `.pdata` RVA 與 8B 序言預載配置
