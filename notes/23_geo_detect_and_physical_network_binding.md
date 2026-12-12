# 23 — `geo_detect` 三源地區探測、`BindToPhysicalNetwork` 物理網卡綁定與跨境信令邊界

- **對照樣本**：
  - iOS 主控端：`Payload/nrd-ios-client.app/nrd-ios-client`（`4.50.1` build `213`，內嵌 `streamer/V5.1.3` + 定制 WebRTC `5405.1.39`）
  - Windows 被控宿主：`GameViewerServer.exe`（`4.50.0.6652`）

---

## 1. 跨境信令拒絕路徑與雙端邊界（`code: 900006` → `error 2028`）

1. **被控宿主零本地攔截**：
   - 在 `GameViewerServer.exe` 的 23 項權益特性主表（`.rdata 0x141825170`，見 `notes/16_controlled_host_entitlement_trust_boundary.md`）中，`international_connect`（`feature_id = 13`）全二進位為 **0 調用者**。被控端不對主控端的來源國家／地區執行本地校驗。
2. **雲端信令裁決與客戶端錯誤碼映射**：
   - 跨境判定完全位於雲端 `soac` 信令服務（見 `notes/14_ngpush_niepush_and_soac_signaling.md`）。當主控端與被控端上報／觀測之地區分屬 `CN` 與非 `CN` 且帳號無 SVIP 權益時，信令服務在 `control_result_msg` JSON 返回 `"code": 900006`（`0x000dbba6`），不會下發房間對等端 P2P 握手憑證。
   - iOS `libstreamer` 在 `0x10162a3dc..0x10162a494` 解析 `"code"`（`0x65646f63`）與 `"msg"`（`0x0067736d`），於 `0x10162a490` 將 `900006` 映射為 C++ `std::error_code` **`2028`**（`0x7ec`，對應靜態字串 `"international connect denied"` @ `0x102395e27`）。
3. **UI 呈現與本地 `utun` 代理檢測**：
   - 收到錯誤碼 `2028` 後，主控端先拆毀當前連線會話，再由 5 處 Swift 錯誤處理器（`0x1000df874`、`0x10022b690` `FileTransferViewModel+Connect`、`0x1005e1324`、`0x100b5009c`、`0x100b7b240`）彈出 `Member.PeerUnavailable.International.title`。
   - 若本地 VPN 介面標誌（`[0x102b5c948]+0xc0`，由 `0x100134dd8` 掃描活躍 `utun` 介面寫入）為真，彈窗正文額外拼接 `Member.Paywall.Body.internationalConnectVPN` 代理影響提示。

---

## 2. 三源 `geo_cache` 與 `geo_detect` 物理路由架構

為降低用戶開啟代理 VPN 時的跨境誤判，`libstreamer` 實現了三源地區快取與物理網卡直連探測器：

| 來源標識（`@ 0x1023908f5`） | 採集入口 | 機制與用途 |
|---|---|---|
| `room` | `room_geo_query`（`0x1015360c4` / `0x1015364b4`） | 解析控制面創建／加入房間響應中的出口地區資訊（走系統預設路由，開 VPN 時反映代理出口） |
| `physical_route` | `geo_detect`（`0x1014210d8` → `0x101561780`） | 建立 TCP Socket 後當 `[x19, #0x99] == 1`（`0x101561868`）時先呼叫 `BindToPhysicalNetwork(fd)`（`0x101500c44` → `0x1014f0000`），嘗試繞過 VPN 隧道請求 `whoami-ipv4.nie.netease.com`（Base64 `d2hvYW1pLWlwdjQubmllLm5ldGVhc2UuY29t` @ `0x10239d6c6`） |
| `default_route` | `geo_detect`（`[x19, #0x99] == 0`） | 不綁定物理網卡，直接按系統預設路由請求 `whoami_geo_query`（`@ 0x10239d5ac`） |

- **動態覆蓋與 `ttl_ms` 快取行為**：
  - 當 `physical_route` 成功取得真實物理出口 IP 與 `iso_code` 後，客戶端透過信令通道發送 `update_geo_ip` 事件（`0x1015dc2f4` / `0x1015f70c0`，日誌字串 `push geo info success, geo_ip {}` @ `0x1023a1611`）更新會話地區。
  - 探測結果按 `ttl_ms` 駐留於 `geo_cache`（`0x10238fa89`），僅在底層網路介面切換（如 Wi-Fi ↔ 蜂窩切換觸發 `0x10144869c` / `0x10145a668` `geo_cache clear sources=room,physical_route,default_route`）或快取過期時清空。因此在固定 Wi-Fi（`en0`）會話期間後開啟代理，既有 `MO`/本地快取不會立即失效，且同網段內網候選可直接收斂至 `UDP LAN`。

---

## 3. `BindToPhysicalNetwork(int fd)`（`0x1014f0000`）在 iOS 蜂窩網路下的三處缺陷

靜態反組譯 `0x1014f0000..0x1014f0b00` 與 `BasicNetworkManager`（`0x10172a7c0..0x10172a830`）證明，該物理綁定實現移植自桌面端 BSD Socket 慣例，在 iOS XNU 核心 + 蜂窩數據（`pdp_ip*`）+ `NEPacketTunnelProvider`（`utun*`）組合下存在三處結構性失效點：

1. **僅呼叫 `bind()` 綁定源 IP，缺失 `IP_BOUND_IF` 介面索引綁定**：
   - `0x1014f0870..0x1014f0890` 將候選物理網卡的 IPv4 位址填入 `sockaddr_in` 並呼叫 `bind(fd, &addr, 16)`，**全程未呼叫 `setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex))`**。
   - 在 iOS XNU 核心中，僅設定源 IP 而不設定 `inp_boundifp`（`IP_BOUND_IF`）無法強制繞過 `NEPacketTunnelProvider` 注入至系統路由表之目標網段路由（例如回國代理針對 `*.nie.163.com` / `*.nie.netease.com` 下發的中國大陸路由），導致 `connect()` 仍落入 `utun` 隧道或因源位址不匹配失敗。
2. **硬性過濾 `AF_INET`，不支援純 IPv6 / 464XLAT 蜂窩承載**：
   - `0x1014f03cc..0x1014f03d4` 檢查 `ldr w8, [x20, #8]; cmp w8, #2; b.ne 0x1014f0348`，僅保留 `AF_INET`（`2`）並跳過所有 `AF_INET6`（`0x1e`）介面；同時 `0x1014f03fc..0x1014f0408` 以 `(adapter_type | 8) == 8` 排除 `ADAPTER_TYPE_UNKNOWN (0)` 與 `ADAPTER_TYPE_VPN (8)`。在僅分配原生 IPv6 + CLAT 的 5G 承載上將直接判定無可用物理網路（`No available physical network found` @ `0x1023995cf`）。
3. **`pdp_ip*` 字首歸類與多蜂窩介面歧義拒綁（單卡亦可能觸發）**：
   - `0x10172a7f0..0x10172a808` 對所有以 `"pdp_ip"`（長度 6）開頭的介面統一返回 `ADAPTER_TYPE_CELLULAR (4)`。
   - `0x1014f0858..0x1014f0868` 執行 `cmp w8, #4; ccmp x9, #2, #0, eq; b.hs 0x1014f0af0`（輸出 `Multiple IPv4 Cellular networks found ({}), refusing to bind an ambiguous network` @ `0x102399620`）。由於 iOS 基帶即使在單 SIM 卡下亦常同時維持數據承載（`pdp_ip0`）與 IMS/VoLTE/MMS 輔助承載（`pdp_ip1`/`pdp_ip2`），一旦兩個以上 `pdp_ip*` 帶有 IPv4 位址即直接放棄物理綁定。

---

## 4. WebRTC 網卡代價與雙棧 IPv6 P2P 選路參考

- 在定制 WebRTC `rtc::Network::GetCost`（`0x10172ce40..0x10172cea0`）中，當網卡類型為 `ADAPTER_TYPE_VPN` 時返回懲罰代價 `0x7d0`（`2000`，`0x10172ce58: mov w8, #0x7d0`），高於蜂窩網卡的 `0x384`（`900`）與 Wi-Fi／有線網卡的 `0x32`（`50`）。
- 在對稱型 CGNAT（`mapvarydest=true`）環境下，雙端 IPv4 UDP 打洞會退化為高延遲 TURN `UDP relay`；啟用雙棧原生公網 IPv6 後，ICE 候選可直接在雙端公網 IPv6 位址上收斂為低延遲直連 `UDP P2P`，同時若需與回國代理解耦，應於代理規則層將 `nrd.nie.163.com` 與 `nie.netease.com` 設為 `DIRECT` 直連或透過系統自動化在會話期間旁路隧道。
