# iOS `NGPush.framework`（`NiePush` v3.9.1）二進位長連接協議、TLS 校驗態勢與 `soac` `gzip_sdp` 信令規格

> **證據等級**：全部結論均基於 `Payload/nrd-ios-client.app/Frameworks/NGPush.framework/NGPush`（`2,624,112 B`, `sha256:58d2808660c4d36e...`, 內部標識 `sdk_version_ngpush_3.9.1` @ `vm=0x1a3cc0`）與主執行檔 `nrd-ios-client`（`4.50.1` build `213`）之 `arm64` 機器碼反組譯及 `__TEXT.__swift5_fieldmd` 反射元數據核驗（L1 Verified）。

---

## 1. `NGPush` / `NiePush` 雙通道架構與配置錨點

`nrd-ios-client` 隨包資源 `Payload/nrd-ios-client.app/ngpush.data`（`165 B` JSON）為網易 UniSDK 推送組件 `NGPush.framework` 提供啟動參數（`product_id = "a56_1"`, `use_simpleAPI = true`, `support_foregroundmode = false`, `auto_register = true`, 以及產品級鑑權欄位 `client_key`）。

除標準 Apple APNs 與 iOS 16.1+ 靈動島即時活動（`ActivityKit` `NGPushLiveActivity`）外，`NGPush` 內建了一條基於重命名版 `CocoaAsyncSocket`（`NGCDAsyncSocket`）與 `SwiftProtobuf` 的自建 TLS 二進位長連接通道 **`NiePush`**（狀態機 `NiePushManager.State` @ `0x1b90a8`：`wait` -> `logined` / `retrying` / `logout`；預設網關域名模板 `"https://sdkgate.pushv3."` @ `vm=0x1a6720`）。

---

## 2. `NiePushSocketPacket` 10-Byte 大端線格式與指令／狀態碼映射

### 2.1 10-Byte Big-Endian 封包頭結構

對接收分幀器 `NiePushPacketHandler.packetsFromSocket`（`vm=0x355a0..0x357dc`）、解包器 `NiePushSocketPacket.createPacketFrom(data:count:)`（`vm=0x36794..0x36b10`）與序列化器（`vm=0x65280..0x65524`）之 `arm64` 反組譯證明，`NiePush` TCP/TLS 流採用 **4-Byte 大端長度前綴 + 6-Byte 大端控制頭 + `proto_sdkgate` Protobuf 負載**（總頭部固定 `10 Bytes`）：

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                length = 6 + len(body) (uint32_be)             |  +0x00 (必須 >= 6)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| mainCMD (u8)  |  subCMD (u8)  |       sequence (uint16_be)    |  +0x04 .. +0x07
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        code (uint16_be)       |  proto_sdkgate.* Body (0..N B)|  +0x08 .. +0x09+N
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **L1 機器碼不變量**：
  - `length`（`[+0x00..+0x03]`，`uint32_be`）：`0x357d4` 執行 `cmp w8, #5; b.le error`，強制要求 `length >= 6`；完整封包總位元組數為 `4 + length = 10 + len(body)`。
  - `mainCMD` / `subCMD`（`[+0x04]`、`[+0x05]`，`uint8`）：於 `0x3680c`、`0x36820` 直接讀取 `Data[4]` 與 `Data[5]`。
  - `sequence`（`[+0x06..+0x07]`，`uint16_be`）：於 `0x36870` 經 `rev` + `lsr #16` 轉為主機序；發送端遞增序號範圍為 **`1..9999`**（於 `0x65280` 達 `0x270F = 9999` 後回繞重置）。
  - `code`（`[+0x08..+0x09]`，`uint16_be`）：請求幀填 `0`（`PacketCode.success`），響應幀攜帶閘道狀態碼（於 `0x369e0` 解析）。
  - **Socket 請求追蹤 `tag` 公式**（`0x654e8..0x65500`）：`NiePushPacketQueue` 以整數 `tag = (mainCMD * 100 + subCMD) * 10000 + sequence` 在 `writedPackets` / `resumePackets` 字典中關聯非同步請求與響應。

### 2.2 14 項 `NiePushSocketPacket.Command` `(mainCMD, subCMD)` 完整映射表

由 `Command` 編碼函數 `vm=0x61bec` 與跳轉表 `vm=0x198c90`（`__TEXT.__const`）精確還原全部 14 個枚舉分支：

| 枚舉序號 | `Command` 名稱 | `mainCMD` | `subCMD` | 方向 | 對應 `proto_sdkgate` 請求 / 響應 Protobuf 類型 |
|---:|---|---:|---:|---|---|
| `0` | `preRegister` | `1` | `1` | C <-> S | `PreRegisterRequest` -> `PreRegisterResponse` (`auth`) |
| `1` | `register` | `1` | `2` | C <-> S | `RegisterRequest` (`auth`, `regid`, `product_id`...) -> `RegisterResponse` (`token`, `access_key`) |
| `2` | `login` | `2` | `1` | C <-> S | `LoginRequest` (`token`, `access_key`, `protocol_option`...) -> `EmptyMsg` / `ErrMsg` |
| `3` | `heartbeat` | `2` | `2` | C <-> S | `HeartbeatRequest` (空體) -> `EmptyMsg` |
| `4` | `notification` | `10` | `1` | S -> C | 服務端主動下發 `Notification`（含 `APNS`/`Android`/`Harmony`/`SystemContent`） |
| `5` | `findOfflineNotification` | `10` | `3` | C <-> S | `FindOfflineNotificationRequest` -> `FindOfflineNotificationResponse` |
| `6` | `receiveNotification` | `10` | `4` | C <-> S | `ReceiveNotification` / `AckReceiveNotification` (`push_ids`) |
| `7` | `clickNotification` | `10` | `5` | C <-> S | `AckClickNotification` (`push_ids`) |
| `8` | `findToken` | `3` | `1` | C <-> S | `FindTokenRequest` -> `FindTokenResponse` (`FindTokenResponseInner`) |
| `9` | `bindAccount` | `3` | `2` | C <-> S | `BindAccountRequest` (`account`, `cover`, `unbind`) -> `BindAccountResponse` |
| `10` | `setFeature` | `3` | `3` | C <-> S | `SetFeatureRequest` (`features` map, `cover`, `unset`) -> `EmptyMsg` |
| `11` | `setRefuseTime` | `3` | `4` | C <-> S | `SetRefuseTimeRequest` (`refuse_times`, `time_zone`) -> `EmptyMsg` |
| `12` | `setActivityUpdate` | `3` | `5` | C <-> S | `SetActivityUpdateRequest` (`unset`, `activity_id`, `update_token`) |
| `13` | `setActivityStart` | `3` | `6` | C <-> S | `SetActivityStartRequest` (`unset`, `attributes_type`, `start_token`) |

### 2.3 `PacketCode` 閘道響應狀態碼表（`vm=0x6461c` / `0x198c9e`）

| 線格式 `code` (`uint16_be`) | `NiePushSocketPacket.PacketCode` | `NGPushError` 映射語義 |
|---:|---|---|
| `0` | `.success` | 請求成功 |
| `1` | `.failed` | 通用失敗（`body` 可攜帶 `proto_sdkgate.ErrMsg`） |
| `400` | `.productNotFound` | `"product not found"`（`product_id` 未在推送閘道註冊） |
| `401` | `.notLogin` | 長連接尚未完成 `login (2, 1)` 鑑權 |
| `402` | `.clientKeyMismatch` | `"clientKey mismatch"`（`ngpush.data` `client_key` 不匹配） |
| `403` | `.limit` | 頻率或設備配額受限 |
| `404` | `.tokenExpire` | 設備 `token` 過期，觸發重新 `preRegister` + `register` |
| 其他（預設 `999`） | `.unknown` | 未定義錯誤碼 |

---

## 3. `package proto_sdkgate` 29 個 SwiftProtobuf 類型與業務層推送模型

### 3.1 `proto_sdkgate` 完整元數據清單（`__TEXT.__swift5_fieldmd @ 0x1b7bd4..0x1b8768`）

`NGPush` 內嵌 **1 個枚舉 + 28 個結構體（共 29 個類型）**，完整欄位結構如下：

1. **基礎與日誌類型**：
   - `ProtoLogLevel`（`0x1b7bd4`）：`debug`、`info`、`warm`、`error`
   - `ProtoErrMsg`（`0x1b7c20`）：`1: string err_msg`
   - `ProtoEmptyMsg`（`0x1b7c48`）：空訊息
   - `ProtoLabel`（`0x1b7ddc`）：`key`, `value`
   - `ProtoLogEntry`（`0x1b7e10`）：`level`, `time`, `repeated ProtoLabel labels`, `msg`
   - `ProtoProtocolOption`（`0x1b7e5c`）：`bool no_server_heartbeat`
2. **註冊、登入與心跳（`mainCMD = 1, 2`）**：
   - `ProtoPreRegisterRequest`（`0x1b7c64`）：`product_id`, `client_key`, `channel`, `pkg`, `bool retry_token`
   - `ProtoPreRegisterResponse`（`0x1b7cbc`）：`string auth`
   - `ProtoRegisterRequest`（`0x1b7ce4`）：`auth`, `channel`, `pkg`, `regid`, `bool permit_notice`, `app_version`, `sdk_version`, `system_version`, `time_zone`, `device_brand`, `device_model`, `transid`, `bool apns_production`, `product_id`
   - `ProtoRegisterResponse`（`0x1b7da8`）：`token`, `access_key`
   - `ProtoLoginRequest`（`0x1b7e84` -> `_StorageClass` `0x1b85c8`）：`token`, `access_key`, `protocol_option`, `permit_notice`, `app_version`, `sdk_version`, `system_version`, `time_zone`, `device_brand`, `device_model`, `regid`, `channel`, `repeated string cache_hit_fields`, `sdk_const_labels`, `app_const_labels`, `logs`, `transid`, `float this_login_used_seconds`, `this_login_dial_count`, `login_suc_count`, `float sdk_running_seconds`
   - `ProtoHeartbeatRequest`（`0x1b7eac`）：空訊息
3. **帳號綁定、免打擾與 Live Activity 權杖（`mainCMD = 3`）**：
   - `ProtoFindTokenRequest`（`0x1b7ec8`）/ `ProtoFindTokenResponse`（`0x1b7f18`）/ `ProtoFindTokenResponseInner`（`0x1b7f40`）
   - `ProtoRefuseTime`（`0x1b7ee4`）：`start`, `end`
   - `ProtoBindAccountRequest`（`0x1b7fd4`）：`account`, `bool cover`, `bool unbind` / `ProtoBindAccountResponse`（`0x1b8014`）
   - `ProtoSetFeatureRequest`（`0x1b8054`）：`map<string,string> features`, `bool cover`, `bool unset`
   - `ProtoSetRefuseTimeRequest`（`0x1b8094`）：`repeated ProtoRefuseTime refuse_times`, `time_zone`
   - `ProtoSetActivityUpdateRequest`（`0x1b80c8`）：`bool unset`, `activity_id`, `update_token`
   - `ProtoSetActivityStartRequest`（`0x1b8108`）：`bool unset`, `attributes_type`, `start_token`
4. **跨平台通知載荷與回執（`mainCMD = 10`）**：
   - `ProtoNotification`（`0x1b8148` -> `_StorageClass` `0x1b86d4`）：`title`, `sub_title`, `content`, `bool silent`, `ProtoAPNS apns`, `ProtoAndroid android`, `ProtoHarmony harmony`, `ProtoSystemContent system_content`, `feature_title`, `feature_sub_title`, `feature_content`
   - `ProtoAPNS`（`0x1b8170`）、`ProtoAndroid`（`0x1b81ec`）、`ProtoChannel`（`0x1b841c`）、`ProtoHarmony`（`0x1b82a4`）及其子結構 `ProtoHarmonyAlertPayload`、`ProtoHarmonyRestrictedPayload`、`ProtoHarmonyNotification`（`0x1b8768`）、`ProtoHarmonyClickAction`、`ProtoHarmonyButtons`、`ProtoHarmonyBadge`
   - `ProtoSystemContent`（`0x1b8468`）：`push_id`, `bool from_mpay`, `plan_id`
   - `ProtoAckReceiveNotification`（`0x1b84a8`）、`ProtoAckClickNotification`（`0x1b84d0`）、`ProtoFindOfflineNotificationRequest/Response`（`0x1b84f8` / `0x1b8514`）、`ProtoNotificationId`（`0x1b853c`）、`ProtoReceiveNotification`（`0x1b8588`）

### 3.2 主執行檔 `nrd-ios-client` 業務推送分發映射

當 `NiePush` 收到 `notification (10, 1)` 後，將 `ProtoNotification.content`（或 `apns.custom_content`）JSON 透傳至主執行檔 `PushManager`，反序列化為四類核心業務事件：
- `RoomPushMessageData`：遠控房間狀態變更、被控端下線或會話踢出通知。
- `EntitlementUpdatedPushModel`：IAP 驗單完成或會員權益變更即時刷新通知。
- `CloudPcQueueInfoChangedPushModel`：雲電腦排隊名次與實例就緒通知（聯動靈動島 `Live Activity`）。
- `trigger_upload_log`：遠端診斷指令，觸發將本地 `.xlog` 加密日誌打包上傳（詳見 `notes/09_signplugin_xlog_assistance_and_capabilities.md`）。

---

## 4. `NGPushCocoaSocket.startTLS()` TLS 憑證校驗態勢核實

針對 `notes/03` 中提及 `NGCDAsyncSocket` 存在 `_NGCDAsyncSocketManuallyEvaluateTrust` 常數符號之待核實點，反組譯 `NGPushCocoaSocket.startTLS()`（`vm=0x7a510..0x7a6e4`）與整個 `NGPush` 交叉引用表得出確定性結論：

1. **僅設置標準 `kCFStreamSSLPeerName`**：
   - `0x7a510..0x7a6c8` 建立容量為 `1` 的 Swift Dictionary，唯一鍵為系統常數 `kCFStreamSSLPeerName`，值為當前連線目標主機名 `self.host`，隨後於 `0x7a6d4` 透過 `objc_msgSend` 呼叫 `[NGCDAsyncSocket startTLS:]`（`selref @ 0x1f1148`）。
2. **零手動信任繞過（`ManuallyEvaluateTrust` 0 引用）**：
   - 靜態掃描確認 `_NGCDAsyncSocketManuallyEvaluateTrust`（`vm=0x1a2948`）僅存在於內嵌 `NGCDAsyncSocket.m` ObjC 庫內部讀取分支，在 Swift 業務層 **`NGPushCocoaSocket` 與 `NGPushConnection` 中為 0 引用**；且 `NGPushCocoaSocket` 僅實作了 `socketDidSecure(_:)`（`vm=0x7a8ac`），**未實作** `socket(_:didReceive:completionHandler:)` 委派。
3. **安全態勢結論**：
   - **正面**：不存在忽略憑證錯誤或無條件放行自簽憑證的 TLS 信任繞過缺陷；連線嚴格依賴 iOS 系統根憑證庫（SecTrust 標準驗證）與 `kCFStreamSSLPeerName` 主機名匹配。
   - **防禦縱深邊界**：與主應用 Moya REST 層一致，`NiePush` 長連接**未實施自定義公鑰／憑證綁定（Certificate Pinning）**；在受測設備已由使用者手動安裝並信任自定義根 CA 的授權實驗室環境下，可觀測 TLS 解密後之 `10B NiePush` 幀。

---

## 5. Socket.IO v4 `soac` 信令封裝與 `gzip_sdp` 壓縮規格（L1 閉環）

對主執行檔 `nrd-ios-client` 信令序列化路徑 `0x10162b210 -> 0x101480674..0x1014806e0` 反組譯確認 WebRTC / P2P QUIC 協商信令採用以下雙層結構：

1. **外層 Socket.IO v4 / Engine.IO v4 幀**：
   - 固定為文本事件幀 `42["soac", {<json_payload>}]`（或帶 Ack ID 之 `42<id>["soac", {...}]`）。
   - `<json_payload>` 核心欄位包含 `"type"`（`"offer"` / `"answer"` / `"candidate"` / `"restart_ice"`）、`"ice_id"`、會話路由標識與壓縮 SDP 欄位 **`"gzip_sdp"`**。
2. **`gzip_sdp` 壓縮參數精確證明**：
   - 於 `0x101480694..0x1014806b4` 呼叫 `libz.1.dylib!deflateInit2_`，傳入暫存器參數：
     - `w1 (level) = 6`（預設壓縮率）
     - `w2 (method) = 8`（`Z_DEFLATED`）
     - **`w3 (windowBits) = 0x1f`（`31 = 15 + 16`，即標準 RFC 1952 GZIP 封裝，含 `1f 8b 08` 頭部與尾部 `CRC32 + ISIZE`）**
     - `w4 (memLevel) = 8`
     - `w5 (strategy) = 0`（`Z_DEFAULT_STRATEGY`）
   - 壓縮後之 GZIP 位元組流直接經標準 Base64 編碼寫入 `"gzip_sdp"` 字串欄位；解碼端先執行 Base64 解碼再以 `gzip.decompress`（`wbits = 31` / `16 + MAX_WBITS`）即可無損還原明文 SDP（內含定制 P2P QUIC 協商屬性 `a=x-uuremote-quic-*`、`a=x-transport-*`、`a=ice-ufrag`、`a=fingerprint:sha-256` 與 5 條命名 DataChannel 參數）。
