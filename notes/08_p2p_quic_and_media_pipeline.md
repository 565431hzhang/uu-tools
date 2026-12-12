# 定制 WebRTC P2P QUIC 传输栈、DecryptConfig 帧解密配置与 Metal 零拷贝视频渲染管线逆向规格

- **分析基线二进制**：`Payload/nrd-ios-client.app/nrd-ios-client`（`46,957,792` Bytes，单架构 `arm64` `MH_EXECUTE`，`UUID: ca76b1b7-9fd8-3f42-9e11-826ce910ab37`，`LC_ENCRYPTION_INFO_64.cryptid = 0`）
- **地址映射不变量**：`__TEXT`（`0x100000000..0x102680000`）、`__DATA_CONST`（`0x102680000..0x10283c000`）与文件落盘区 `__DATA`（`0x10283c000..0x102a5c000`）均满足线性映射 `vmaddr = 0x100000000 + fileoff`。下文中所有指令、虚表、常量与结构体偏移均直接取自二进制字节与机器码（L1 证据）。

---

## 0. 架构结论速览

1. **定制 WebRTC P2P QUIC 传输栈（`ngtcp2` 1.10.0 + `OpenSSL 1.1.1w+quic`）**：
   - 客户端在定制 WebRTC（`5405.1.39`）内部实现了完整的 P2P QUIC 传输层（`p2p/base/quic_*.cc`、`pc/quic_transport.cc`、`pc/quic_data_channel.cc`），直接架设于 ICE `cricket::PacketTransportInternal` 单 UDP 端口之上，通过首字节范围（`0xC0..0xFF` Long Header 与 `0x40..0x7F` 1-RTT Short Header）与 STUN（`0x00..0x03`）、DTLS（`0x14..0x3F`）及 SRTP/SRTCP（`0x80..0xBF`）无冲突分流。
   - **SDP 双属性协商与分流边界**：iOS 端在 DTLS 启用时默认同时通告 `a=x-uuremote-quic` 与 `a=x-transport-quic`（以及 `mix-kcp:2`）。**音视频 RTP/RTCP 始终走 DTLS-SRTP**；P2P QUIC 仅承载 5 条命名 DataChannel，且显式关闭了 RFC 9221 QUIC DATAGRAM（`max_datagram_frame_size = 0`）与 QUIC 空闲超时（`max_idle_timeout = 0`），采用 **BBR（`NGTCP2_CC_ALGO_BBR = 2`）** 拥塞控制、16 MiB 连接级接收窗口、每流 2 MB 窗口、最多 512 条双向可靠流、固定 `TLS_AES_256_GCM_SHA384` + `P-521` 密码学套件（不设置 TLS ALPN）以及复用 SDP `a=fingerprint` 的双向 X.509 证书摘要校验。
2. **媒体帧 `DecryptConfig` 审计与 H.265 / VideoToolbox 硬件解码**：
   - `src/decoder/video/decrypt_config.cpp`（`0x1014ca730..0x1014cb140`）实现了 `0x60`（96）字节的 Chromium `media::DecryptConfig` 移植类（支持 `Unencrypted=0`、`CENC=1`、`CBCS=2` 元数据表示），但全二进制交叉引用审计证实：**`CreateCencConfig`、`CreateCbcsConfig`、构造函数及 `Clone` 均为零调用死代码**，`DecoderBuffer + 0xb0` 槽位恒初始化为 `nullptr`，亦未接入 WebRTC `FrameDecryptorInterface` 或 OpenSSL `EVP_CIPHER`。视频流机密性完全依赖 WebRTC **DTLS-SRTP**。
   - `src/decoder/video/h265_parser.cpp`（`0x1014d2b64..0x1014de80c`）完整解析 Annex-B HEVC VPS/SPS/PPS/SliceHeader 与 HDR10 SEI（`MDCV` 137 / `CLLI` 144 / `Alpha` 165），支持 `4:2:0` 与 `4:4:4` 色度采样及 8/10-bit 位深；`video_toolbox_util.cpp` 将 Annex-B 起始码重写为 4 字节大端 HVCC/AVCC 长度并封装 `CMSampleBuffer`；`VideoToolBox::ResetDecompressionSession`（`0x1014dfff4`）按 `(chroma_sampling, bit_depth)` 动态映射 `'420v'`、`'xf20'`、`'444v'`、`'xf44'` 四种双平面 `IOSurface` + Metal 兼容像素格式进行异步硬解。
3. **Metal 零拷贝视频渲染管线与内嵌 `MTLB` 着色器库**：
   - `MetalView`（`MTKView` 子类）配置 ProMotion `CAFrameRateRangeMake(60.0, 120.0, 120.0)` 按需唤醒渲染；`MetalFrameTextureInput` 通过 `CVMetalTextureCacheCreateTextureFromImage` 将双平面 `CVPixelBuffer` 零拷贝映射为 Plane 0（`R8Unorm` / `R16Unorm`）与 Plane 1（`RG8Unorm` / `RG16Unorm`）纹理。
   - 全二进制唯一内嵌的 Apple `MTLB` 库位于 `vmaddr = 0x10214df28`（`fileoff = 0x214df28`，大小 `7,208` B，AIR 2.2 / Metal 2.1），仅含顶点着色器 `VS`（`3,312` B）与片元着色器 `FS`（`3,468` B），不含任何 Compute、HDR PQ/HLG 色调映射或锐化通道。`FS` 硬编码了 **ITU-R BT.601 Video-Range（Limited-Range）** YCbCr→RGB 矩阵；同时 `-[MetalRendererOutput configureForFrame:outputMode:videoTrack:]`（`0x10152d120`）对 `outputMode == 1 ("hdr")` 直接返回 `2 ("unsupported")`，故 iOS 输出端固定渲染至 `MTLPixelFormatBGRA8Unorm (80)` SDR 图层。

---

## 1. 定制 WebRTC P2P QUIC 传输栈架构 (`p2p/base/quic_*.cc` & `pc/quic_transport.cc`)

### 1.1 静态链接库版本、编译单元与核心类虚表矩阵

`nrd-ios-client` 静态链接了 **`ngtcp2` `1.10.0`**（版本常量 `"1.10.0"` 位于 `0x10241ed32` / `fileoff = 0x241ed32`，BBR 源码断言 `"ngtcp2_bbr.c"` 位于 `0x10241ead7`）与 **QuicTLS 分支 OpenSSL**（`"OpenSSL 1.1.1w+quic  11 Sep 2023"` 位于 `0x10240432e` / `fileoff = 0x240432e`），并在 `cricket::`（`p2p/base/`）与 `webrtc::`（`pc/`）命名空间下构建了 9 个编译单元：

| 编译单元路径字符串 (`vmaddr` / `fileoff`) | 核心 C++ 类 | 对象大小 | 构造 / 关键函数 `vmaddr` | 主虚表 (`vtable`) `vmaddr` | 职责定位 |
|---|---|---|---|---|---|
| `p2p/base/quic_client_connection.cc` (`0x1023b01d0` / `0x23b01d0`) | `cricket::QuicClientConnection` | `0x5f0` (`1,520` B) | ctor `0x10171a674`<br>`Init` `0x10171a848` | `0x10277e2c0` | QUIC 客户端角色连接封装，生成 17B SCID / 18B DCID 并调用 `ngtcp2_conn_client_new_versioned` |
| `p2p/base/quic_server_connection.cc` (`0x1023b06c1` / `0x23b06c1`) | `cricket::QuicServerConnection` | `0x630` (`1,584` B) | ctor `0x10171d5dc`<br>`Init` `0x10171d80c` | `0x10277e540` | QUIC 服务端角色连接封装，解析首包 Client Initial CID 并调用 `ngtcp2_conn_server_new_versioned` |
| `p2p/base/quic_connection_internal.cc` (`0x1023b0808` / `0x23b0808`) | `cricket::QuicConnectionInternal` | 基类内嵌于 Client/Server | ctor `0x10171f128`<br>`InitSettings` `0x10171f3b8`<br>`OnRecvStreamData` `0x10171f9ec`<br>`VerifyPeerCertDigest` `0x101720320`<br>`SendStreamData` `0x1017226d0` | `0x10277e580` | `ngtcp2_callbacks` 回调绑定、`ngtcp2_settings`/`ngtcp2_transport_params` 初始化、流发送水线与对端证书指纹核验 |
| `p2p/base/quic_base.cc` (`0x1023b028e` / `0x23b028e`)<br>`p2p/base/quic_base.h` (`0x1023b0db3` / `0x23b0db3`) | `cricket::QuicBase` / `QuicStream` | 流状态表与帧重组缓冲 | `QuicBase` `0x10171dc60`<br>`OnStreamData` `0x101720628` | `0x10277e5c0` (`QuicStream`) | 双向 QUIC 流生命周期表、4 字节大端长度前缀拆包与消息重组 |
| `p2p/base/quic_tls_context.cc` (`0x1023b0e73` / `0x23b0e73`) | `cricket::QuicTlsContext` | `SSL_CTX*` 包装 | `InitCtx` `0x101723ed4`<br>`VerifyCallback` `0x101723dc0` | — | 初始化 QuicTLS 1.3 `SSL_CTX`、绑定本地 `RTCCertificate`、锁定 `TLS_AES_256_GCM_SHA384` 与 `P-521` |
| `p2p/base/quic_tls_session.cc` (`0x1023b0f62` / `0x23b0f62`) | `cricket::QuicTlsSession` | `SSL*` + `ngtcp2_crypto_conn_ref` | ctor `0x101724210`<br>`Configure` `0x101724314` | — | 绑定 `SSL_set_quic_method`、`SSL_set_accept_state` / `SSL_set_connect_state` 与 `ngtcp2` 加密上下文引用 |
| `p2p/base/quic_transport.cc` (`0x1023b02bb` / `0x23b02bb`) | `cricket::QuicTransport` | `0x2b8` (`696` B) | ctor `0x10171ad38`<br>`OnReadPacket` `0x10171b168`<br>`MaybeStartQuic` `0x10171b408`<br>`SendData` `0x10171c62c` | `0x10277e400` | 挂载于 ICE `PacketTransportInternal` 之上，执行 UDP 首字节分流、Early Initial 缓存、连接驱动与帧封装发送 |
| `pc/quic_transport.cc` (`0x1023dea09` / `0x23dea09`) | `webrtc::QuicTransportAdapter` | `0x40` (`64` B) | ctor `0x101a666c4` | `0x1027935e0` | 将 `cricket::QuicTransport` 适配为 WebRTC `DataChannelTransportInterface`，对接 `JsepTransport` 与 `DataChannelController` |
| `pc/quic_data_channel.cc` (`0x1023df297` / `0x23df297`) | `webrtc::QuicDataChannel` | `0x288` (`648` B) | `Create` `0x101a6a66c`<br>ctor `0x101a6aa3c`<br>`OnDataReceived` `0x101a6c274` | `0x102793968` | 基于 QUIC 双向流实现的 `DataChannelInterface`，处理带内 RFC 8832 DCEP `OPEN`/`ACK` 握手与 16 MiB 接收队列限流 |

### 1.2 SDP 双轨能力通告与 Offer/Answer 协商状态机

P2P QUIC 并不新增独立的 `m=` 媒体行，而是寄生在标准 DataChannel 媒体描述行 `m=application <port> UDP/DTLS/SCTP webrtc-datachannel`（协议令牌位于 `0x1021bc87b`）之下，通过两条私有会话/媒体级属性协商：

- `a=x-uuremote-quic`（属性名 `"x-uuremote-quic"` 位于 `0x1021bf46f`，`fileoff = 0x21bf46f`）
- `a=x-transport-quic`（属性名 `"x-transport-quic"` 位于 `0x1021bf47f`，`fileoff = 0x21bf47f`）

在 `cricket::SctpDataMediaDescription` 对象尾部，定制 WebRTC 扩展了混合 KCP 与 P2P QUIC 协商字段：

| `SctpDataMediaDescription` 偏移 | 类型 | 字段名（还原） | 默认初始值 | 对应 SDP 属性 |
|---|---|---|---|---|
| `+0x134` | `int32_t` | `port` | `5000` (`0x1388`) | `a=sctp-port:5000` |
| `+0x138` | `int32_t` | `max_message_size` | `524288` (`0x80000`, 512 KiB) | `a=max-message-size:524288` |
| `+0x13c` | `bool` | `use_mix_kcp` | `true` (`1`) | `a=x-uuremote-mix-kcp:<ver>` / `a=x-transport-mix-kcp:<ver>` |
| `+0x13d` | `uint8_t` | `kcp_version` | `2` | `mix-kcp` 协议版本号（对应 `"PCK\x02"`） |
| `+0x13e` | `bool` | `enable_quic` | `false` (`0`)，Offer 时置 `1` | `a=x-uuremote-quic` 与 `a=x-transport-quic` |

完整 Offer / Answer 协商与激活链路如下：

1. **Offer 生成（`MediaSessionDescriptionFactory::AddSctpDataContentForOffer` @ `0x101aadc28`）**：在 `0x101aadcd4..0x101aadce4` 处检查当前传输安全策略（`secure() != SEC_DISABLED`）；只要启用了 DTLS，即无条件写入 `strb w8, [x22, #0x13e]`（`enable_quic = 1`）。
2. **SDP 序列化（`webrtc::SdpSerialize` @ `0x101a9ebbc`）**：在 `0x101a9f964..0x101a9f9b0` 处读取 `[desc + 0x13e]`；若非零，则**同时输出** `a=x-uuremote-quic` 与 `a=x-transport-quic` 两行（与 `a=x-uuremote-mix-kcp:2` / `a=x-transport-mix-kcp:2` 并列），以兼容不同代际远端 Agent。
3. **SDP 反序列化（`webrtc::SdpDeserialize` @ `0x101aa46d8`）**：在 `0x101aa6050..0x101aa609c` 处匹配属性名，命中 `"x-uuremote-quic"` 或 `"x-transport-quic"` 任一者即将 `[desc + 0x13e]` 置 `1`。
4. **Answer 响应（`AddSctpDataContentForAnswer` @ `0x101aaf600`）**：在 `0x101aaf794..0x101aaf7a8` 处，若远端 Offer 的 `enable_quic == 1` 且本地支持 DTLS，则在 Answer 中回显 `enable_quic = 1`。
5. **传输层下推裁决（`PeerConnection::PushdownMediaDescription` @ `0x101ac089c` & `SetupQuicDataChannelTransport_n` @ `0x101ac2aec`）**：
   - 在 `0x101ac0c14..0x101ac0d68` 计算 `quic_enabled = (local_desc->enable_quic == 1) && (remote_desc->enable_quic & 1)`。
   - 若 DTLS 未激活，打印 `"Skipping QUIC negotiation: DTLS not active for mid="`（`0x1023de750`）并回退；若双方均开启 QUIC，则由 `JsepTransport`（`0x101a5e4c4`，角色映射辅助函数 `0x101a5efdc` / `0x101a5f028`）直接复用 SDP 中的 **`a=fingerprint`**（远端证书摘要）与 **`a=setup`**（`active` → QUIC Client `0`；`passive` → QUIC Server `1`；`actpass` 在 Answer 侧收敛为 `active` 或 `passive`）启动 `cricket::QuicTransport`。
   - 一旦 `quic_enabled == true`，DataChannel 平面整体切换至 `QuicTransportAdapter` + `QuicDataChannel`，替代默认的 `DcSctpTransportWrapper`（`dcSCTP` + `DcKcpTransport`）。

### 1.3 ICE 单端口 UDP 多路分用与 Early Client Initial 缓存

`cricket::QuicTransport::QuicTransport`（`0x10171ad38`）在 `0x10171ae14` 处订阅底层 ICE `cricket::PacketTransportInternal::SignalReadPacket`，与 `DtlsTransportInternal` 共享同一个 ICE Candidate Pair UDP Socket。当收到 UDP 报文时，`cricket::QuicTransport::OnReadPacket`（`0x10171b168`）按以下确定性规则过滤与分流：

1. **最小长度门限（`0x10171b174`）**：`cmp x3, #0x16; b.lo return` —— 任何长度 `< 22`（`0x16`）字节的 UDP 包直接忽略，不进入 QUIC 状态机。
2. **首字节多协议分流表（`0x10171b180..0x10171b1a0`）**：

| 首字节范围 (Hex) | 二进制特征 | 归属协议 | `QuicTransport::OnReadPacket` 行为 |
|---|---|---|---|
| `0x00..0x03` | `0000_00xx` | STUN Binding 请求 / 响应 | 忽略（由 `P2PTransportChannel` / `Connection` 消费） |
| `0x14..0x3F` | `0001_0100..0011_1111` | DTLS 1.2 Record（含 `"PCK"` KCP-over-DTLS 与 SCTP-over-DTLS） | 忽略（由 `DtlsTransport` 消费） |
| `0x40..0x7F` | `01xx_xxxx` (`(b & 0xC0) == 0x40`) | **QUIC 1-RTT Short Header**（Fixed Bit = 1, Header Form = 0） | **命中接收** → 送入 `ngtcp2_conn_read_pkt_versioned` |
| `0x80..0xBF` | `10xx_xxxx` | RTP / RTCP / SRTP / SRTCP（V=2） | 忽略（由 `DtlsSrtpTransport` 消费） |
| `0xC0..0xFF` | `11xx_xxxx` (`b > 0xBF`) | **QUIC Long Header**（Initial / 0-RTT / Handshake / Retry） | **命中接收** → 送入 Early Initial 检查或 `ngtcp2_conn_read_pkt_versioned` |

3. **Early Client Initial 竞态缓存机制（`0x10171b1d4..0x10171b2e0`）**：
   - 在 ICE 连通瞬间，远端 QUIC Client 发送的第一个 `Initial` 包可能早于本端 `SetRemoteDescription` 完成下推到达。
   - 当 `quic_state_ == 0 (kNew)` 且 `connection_ == nullptr` 时，`OnReadPacket` 检验：`first_byte >= 0xC0`、`(first_byte & 0x30) == 0`（QUIC v1 `Initial` 包类型位），并读取偏移 `+1..+4` 的 32 位大端版本号，仅接受 **`0x00000001`（RFC 9000 QUIC v1）** 或 **`0x6b3343cf`（RFC 9369 QUIC v2）**。
   - 验证通过后，将该 `Initial` 报文拷贝至 `QuicTransport + 0x270` 缓存区，将本端预设为 Server 角色（`1`），并在 `MaybeStartQuic`（`0x10171b408`）就绪时立即将缓存的首包回放给 `QuicServerConnection::Init`（`0x10171d80c`）以提取对端 `DCID`/`SCID` 完成零丢包建连。

### 1.4 `ngtcp2_conn` 传输参数、BBR 拥塞控制与流控窗口规格

`QuicClientConnection::Init`（`0x10171a848`）生成 **17 字节（`0x11`）SCID** 与 **18 字节（`0x12`）随机初始 DCID**，以 `client_chosen_version = 1` 调用 `ngtcp2_conn_client_new_versioned`（`0x101f2cef4`）；`QuicServerConnection::Init`（`0x10171d80c`）生成 **18 字节（`0x12`）SCID** 调用 `ngtcp2_conn_server_new_versioned`（`0x101f2e45c`）。由于底层包收发完全经由 WebRTC `PacketTransportInternal` 虚拟化，`QuicConnectionInternal`（`0x10171f5c0..0x10171f608`）向 `ngtcp2` 注入一对合成伪路径地址 `ngtcp2_path`：本地 `127.0.0.1:10000`（`0x10171f5d8`）↔ 远端 `127.0.0.1:8443`（`0x10171f5f0`）。

`QuicConnectionInternal::InitSettings`（`0x10171f3b8`）配置的 `ngtcp2_settings`（对象偏移 `+0x258`）与 `ngtcp2_transport_params`（对象偏移 `+0x310`，各字段结构体偏移经 `ngtcp2_transport_params_encode_versioned` @ `0x101f5344c` 与 `ngtcp2_transport_params_default_versioned` @ `0x101f53e54` 指令级核实）如下：

#### 表 1-A：`ngtcp2_settings` 运行时配置（`QuicConnectionInternal + 0x258`）

| 结构偏移 | `ngtcp2_settings` 字段 | 设定值（十进制 / Hex） | 工程含义 |
|---|---|---|---|
| `+0x38` | `cc_algo` | **`2` (`NGTCP2_CC_ALGO_BBR`)** | 启用 **BBR** 拥塞控制算法（对应 `ngtcp2_bbr.c` @ `0x10241ead7`，非 Cubic） |
| `+0x40` | `initial_rtt` | `333,000,000` ns (`0x13d92d40` = **333 ms**) | `ngtcp2_settings_default_versioned` 默认初始 RTT |
| `+0x50` | `log_printf` | `0x10171f508`（Debug 开启时）或 `NULL` | 桥接至 WebRTC `rtc::LoggingSeverity` 日志回调 |
| `+0x58` | `max_tx_udp_payload_size` | **`1,300` Bytes** (`0x514`) | 适配广域网 / TURN 中继 / IPv6 隧道的保守发送 MTU 上限 |
| `+0x68` | `max_stream_window` | **`2,000,000` Bytes** (`0x1e8480`, 2 MB) | 单流自动窗口调优上限 |
| `+0x70` | `max_window` | **`2,000,000` Bytes** (`0x1e8480`, 2 MB) | 连接级自动窗口调优参数 |
| `+0x78` | `ack_thresh` | `2` | 每收到 2 个可确认包触发立即 ACK |
| `+0x80` | `no_tx_udp_payload_size_shaping` | `1` (`true`) | 禁止 `ngtcp2` 主动放大探测超过 `1,300` B 的 UDP 载荷 |
| `+0x88` | `handshake_timeout` | `UINT64_MAX` (`0xffffffffffffffff`) | 关闭 `ngtcp2` 内建握手超时，交由外层 `JsepTransport` / ICE 超时状态机接管 |

#### 表 1-B：RFC 9000 / RFC 9221 `ngtcp2_transport_params` 线格式通告参数（`QuicConnectionInternal + 0x310`）

| `params` 偏移 | RFC 传输参数 ID | 参数名称 | 设定值（十进制 / Hex） | 协议行为说明 |
|---|---|---|---|---|
| `+0xc0` | `0x05` | `initial_max_stream_data_bidi_local` | **`2,000,000` Bytes** (`0x1e8480`) | 本端发起双向流初始接收窗口（2 MB） |
| `+0xc8` | `0x06` | `initial_max_stream_data_bidi_remote` | **`2,000,000` Bytes** (`0x1e8480`) | 远端发起双向流初始接收窗口（2 MB） |
| `+0xd0` | `0x07` | `initial_max_stream_data_uni` | **`2,000,000` Bytes** (`0x1e8480`) | 单向流初始接收窗口（2 MB） |
| `+0xd8` | `0x04` | `initial_max_data` | **`16,777,216` Bytes** (`0x1000000`, **16 MiB**) | 整个 QUIC 连接聚合初始流量控制窗口 |
| `+0xe0` | `0x08` | `initial_max_streams_bidi` | **`512`** (`0x200`) | 允许并发打开最多 512 条双向流（对应 DataChannel `sid`） |
| `+0xe8` | `0x09` | `initial_max_streams_uni` | **`0`** | **禁止单向流** |
| `+0xf0` | `0x01` | `max_idle_timeout` | **`0`** | **禁用 QUIC 协议层空闲断连**，完全依赖底层 ICE STUN Consent 保活 |
| `+0xf8` | `0x03` | `max_udp_payload_size` | `65,527` Bytes (`0xfff7`) | RFC 9000 默认最大接收 UDP 载荷 |
| `+0x100` | `0x0e` | `active_connection_id_limit` | `2` | 活跃 CID 上限为 2 |
| `+0x108` | `0x0a` | `ack_delay_exponent` | `3` | ACK 延迟指数默认值（$2^3 = 8\ \mu\text{s}$ 粒度） |
| `+0x110` | `0x0b` | `max_ack_delay` | `25,000,000` ns (`0x17d7840` = **25 ms**) | 最大延迟 ACK 时间 25 ms |
| `+0x118` | `0x20` | `max_datagram_frame_size` | **`0`** | **未启用 RFC 9221 QUIC DATAGRAM 不可靠数据报模式**（纯可靠流模式） |

此外，`QuicConnectionInternal::SendStreamData`（`0x1017226d0`）维护 **`1,800,000` Bytes（`0x1b7740`）** 的发送高水位阈值，并使用 `65,536` Bytes（`0x10000`）栈/堆发送拼包缓冲区。

### 1.5 QuicTLS 1.3 密码套件、`final_quic_transport_params` 与双向证书指纹校验

1. **QuicTLS 1.3 上下文与 `final_quic_transport_params`**：
   - `QuicTlsContext::InitCtx`（`0x101723ed4`）调用 `ngtcp2_crypto_quictls_configure_server_context`（`0x101f55dc8`）或 `ngtcp2_crypto_quictls_configure_client_context`（`0x101f55e1c`），强制限定最低与最高协议版本为 **TLS 1.3（`0x0304`）**，并挂载静态 `SSL_QUIC_METHOD` 函数表（`0x1029f6980`）。
   - 二进制符号字符串 `"final_quic_transport_params"`（`0x1023f9f24` / `fileoff = 0x23f9f24`，登记于 OpenSSL `ERR_STRING_DATA` 表 `0x1027ab640`，错误码 `0x141e3000`）属于 QuicTLS 内部 TLS 1.3 扩展处理器（`tls_parse_ctos_quic_transport_params` / `tls_parse_stoc_quic_transport_params` 阶段），用于在握手完成前校验对端 TLS `quic_transport_parameters`（扩展类型 `0x0039`）完整性并回调 `ngtcp2` 解码。
2. **硬编码高强度密码套件与无 ALPN 设计**：
   - `0x101723f3c..0x101723f68` 显式调用 `SSL_CTX_set_ciphersuites` 将 TLS 1.3 对称密码套件锁定为单一算法 **`"TLS_AES_256_GCM_SHA384"`**（`0x1023b0f0a`），并调用 `SSL_CTX_set1_groups_list` 将密钥交换椭圆曲线锁定为 **`"P-521"`**（`0x1023b0f3c`）。
   - **未设置 TLS ALPN**：对 `QuicTlsContext` 与 `QuicTlsSession`（`0x101723dc0..0x101724524`）全指令扫描确认，该路径**未调用** `SSL_CTX_set_alpn_protos`、`SSL_set_alpn_protos` 或 `SSL_CTX_set_alpn_select_cb`（区别于标准 RFC 9001 HTTP/3 `h3` 或 WebTransport 要求携带 ALPN 的规范，此处两端均为受 SDP 约束的私有对等栈）。
3. **复用 SDP `a=fingerprint` 的双向 X.509 摘要校验与密钥轮换**：
   - 客户端与服务端均开启 `SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT /* 0x03 */, VerifyCallback /* 0x101723dc0 */)`，强制双向携带 WebRTC 自签名证书。
   - `VerifyCallback`（`0x101723dc0`）提取对端叶证书 DER 字节，调用 `QuicConnectionInternal::VerifyPeerCertificateDigest`（`0x101720320`），按远端 SDP `a=fingerprint:<alg> <hex>` 指定的哈希算法（如 `sha-256`）使用 `rtc::ComputeDigest` 比对摘要；若不匹配则立即令 TLS 握手失败。
   - 作为二次纵深防御，`QuicConnectionInternal::OnRecvStreamData`（`0x10171f9ec` 在 `0x10171fa3c` 处）在分发任何流载荷前再次检查布尔标志 `[conn + 0x80] == 1`（对端指纹已核验通过），未核验前丢弃一切早期流数据。同时 `0x10172058c` 封装了 `ngtcp2_conn_initiate_key_update` 以支持长会话 1-RTT 密钥轮换。

### 1.6 媒体与 DataChannel 分流架构及 QUIC Stream 线格式封装

在 `PeerConnection` 总体架构中，媒体平面与数据控制平面严格解耦：

- **音视频媒体平面（RTP / RTCP）**：始终绑定于 **`DtlsSrtpTransport`**（走 DTLS 1.2 握手导出 SRTP 密钥 + UDP SRTP/SRTCP 直传），**绝不经过 P2P QUIC**，从而避免可靠流队头阻塞（HoL Blocking）影响实时视频帧。
- **DataChannel 数据控制平面（5 条命名通道）**：`DataChannelController`（`0x101a46ab8` / `0x101a46e50`）与统一门面 `DataChannelWrapper`（`0x101a65490`）根据 SDP 协商结果，在以下两套底座间二选一路由全部 5 条命名通道（`CONTROL_DATA_CHANNEL`、`PROTOBUF_DATA_CHANNEL`、`TEXT_DATA_CHANNEL`、`BINARY_DATA_CHANNEL`、`FILE_DATA_CHANNEL`）：
  1. **P2P QUIC 模式**：`webrtc::QuicTransportAdapter` + `webrtc::QuicDataChannel`（当双端 SDP 均含 `x-uuremote-quic` / `x-transport-quic` 时启用）。
  2. **SCTP / Mix-KCP 模式**：`webrtc::DcSctpTransportWrapper`（内部在 `use_kcp` 通道上分流至 `"PCK"` 28B KCP + CM256 RS-FEC over DTLS，其余通道走 `dcSCTP` over DTLS，详见 `notes/05_control_channel_and_libinput.md`）。

当运行于 **P2P QUIC 模式** 时，DataChannel 在 QUIC 上的映射与线格式（由 `cricket::QuicTransport::SendData` @ `0x10171c62c` 与 `cricket::QuicBase::OnStreamData` @ `0x101720628` 实现）如下：

- **流映射与关闭**：每个 DataChannel `sid` 一对一绑定一条 QUIC 双向流（`ngtcp2_conn_open_bidi_stream` @ `0x101f328c0`）。关闭通道时调用 `ngtcp2_conn_shutdown_stream` 发送 `RESET_STREAM` / `STOP_SENDING`，应用层错误码固定为 **`0x78`（`120`）**。
- **流上帧封装格式（Stream Framing）**：由于 QUIC 流是无边界字节流，每条 DataChannel 消息被封装为 **`4 + N + 4` 字节**的定界帧（前缀 `length` 的数值等于 `N + 4`，不含 `length` 自身 4 字节）：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                frame_length = N + 4 (uint32_be)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
~                     Message Payload (N Bytes)                 ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        channel_sid (uint16_le)        |  msg_type (uint16_le) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **`msg_type`（`webrtc::DataMessageType`，16 位小端尾部）**：
  - `1` (`kBinary`)：应用层二进制消息（如 `CONTROL_DATA_CHANNEL` 57B `DataBuffer`、`PROTOBUF_DATA_CHANNEL`、`BINARY_DATA_CHANNEL` `"TERM"` 帧、`FILE_DATA_CHANNEL` 文件块）。
  - `2` (`kControl`)：带内 **RFC 8832 DCEP（Data Channel Establishment Protocol）** 控制帧。`QuicDataChannel::OnDataReceived`（`0x101a6c274`）在此类型下解析 `0x03`（`DATA_CHANNEL_OPEN`，携带通道名、`channel_type`、优先级与协议串）并回复 `0x02`（`DATA_CHANNEL_ACK`）。
  - `3` (`kText`)：UTF-8 文本消息（如 `TEXT_DATA_CHANNEL` JSON 控制指令）。
- **单通道接收缓存上限**：`QuicDataChannel` 在 `0x101a6c5a4` 处强制检查未消费接收队列字节数，一旦超过 **`16 MiB`（`0x1000001` = `16,777,217` B 触发阈值）** 即记录队列溢出并主动关闭该 `QuicDataChannel`。

---

## 2. 视频流 `DecryptConfig` 审计、H.265 语法解析与 VideoToolbox 硬件解码管线

### 2.1 `DecryptConfig` (`src/decoder/video/decrypt_config.cpp`) 内存布局与调用链静态审计

编译单元 `src/decoder/video/decrypt_config.cpp`（源码路径常量位于 `0x1023975ed` / `fileoff = 0x23975ed`）对应的机器码位于 `0x1014ca730..0x1014cb140`，包含工厂方法 `CreateCencConfig`（`0x1014ca730`）、`CreateCbcsConfig`（`0x1014ca7b0`）、核心构造函数 `DecryptConfig::DecryptConfig`（`0x1014ca864`）、`Clone`（`0x1014cab0c`）、`CopyNewSubsamplesIV`（`0x1014cab44`）、等价比较 `Matches`（`0x1014cac08`）以及日志格式化函数 `Format`（`0x1014caf94`）。

由 `operator new(0x60)`（`0x1014ca74c` / `0x1014ca7d8`）与构造函数字段写入指令还原的 `DecryptConfig` 精确内存布局（总大小 **`0x60` = 96 Bytes**）如下：

| 偏移范围 | 大小 | C++ 类型 | 字段名 | L1 指令约束与语义 |
|---|---|---|---|---|
| `+0x00..+0x03` | `4 B` | `uint32_t` (`EncryptionScheme`) | `m_encryption_scheme` | `0 = "Unencrypted"`（`0x10239766d`）、`1 = "CENC"`（AES-128-CTR，`0x1014cafdc` 处立即数 `0x434e4543`）、`2 = "CBCS"`（AES-128-CBC Pattern，`0x1014caff8` 处立即数 `0x53434243`） |
| `+0x04..+0x07` | `4 B` | `uint8_t[4]` | `_pad0` | 8 字节对齐填充 |
| `+0x08..+0x1f` | `24 B` | `std::string` | `m_key_id` | libc++ SSO 字符串；构造函数在 `0x1014ca9b8` 断言 `m_key_id.size() > 0u`（`"m_key_id.size() > 0u"` @ `0x102397612`） |
| `+0x20..+0x37` | `24 B` | `std::string` | `m_iv` | 初始向量；构造函数在 `0x1014ca9ec` 强制断言 `m_iv.size() == 16`（`"m_iv.size() == static_cast<size_t>(DecryptConfig::kDecryptionKeySize)"` @ `0x102397627`） |
| `+0x38..+0x4f` | `24 B` | `std::vector<SubsampleEntry>` | `m_subsamples` | 每个 `SubsampleEntry` 为 8 字节 `{ uint32_t clear_bytes; uint32_t cypher_bytes; }`；`CBCS` 模式允许为空，`CENC` 模式存储明密文分段表 |
| `+0x50..+0x5b` | `12 B` | `std::optional<EncryptionPattern>` | `m_encryption_pattern` | `+0x50` 为 `bool has_value`（1B + 3B 对齐），`+0x54..+0x5b` 为 `{ uint32_t crypt_byte_block; uint32_t skip_byte_block; }`；仅 `encryption_scheme == 2 (CBCS)` 时置 `has_value = true`（断言 @ `0x1014caa20`） |
| `+0x5c..+0x5f` | `4 B` | `uint8_t[4]` | `_pad1` | 结构体尾部对齐至 `0x60` 字节 |

#### 静态接线审计结论（L1 死代码证明）

对整个 `nrd-ios-client` 代码段与数据段进行全量分支目标（`BL` / `B`）、函数指针装载（`ADRP + ADD/LDR`）及虚表槽位扫描，得出以下确定性结论：

1. **零实例创建**：`CreateCencConfig`（`0x1014ca730`）、`CreateCbcsConfig`（`0x1014ca7b0`）、`DecryptConfig::DecryptConfig`（`0x1014ca864`，仅被上述两个工厂与 `Clone`/`CopyNewSubsamplesIV` 内部调用）以及 `Clone`（`0x1014cab0c`）在全二进制中**外部调用者数量为 `0`**。
2. **`DecoderBuffer` 槽位恒空**：紧邻其前的编码帧容器 `DecoderBuffer`（构造函数 `0x1014ca5fc`，虚表 `0x102773a60`）在偏移 **`[this + 0xb0]`** 处持有一个 `std::unique_ptr<DecryptConfig>`，构造时无条件写入 `str xzr, [x19, #0xb0]`（`nullptr`），且不存在任何 `set_decrypt_config` 写入调用；虚表读取方法 `0x1014ca598` / `0x1014ca728` 亦恒返回空指针。
3. **无媒体帧级解密器接入**：`libstreamer` RTP 视频接收管线与 WebRTC `RtpVideoStreamReceiver2` 中均未挂载 `webrtc::FrameDecryptorInterface`，`decrypt_config.cpp` 周边亦无任何调用 OpenSSL `EVP_aes_128_ctr` / `EVP_aes_128_cbc` 或 CommonCrypto `CCCrypt` 解密视频 NALU 的逻辑。该文件系复用 Chromium `media/base/decrypt_config.cc` 基础数据结构代码库的未裁剪遗留编译单元；实际远程桌面视频流加密完全由底层 **WebRTC DTLS-SRTP** 承担。

### 2.2 `H265Parser` (`src/decoder/video/h265_parser.cpp`) NALU / VPS / SPS / PPS / HDR10 SEI 解析规格

`src/decoder/video/h265_parser.cpp`（路径字符串位于 `0x102397aeb` / `fileoff = 0x2397aeb`）位于 `0x1014d2b64..0x1014de80c`，同样源自 Chromium `media::H265Parser` 深度定制移植，用于在送入硬件解码器前提取色度格式、位深、分辨率、DPB 参考帧需求与 HDR10 色彩元数据：

| 函数职责 | `vmaddr` 入口 | 核心解析行为与结构体规格 |
|---|---|---|
| Annex-B 起始码扫描 + RBSP 去防竞争字节 | `0x1014cc9f0` / `0x1014cb404` | 定位 `0x000001` / `0x00000001` 起始码，剥离 `0x000003` Emulation Prevention Byte 后进行指数哥伦布（`ue(v)` / `se(v)`）比特流读取 |
| `H265Parser::AdvanceToNextNALU` | `0x1014d2c3c` | 解析 2 字节 HEVC NALU Header：校验 `forbidden_zero_bit(1) == 0`，提取 `nal_unit_type(6)`（存 `+0x10`）、`nuh_layer_id(6)`（存 `+0x14`）、`nuh_temporal_id_plus1(3) != 0`（存 `+0x18`） |
| `H265Parser::ParseVPS` | `0x1014d4130` | 分配 `0x88`（136）字节 `H265VPS`，解析 `vps_video_parameter_set_id`（`0..15`）、`vps_max_layers_minus1`、`vps_max_sub_layers_minus1` 与 `ProfileTierLevel`，存入 `m_active_vps[16]` |
| `ParseProfileTierLevel` | `0x1014d55bc` | 解析 `general_profile_idc`、`general_level_idc` 及渐进扫描约束标志；若检测到隔行扫描流则打印 `"Interlaced streams not supported"`（`0x10239796b`）并返回 `kUnsupportedStream (2)` |
| `H265Parser::ParseSPS` | `0x1014d5bb8` | 分配 `0x10b18`（`68,376`）字节 `H265SPS`：<br>• **色度子采样**：解析 `chroma_format_idc`（`0` 单色、`1` **`4:2:0`** `SubWidthC=2, SubHeightC=2`、`2` `4:2:2`、`3` **`4:4:4`** `SubWidthC=1, SubHeightC=1` 及 `separate_colour_plane_flag`）<br>• **分辨率与位深**：解析 `pic_width_in_luma_samples`、`pic_height_in_luma_samples`、`conf_win_*` 裁剪框、`bit_depth_luma_minus8` 与 `bit_depth_chroma_minus8`（校验范围 `8..16` bit）<br>• **DPB 与预测结构**：按 ITU-T H.265 Table A.8 计算 `MaxDpbSize`，调用 `ParseScalingListData`（`0x1014d7554`）与 `ParseStRefPicSet`（`0x1014d7cd0`）<br>• **VUI 色彩空间（`0x1014d85b8`）**：提取 `video_full_range_flag`、`colour_primaries`（BT.709=1 / BT.2020=9）、`transfer_characteristics`（BT.709=1 / **SMPTE ST 2084 PQ=16** / **ARIB STD-B67 HLG=18**）与 `matrix_coeffs` |
| `H265Parser::ParsePPS` | `0x1014d9028` | 分配 `0x63c`（`1,596`）字节 `H265PPS`，解析 `pps_pic_parameter_set_id`（`0..63`）、依赖的 `pps_seq_parameter_set_id`、Tile 分区、`qp_bd_offset` 与 `pps_range_extension`（高码率 `4:4:4` 扩展） |
| `H265Parser::ParseSliceHeader` | `0x1014da8a4` | 校验 IRAP 帧类型（`BLA_W_LP=16`..`RSV_IRAP_VCL23=23`）、激活对应 SPS/PPS、解析 `slice_type` 与长期/短期参考帧集 |
| `H265Parser::ParseSEI` | `0x1014dd65c` | 解析 Prefix/Suffix SEI 载荷，显式提取三类消息：<br>• **`137` (`0x89`) `MASTERING_DISPLAY_COLOUR_VOLUME`**：HDR10 母版显示设备三原色坐标、白点与最大/最小亮度<br>• **`144` (`0x90`) `CONTENT_LIGHT_LEVEL_INFO`**：HDR10 `MaxCLL` 与 `MaxFALL`<br>• **`165` (`0xa5`) `ALPHA_CHANNEL_INFO`**：透明通道编码辅助信息 |

### 2.3 `video_toolbox_util.cpp` 与 `VideoToolBox` (`VTDecompressionSession`) 硬件解码配置

#### 1. Annex-B 转 HVCC/AVCC `CMSampleBuffer`（`src/util/apple/video_toolbox_util.cpp`，`0x102391900` / `0x10147d690..0x10147f800`）

Apple `VideoToolbox` 不直接接受 Annex-B 起始码字节流，必须先构造 `CMVideoFormatDescriptionRef` 并将每个 VCL/SEI NALU 改写为 4 字节大端长度前缀格式（HVCC / AVCC）：

- **格式描述符创建**：
  - HEVC：`CreateH265VideoFormatDescription`（`0x10147e940`）扫描输入帧中的 `VPS (32)`、`SPS (33)`、`PPS (34)` NALU，以 `NALUnitHeaderLength = 4` 调用 `_CMVideoFormatDescriptionCreateFromHEVCParameterSets`。
  - H.264：`CreateH264VideoFormatDescription`（`0x10147f694`）提取 `SPS (7)`、`PPS (8)` 调用 `_CMVideoFormatDescriptionCreateFromH264ParameterSets`。
- **样本缓冲零碎片封装**：
  - HEVC `H265AnnexBBufferToCMSampleBuffer`（`0x10147e374`）与 H.264 `H264AnnexBBufferToCMSampleBuffer`（`0x10147f30c`）首先过滤掉带内参数集 NALU，统计剩余切片总字节数（每个 NALU 计 `4 + nalu_size`）。
  - 从进程级 `CMMemoryPoolGetAllocator`（内存池单例初始化位于 `0x10147e7a8`）分配连续内存块，逐个 NALU 执行 `rev w10, w24`（`0x10147e600`）写入 **4 字节大端长度**并紧跟 `memcpy` NALU 主体，最后通过 `_CMBlockBufferCreateWithMemoryBlock` 与 `_CMSampleBufferCreate` 打包输出。

#### 2. `VTDecompressionSession` 像素格式矩阵与异步解码（`streamer::decoder::VideoToolBox`，`0x1014dee18..0x1014e1088`）

`streamer::decoder::VideoToolBox`（虚表 `0x102773d98`，解码器名称常量 `"VideoToolBox"` 位于 `0x102397ef7`）由工厂函数 `VideoDecoderFactory::CreateVideoDecoder`（`0x101fd224c`）实例化，并在外层包裹 `webrtc::VideoDecoderSoftwareFallbackWrapper`（`0x1014e8248`）提供硬解异常兜底。

在 `VideoToolBox::ResetDecompressionSession`（`0x1014dfff4`）中，`destinationImageBufferAttributes` 字典强制写入 **`kCVPixelBufferMetalCompatibilityKey = @YES`** 与 **`kCVPixelBufferIOSurfacePropertiesKey = @{}`**（确保解码输出直接驻留于 GPU 可零拷贝共享的 `IOSurface` 内核缓冲区），并根据码流色度采样与位深选择以下 4 种双平面（Bi-Planar）`OSType` 像素格式：

| 色度子采样 (`chroma_sampling`) | 位深 (`bit_depth`) | iOS 系统版本门控 | 目标 `CVPixelFormatType` (`OSType` / Hex) | Apple 常量名与内存排布 |
|---|---|---|---|---|
| `4:2:0` (`chroma_format_idc == 1`) | `8-bit` | 全版本支持 | **`'420v'`** (`0x34323076`) | `kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange`（NV12，Plane 0 `W×H` 8-bit Y，Plane 1 `W/2×H/2` 8-bit CbCr） |
| `4:2:0` (`chroma_format_idc == 1`) | `10-bit` | 全版本支持 | **`'xf20'`** (`0x78663230`) | `kCVPixelFormatType_420YpCbCr10BiPlanarFullRange`（P010 等价高 10 位对齐双平面，Plane 0 16-bit Y，Plane 1 16-bit CbCr） |
| `4:4:4` (`chroma_format_idc == 3`) | `8-bit` | **iOS ≥ 14.3** (`0x1014deeb0`) | **`'444v'`** (`0x34343476`) | `kCVPixelFormatType_444YpCbCr8BiPlanarVideoRange`（无色度降采样双平面，Plane 0 `W×H` 8-bit Y，Plane 1 `W×H` 8-bit CbCr） |
| `4:4:4` (`chroma_format_idc == 3`) | `10-bit` | **iOS ≥ 14.3** (`0x1014deeb0`) | **`'xf44'`** (`0x78663434`) | `kCVPixelFormatType_444YpCbCr10BiPlanarFullRange`（全色度 10-bit 双平面，Plane 0 `W×H` 16-bit Y，Plane 1 `W×H` 16-bit CbCr） |

会话级硬件加速与低延迟属性配置如下：

- **强制硬件加速规格**：在 **iOS ≥ 17.0** 上向 `videoDecoderSpecification` 传入 `kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder = @YES`（`0x1014e0230`）。
- **实时零缓冲解码**：创建会话后立即调用 `_VTSessionSetProperty(session, kVTDecompressionPropertyKey_RealTime, kCFBooleanTrue)`（`0x1014e03f8`），关闭 B 帧重排额外排队延迟。
- **异步解码与失效自愈**：`VideoToolBox::Decode`（`0x1014df6c0`）以 `decodeFlags = 1`（`kVTDecodeFrame_EnableAsynchronousDecompression`）调用 `_VTDecompressionSessionDecodeFrameWithOutputHandler`（回调闭包位于 `0x1014dfaec`）。若系统切后台导致返回 `kVTInvalidSessionErr (-12903)`，自动触发 `ResetDecompressionSession` 重建硬解上下文并重喂当前 IDR/IRAP 帧。

---

## 3. Metal 零拷贝视频渲染管线与内嵌 `MTLB` 着色器逆向

### 3.1 渲染管线类层次、ProMotion 120 Hz 调度与线程模型

`libstreamer` 的 iOS 视频渲染器（`streamer::renderer::video::*`，机器码区间 `0x1015230a0..0x1015308bc`）由 7 个紧密协作的 Objective-C++ 类构成：

| Objective-C++ 类名 (`Class vmaddr`) | 父类 | 实例大小 | 核心成员变量 (`offset: name`) | 关键方法与 `vmaddr` |
|---|---|---|---|---|
| `MetalView` (`0x10295f178`) | `MTKView` | `40 B` (+父类) | `+8: m_pipeline`<br>`+16: m_display_link`<br>`+24: m_display_link_target`<br>`+32: _session_handle` | `initWithFrame:handle:` `0x101526200`<br>`initializeView` `0x10152647c`<br>`drawInMTKView:` `0x101526948`<br>`createDisplayLink` `0x101526c2c`<br>`updateRenderFrame:presentationTicket:` `0x101526f98` |
| `MetalDisplayLinkTarget` (`0x10295f128`) | `NSObject` | `16 B` | `+8: m_view` (弱引用防环) | `initWithView:` `0x101526138`<br>`displayLinkDidFire:` `0x1015261b8` |
| `IOSMetalRendererOutput` (`0x10295f0d8`) | `MetalRendererOutput` | `32 B` | 继承父类三成员 | `initWithView:` `0x1015230a0`（加载内嵌 `MTLB` 并以 `pixelFormat = 80` 初始化管线） |
| `MetalRendererOutput` (`0x10295f268`) | `NSObject` | `32 B` | `+8: m_device`<br>`+16: m_render_pipeline_state`<br>`+24: _metalLayer` | `initWithView:` `0x10152c72c`<br>`configureWithLibrary:pixelFormat:` `0x10152c920`<br>`configureForFrame:outputMode:videoTrack:` `0x10152d120`<br>`nextDrawable` `0x10152d140`<br>`bindToEncoder:` `0x10152d1dc` |
| `MetalFrameTextureInput` (`0x10295f1c8`) | `NSObject` | `32 B` | `+8: m_texture_cache`<br>`+16: m_texture_y`<br>`+24: m_texture_uv` | `initWithDevice:` `0x101527824`<br>`prepareImageBuffer:bitDepth:` `0x101527990`<br>`yTexture` `0x101527e18` / `uvTexture` `0x101527e3c` |
| `MetalRenderEncoder` (`0x10295f218`) | `NSObject` | `41 B` | `+8: m_device`<br>`+16: m_frame_input`<br>`+24: m_output`<br>`+32: m_sampler`<br>`+40: m_point_sample` | `initWithDevice:frameInput:output:` `0x101528418`<br>`encodeToCommandBuffer:drawable:geometry:context:` `0x1015285fc`<br>`updateSampler:context:` `0x101528de8` |
| `MetalRendererPipeline` (`0x10295f2b8`) | `NSObject` | `560+ B` | `+8: m_frame_input`<br>`+16: m_output`<br>`+24: m_render_encoder`<br>`+32: m_command_queue`<br>`+48: m_scheduler`<br>`+280: m_present_wakeup`<br>`+284: m_geometry_cache` | `initWithView:output:geometryProfile:` `0x10152db00`<br>`updateFrame:presentationTicket:` `0x10152e0f8`<br>`processOutputWork:` `0x10152e78c`<br>`submitPreparedFrame:work:` `0x10152ee40`<br>`handleCommandBufferCompleted:work:` `0x10152f310` |

#### 渲染调度与高刷唤醒机制

1. **`MTKView` 与 `CAMetalLayer` 低延迟配置（`-[MetalView initializeView]` @ `0x10152647c`）**：
   - 调用 `_MTLCreateSystemDefaultDevice` 获取系统 GPU 设备，设置 `colorPixelFormat = MTLPixelFormatBGRA8Unorm (0x50 / 80)`、`framebufferOnly = YES`（允许 GPU 帧缓冲压缩直扫显示控制器）、`layer.opaque = YES`、`autoResizeDrawable = NO`。
   - 将 `MTKView` 设为 **`paused = YES`** 且 **`enableSetNeedsDisplay = YES`**（禁止无新帧时的固定周期空转重绘），并配置底层 `CAMetalLayer.maximumDrawableCount = 3`（三缓冲流水）与 `allowsNextDrawableTimeout = YES`。
2. **ProMotion 60–120 Hz `CADisplayLink` 按需驱动（`-[MetalView createDisplayLink]` @ `0x101526c2c`）**：
   - 在 iOS ≥ 15.0 上调用 `_CAFrameRateRangeMake(60.0f /* 0x42700000 */, 120.0f /* 0x42f00000 */, 120.0f /* 0x42f00000 */)` 设置 `preferredFrameRateRange`（旧系统回退至 `preferredFramesPerSecond = 120` [`0x78` @ `0x101526d34`]），以 `NSRunLoopCommonModes` 挂载到主线程 `NSRunLoop`。
   - 解码线程调用 `updateRenderFrame:presentationTicket:`（`0x101526f98`）将最新 `VideoFrame` 推入 `MetalRendererPipeline::m_scheduler` 无阻塞单槽覆盖队列；每次 VSync 触发 `displayLinkDidFire`（`0x10152696c`）时先查询 `-[MetalRendererPipeline hasPendingFrame]`（`0x10152e5bc`），仅当存在待渲染新帧时才触发 `setNeedsDisplay` → `drawInMTKView:` → `processPendingWork`（`0x10152e5c4`）。
3. **GPU 完成回调与全链路卡顿归因（`0x10152efe8` → `0x10152f310`）**：
   - `submitPreparedFrame:work:`（`0x10152ee40`）在 `[commandBuffer presentDrawable:]` 与 `[commandBuffer commit]` 前注册 `addCompletedHandler:`，在 GPU 实际完成渲染后回调 `handleCommandBufferCompleted:work:`（`0x10152f310`），结合帧内携带的时间戳计算 `capture / encode / transport / decode / render` 五段耗时评分并在异常时输出 `"jank attribution cause:{}"`（`0x10239d488`）。

### 3.2 `CVMetalTextureCache` 双平面 `IOSurface` 零拷贝纹理绑定

`MetalFrameTextureInput`（`0x101527824..0x101527f1c`）负责在不发生任何 CPU↔GPU 内存拷贝的前提下将 `VideoToolBox` 产出的 `CVPixelBufferRef` 映射为一对 `MTLTexture`：

1. **纹理缓存创建**：`-[MetalFrameTextureInput initWithDevice:]`（`0x101527824`）调用 `_CVMetalTextureCacheCreate(kCFAllocatorDefault, nil, device, nil, &m_texture_cache)`。
2. **双平面零拷贝映射（`-[MetalFrameTextureInput prepareImageBuffer:bitDepth:]` @ `0x101527990`）**：
   - 调用 `_CVPixelBufferGetPlaneCount(imageBuffer)` 并要求 `planeCount > 1`（若收到非原生 I420 内存缓冲则在 `prepareInput:` @ `0x10152f630` 记录 `"drop metal frame: native buffer required"` @ `0x10239cc7a` 并丢弃）。
   - 根据帧位深（`bitDepth == 8` vs `10-bit`）分别对 Plane 0（亮度 Y）与 Plane 1（交错色度 CbCr）调用 `_CVMetalTextureCacheCreateTextureFromImage`：

| 平面索引 (`planeIndex`) | 绑定的片元纹理槽位 | 平面几何尺寸 | `bitDepth == 8` (`'420v'` / `'444v'`) 的 `MTLPixelFormat` | `bitDepth != 8` (10-bit `'xf20'` / `'xf44'`) 的 `MTLPixelFormat` | 着色器采样通道 |
|---|---|---|---|---|---|
| **Plane 0** (Luma `Y`) | `m_texture_y` → `[[texture(0)]]` | `W × H` (`CVPixelBufferGetWidthOfPlane(buf, 0)`) | **`MTLPixelFormatR8Unorm` (`10` / `0x0a`)** | **`MTLPixelFormatR16Unorm` (`20` / `0x14`)** | `.r` (归一化至 `[0.0, 1.0]`) |
| **Plane 1** (Chroma `CbCr`) | `m_texture_uv` → `[[texture(1)]]` | `4:2:0` 为 `W/2 × H/2`<br>`4:4:4` 为 `W × H` (`GetWidthOfPlane(buf, 1)`) | **`MTLPixelFormatRG8Unorm` (`30` / `0x1e`)** | **`MTLPixelFormatRG16Unorm` (`60` / `0x3c`)** | `.rg` (`r = Cb`, `g = Cr`，归一化至 `[0.0, 1.0]`) |

由于 `'xf20'` 与 `'xf44'` 的 10-bit 采样值在 16-bit 字中采用高位左对齐（MSB-aligned 10-bit in 16-bit container），直接以 `R16Unorm` / `RG16Unorm` 硬件归一化采样即可与 8-bit `R8Unorm` / `RG8Unorm` 共用同一套 `[0.0, 1.0]` 浮点着色器，无需在 Shader 中额外移位。每次绑定新帧前（或 `dealloc` 时），`releaseTextures`（`0x101527e60`）释放上一帧的 `CVMetalTextureRef` 引用以归还 `IOSurface` 缓冲池。

### 3.3 几何变换矩阵 (`MetalGeometry`) 与 `MetalRenderEncoder` 渲染通道编码

1. **旋转、缩放与裁剪几何计算（`prepareGeometry:input:` @ `0x10152fa10` → `sub_10152986c` @ `0x10152986c..0x10152a1cc`）**：
   - `sub_10152a1cc` 首先对全部缩放、平移、枢轴与视口参数执行 IEEE-754 有限值校验（`(|bits| & 0x7fffffff) <= 0x7f7fffff`，阻断 `NaN` / `Inf`）。
   - 检查帧旋转角度 `[req + 0x08]`：若为 `90°`（`0x5a`）或 `270°`（`0x10e`），在计算宽高比适配矩形前自动交换源宽高（`0x101529ab0..0x101529ac0`），并将角度乘以常量 `0x3c8efa35`（`0.017453292f = π / 180.0f` @ `0x101529b94`）转换为弧度，调用 `sub_10152a29c`（`___sincosf_stret` 绕 Z 轴 `(0, 0, 1)` 旋转）与 `sub_10152a398`（平移合成）生成列主序 **`float4x4` 变换矩阵（64 Bytes）**，同时生成 4 个顶点的 **`{ float2 pos, float2 uv }` 矩形条带顶点数组（64 Bytes）**、目标 `MTLViewport`、`MTLScissorRect` 及 `point_sample` 点采样判定标志（当源像素与物理 Drawable 像素 1:1 对齐时可切换最近邻采样避免模糊）。
2. **管线描述符与渲染命令编码（`0x10152c920` & `0x1015285fc`）**：
   - `-[MetalRendererOutput configureWithLibrary:pixelFormat:]`（`0x10152c920`）构建 `MTLRenderPipelineDescriptor`：顶点布局 `Buffer[0]` 步长 `16` 字节（`MTLVertexStepFunctionPerVertex`），`Attribute[0]`（`position`）为 `MTLVertexFormatFloat2 (29)` 偏移 `0`，`Attribute[1]`（`texcoord`）为 `MTLVertexFormatFloat2 (29)` 偏移 `8`；颜色附件 `0` 像素格式为 `MTLPixelFormatBGRA8Unorm (80)`，**关闭混合（`blendingEnabled = NO`）**。
   - `-[MetalRenderEncoder encodeToCommandBuffer:drawable:geometry:context:]`（`0x1015285fc`）配置单通道 `MTLRenderPassDescriptor`（`loadAction = MTLLoadActionClear` 清屏黑底 `(0, 0, 0, 1)`，`storeAction = MTLStoreActionStore`），随后依次编码：
     - `setViewport:` 与 `setScissorRect:`
     - `setVertexBytes:length:64 atIndex:0`（4 顶点 Quad 数据，免 `MTLBuffer` 分配）
     - `setVertexBytes:length:64 atIndex:1`（`float4x4` 变换矩阵）
     - `setFragmentTexture:yTexture atIndex:0` 与 `setFragmentTexture:uvTexture atIndex:1`
     - `setFragmentSamplerState:m_sampler atIndex:0`（`MTLSamplerAddressModeClampToEdge`；`m_point_sample ? MTLSamplerMinMagFilterNearest : MTLSamplerMinMagFilterLinear`，由 `updateSampler:context:` @ `0x101528de8` 按需缓存更新）
     - `drawPrimitives:MTLPrimitiveTypeTriangleStrip (4) vertexStart:0 vertexCount:4`
     - `endEncoding`

### 3.4 内嵌 Apple `MTLB` 着色器库 (`vmaddr = 0x10214df28`) 容器解剖与 LLVM AIR Bitcode 还原

对整个 `46,957,792` 字节 Mach-O 进行全文件 `MTLB` 魔数扫描确认：**`fileoff = 0x214df28`（`vmaddr = 0x10214df28`，`__TEXT.__const` 段内）是全二进制唯一内嵌的预编译 Metal Library**（其余 `4d 54 4c 42 ...` 字节命中均为 `"MTLBuffer..."` / `"MTLBinaryArchive"` ASCII 反射字符串）。`-[IOSMetalRendererOutput initWithView:]`（`0x1015230a0`）从 `0x10214df20` 读取 64 位长度常量 `0x1c28`（`7,208` Bytes），包装为零拷贝 `dispatch_data_t` 后调用 `[device newLibraryWithData:error:]` 加载。

#### 表 3-A：内嵌 `MTLB` 容器结构（`vmaddr = 0x10214df28..0x10214fb50`，共 `7,208` Bytes）

| 容器相对偏移 | 绝对 `vmaddr` | 大小 | 区块 / 标签 | 解析结果（L1 字节核验） |
|---|---|---|---|---|
| `+0x00..+0x57` | `0x10214df28` | `88 B` (`0x58`) | `MTLB` File Header | Magic `"MTLB"` (`4d 54 4c 42`)，Platform/Version `0x00020001`，Total Size `0x1c28` (`7,208` B)，Function Count = **`2`** |
| `+0x58..+0x147` | `0x10214df80` | `240 B` (`0xf0`) | Function List (`2 × 0x78` B) | **Entry #0 (`+0x5c`)**：`NAME = "VS"`，`TYPE = 0` (`MTLFunctionTypeVertex`)，`MDSZ = 0xcf0` (`3,312` B)，`OFFT = (0x0, 0x0, 0x0)`，`VERS = AIR 2.2 / Metal 2.1`，SHA-256 = `ea40b8fd7ba9bfa7990818abd63ae53397c2682cc799fe974a3703498edd78a3`<br>**Entry #1 (`+0xd4`)**：`NAME = "FS"`，`TYPE = 1` (`MTLFunctionTypeFragment`)，`MDSZ = 0xda0`，`OFFT = (0x30, 0x8, 0xcf0)`，`VERS = AIR 2.2 / Metal 2.1`，SHA-256 = `47a937e5cee77f0cfb6cf0f5567994029cd6d140696581c4a797fb3dd1d5c5a0` |
| `+0x150..+0x187` | `0x10214e078` | `56 B` (`0x38`) | Public Metadata (`VATT` / `VATY`) | 声明 `VS` 两个顶点输入属性：`position` (`[[attribute(0)]]`, type `0x04` = `float2`) 与 `texcoord` (`[[attribute(1)]]`, type `0x04` = `float2`) |
| `+0x188..+0x197` | `0x10214e0b0` | `16 B` (`0x10`) | Private Metadata | 两条空 `ENDT` 终止标记 |
| `+0x1ac..+0xe9b` | `0x10214e0d4` | `3,312 B` (`0xcf0`) | LLVM Bitcode Module #0 (`BC\xc0\xde`) | Target `air64-apple-ios13.0.0`，Compiler `32023.864`，包含单一顶点函数 **`VS`**（1 个基本块，16 条 LLVM IR 指令） |
| `+0xe9c..+0x1c27` | `0x10214edc4` | `3,468 B` (`0xd8c`) | LLVM Bitcode Module #1 (`BC\xc0\xde`) | Target `air64-apple-ios13.0.0`，Compiler `32023.864`，包含单一片元函数 **`FS`**（1 个基本块，20 条 LLVM IR 指令，调用 `air.sample_texture_2d.v4f32`） |

#### 表 3-B：`FS` 片元着色器 LLVM Bitcode `CONSTANTS_BLOCK` 提取的精确 IEEE-754 色彩矩阵常量

对 `FS` 模块（`MTLB+0xe9c..0x1c28`）的 LLVM Bitcode 类型表、常量表与 `FUNCTION_BLOCK` 指令流直接解码，提取出全部 32 位 IEEE-754 浮点常量如下：

| Bitcode 常量记录 | 原始 32-bit 十六进制 (`uint32`) | IEEE-754 精确十进制值 | 理论推导值（ITU-R BT.601 Video-Range） | 矩阵角色 |
|---|---|---|---|---|
| `CST_DATA` `vec3` 偏置项 | `[0xbd808081, 0xbf008084, 0xbf008084]` *(注：Y 项末位舍入亦作 `-16/255`)* | **`(-0.06274510f, -0.50196081f, -0.50196081f)`** | $(-16/255,\ -128/255,\ -128/255)$ | 8-bit Studio Swing `[16..235]` / `[16..240]` 零点平移向量 |
| `CST_FLOAT` + `CST_AGGREGATE` 第 0 列 (`Y`) | `[0x3f950a89, 0x3f950a89, 0x3f950a89]` | **`(1.16438353f, 1.16438353f, 1.16438353f)`** | $255 / 219 \approx 1.16438356$ | 亮度 `Y'` 对 `(R, G, B)` 的等权缩放列 |
| `CST_DATA` `vec3` 第 1 列 (`Cb` / `U`) | `[0x00000000, 0xbec88d07, 0x40011654]` | **`(0.0f, -0.39176229f, 2.01723218f)`** | $(0,\ -\frac{255}{224}\cdot 0.344136,\ \frac{255}{224}\cdot 1.772)$ | 蓝色差 `Cb` 对 `(R, G, B)` 的权重列 |
| `CST_DATA` `vec3` 第 2 列 (`Cr` / `V`) | `[0x3fcc429d, 0xbf5020ac, 0x00000000]` | **`(1.59602678f, -0.81296766f, 0.0f)`** | $(\frac{255}{224}\cdot 1.402,\ -\frac{255}{224}\cdot 0.714136,\ 0)$ | 红色差 `Cr` 对 `(R, G, B)` 的权重列 |
| `CST_FLOAT` Alpha 项 | `0x3f800000` | **`1.0f`** | $1.0$ | 不透明输出 Alpha 通道（`INSERTELT` lane 3） |

#### 等价还原的 Metal Shading Language (MSL) 完整源码

根据 `VS`（3 次列加载 `GEP+LOAD` + `SHUFFLEVEC` 广播乘加：`col0 * pos.x + col1 * pos.y + col3`）与 `FS`（两次 `air.sample_texture_2d.v4f32` + `YCbCr` 偏置加法 + 3 列向量乘加 + Alpha `1.0f` 组装）的 IR 指令序列，内嵌 `MTLB` 等价的完整 MSL 源码为：

```metal
#include <metal_stdlib>
using namespace metal;

struct VertexIn {
    float2 position [[attribute(0)]];
    float2 texcoord [[attribute(1)]];
};

struct VertexOut {
    float4 position [[position]];
    float2 texcoord;
};

// Entry #0: MTLB+0x1ac..0xe9c (3,312 B, AIR 2.2 / Metal 2.1)
vertex VertexOut VS(
    VertexIn in [[stage_in]],
    constant float4x4& transform [[buffer(1)]]
) {
    VertexOut out;
    // IR 针对 z=0.0, w=1.0 做了常量折叠，仅加载 transform 的第 0、1、3 列：
    out.position = transform[0] * in.position.x
                 + transform[1] * in.position.y
                 + transform[3];
    out.texcoord = in.texcoord;
    return out;
}

// Entry #1: MTLB+0xe9c..0x1c28 (3,468 B, AIR 2.2 / Metal 2.1)
fragment float4 FS(
    VertexOut in [[stage_in]],
    texture2d<float, access::sample> yTex  [[texture(0)]],
    texture2d<float, access::sample> uvTex [[texture(1)]],
    sampler s [[sampler(0)]]
) {
    float  y  = yTex.sample(s, in.texcoord).r;
    float2 uv = uvTex.sample(s, in.texcoord).rg;

    // 硬编码 ITU-R BT.601 Video-Range (Limited-Range) YCbCr -> RGB 变换
    float3 yuv = float3(y, uv) + float3(-0.06274510f, -0.50196081f, -0.50196081f);
    float3 rgb = float3(1.16438353f,  1.16438353f, 1.16438353f) * yuv.x
               + float3(0.0f,        -0.39176229f, 2.01723218f) * yuv.y
               + float3(1.59602678f, -0.81296766f, 0.0f)        * yuv.z;

    return float4(rgb, 1.0f);
}
```

### 3.5 iOS 端 HDR 输出模式与色彩空间工程边界验证

对 `MetalRendererPipeline`、`MetalRendererOutput`、`IOSMetalRendererOutput` 及内嵌 `MTLB` 的联合反汇编揭示了当前版本（`4.50.1` build `213`）在 iOS 端的两项关键渲染边界事实：

1. **iOS 端显式拒绝切换至原生 EDR/HDR 输出图层**：
   - 当视频流携带 10-bit / HDR 元数据时，`-[MetalRendererPipeline processOutputWork:]`（`0x10152e78c`）将请求 `outputMode` 置为 `1`（日志标签 `"hdr"` @ `0x102393337`，而 `0` 对应 `"sdr"` @ `0x10239d2e0`），并调用 `-[MetalRendererOutput configureForFrame:outputMode:videoTrack:]`（`0x10152d120`）。
   - `IOSMetalRendererOutput` **未重写**该方法；基类实现（`0x10152d120..0x10152d13c`）仅含 7 条指令：`cmp w3, #1; b.ne 0f; mov w0, #2; ret; 0: ldr x8, [x0, #0x10]; cmp x8, #0; cset w0, eq; ret` —— 即只要 `outputMode == 1 (HDR)`，直接返回状态码 **`2`（`"unsupported"` @ `0x10239cd56`）**（SDR 模式下则按 `m_render_pipeline_state` 是否就绪返回 `0` 或 `1`）。同时全二进制未引用 `CAMetalLayer.wantsExtendedDynamicRangeContent`、`MTLPixelFormatBGR10A2Unorm` 或 `MTLPixelFormatRGBA16Float`。
2. **固定 BT.601 Limited-Range 矩阵且无后处理锐化通道**：
   - `FS` 着色器不接收任何 Uniform/Constant Buffer 参数，色彩转换矩阵硬编码为 **BT.601 Video-Range**，既未按 SPS VUI 动态切换 BT.709 / BT.2020 或 Full-Range（如 `'xf20'` / `'xf44'` 10-bit 格式名义上的 Full-Range 标识），也不存在 PQ（ST.2084）/ HLG（ARIB STD-B67）EOTF 色调映射或 CAS/FSR 空间锐化 Pass。10-bit `'xf20'`/`'xf44'` 帧虽能完成硬解与 `R16Unorm`+`RG16Unorm` 零拷贝采样，最终仍经同一套 `FS` 矩阵量化写入 `BGRA8Unorm` 8-bit SDR Drawable。

---

## 4. 端到端视频接收、解码与 Metal 零拷贝渲染全链路流程图

```mermaid
flowchart TD
    UDP["ICE 单端口 UDP Socket (cricket::PacketTransportInternal)"]
    UDP -->|"首字节 0x40..0x7F 或 0xC0..0xFF (len >= 22B)"| QUIC["cricket::QuicTransport (0x10171b168) | ngtcp2 1.10.0 BBR + QuicTLS 1.3 (TLS_AES_256_GCM_SHA384 / P-521)"]
    QUIC -->|"512 Bidi Streams (无 ALPN, DATAGRAM=0): u32_be len + payload + u16_le sid + u16_le type"| QDC["webrtc::QuicDataChannel (0x101a6aa3c) | 5 条命名 DataChannel (CONTROL / PROTOBUF / TEXT / BINARY / FILE)"]

    UDP -->|"首字节 0x14..0x3F (DTLS) 与 0x80..0xBF (SRTP/SRTCP)"| SRTP["WebRTC DtlsSrtpTransport | 音频与视频 RTP 包层解密及完整性校验"]
    SRTP --> RTP["RTP 视频解包与帧重组 (DecoderBuffer @ 0x1014ca5fc)"]
    RTP -.->|"offset +0xb0 DecryptConfig 指针恒为 nullptr (decrypt_config.cpp @ 0x1014ca730 零调用未接线)"| PARSE["H265Parser (0x1014d2b64) 与 H.264 Parser | 解析 Annex-B VPS / SPS (4:2:0 vs 4:4:4, 8/10-bit, VUI) / PPS / HDR10 SEI"]
    RTP --> PARSE

    PARSE --> VTUTIL["video_toolbox_util.cpp (0x10147e374 / 0x10147e940) | 创建 CMVideoFormatDescription + CMMemoryPool 重写 4B BE HVCC/AVCC 长度"]
    VTUTIL --> VTSESS["VideoToolBox::Decode (0x1014df6c0 / Reset @ 0x1014dfff4) | VTDecompressionSession 异步硬解输出 IOSurface 双平面 420v / xf20 / 444v / xf44"]

    VTSESS -->|"CVPixelBufferRef (IOSurface-backed)"| SCHED["MetalView::updateRenderFrame: (0x101526f98) -> MetalRendererPipeline::m_scheduler 最新帧队列"]
    VSYNC["CADisplayLink (0x101526c2c) | ProMotion CAFrameRateRangeMake(60, 120, 120)"] -->|"hasPendingFrame -> setNeedsDisplay"| PIPE["MetalRendererPipeline::processPendingWork (0x10152e5c4) | HDR outputMode=1 在 0x10152d120 返回 unsupported, 保持 SDR"]
    SCHED --> PIPE

    PIPE --> TEXCACHE["MetalFrameTextureInput::prepareImageBuffer:bitDepth: (0x101527990) | CVMetalTextureCache 零拷贝绑定 Plane 0 Y (R8/R16Unorm) 与 Plane 1 CbCr (RG8/RG16Unorm)"]
    TEXCACHE --> ENC["MetalRenderEncoder::encodeToCommandBuffer: (0x1015285fc) | 内嵌 MTLB @ 0x10214df28 (7,208 B): VS float4x4 几何变换 + FS BT.601 Limited-Range YCbCr 转 RGB"]
    ENC --> LAYER["CAMetalLayer (MTLPixelFormatBGRA8Unorm = 80, maxDrawable=3) | presentDrawable + addCompletedHandler 五段延迟与卡顿归因 (0x10152f310)"]
```
