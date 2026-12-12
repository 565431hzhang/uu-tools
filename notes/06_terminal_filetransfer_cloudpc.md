# 远程终端、断点续传文件传输与云电脑／MuMu 模拟器多窗控制子系统深度逆向报告（WI-008）

- **目标样本**：`Payload/nrd-ios-client.app/nrd-ios-client`（`com.netease.uuremote` v4.50.1 build 213，`arm64` Mach-O，`cryptid = 0`）
- **关联渲染资源**：`Payload/nrd-ios-client.app/SwiftTerm_SwiftTerm.bundle/default.metallib`（`27,204` B，`MTLB` 预编译着色器库）
- **分析范围**：`Module/Terminal/*` + `SwiftTerm`、`Module/FileTransfer/*` + `FILE_DATA_CHANNEL`、`Module/CloudPc/*` + `Module/ControlPanel/MumuSettings/*`
- **证据等级**：全量结论基于主程序 Mach-O `__TEXT.__text` 反汇编、`__TEXT.__swift5_types` / `__TEXT.__swift5_fieldmd` / `__TEXT.__swift5_reflstr` Swift 反射元数据、`LC_DYLD_CHAINED_FIXUPS` 导入符号绑定解析及 `__TEXT.__cstring` 编译单元常量交叉核实（L1 二进制实证；本镜像 `__TEXT` 基址 `0x100000000`、`fileoff = 0`，故 `fileoff = vmaddr - 0x100000000`）。

---

## 1. 远程终端子系统（`Module/Terminal/*` + `SwiftTerm` + `gv_pb` / `"TERM"` 双通道协议）

### 1.1 子系统总体架构与双通道分工

远程终端并非复用桌面视频流（`CT_DESKTOP`），而是通过独立采集模式 `ConnectCaptureType.CT_TERMINAL = 8`（`__cstring` @ `0x1022fb940`）建立无视频轨的轻量级 WebRTC 会话，并将信令控制与高频字节流拆分为两条 WebRTC DataChannel 协同工作：

1. **控制与状态通知平面（`TEXT_DATA_CHANNEL` @ `0x10239f924`）**：承载 `gv_pb.Message` Protobuf 帧，负责进入终端前的**被控端环境与锁屏预检**（`RpcRequest.terminal_check_env_req` / `RpcResponse.terminal_check_env_resp`）、**会话重命名**（`RpcRequest.terminal_rename_session_req` / `RpcResponse.terminal_rename_session_resp`）以及**被控端会话列表变更广播**（`Message.terminal_session_changed`）。
2. **PTY 会话与数据流平面（`BINARY_DATA_CHANNEL` @ `0x10239f975`）**：承载固定 **16 字节 `"TERM"` 头部**的自定义二进制帧（`TerminalFrame`），负责会话枚举（`LIST_SESSIONS`）、创建／附着（`OPEN` / `OPEN_RESP`）、门禁密码解锁（`UNLOCK_REQ` / `UNLOCK_RESP`）、标准输入输出字节流（`STDIN` / `STDOUT`）、终端网格尺寸同步（`RESIZE`）、信号／退出通知（`SIGNAL` / `EXIT`）、后台挂起脱离（`DETACH`）与强制销毁（`KILL_SESSION`）。
3. **带外推送升级平面（`NGPush` / `HomeRoomManager`）**：当被控端版本过低触发终端组件在线升级时，服务端通过房间推送下发 `type = "terminal_upgrade"`（`0x10233e9c0`），由 `TerminalUpgradeModel` 解析升级结果并恢复建连。

---

### 1.2 核心 Swift 类型反射布局与职责拆解

下表汇总从 `__TEXT.__swift5_types` 与 `__TEXT.__swift5_fieldmd` 提取的远程终端核心类／结构体／枚举元数据坐标：

| Swift 类型全名 | 类型 | `cd_vm` (`cd_fo`) | `field_vm` (`field_fo`) | 父类 | 字段数 | 核心职责 |
|---|---|---|---|---|---|---|
| `nrd_ios_client.TerminalViewController` | `class` | `0x102433620` (`0x2433620`) | `0x1024ceac8` (`0x24ceac8`) | `BaseViewController` | 49 | 终端主界面控制器，管理 `RemoteHistoryTerminalView`、软键盘过渡冻结、远端历史滚动缓冲与直输／编辑后发送双模式 |
| `nrd_ios_client.TerminalControlSession` | `class` | `0x10245d790` (`0x245d790`) | `0x1024e7af4` (`0x24e7af4`) | `NSObject` | 5 | 门禁预检与会话列表页共享的轻量级连接控制器，支持向 `TerminalSession` 移交并在返回时执行 `reclaimRemoteSessionDelegate()` |
| `nrd_ios_client.TerminalSession` | `class` | `0x1024336ec` (`0x24336ec`) | `0x1024cedf4` (`0x24cedf4`) | `NSObject` | 37 | 单路活跃 PTY 会话状态机，维护 `OPEN` 重试、Windows ConPTY `503` 退避、防抖 `RESIZE`、断线重连恢复与页内解锁态 |
| `nrd_ios_client.TerminalEntryGateCoordinator` | `class` | `0x10245d840` (`0x245d840`) | `0x1024e7b50` (`0x24e7b50`) | `NSObject` | 11 | 终端准入门禁协调器，编排 `.checkingEnv` → `.unlockingAuto` → `.unlockingManual` 三阶段解锁与异常拦截 |
| `nrd_ios_client.TerminalDirectInputSink` | `class` | `0x102431b2c` (`0x2431b2c`) | `0x1024cdc04` (`0x24cdc04`) | Swift Object | 3 | 直输模式按键编码汇点，结合 `applicationCursor` 模式与 `Ctrl/Alt/Shift/Option` 锁存修饰键发射 VT 转义字节序列 |
| `nrd_ios_client.TerminalAutoUnlockAdapter` | `class` | `0x102455b34` (`0x2455b34`) | `0x1024e19e8` (`0x24e19e8`) | `NSObject` | 4 | 本地锁屏密码库（`LockPasswordStore`）与 FaceID/TouchID 生物识别自动解锁适配器 |
| `nrd_ios_client.TerminalSessionListViewModel` | `class` | `0x10245d9b4` (`0x245d9b4`) | `0x1024e7e94` (`0x24e7e94`) | Swift Object | 29 | 多会话列表视图模型，驱动 `LIST_SESSIONS`、`OPEN(sessionId=0)` 预创建、`KILL_SESSION` 与 `RenameSessionReq` |
| `nrd_ios_client.TerminalUpgradeModel` | `class` | `0x102456174` (`0x2456174`) | `0x1024e1c90` (`0x24e1c90`) | `RoomPushMessageData` | 6 | `"terminal_upgrade"` 房间推送数据模型，跟踪被控端终端子系统升级版本与结果码 |
| `nrd_ios_client.TerminalViewModel` | `class` | `0x10242507c` (`0x242507c`) | `0x1024c6c10` (`0x24c6c10`) | Swift Object | 10 | 桥接 `TerminalSession` 与 `TerminalViewController`，管理 `TerminalSystemMessageEmitter` 及首帧打开埋点 |
| `nrd_ios_client.TerminalFrame` | `struct` | `0x1024335e8` (`0x24335e8`) | `0x1024ce9b8` (`0x24ce9b8`) | Value Type | 4 | `BINARY_DATA_CHANNEL` 16 字节 `"TERM"` 协议帧内存表示（`type`、`flags`、`sessionId`、`payload`） |
| `nrd_ios_client.RemoteHistoryTerminalView` | `class` | `0x10245dacc` (`0x245dacc`) | `0x1024e81f4` (`0x24e81f4`) | `SwiftTerm.TerminalView` | 2 | 定制 `SwiftTerm` 终端视图子类，支持远端历史回滚时隐藏光标（`suppressesCaretForRemoteHistory`） |

#### 1.2.1 各核心类字段级布局与关键方法

1. **`TerminalViewController`（`cd_vm=0x102433620`, `field_vm=0x1024ceac8`，编译单元 `Module/Terminal/TerminalViewController.swift` @ `0x1022efea0` 及 `+Keyboard` / `+KeyboardViewport` / `+TerminalViewDelegate` / `+VMDelegate` / `+NativeInput`）**：
   - **会话与解锁字段**：`autoUnlockAdapter: TerminalAutoUnlockAdapter?`、`didHandleMemberRequired: Bool`、`viewModel: TerminalViewModel`。
   - **软键盘过渡与网格防抖字段**：`keyboardOverlap: CGFloat`、`lastSystemKeyboardOverlap: CGFloat`、`terminalBottomConstraint` / `keyboardLayoutGuideBottomConstraint` / `navigationBottomConstraint` / `editThenSendBottomConstraint` / `terminalBottomToInputBoxConstraint`（`SnapKit.Constraint?`）、`focusRetryWorkItem: DispatchWorkItem?`、`lastUserFocusRequestAt: Double`、`keyboardTransitionInputSuppressionUntil: Double`、`keyboardTransitionInputSuppressionReason: String`、`isApplyingKeyboardLayout: Bool`、`keyboardRemoteResizeWorkItem: DispatchWorkItem?`、`isSynchronizingStableKeyboardResize: Bool`、`keyboardViewportShouldFollowBottom: Bool?`、`keyboardViewportPreservedOffsetY: CGFloat?`、`preservesViewportForUnobscuredKeyboardContent: Bool`、`isForegroundLayoutRecoveryActive: Bool`、`foregroundLayoutRecoveryWorkItem: DispatchWorkItem?`。
     - *机制*：键盘弹出／收起动画期间调用 `suspendTerminalResizeForKeyboardTransitionIfNeeded(reason:newOverlap:)`（`0x1022dd930`）临时冻结本地字符网格 `cols × rows` 重算，待布局稳定后由 `keyboardRemoteResizeWorkItem` 合并触发一次 `RESIZE`，防止被控端 PTY 在动画中途连续收到瞬态宽高导致提示符错行。
   - **远端历史浏览与输出缓冲字段**：`programmaticScrollSuppressionDepth: Int`、`configuredTerminalPanGestures: NSHashTable<UIPanGestureRecognizer>`、`terminalRecoveryPanGesture: UIPanGestureRecognizer?`、`recoveryPanLastTranslationY: CGFloat`、`recoveryDecelerationDisplayLink: CADisplayLink?`、`recoveryDecelerationVelocityY: CGFloat`、`recoveryDecelerationLastTimestamp: Double`、`recoveryDecelerationFrameCount: Int`、`isBrowsingRemoteHistory: Bool`、`remoteHistoryWheelDepth: Int`、`pendingTerminalFeeds: [PendingTerminalFeed]`（枚举 `cd_vm=0x102433678`：`.bytes(Data)` / `.text(String)`）、`pendingTerminalFeedFlushScheduled: Bool`。
     - *机制*：当用户双指／单指上滑浏览历史缓冲区（`isBrowsingRemoteHistory == true`）时，新到达的 `STDOUT` 数据被压入 `pendingTerminalFeeds`（`enqueueTerminalFeed(_:reason:)` @ `0x1022ee500`），避免强制滚回底部打断阅读；回到底部或滚动结束后由 `flushPendingTerminalFeedsAfterUserScroll(reason:)`（`0x1022f0150`）批量喂入 `SwiftTerm`。
   - **UI 与双输入模式字段**：`customNavBar`、`closeButton`、`titleLabel`、`moreButton`、`enterControlButton`（一键切入桌面远控 `click_terminal_enter_control` @ `0x1022effa0`）、`terminalView: RemoteHistoryTerminalView?`、`terminalInputController: TerminalInputController?`、`commandToolbar: CommandKeyboardToolbar?`、`editThenSendView: TerminalEditThenSendView?`（`cd_vm=0x102425868`）、`inputMode: InputMode`（`cd_vm=0x10243365c`：`.direct` 实时字节直输 / `.editThenSend` 多行编辑框整段下发）。

2. **`TerminalControlSession`（`cd_vm=0x10245d790`, `field_vm=0x1024e7af4`，`TerminalControlSession.swift` @ `0x102350840`）**：
   - **字段**：`deviceModel: DeviceModel`、`remoteSession: RemoteConnectionSession`、`delegate: weak AnyObject?`、`started: Bool`、`allowAutoReconnect: Bool`。
   - **连接复用机制**：用户点击设备终端入口后，先由 `TerminalControlSession` 建立 `CT_TERMINAL` WebRTC 连接供 `TerminalEntryGateCoordinator`（预检／解锁）和 `TerminalSessionListViewModel`（多会话列表）使用；当用户点击某个会话进入 `TerminalViewController` 时，`TerminalSession` 以 `ownsConnectionLifecycle = false` 接管同一个 `RemoteConnectionSession`；用户从终端页退回会话列表（发送 `DETACH`）时，`TerminalControlSession.reclaimRemoteSessionDelegate()`（`0x102350890`）重新夺回回调代理，全程零重连开销。

3. **`TerminalSession`（`cd_vm=0x1024336ec`, `field_vm=0x1024cedf4`，`TerminalSession.swift` @ `0x1022f03a0`、`TerminalSession+UnlockFlow.swift` @ `0x1022c8680`）**：
   - **完整 37 字段**：`deviceModel: DeviceModel`、`directedSessionId: UInt32?`、`directedSkipVerify: Bool`、`ownsConnectionLifecycle: Bool`、`remoteSession: RemoteConnectionSession`、`openSent: Bool`、`shouldSuppressConnectionFlowMessages: Bool`、`started: Bool`、`cols: Int`、`rows: Int`、`scheduledTasks: [String: DispatchWorkItem]`、`sessionRes: TerminalSessionResolution`（`cd_vm=0x102433768`：`sessionId: UInt32`、`isPinned: Bool`、`isResolved: Bool`、`listRequested: Bool`、`listSending: Bool`）、`needsSessionListAfterReconnect: Bool`、`needsCheckEnvAfterReconnect: Bool`、`checkEnvInFlight: Bool`、`reconnectSessionId: UInt32?`、`resizeState: TerminalResizeState`（`cd_vm=0x10243374c`：`pending: (cols: Int, rows: Int)?`、`lastSent: (cols: Int, rows: Int)?`）、`reconnState: TerminalReconnectState`（`cd_vm=0x102433728`：`openAttempts: Int`、`hasReceivedAnyFrame: Bool`、`channelReady: Bool`）、`openDelayConsumed: Bool`、`didReportConnectedState: Bool`、`didEnterReconnectState: Bool`、`didNotifyReconnectFailure: Bool`、`unlockState: UnlockState`、`passwordBuffer: String`、`verifiedUnlockPasswordForPage: String`、`hasVerifiedUnlockForPage: Bool`、`lastSubmittedUnlockPassword: String`、`lastUnlockSubmitWasProgrammatic: Bool`、`autoUnlockProvider: weak AnyObject?`、`isAutoUnlockInProgress: Bool`、`conptyRetryCount: Int`、`unlockAttempts: Int`、`sharedVerificationOpenRetryCount: Int`、`stdoutFrameCount: Int`、`binaryPacketCount: Int`、`needVerify: Bool`、`delegate: weak AnyObject?`。

4. **`TerminalEntryGateCoordinator`（`cd_vm=0x10245d840`, `field_vm=0x1024e7b50`，`TerminalEntryGateCoordinator.swift` @ `0x102350c30`）**：
   - **字段**：`deviceModel: DeviceModel`、`controlSession: TerminalControlSession`、`delegate: weak AnyObject?`、`presentingVC: weak UIViewController?`、`autoUnlockAdapter: TerminalAutoUnlockAdapter?`、`phase: Phase`（`cd_vm=0x10245d8a0`：`.idle` / `.checkingEnv` / `.unlockingAuto` / `.unlockingManual`）、`finished: Bool`、`isConnectionRecheck: Bool`、`manualUnlockAttempts: Int`、`feedbackGenerator: UIImpactFeedbackGenerator?`、`unlockContext: TerminalGatePasswordContext?`（`cd_vm=0x10245d87c`：`.deviceLocked` / `.deviceNotLoggedIn`）。

5. **`TerminalDirectInputSink`（`cd_vm=0x102431b2c`, `field_vm=0x1024cdc04`）与 `TerminalInputController`（`cd_vm=0x102454540`, `field_vm=0x1024e0f88`）**：
   - `TerminalDirectInputSink` 持有 `applicationCursor: () -> Bool`（决定方向键输出 `ESC [ A` 还是 `ESC O A`）、`emit: (Data) -> Void`（直接封装为 `TerminalFrameType.stdin` 发送）与 `latch: TerminalKeyEncoder.Modifiers`（`cd_vm=0x102431b84`, `rawValue: Int`，支持单击软键盘 `Ctrl`/`Alt`/`Shift`/`Option` 锁存修饰下一字符）。
   - `TerminalInputController` 组合 `hostTextView: TerminalHostTextView`（`cd_vm=0x10245457c`，拦截系统输入法组词提交 `isForwardingCommittedText`）、`combineKeyboard: CombineKeyViewController`（自定义组合键面板）与 `mode: KeyboardMode`（`.custom` / `.system`）。

6. **`TerminalAutoUnlockAdapter`（`cd_vm=0x102455b34`, `field_vm=0x1024e19e8`，`TerminalAutoUnlockAdapter.swift` @ `0x10233d460`）**：
   - **字段**：`deviceID: String`、`sink: weak AnyObject?`、`presentingViewController: weak UIViewController?`、`hasAttemptedThisSession: Bool`。
   - **策略判定（`TerminalAutoUnlockStrategy` @ `0x102422480`）**：
     - 查询该 `deviceID` 在 `LockPasswordStore` 中是否已保存系统解锁密码：若未配置返回 `.manualNotConfigured`；
     - 若已保存密码且 `isFaceVerifyOpen == false`，直接静默下发 `UNLOCK_REQ`（日志 `isFaceVerifyOpen=false，无需生物识别，直接下发密码` @ `0x10233dbd0`）；
     - 若开启面容／指纹校验，检查是否在 **30 秒生物识别免验窗口**内（`命中 30 秒生物识别免验窗口，直接下发密码` @ `0x10233d880`），未命中则调用 `BiometricAuthManager` 验证通过后填充密码，不可用则回退 `.manualBiometricUnavailable`。

7. **`TerminalSessionListViewModel`（`cd_vm=0x10245d9b4`, `field_vm=0x1024e7e94`，`TerminalSessionListViewModel.swift` @ `0x1023528f0`）**：
   - 核心状态：`sessionItems: [TerminalSessionItem]`（`cd_vm=0x10245d96c`：`sessionId: UInt32`, `name: String`, `createdAtMs: Int64?`, `state: String`, `shell: String`）、`isFetching`、`pendingRefresh`、`hasLoadedOnce`、`refreshWatchdog`、`renamingSessionId: UInt32?`、`creatingSessionId: UInt32?`、`pendingKillSessionId: UInt32?`、`createRetryCount: Int`、`createTimeoutWork: DispatchWorkItem?` 以及门禁重检帧拦截器 `gateRecheckFrameHandler: ((TerminalFrame) -> Bool)?`。
   - 当被控端首次返回空会话列表（`sessions.isEmpty`）时，自动触发 `onAutoCreateInitialSession` 发送 `OPEN(sessionId=0)` 创建默认终端并直接进入。

8. **`TerminalUpgradeModel`（`cd_vm=0x102456174`, `field_vm=0x1024e1c90`）**：
   - 字段：`type: String?`（固定为 `"terminal_upgrade"` @ `0x10233e9c0`）、`version: Int?`、`participantsInfo: [ParticipantsInfoModel]?`、`extra: String?`、`serverId: String?`、`result: Int?`。

---

### 1.3 `TEXT_DATA_CHANNEL` 终端相关 `gv_pb` Protobuf 协议定义与状态码

从 `scratch/sub2_gvpb_complete.json`、`__swift5_fieldmd` 及 `__cstring` 字段名表（`0x102346e10..0x102347100`、`0x1022d5b20`）核实的终端相关 Protobuf 定义如下：

```protobuf
syntax = "proto3";
package gv_pb;

// 嵌入于 gv_pb.RpcRequest.which oneof (_NameMap @ 0x10299fbc8):
//   CheckEnvReq terminal_check_env_req = 28;          // __cstring @ 0x102346e10
//   RenameSessionReq terminal_rename_session_req = 29; // __cstring @ 0x102346e30
// 嵌入于 gv_pb.RpcResponse.which oneof (_NameMap @ 0x1029a0360):
//   CheckEnvResp terminal_check_env_resp = 24;        // __cstring @ 0x1023470e0
//   RenameSessionResp terminal_rename_session_resp = 26; // __cstring @ 0x102347100
// 嵌入于 gv_pb.Message.which oneof (_NameMap @ 0x10298dd78):
//   TerminalSessionChanged terminal_session_changed = 28; // __cstring @ 0x10232a240

// cd_vm = 0x10245b458, field_vm = 0x1024e5744
message CheckEnvReq {}

// cd_vm = 0x10245b1f0, field_vm = 0x1024e5b4c
message CheckEnvResp {
  int32 code = 1;
  string message = 2;
}

// cd_vm = 0x10245b43c, field_vm = 0x1024e5760
message RenameSessionReq {
  uint32 session_id = 1;
  string name = 2;
}

// cd_vm = 0x10245b1d4, field_vm = 0x1024e5b80
message RenameSessionResp {
  uint32 session_id = 1;
  int32 code = 2;
  string message = 3;
}

// cd_vm = 0x102428e40, field_vm = 0x1024c927c ("gv_pb.TerminalSessionChanged" @ 0x1022d5b20)
message TerminalSessionChanged {}
```

#### 1.3.1 `CheckEnvResp.code` 门禁分支表（反汇编自 `TerminalEntryGateCoordinator.handleCheckEnv(code:message:)` @ `0x100b488ac..0x100b48b3c`）

| `code` | 被控端环境含义 | iOS 客户端状态迁移与处置动作 |
|---|---|---|
| `0` | 环境就绪且桌面已解锁 | 直接调用 `pass()` 进入 `TerminalSessionListViewController` 拉取会话列表 |
| `2` | 设备已锁屏（`deviceLocked`） | 若当前连接已通过共享终端锁校验（`shared_terminal_lock_verified` @ `0x1022c8a70`）则直接放行；否则设 `unlockContext = .deviceLocked`，按 `TerminalAutoUnlockStrategy` 进入 `.unlockingAuto` 或 `.unlockingManual` |
| `3` | 系统账户未登录（`deviceNotLoggedIn`） | 设 `unlockContext = .deviceNotLoggedIn`，支持 Windows 锁屏登录凭证下发或引导手动输入密码 |
| `4` | macOS 重启后未首次登录桌面（`macNotLoggedIn`） | 展示 `Remote.Device.Terminal.Gate.macNotLoggedIn` 状态页，提供「进入远程桌面」按钮（切 `CT_DESKTOP` 驱动键盘登录） |
| `5` | 被控端终端组件不可用（`componentUnavailable`） | 展示组件异常页并提供跳转排障文档 `https://uuyc.163.com/help/terminalerror.html`（`0x102352080`） |
| `1` / 其它 | 通用预检失败 | 调用 `fail("environment_check_failed")` 终止门禁流程并提示重试 |

#### 1.3.2 `RenameSessionResp.code` 状态码表（反汇编自 `TerminalSessionListViewModel` @ `0x100b65044..0x100b66164`）

- `code == 0`：重命名成功，更新本地 `sessionItems` 对应条目名称；
- `code == 2`：目标会话不存在（`Remote.Device.Terminal.Rename.notFound` @ `0x102302e70`），回滚并刷新列表；
- `code == 3`：会话名称重复（`Remote.Device.Terminal.Rename.duplicate` @ `0x102302ed0`）；
- `code == 4`：目标会话已结束（`Remote.Device.Terminal.Rename.ended` @ `0x102302ea0`）；
- 其它非零值：提示名称非法或重命名失败（`Rename.invalid` / `Rename.failed`）并回滚乐观更新。

---

### 1.4 `BINARY_DATA_CHANNEL` 16 字节 `"TERM"` 二进制帧协议规范

通过反汇编 `TerminalFrame.encode()`（`0x10038451c`）、`TerminalFrame.decode(_:)`（`0x100384968`）、小端读写辅助函数（`0x100384880` / `0x1003848fc`）与 `TerminalFrameType(rawValue:)`（`0x1003848e4`），确认 `BINARY_DATA_CHANNEL` 上的每一帧均采用如下 **16 字节定长小端（Little-Endian）帧头**：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      'T'      |      'E'      |      'R'      |      'M'      |  0x00..0x03 Magic (0x54 0x45 0x52 0x4D)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Version (0x01)|  Type (1..16) |         Flags (UInt16 LE)     |  0x04..0x07 Version=1, Opcode, Flags
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      SessionId (UInt32 LE)                    |  0x08..0x0B 0=全局/新建, >0=目标PTY会话ID
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    PayloadLength (UInt32 LE)                  |  0x0C..0x0F 负载字节数 (上限 0x100000 = 1 MiB)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Payload (0 .. 1,048,576 B)              ...  0x10..0x10+N UTF-8 JSON 或原始 PTY 字节流
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **解码硬性校验（`0x100384968..0x100384b20`）**：
  1. 帧总长度 `< 16` 字节直接丢弃；
  2. `[0x00..0x03]` 必须精确匹配 `"TERM"`（`0x4d524554` LE），`[0x04]` 版本号必须等于 `0x01`；
  3. `[0x05]` `type` 必须在 `1..16`（`0x01..0x10`）范围内（Swift 枚举 `sub w8, w0, #1; cmp w8, #0x10; b.hs fail` @ `0x1003848e4`）；
  4. `[0x0C..0x0F]` `payloadLength` 硬上限为 **`0x100000`（`1,048,576` B = 1 MiB，`0x100384ad0`）**，且必须满足 `16 + payloadLength <= packet.count`。

#### 1.4.1 全部 16 类 `TerminalFrameType` 操作码与负载规范

| `Type` | Swift 枚举名 (`0x1024ce9f8`) | 方向 | `sessionId` 语义 | 负载编码与字段实证 |
|---|---|---|---|---|
| `0x01` | `.open` | iOS → Host | `0` = 新建会话；`>0` = 附着既有会话 | UTF-8 JSON：`{"shell":"","cols":120,"rows":30,"option":"none"}`（构造于 `0x100b42d94`） |
| `0x02` | `.stdin` | iOS → Host | 目标 `sessionId` | 原始终端输入字节流（键入文本、VT100 控制序列、粘贴块） |
| `0x03` | `.resize` | iOS → Host | 目标 `sessionId` | UTF-8 JSON：`{"cols":<Int>,"rows":<Int>}`（构造于 `0x1003a1efc`） |
| `0x04` | `.close` | iOS → Host | 目标 `sessionId` | 空负载或关闭原因；主动关闭当前 PTY 会话 |
| `0x05` | `.stdout` | Host → iOS | 来源 `sessionId` | 原始 PTY 标准输出／标准错误合并字节流（ANSI/VT100/UTF-8/Sixel） |
| `0x06` | `.exit` | Host → iOS | 来源 `sessionId` | UTF-8 JSON（含进程退出码 `exit_code` / `message`），通知 Shell 进程已终止 |
| `0x07` | `.signal` | iOS → Host | 目标 `sessionId` | 信号控制负载（如 `SIGINT` / 控制中断） |
| `0x08` | `.error` | Host → iOS | 会话或 `0` | UTF-8 JSON：`{"code":<Int>,"message":"..."}`。`1001` = `sessionNotFound`（重连时自动回退重新 `OPEN`）；`1004` = `client_version_too_low`（弹窗引导升级客户端） |
| `0x09` | `.listSessionsReq` | iOS → Host | `0` | 空负载（请求枚举当前主机后台存活的全部 PTY 会话） |
| `0x0A` | `.listSessionsResp` | Host → iOS | `0` | UTF-8 JSON：`{"ok":true,"sessions":[{"session_id":1,"name":"...","created_at_ms":...,"last_active_ms":...,"state":"running|detached|exited","shell":"..."}]}`（解析于 `0x1003b1680..0x1003b1808`） |
| `0x0B` | `.killSessionReq` | iOS → Host | 待销毁 `sessionId` | 空负载或 `{"session_id":<UInt32>}`（列表左滑／菜单「终止会话」） |
| `0x0C` | `.killSessionResp` | Host → iOS | 被销毁 `sessionId` | UTF-8 JSON：`{"ok":true,"code":0,"message":"..."}` |
| `0x0D` | `.openResp` | Host → iOS | 分配／附着的 `sessionId` | UTF-8 JSON：`{"code":<Int>,"message":"...","session_id":<UInt32>}`。状态码：`0`/`200` 成功；`401` 锁屏或未登录（触发页内解锁流）；`402` macOS 未登录桌面；`403` 权限拒绝（`terminalSessionDidReceivePermissionReject`）；`410` 会话数量达上限（`CreateAlert.limitMessage`）；`500` 内部错误；`501` 被控端不支持终端（`0x1022f1400`）；`503` Windows `ConPTY` 尚未就绪（`0x1022f1460`，触发 `conptyRetryCount` 指数退避重试） |
| `0x0E` | `.unlockReq` | iOS → Host | `0` 或当前 `sessionId` | UTF-8 JSON：`{"password":"<系统登录密码>"}`（构造于 `0x100b439fc`） |
| `0x0F` | `.unlockResp` | Host → iOS | `0` 或当前 `sessionId` | UTF-8 JSON：`{"code":<Int>,"remaining":<Int>,"message":"..."}`（解析于 `0x100b4adf0`，`code == 0` 缓存密码至本地或会话页并放行，失败展示剩余可试次数） |
| `0x10` | `.detach` | iOS → Host | 目标 `sessionId` | 空负载；脱离当前视图但保持被控端后台 PTY 进程继续运行 |

---

### 1.5 `SwiftTerm` Metal 渲染管线与端到端 PTY 通信状态机

#### 1.5.1 `SwiftTerm_SwiftTerm.bundle/default.metallib` Metal GPU 着色器管线

主包内嵌 `SwiftTerm` 终端仿真引擎（含 VT100/Xterm 解析器、备用屏幕缓冲区、鼠标事件上报及 Sixel 位图解码）与预编译 Metal 库 `SwiftTerm_SwiftTerm.bundle/default.metallib`（`27,204` B，`MTLB` 魔数，编译器版本 `metalfe-32023.922.4`，目标架构 `air64_v24-apple-ios15.0.0`），配合等宽字体 `JetBrainsMono-Regular`（`0x1022eec70`）由 `SwiftTerm.MetalTerminalRenderer`（`0x102357a40`）驱动双通道 GPU 渲染：

1. **背景色块管线**：顶点着色器 `terminal_color_vertex` / `terminal_cell_color_vertex`（输入缓冲 `ColorVertex` / `ColorCell` + `viewport`）→ 片段着色器 `terminal_color_fragment`，按网格批量绘制单元格背景色与选区高亮。
2. **字形纹理图集管线**：顶点着色器 `terminal_text_vertex` / `terminal_cell_text_vertex`（输入缓冲 `GlyphVertex` / `TextCell` + `kQuadCorners`）→ 片段着色器 `terminal_text_fragment`（彩色/LCD 亚像素字形及 Emoji）与 `terminal_text_fragment_gray`（灰度抗锯齿字形），采样动态生成的 `atlas` 字形纹理图集。

#### 1.5.2 远程终端端到端通信状态机

```mermaid
sequenceDiagram
    participant UI as iOS TerminalUI / SwiftTerm
    participant Gate as EntryGateCoordinator & ControlSession
    participant TextDC as TEXT_DATA_CHANNEL (gv_pb)
    participant BinDC as BINARY_DATA_CHANNEL ("TERM" 16B)
    participant Host as 被控端 Streamer / ConPTY / POSIX PTY

    UI->>Gate: 打开远程终端 (ConnectCaptureType = CT_TERMINAL = 8)
    Gate->>TextDC: RpcRequest { terminal_check_env_req }
    TextDC->>Host: 环境与锁屏状态探测
    Host-->>TextDC: RpcResponse { terminal_check_env_resp: code }
    alt code == 2 或 3 (锁屏 / 未登录)
        Gate->>Gate: TerminalAutoUnlockAdapter (30s免验 / FaceID / 手动弹窗)
        Gate->>BinDC: TERM[type=0x0E UNLOCK_REQ, sid=0] {"password":"***"}
        BinDC->>Host: 验证并解锁系统会话
        Host-->>BinDC: TERM[type=0x0F UNLOCK_RESP, sid=0] {"code":0}
    end
    Gate->>BinDC: TERM[type=0x09 LIST_SESSIONS_REQ, sid=0]
    Host-->>BinDC: TERM[type=0x0A LIST_SESSIONS_RESP, sid=0] {"ok":true,"sessions":[...]}
    alt 列表为空自动初始化 或 用户点击新建/已有会话
        UI->>BinDC: TERM[type=0x01 OPEN, sid=0或N] {"shell":"","cols":C,"rows":R,"option":"none"}
        Host-->>BinDC: TERM[type=0x0D OPEN_RESP, sid=N] {"code":0} (若503 ConPTY未就绪则退避重试)
    end
    par 交互式全双工字节流与窗口同步
        UI->>BinDC: TERM[type=0x02 STDIN, sid=N] <raw VT/UTF-8 bytes>
        Host-->>BinDC: TERM[type=0x05 STDOUT, sid=N] <raw ANSI/Sixel bytes>
        BinDC-->>UI: 浏览历史时入队 pendingTerminalFeeds，否则喂入 SwiftTerm Metal 渲染
        UI->>BinDC: 软键盘稳定后防抖发送 TERM[type=0x03 RESIZE, sid=N] {"cols":C2,"rows":R2}
        Host-->>TextDC: Message { terminal_session_changed } (多端会话增删广播)
    end
    alt 返回会话列表页 (保留后台进程)
        UI->>BinDC: TERM[type=0x10 DETACH, sid=N]
        UI->>Gate: controlSession.reclaimRemoteSessionDelegate()
    else 主动终止会话
        UI->>BinDC: TERM[type=0x0B KILL_SESSION_REQ, sid=N]
        Host-->>BinDC: TERM[type=0x0C KILL_SESSION_RESP, sid=N]
    end
```

---

## 2. 断点续传文件传输子系统（`Module/FileTransfer/*` + `FILE_DATA_CHANNEL` @ `0x10239fa23`）

### 2.1 通道架构与底层帧封装机制

文件传输子系统支持两种会话附着方式：**独立文件传输建连**（首页设备卡片快捷入口，使用 `ConnectCaptureType.CT_FILETRANSFER = 5` @ `0x1022fb904`）与**远控会话内复用**（`inControl = true`）。

1. **WebRTC 数据通道参数（`FILE_DATA_CHANNEL` @ `0x10239fa23`）**：
   - 在 `streamer::PeerConnection` 初始化代码（`0x1015a9f04`）中创建，配置为 **`ordered = true`、可靠传输（未设置 `maxRetransmits`/`maxPacketLifeTime`）、`priority = 1`、`id = -1`（DCEP 动态协商）**，底层由定制 WebRTC 的 `dcSCTP` 保证消息边界与按序投递。
2. **`FILE_DATA_CHANNEL` 线上传输格式（反汇编自 `ControllerConnectRoom` @ `0x1007a72cc` 与 `0x1007a3af0`）**：
   - **发送路径**：`ControllerConnectRoom.sentFileTransferMessage(pbMessage:logLevel:)`（`0x1007a72cc`）调用 `0x1007a5280` 填充递增 `seq` 与 `timestamp` 后，通过 `SwiftProtobuf.Message.serializedData()`（`0x1010e122c`）将顶层 **`gv_pb.Message`**（内含 `rpc_request.ftp_request`）直接序列化为原始 Protobuf 字节流，调用 `[StreamerWrapper sendFileData:size:toHandle:]`（selector @ `0x1025893de`，调用点 `0x1007a7538`）投递至 `FILE_DATA_CHANNEL`。
   - **接收路径**：`[ControllerConnectRoom streamerDidReceiveFileData:length:]`（selector @ `0x102598264`）与 `TextData` / `ControlData` 共用解码核心 `0x1007a3af0`（通道标识 `w0` 区分），直接对整个 SCTP 消息载荷执行 `GvPb_Message(serializedBytes:options:)`（`messageDepthLimit = 0x64 = 100` @ `0x1007a3c28`）。**即 `FILE_DATA_CHANNEL` 无额外自定义长度头，每个 dcSCTP 数据包即为一帧完整的 `gv_pb.Message`**。
3. **双代协议特性开关（Feature Flags）**：
   - `gv_pb.FF_FileTransfer_FTP`（`field_vm=0x1024e4cdc`，`PbApi.fileTransfer`）：`initVerion (1)` 基础 FTP RPC、`listCompress (2)` 目录与文件清单二进制压缩传输（启用 `list_data` / `dir_data` 字段替代明文 repeated 数组）；
   - `gv_pb.FF_FileTransfer_FTP2`（`field_vm=0x1024e4c9c`，`PbApi.fileTransfer2`）：`resumable (1)` 跨会话断点续传（`fosResume` + `task_unique_id` + `ClearSendTemp`）、`speedy (2)` 高吞吐流水线分块发送模式。

---

### 2.2 核心 Swift 类字段布局、MMKV 持久化与日志状态常量

| Swift 类型全名 | 类型 | `cd_vm` (`cd_fo`) | `field_vm` (`field_fo`) | 父类 | 字段数 | 核心职责 |
|---|---|---|---|---|---|---|
| `nrd_ios_client.FileTransferStoreManager` | `class` | `0x10242a504` (`0x242a504`) | `0x1024ca0f4` (`0x24ca0f4`) | Swift Object | 2 | 基于 `MMKV` + `NSLock` 的按用户／设备隔离传输队列与历史记录持久化引擎 |
| `nrd_ios_client.FileTransferViewController` | `class` | `0x102457f5c` (`0x2457f5c`) | `0x1024e35a8` (`0x24e35a8`) | `BaseViewController` | 23 | 文件传输主容器页（发送照片视频／发送文件／下载被控端文件三合一面板、被控端升级引导、会员限速提示） |
| `nrd_ios_client.FileTransferDownloadController` | `class` | `0x10243a750` (`0x243a750`) | `0x1024d2d90` (`0x24d2d90`) | `BaseRefreshViewController` | 4 | 被控端磁盘根目录／快捷目录浏览器（配合多选子页 `FileTransferDownloadSelController` `0x10245365c`） |
| `nrd_ios_client.FileTransferViewModel` | `class` | `0x10243f5b4` (`0x243f5b4`) | `0x1024d58e8` (`0x24d58e8`) | `NSObject` | 44 | 文件传输中枢 ViewModel，统筹上传／下载双 `FileTransferManager`、连接状态、后台保活与令牌桶限速器 |
| `nrd_ios_client.FileTransferManager` | `class` | `0x102425994` (`0x2425994`) | `0x1024c7144` (`0x24c7144`) | Swift Object | 7 | 单向（`.upload` 或 `.download`）任务编排器，分配递增 `currentTransferTaskId`、执行 `readDir`／冲突检测与 `clearSendTemp` |
| `nrd_ios_client.FileTransferTaskQueueManager` | `class` | `0x102459a7c` (`0x2459a7c`) | `0x1024e4160` (`0x24e4160`) | Swift Object | 8 | 等待队列与 `NSOperationQueue` 并发度调度器（支持 `pauseTask(taskId:auto:)` / `pauseAllTask(auto:)`） |
| `nrd_ios_client.FileTransferOperation` | `class` | `0x10244f430` (`0x244f430`) | `0x1024de4e0` (`0x24de4e0`) | `NSOperation` | 25 | 异步传输 `NSOperation` 基类，跟踪 `taskId`、`currentTransferFileIndex`、`currentTransferFileOffset` 与实时速率计时器 |
| `nrd_ios_client.FileTransferUploadOperation` | `class` | `0x102440808` (`0x2440808`) | `0x1024d6860` (`0x24d6860`) | `FileTransferOperation` | 4 | 上传子操作，实现 `200 KiB` 切片读取、速率限制等待、`FileTransferBlock` 发送与 `Complete` 收尾 |
| `nrd_ios_client.FileTransferDownloadOperation` | `class` | `0x102439ab0` (`0x2439ab0`) | `0x1024d26dc` (`0x24d26dc`) | `FileTransferOperation` | 4 | 下载子操作，维护 `transferDownloadFileHandle: NSFileHandle?`、磁盘剩余空间检查与 `FileTransferBlockConfirm` 回执 |
| `nrd_ios_client.FileTransferRateLimiter` | `class` | `0x102459bb8` (`0x2459bb8`) | `0x1024e41d0` (`0x24e41d0`) | Swift Object | 5 | 线程安全令牌桶限速器（`lock`、`rate: Double?`、`capacity`、`tokens`、`lastRefillUptime`），按连接路径（`.p2p` / `.relay`）与会员权益执行带宽整形 |
| `nrd_ios_client.FileTransferCellModel` | `class` | `0x102432760` (`0x2432760`) | `0x1024ce120` (`0x24ce120`) | `NSObject` | 17 | 传输任务组持久化模型（含 `uuidSting`、`bookmarkData`、`fileInfos: [FileTransferGroupFileInfo]?`、`lastTransferedByte`、`status`、`conflictStrategy`） |

#### 2.2.1 核心类实现细节与持久化存储结构

1. **`FileTransferStoreManager`（`0x1001dce7c..0x1001dd400`）**：
   - 字段：`mmkvCache: [String: MMKV]`、`lock: NSLock`。
   - **MMKV 命名空间与三张持久化列表**：以 `"fileTransferMap_<UID>"`（未登录回退 `"0"`，前缀常量 `"fileTransferMap_"` @ `0x1022d78e0`）初始化独立 `MMKV` 实例，按设备／分类在三个固定键（`0x1001dd348`）下存储 JSON 编码的 `[FileTransferCellModel]`：
     - `"transferring_list"`（`0x1022d7820`）：未完成／暂停／可断点续传的任务组；
     - `"receiveDone_list"`（`0x1022d7800`）：下载已完成历史列表；
     - `"sendDone_list"`（小字符串内联于 `0x1001dd35c`）：上传已完成历史列表。
   - **iOS 沙盒外文件访问保持**：`FileTransferCellModel` 与子项 `FileTransferGroupFileInfo`（`cd_vm=0x102432958`：`relPath`、`size`、`modifiedTime`、`url`、`urlBookData: Data?`、`localUrl`、`localBookData: Data?`、`resumePoint: UInt64`）持久化存储 Security-Scoped `bookmarkData`，使 App 重启后仍能恢复对系统「文件」选择器外部 URL 的读写句柄并定位到 `resumePoint`。

2. **`FileTransferViewController`（23 字段）与 `FileTransferDownloadController`（4 字段）**：
   - `FileTransferViewController` 包含 `remotePathFooterView`（展示被控端默认接收目录）、`actionHeaderView`（三大动作：`.sendPhotoAndVideo` 相册临时缓存目录 `FileTransfer/CacheImages` @ `0x1022d4580`、`.sendFile`、`.downloadFile`）、`connectLoadingView`、`upgradeLoadingView` / `controlledNeedUpgradeHintView`（当被控端不支持新版 FTP 时调用 `requestUpgradeControlled(now:scene:)` @ `0x1022d7bc0` 远程静默升级被控端）、`memberTipView`（非会员中继限速提示条）、`alertCoordinator: FileTransferAlertCoordinator`（`cd_vm=0x102457ec4`，处理 macOS 被控端 `.filesAndFolders` / `.fullDiskAccess` 隐私权限缺失弹窗）。
   - `FileTransferDownloadController` 持有 `viewModel: FileTransferDownloadViewModel`（`cd_vm=0x10244f128`：`path: String`、`isRootPath: Bool`、`fileInfos: [FileTransferFileInfo]`）与 `transferViewModel: FileTransferViewModel?`，根目录展示盘符／常用快捷路径（`FileTransferDownFastPathCell`），进入子目录后由 `FileTransferDownloadSelController`（`cd_vm=0x10245365c`）提供全选／多选与底部确认栏（`FileTransferDownloadSelView`）。

3. **`FileTransferViewModel`（44 字段）**：
   - 双引擎与队列：`uploadManager: FileTransferManager`、`downloadManager: FileTransferManager`、`transferProgressQueue: OS_dispatch_queue`（`"com.gv.FileTransfer.transferProgress"` @ `0x102319720`）、`uploadImageGroup: OS_dispatch_group`、`limitTransferCount: Int`、`limitHistoryCount: Int`。
   - 通道与限速状态：`connectionHandle: UInt`、`connectRoom: ControllerConnectRoom`、`pbRpcManager: PbRpcManager`、`rateLimiter: FileTransferRateLimiter`、`connectionPath: FileTransferConnectionPath`（`cd_vm=0x10242bb98`：`.unknown` / `.p2p` / `.relay`）及 `connectionPathLock: NSLock`。
   - iOS 后台传输保活：`didEnterBackground: Bool`、`backgroundTransferFlag: Bool`、`backGroupModels: [FileTransferCellModel]`——切后台时调用 `UIApplication.beginBackgroundTask`（日志 `FileTransfer App didEnterBackground and beginBackgroundTask` @ `0x1023196b0`），若后台时间耗尽触发 `FileTransfer beginBackgroundTask -- expiration`（`0x102319680`）自动将活跃任务置为 `FileTransferStatus.paused(auto: true)` 落盘保存 `resumePoint`。

#### 2.2.2 二进制核实的日志状态常量（`STATE:` 追踪标记与埋点常量）

| 模块／源文件 | 虚拟地址 (`vmaddr`) | 状态日志／埋点字符串常量 | 触发阶段与含义 |
|---|---|---|---|
| `FileTransferFileUntil.swift` | `0x1022d4680` / `0x1022d4710` | `文件传输log - STATE: getFileDetailInfo` / `getFileDetailInfo_Error` | 本地待传文件大小与 `modificationTimeInterval` 属性提取 |
| `FileTransferFileUntil.swift` | `0x1022d4770` | `文件传输log, - STATE: removeFile_url -- INFO: error = ` | 清理临时／覆盖目标旧文件异常 |
| `FileTransferDownloadOperation.swift` | `0x1022fd160` / `0x1022fd1b0` | `STATE: deleteTransferFile for transfer` / `for resume start` | 非续传覆盖或续传校验失败时清理本地半成品文件 |
| `FileTransferDownloadOperation.swift` | `0x1022fd2a0` .. `0x1022fd3c0` | `STATE: downloadFileFinish_conflictStrategy_resusm` / `_noresume` / `_override` / `_catch` | 下载完成落盘收尾阶段按冲突策略移动／替换目标文件 |
| `FileTransferDownloadOperation.swift` | `0x1022fd5d0` .. `0x1022fd6d0` | `STATE: downloadFileChunks` / `_write_failed` (`isDiskFull`) / `_guard` | 接收 `FileTransferBlock` 写入 `NSFileHandle` 及磁盘满检测 |
| `FileTransferViewModel.swift` | `0x1023194d0` | `STATE: transferFileProgressDetail -- INFO: localUrl = ` | 周期性汇总单文件偏移、速率 `speed` 与剩余时间 `estimatedTime` |
| `FileTransferUploadOperation.swift` | `0x10231c340` .. `0x10231c730` | `UploadCancel-noself` / `-uploadChunks` / `-rateLimit` / `-nextChunks` / `-readChunk` / `uploadCancel-Block` / `fileBlock-PbError` | 上传流水线各阶段取消／PB 错误细粒度诊断码 |
| `FileTransferViewModel.swift` | `0x102319290` .. `0x102319540` | `files_FTP_task_start` / `files_FTP_task_pause` / `files_FTP_task_continue` / `files_FTP_task_end` | 任务开始、暂停、断点续传恢复与完成 QoS 统计事件 |

---

### 2.3 `gv_pb.FileTransferFtpRequest`（13 类指令）与 `Response`（8 类响应）完整协议定义

以下 `.proto` 等价定义由全部 37 个文件传输相关 `GvPb_*` 类型的 `__swift5_fieldmd` 记录（`0x1024e5d50..0x1024e64a0`、`0x1024d22b4..0x1024d23c8`）与 `__cstring` `_NameMap` 字段标签（`0x102347c00..0x102347f70`）精确还原：

```protobuf
syntax = "proto3";
package gv_pb;

// 特性开关 1 (field_vm = 0x1024e4cdc)
enum FF_FileTransfer_FTP {
  FF_FILE_TRANSFER_FTP_UNKNOWN = 0;
  FF_FILE_TRANSFER_FTP_INIT_VERION = 1;
  FF_FILE_TRANSFER_FTP_LIST_COMPRESS = 2; // 启用 list_data / dir_data 压缩载荷
}

// 特性开关 2 (field_vm = 0x1024e4c9c)
enum FF_FileTransfer_FTP2 {
  FF_FILE_TRANSFER_FTP2_UNKNOWN = 0;
  FF_FILE_TRANSFER_FTP2_RESUMABLE = 1;    // 支持 fosResume 断点续传与 ClearSendTemp
  FF_FILE_TRANSFER_FTP2_SPEEDY = 2;       // 支持无阻塞流水线分块上传
}

// 冲突与续传操作策略 (cd_vm = 0x102439490, field_vm = 0x1024d22b4)
enum FileOperationStrategy {
  FOS_UNSPECIFIED = 0;
  FOS_OVERRIDE = 1;   // 覆盖同名文件
  FOS_DUPLICATE = 2;  // 保留两者（自动重命名追加序号，客户端侧称 reserve）
  FOS_SKIP = 3;       // 跳过同名文件
  FOS_RESUME = 4;     // 断点续传（基于 task_unique_id + modified_time + resume_point）
}

// 远端文件系统条目类型 (field_vm = 0x1024d230c)
enum FileType {
  FT_DIR = 0;
  FT_DIR_LINK = 1;
  FT_DIR_DRIVE = 2;   // Windows 逻辑盘符 / 卷根
  FT_FILE = 3;
  FT_FILE_LINK = 4;
}

// 13 类传输与文件操作错误码 (cd_vm = 0x1024394ac, field_vm = 0x1024d23c8)
enum FileTransferError {
  FT_UNSPECIFIED = 0;
  FT_SUCCEEDED = 1;
  FT_UNEXPECTED_ERROR = 2;
  FT_PROTOCOL_ERROR = 3;
  FT_PERMISSION_DENIED = 4;                // 触发 macOS 文件与文件夹/完全磁盘访问权限引导
  FT_OUT_OF_DISK_SPACE = 5;
  FT_IO_ERROR = 6;
  FT_CANCELED = 7;
  FT_NOT_LOGGED_IN = 8;
  FT_FILE_NOT_FOUND = 9;
  FT_PAUSED = 10;                          // 暂停保留远端临时文件以备 FOS_RESUME
  FT_FILE_NOT_RESUMABLE = 11;              // 远端临时文件失效或源文件已变更，需从 0 重传
  FT_PERMISSION_AUTHORIZATION_PENDING = 12;
}

// 任务与组内文件二维定位符 (field_vm = 0x1024e61e8)
message TaskId {
  int32 task_id = 1;
  int32 file_index = 2;
}

// 传输清单单文件元数据 (field_vm = 0x1024e63f8)
message FileInfo {
  string rel_path = 1;        // 相对路径（单文件为文件名，文件夹传输含子目录层级）
  uint64 size = 2;
  uint64 modified_time = 3;   // 秒/毫秒级修改时间戳，用于断点续传源文件一致性校验
}

message FileList {            // field_vm = 0x1024e5f80 (压缩前序列化结构 -> list_data)
  repeated FileInfo files = 1;
}

// 远端目录浏览单条目 (field_vm = 0x1024e5d78)
message FileEntry {
  FileType entry_type = 1;
  string name = 2;
  uint64 size = 3;
  uint64 modified_time = 4;
  string full_path = 5;
  string icon_type = 6;
}

message DirectoryData {       // field_vm = 0x1024e618c (压缩前序列化结构 -> dir_data)
  repeated FileEntry entries = 1;
}

// ==================== 13 类 FTP 请求分支 (GvPb_FileTransferFtpRequest) ====================
// cd_vm = 0x10245b9ec, field_vm = 0x1024e6478; OneOf_Which field_vm = 0x1024e64a0
message FileTransferFtpRequest {
  oneof which {
    FileTransferReceiveRequest receive_request = 1; // [1] 上传任务建组握手 (iOS -> 被控端接收)
    FileTransferSendRequest send_request = 2;       // [2] 下载任务建组握手 (被控端发送 -> iOS)
    FileTransferAsk file_ask = 3;                   // [3] 单文件开传与续传偏移协商
    FileTransferBlock file_block = 4;               // [4] 200 KiB 文件数据分块投递
    FileRename rename = 5;                          // [5] 远端文件/目录重命名
    FileDirCreate dir_create = 6;                   // [6] 远端新建目录
    FileRemoveFile remove_file = 7;                 // [7] 远端删除单文件
    FileRemoveDir remove_dir = 8;                   // [8] 远端删除目录 (含 recursive 标志)
    FileTransferComplete complete = 9;              // [9] 单文件或整组任务结束/取消/暂停通知
    ReadDir read_dir = 10;                          // [10] 浏览远端目录 (path="" 返回盘符/快捷根)
    FileExist file_exist = 11;                      // [11] 上传前批量检查目标路径同名冲突与在传状态
    ClearSendTemp clear_send_temp = 12;             // [12] 放弃续传/删除任务时清理远端临时缓存文件
    DirectorySizeRead dir_size_read = 13;           // [13] 读取远端目录总字节大小
  }
}

// ==================== 8 类 FTP 响应分支 (GvPb_FileTransferFtpResponse) ====================
// cd_vm = 0x10245b9d0, field_vm = 0x1024e5d50; OneOf_Which field_vm = 0x1024e6388
message FileTransferFtpResponse {
  oneof which {
    FileTransferReceiveResponse receive_response = 1; // 对应 receive_request
    FileTransferSendResponse send_response = 2;       // 对应 send_request (展开目录内全部 FileInfo)
    FileTransferConfirm file_confirm = 3;             // 对应 file_ask (返回 skip / err / resume_point)
    FileTransferBlockConfirm block_confirm = 4;       // 对应 file_block (返回 block_id / err / block_len)
    FileOperationResult operation_result = 5;         // 对应 rename / dir_create / remove_file / remove_dir / clear_send_temp
    FileTransferResult result = 6;                    // 对应 complete (返回最终落盘校验结果)
    FileDirectory file_directory = 7;                 // 对应 read_dir (返回 entries 或压缩 dir_data)
    FileExistResponse file_exist_response = 8;        // 对应 file_exist (返回每个文件名的同名/在传标记)
  }
}

message FileTransferReceiveRequest { // field_vm = 0x1024e5e1c
  TaskId id = 1;
  string path = 2;                   // 目标目录 (如 ":/Default" 表示被控端默认接收目录)
  repeated FileInfo files = 3;
  FileOperationStrategy file_op_strategy = 4;
  string folder_name = 5;
  bytes list_data = 6;               // FF_FILE_TRANSFER_FTP_LIST_COMPRESS 开启时存放压缩后的 FileList
  string task_unique_id = 7;         // 客户端生成的 UUID (FileTransferCellModel.uuidSting)，跨重连绑定临时文件
}

message FileTransferReceiveResponse { // field_vm = 0x1024e5ddc
  TaskId id = 1;
  repeated FileInfo files = 2;
  FileTransferError err = 3;
}

message FileTransferSendRequest {     // field_vm = 0x1024e5f0c
  TaskId id = 1;
  string path = 2;
  bytes list_data = 3;
}

message FileTransferSendResponse {    // field_vm = 0x1024e5eb4
  TaskId id = 1;
  FileTransferError err = 2;
  repeated FileInfo files = 3;
  string folder_name = 4;
  bytes list_data = 5;
}

message FileTransferAsk {             // field_vm = 0x1024e6438
  TaskId id = 1;
  uint64 last_modified = 2;
  uint64 file_size = 3;
}

message FileTransferConfirm {         // field_vm = 0x1024e6034
  TaskId id = 1;
  bool skip = 2;                      // FOS_SKIP 命中或该子文件已完成时为 true
  FileTransferError err = 3;
  uint64 resume_point = 4;            // 接收方已可靠落盘的字节偏移 (0 = 从头开始，>0 = 断点续传起点)
}

message FileTransferBlock {           // field_vm = 0x1024e5ff4
  TaskId id = 1;
  int32 block_id = 2;                 // 块序号
  bytes data = 3;                     // 原始文件分块数据 (默认 204,800 B = 200 KiB)
}

message FileTransferBlockConfirm {    // field_vm = 0x1024e5fa8
  TaskId id = 1;
  int32 block_id = 2;
  FileTransferError err = 3;
  int32 block_len = 4;                // 接收方本次确认写入的字节数，驱动发送端进度条与滑动窗口释放
}

message FileTransferComplete {        // field_vm = 0x1024e6080
  TaskId id = 1;
  FileTransferError error = 2;        // FT_SUCCEEDED=正常传完, FT_PAUSED=暂停保活临时文件, FT_CANCELED=取消并清理
}

message FileTransferResult {          // field_vm = 0x1024e60b4
  TaskId id = 1;
  FileTransferError file_error = 2;
  string err_msg = 3;
}

message ReadDir { TaskId id = 1; string path = 2; } // field_vm = 0x1024e61b4
message FileDirectory {               // field_vm = 0x1024e6134
  TaskId id = 1;
  string path = 2;
  repeated FileEntry entries = 3;
  FileTransferError file_error = 4;
  bytes dir_data = 5;
}
message DirectorySizeRead { TaskId id = 1; uint64 size = 2; } // field_vm = 0x1024e5f4c
message FileExist { string path = 1; repeated string names = 2; } // field_vm = 0x1024e6290
message FileExistResult { string name = 1; bool has_same = 2; bool has_transfering = 3; } // field_vm = 0x1024e6250
message FileExistResponse { string path = 1; repeated FileExistResult results = 2; } // field_vm = 0x1024e621c
message FileRename { string path = 1; string new_name = 2; } // field_vm = 0x1024e6354
message FileDirCreate { string path = 1; } // field_vm = 0x1024e632c
message FileRemoveFile { string path = 1; } // field_vm = 0x1024e6304
message FileRemoveDir { TaskId id = 1; string path = 2; bool recursive = 3; } // field_vm = 0x1024e60f4
message ClearSendTemp { string task_unique_id = 1; } // field_vm = 0x1024e5e8c
message FileOperationResult { FileTransferError file_error = 1; string err_msg = 2; string path = 3; } // field_vm = 0x1024e62c4

// TEXT_DATA_CHANNEL 辅助通知消息:
// 1) GvPb_RemoteDownloadPath (field_vm = 0x1024c9254): string download_path = 1; 同步被控端当前默认接收路径
// 2) GvPb_RemoteAssistFileTransferState (field_vm = 0x1024cce20): bool enabled = 1; 远程协助场景文件传输权限开关
```

> [!NOTE]
> **双向角色对称性**：上传（iOS → Host）时，iOS 作为 RPC 请求方依次发送 `receive_request` → `file_ask` → `file_block` × N → `complete`；下载（Host → iOS）时，iOS 先发送 `send_request` 触发任务，随后**角色反转**——被控端主动向 iOS 发送 `RpcRequest { ftp_request: file_ask / file_block / complete }`，由 iOS 端的 `FileTransferDownloadOperation` 校验本地断点与磁盘空间后回复 `RpcResponse { ftp_response: file_confirm / block_confirm / result }`。

---

### 2.4 分块参数、双模流量控制（`blockConfirm`）与断点续传（`fosResume`）状态机

#### 2.4.1 二进制硬编码分块与调度常量（反汇编自 `FileTransferUploadOperation.init` @ `0x10067d0a0..0x10067d104`）

- **默认远端目标路径（`uploadTargetPath`）**：`":/Default"`（`0x10067d0a0` 小字符串常量，由被控端解析为用户配置的桌面或下载目录，并通过 `gv_pb.RemoteDownloadPath` 回传真实路径展示于页脚）。
- **单块载荷尺寸（`uploadChunkSize`）**：**`0x32000` = `204,800` 字节（`200 KiB`）**（`mov w9, #0x2000; movk w9, #0x3, lsl #16` @ `0x10067d0fc`）。该值专门匹配定制 WebRTC `dcSCTP` 的 `256 KiB` 单消息上限，为 `GvPb_Message` + `RpcRequest` + `FileTransferBlock` 外层 Protobuf 包装预留 `56 KiB` 安全裕度。
- **常规块间发送间隔（`uploadChunkInterval`）**：`0x3f60624dd2f1a9fc`（IEEE-754 Double）= **`0.002` 秒（`2 ms`）**（`0x10067d0c4`）。
- **通道拥塞／不可用重试间隔（`uploadChunkRetryInterval`）**：`0x3f847ae147ae147b` = **`0.01` 秒（`10 ms`）**（`0x10067d0e0`，对应日志 `文件传输 通道不可用, 重试` @ `0x10231c6e0`）。
- **剩余分块数计算公式（`0x100681880..0x100681914`）**：
  $$\text{totalChunks} = \max\left(1,\ \left\lceil \frac{\text{fileSize} - \text{resumePoint}}{204800} \right\rceil\right)$$

#### 2.4.2 确认窗口（`blockConfirm`）与双模速率控制（`uploadChunks` @ `0x100681278..0x100682900`）

反汇编 `uploadChunks(for:index:)`（`0x100682820..0x1006828e0`）揭示客户端根据被控端是否协商 `FF_FILE_TRANSFER_FTP2.speedy`（`PbApi.fileTransfer2`，检测点 `0x100682848..0x100682878`）自动切换两种流控算法：

1. **兼容步进模式（未协商 `FTP2.speedy`）**：
   - 通过递归／队列回调 `nextChunks(fileHandle:chunkIndex:sentCallback:)`（`0x10231c4e0`）驱动：每发出一帧 `FileTransferBlock(block_id = k)`，等待 `FILE_DATA_CHANNEL` 可写回调及被控端返回 `FileTransferBlockConfirm(block_id = k, err = FT_SUCCEEDED, block_len)` 后，再延迟 `uploadChunkInterval (2 ms)` 投递 `k + 1` 块；若通道缓冲满则按 `10 ms` 退避重试。
2. **`FTP2.speedy` 流水线窗口 + 令牌桶整形模式（协商 `FTP2.speedy` 成功）**：
   - 在 `0x100681f68` 调用 `[NSFileHandle seekToFileOffset:resumePoint]` 定位至续传偏移，并创建同步信号量 `DispatchSemaphore(value: 0)`（`0x100681f70`）；
   - 发送循环无需逐块停等 RTT，每读取 `200 KiB` 分块前先向 `FileTransferRateLimiter`（`0x1006828a4..0x1006828e4`）请求消费 `chunkBytes` 令牌：
     - 若处于 **P2P 直连** 或具备 **VIP 高速传输权益**（`rate == nil` 或令牌充足），立即放行（`会员权益 - 文件传输限速 - 放行` @ `0x10231c430`）并连续异步压入 `FILE_DATA_CHANNEL`；
     - 若处于 **TURN/Relay 中继路径且受限于非会员配额**，按 `(tokens - needed) / rate` 计算精确睡眠等待时间（`会员权益 - 文件传输限速 - 等待` @ `0x10231c470`）；
   - 被控端每落盘一块异步回传 `FileTransferBlockConfirm`，驱动主控端累加 `transferredBytes` 并刷新速率；当最后一块的 `blockConfirm` 到达（或中途发生错误／取消）时调用 `semaphore.signal()`（`0x100680d7c`）唤醒主操作线程进入 `completeChain()` 发送 `FileTransferComplete`。

#### 2.4.3 断点续传（`fosResume`）完整状态迁移逻辑

```mermaid
stateDiagram-v2
    [*] --> PrecheckConflict: 用户选择文件组发起传输
    PrecheckConflict --> ConflictPrompt: FileExistResponse.has_same == true (非续传新建任务)
    PrecheckConflict --> HandshakeGroup: 无同名冲突 (FOS_UNSPECIFIED)
    ConflictPrompt --> HandshakeGroup: 用户选择 覆盖(FOS_OVERRIDE) / 保留两者(FOS_DUPLICATE) / 跳过(FOS_SKIP)

    HandshakeGroup --> FileAskNegotiation: ReceiveRequest(task_unique_id, file_op_strategy) -> FT_SUCCEEDED
    FileAskNegotiation --> SeekAndStream: FileConfirm(skip=false, resume_point=R)
    FileAskNegotiation --> NextFileOrFinish: FileConfirm(skip=true)

    SeekAndStream --> PausedPersisted: 用户点击暂停 / App后台超时 -> 发送 Complete(FT_PAUSED)
    SeekAndStream --> FailedPersisted: WebRTC断链 / IO异常 (保留 MMKV transferring_list & resumePoint)
    SeekAndStream --> FileCompleteCheck: 全部分块 blockConfirm 完成 -> 发送 Complete(FT_SUCCEEDED)

    PausedPersisted --> HandshakeGroup: 点击继续 -> FileTransferReceiveRequest(FOS_RESUME, 同 task_unique_id)
    FailedPersisted --> HandshakeGroup: 重连后点击重试 -> FileTransferReceiveRequest(FOS_RESUME, 同 task_unique_id)
    PausedPersisted --> TempCleaned: 用户删除未完成任务 -> 发送 ClearSendTemp(task_unique_id)

    HandshakeGroup --> RestartFromZero: 被控端返回 FT_FILE_NOT_RESUMABLE (11) -> 重置 resumePoint=0 重传
    FileCompleteCheck --> NextFileOrFinish: FileTransferResult(FT_SUCCEEDED)
    NextFileOrFinish --> [*]: 移入 sendDone_list / receiveDone_list
```

- **续传一致性双重校验**：
  1. **上传续传**：重连或恢复暂停任务时，iOS 复用原 `FileTransferCellModel.uuidSting` 作为 `task_unique_id` 并携带 `file_op_strategy = FOS_RESUME (4)` 发送 `ReceiveRequest`，随后对未完成子文件发送 `FileTransferAsk(last_modified, file_size)`。被控端核对该 `task_unique_id` 关联的临时文件大小及源文件 `last_modified`/`file_size` 未发生篡改后，在 `FileTransferConfirm.resume_point` 中返回已接收字节数 $R$；若临时文件已被清理或本地源文件已改动，被控端返回 `FT_FILE_NOT_RESUMABLE (11)`，iOS 自动重置偏移至 `0` 重新上传。
  2. **下载续传**：iOS 在 `FileTransferDownloadOperation.downloadNextFile(askPb:)`（`0x1022fd720`）收到被控端发来的 `FileTransferAsk` 时，检查本地沙盒半成品文件字节数及 `FileTransferGroupFileInfo.modifiedTime`：若策略为 `.resusm` 且时间戳／总大小一致，直接以追加模式打开 `NSFileHandle` 并在 `FileTransferConfirm.resume_point` 中填入本地已有字节数，指示被控端从该偏移起切块发送 `FileTransferBlock`。

---

## 3. 云电脑（CloudPC）与 MuMu 模拟器多窗控制子系统

### 3.1 云电脑（`Module/CloudPc/*`）核心架构与数据模型拆解

云电脑子系统在传统物理机远控之上引入了**云端算力调度生命周期（测速选区 → 排队领票与二次确认 → 云盘挂载拦截 → 虚拟机拉起 → 计费／定时关机／后台保活监控）**以及 **AI 助手 WebView + WebRTC 画中画（PiP）协同托管模式**。

| Swift 类型全名 | 类型 | `cd_vm` (`cd_fo`) | `field_vm` (`field_fo`) | 字段数 | 核心职责 |
|---|---|---|---|---|---|
| `nrd_ios_client.CloudPcLauncher` | `class` | `0x10244a40c` (`0x244a40c`) | `0x1024dbaac` (`0x24dbaac`) | 9 | 云电脑开机主状态机（串行队列 `com.yyuc.cloudPcLauncher.*`），统筹状态检查、节点测速、开机票据轮询与排队移交 |
| `nrd_ios_client.CloudDiskManager` | `class` | `0x10245c660` (`0x245c660`) | `0x1024e6f0c` (`0x24e6f0c`) | 8 | 云硬盘全局管理器，维护云盘列表、设备绑定映射 `_bindMap`、可绑定关系 `_bindableMap` 与本地归档缓存 `cloud_disk_cache_*` |
| `nrd_ios_client.CloudPcQueuingCase` | `class` | `0x10244a1c8` (`0x244a1c8`) | `0x1024db7c0` (`0x24db7c0`) | 6 | 算力排队专用状态机，轮询 `checkCloudPcQueueTicket`、维护排位／预计等待时长及排到后的倒计时确认（`confirmation`） |
| `nrd_ios_client.CloudPcSpeedTestHandle` | `class` | `0x10244a2d8` (`0x244a2d8`) | `0x1024db84c` (`0x24db84c`) | 4 | 多区域接入节点 UDP/Ping 延迟与丢包测速处理器（驱动 `UUYCPingTool` 并向服务端上报 `loss_rate_detail`） |
| `nrd_ios_client.CloudPcAiChatViewController` | `class` | `0x1024255a4` (`0x24255a4`) | `0x1024c6ed8` (`0x24c6ed8`) | 14 | 云电脑 AI 远控对话控制器，通过 `WKWebView`（`UUYCBridge`）加载 NIM Web Chat，并在后台静默托管 RTC 连接驱动悬浮 PiP 实时监看云桌面 |
| `nrd_ios_client.CloudPCHomeViewModel` | `class` | `0x102442ea8` (`0x2442ea8`) | `0x1024d8064` (`0x24d8064`) | 28 | 单台云电脑主页 ViewModel，协调置顶应用直启（`openApp`）、实时扣费轮询、排队／开机回调与 `cloudPcActivityStateDidChange` 广播 |
| `nrd_ios_client.CloudPcDeviceInfo` | `class` | `0x10244390c` (`0x244390c`) | `0x1024d8474` (`0x24d8474`) | 2 (+父类) | 继承自 `DeviceModel`，扩展 `cpcInfo: CpcPlatformDeviceInfo` 与 `controlConfigModel: CloudPcVideoConfigModel?` |
| `nrd_ios_client.CloudPCAccessoryDataCenter` | `class` | `0x10243430c` (`0x243430c`) | `0x1024cf638` (`0x24cf638`) | 4 | 基于 `MMKV` 缓存每台云电脑的后台保活模式 `CloudPcBackgroundMode`（`.none`/`.once`/`.always`）、定时关机计划与 `CloudPcFeaturesConfig` |

#### 3.1.1 五大核心组件内部字段与协同机制

1. **`CloudPcLauncher`（`0x10244a40c`，`CloudPcLauncher.swift` @ `0x10232d270`）**：
   - **字段**：`deviceId: String`、`stateQueue: OS_dispatch_queue`（`"com.yyuc.cloudPcLauncher.<id>"` @ `0x10232d510`）、`currentState: CloudPcLaunchState`（`0x10244a598`：`.idle` / `.checkingStatus` / `.speedTest` / `.booting(progress: Double?)` / `.finished(success: Bool, result: CloudPcLauncherResult)`）、`ignoreInsufficient: Bool`（余额不足 5 分钟时用户强制确认开机）、`forceBootWithoutDisk: Bool?`（无云盘或跳过挂载直接开机）、`launchAppModel: APPModel?`（开机后自动通过 `gv_pb.LaunchCloudPcApp` 拉起的目标游戏／应用）、`listeners: [String: (CloudPcLaunchState) -> Void]`、`queuingCase: CloudPcQueuingCase?`、`feedbackGenerator`。
   - **开机异常分类（`CloudPcBootApiErrorCode` @ `0x10244a3b8`，14 种服务端错误码）**：
     - 前置合规与计费阻断：`.antiAddiction`（防沉迷限制）、`.authentication`（需调用 `/api/v1/user/verify/realname` 实名认证）、`.underfunded`（U 币余额为 0 引导充值）、`.insufficientFiveMinutes`（余额不足 5 分钟二次确认弹窗）；
     - 调度与存储拦截：`.needSpeedTest`（自动转入 `CloudPcSpeedTestHandle` 测速后重发 `bootCloudPc`）、`.diskNotMounted`（弹出 `DiskBootPromptViewController` @ `0x102323830` 选择「挂载并开机」或 `forceBootWithoutDisk = true`「直接开机」）、`.bootFailuresUnprocessed`（上次启动异常未确认，调用 `cloudPcBootFailuresCancel` 清除）、`.queuing`（无缝移交 `CloudPcQueuingCase`）、`.stopping`（关机落盘中禁止重开）。

2. **`CloudPcQueuingCase`（`0x10244a1c8`，`CloudPcQueuingCase.swift` @ `0x10232cd90`）**：
   - **字段**：`maxRetryCount: Int`、`retryCount: Int`、`deviceId: String`、`apiToken: String?`（由 `CloudPcQueueTicketResponse` 下发：`position: Int`, `estimateWaitTime: Int`, `token: String` @ `0x10244a06c`）、`listeners`、`currentState: CloudPcQueuingStatus`（`.idle` / `.queuing(time: Int?, pos: Int?, waitConfirmation: Bool, confirmationCountDown: Int?)` / `.finished(success: Bool, error: CloudPcQueuingError)`）。
   - **排位与二次确认机制**：轮询 `checkCloudPcQueueTicket(deviceID:token:)` 并监听 `cpc_queue_info_changed` 推送；当算力就绪（`CloudPcQueuingTicketApiErrorCode.waitConfirm` 或 `CloudPcCpcStatus.queueReady`）时进入倒计时等待用户点击 `cloudPcQueueConfirmation(deviceID:)`，若超时未确认则触发 `confirmation_timeout`（`0x10232ce40`）释放席位。

3. **`CloudPcSpeedTestHandle`（`0x10244a2d8`，`CloudPcSpeedTestHandle.swift` @ `0x10232d100`）**：
   - **字段**：`isRunning: Bool`、`completionArray: [((Error?) -> Void)]`、`pingTool: UUYCPingTool?`、`nodeResponse: CloudPcGetNetworkSpeedResponse?`（`0x10244a050`：`sessionId: String`、`speedInfos: [CloudPcGetNetworkSpeedInfo]`，每项含 `regions: [String]`、`udpIp: [String: String]`、`udpPort: Int`、`method: String`）。
   - **流程**：先请求 `GET /api/v1/cloud_pc/network/speed` 获取候选区域接入点列表，启动并发探测计算 `sent`、`recv`、`avg_rtt` 与 `loss_rate_detail`（`0x10232d0a0` / `0x1023a366a`），随后通过 `POST /api/v1/cloud_pc/network/speed` 上报测速结果供调度器分配最近机房。

4. **`CloudDiskManager`（`0x10245c660`，`CloudDiskManager.swift` @ `0x10234bd30`）与 `CloudDiskInfo`（`0x10243a224`）**：
   - **`CloudDiskManager` 字段**：`dataQueue`（`"com.nrd.cloudDiskManager.data"` @ `0x10234bcf0`）、`fileQueue`（`"com.nrd.cloudDiskManager.file"` @ `0x10234bd10`）、`notificationTokens`、`_diskList: [CloudDiskInfo]`、`_bindMap: [String: String?]`、`_bindableMap: [String: [String]]`、`_lastFetchTime: Date?`、`throttleInterval: Double`。
   - **`CloudDiskInfo` 10 字段（`field_vm=0x1024d2974`）**：`diskId: String`、`name: String`、`deviceId: String?`、`driveLetter: String?`（挂载盘符如 `D:`）、`capacity: Int`、`isAboutToExpire: Bool`、`expiredAt: Double`、`autoRenewal: Bool`、`isExpired: Bool`、`createAt: Double?`。
   - **关机丢数据防呆拦截**：`ShutdownCloudDiskInterceptor`（`cd_vm=0x10244ca5c`）在无云盘或云盘已过期时拦截关机指令，提示无盘云电脑关机后个人数据将被重置，提供购买／续费或强制关机选项。

5. **`CloudPcAiChatViewController`（`0x1024255a4`，`Module/CloudPc/AiChat/CloudPcAiChatViewController.swift` @ `0x1022cfbe0`）**：
   - **14 字段**：`deviceModel: CloudPcDeviceInfo`、`homeViewModel: weak CloudPCHomeViewModel?`、`controlPanelViewModel: ControlPanelViewModel?`、`isViewModelInjected: Bool`、`isViewOnlyMode: Bool`、`_pipSourceProvider: Any?`、`statusTipView: AIDeviceStatusTipView?`、`webBackButton`、`webview: WKWebView?`、`bottomWhiteBar`、`webPageRequest: URLRequest?`、`isPiPConfigured: Bool`、`hasNavigatedToFullScreen: Bool`、`tempControlPanelVC: ControlPanelViewController?`。
   - **Web + 原生 RTC 画中画（PiP）融合架构**：
     - Web 层加载 `https://nrd-nim-web-chat.webapp.163.com/?device_obf_id=<本机混淆ID>&target_device_obf_id=<云电脑混淆ID>`（`0x1022cfae0..0x1022cfb20`），并向 `WKUserContentController` 注入 **`UUYCBridge`**（`0x1022d0640`）监听 `renderFinish`、`eventSuccess`（含充值刷新用户信息与消息中心同步）及 `onClose`。
     - 原生层在检测到云电脑处于 `running` 状态（且非 `isViewOnlyMode`）时，在隐藏视图层级中嵌入 `tempControlPanelVC` 建立后台 WebRTC 视频流，收到首帧后立即激活 iOS 系统级 **Picture-in-Picture（PiP）小窗**实时展示 AI Agent 操作云桌面的画面；用户点击 PiP 小窗或顶部状态栏「接管」按钮（`CloudPcAiChat - 接管 - 用户点击接管按钮` @ `0x1022cfc70`）时，直接复用同一 `ControlPanelViewModel` 无缝切换至全屏 `ControlPanelViewController` 人工接管操控，返回聊天页时自动重新激活 PiP。

---

### 3.2 CloudPC & CloudDisk REST 接口矩阵与 `NGPush` 实时状态推送模型

#### 3.2.1 Moya `API` 枚举（`field_vm=0x1024e277c`）与 URI 路径映射表

| Moya `API` case 名称 (序号) | 关联参数签名 | 二进制 URI 模板 (`vmaddr`) | 响应模型 / 用途 |
|---|---|---|---|
| `cloudPcEntranceSwitch` (`#124`) | 无参 | `/api/v1/cloud_pc/ui_switch` (`0x10233f160`) | `CloudPcEntranceSwitchResponse`（底部 Tab 入口灰度开关） |
| `getCloudPcFeatures` (`#126`) | 无参 | `/api/v1/cloud_pc/features` (`0x10233f0c0`) | `CloudPcFeaturesResponse`（按 `pcType` 控制云盘与 `aiChat` 开关） |
| `getCloudPcGoods` (`#123`) | 无参 | `/api/v1/cloud_pc/goods/pc` (`0x10233f1f0`) | `CloudPcTabConfigResponse`（GPU 机型档位与每小时 U 币单价） |
| `getCloudPcRecommondGames` (`#071`) | `(groupType: String, timespec: Int)` | `/cloud_pc/recommend/games/` (`0x10233f1d0`) | `CloudPcGameGroupResponse`（发现页游戏分类列表） |
| `getCloudPcRecommondGameDetail` (`#072`) | `(gameId: String)` | `/cloud_pc/recommend/game_detail/` (`0x10233f1a0`) | `CloudPcDeviceDetailGameResponse`（游戏推荐机型配置与帧率） |
| `cloudPcCreate` (`#073`) | `(pcType: Int, name: String?, gameId: String?)` | `/api/v1/cloud_pc/create` (`0x10233f180`) | `CloudPcDeviceCreateResponse`（创建并绑定新云电脑实例） |
| `getCloudPcList` (`#120`) | 无参 | `/api/v1/device/cloud_pc/list` (`0x10233f310`) | `CloudPcDeviceListResponse`（当前账号名下云电脑列表） |
| `getCloudPcInfo` (`#057`) | `(deviceID: String)` | `/device/cloud_pc/` (`0x10233f2b0`) / `/cloud_pc/devices/` (`0x10233f100`) | `CloudPcDetailResponse`（刷新单机 `CloudPcCpcStatus` 11 态与计费摘要） |
| `cloudPcDelete` (`#069`) | `(deviceID: String)` | `/cloud_pc/delete/` (`0x10233f230`) | 销毁并解绑指定云电脑实例 |
| `cloudPcGetNetworkSpeed` (`#121`) | 无参 | `GET /api/v1/cloud_pc/network/speed` (`0x10233f2f0`) | `CloudPcGetNetworkSpeedResponse`（下发测速 `session_id` 与各区 UDP 节点） |
| `cloudPcPostNetworkSpeedResult` (`#056`) | `([String: Any])` | `POST /api/v1/cloud_pc/network/speed` (`0x10233f2f0`) | 上报 `speed_infos` / `loss_rate_detail` 测速结果 |
| `cloudPcDeleteNetworkSpeedResult` (`#122`) | 无参 | `DELETE /api/v1/cloud_pc/network/speed` (`0x10233f2f0`) | 清除缓存的测速选区记录 |
| `bootCloudPc` (`#058`) | `(deviceID, ignoreInsufficient, forceBootWithoutDisk, ...)` | `/cloud_pc/sessions/` (`0x10233f140`) | 发起云电脑开机申请（触发开机票据或排队／测速／云盘错误码） |
| `checkCloudPcBootTicket` (`#060`) | `(deviceID: String)` | `/cloud_pc/sessions/` (`0x10233f140`) | 轮询虚拟机拉起进度（`CloudPcBootTicketApiErrorCode`） |
| `cloudPcBootFailuresCancel` (`#070`) | `(deviceID: String)` | `/cloud_pc/boot_failures/` (`0x10233f210`) | 确认并清理未处理的开机失败标记 |
| `checkCloudPcQueueTicket` (`#059`) | `(deviceID: String, token: String?)` | `/cloud_pc/sessions/` (`0x10233f140`) | `CloudPcQueueTicketResponse`（查询当前排队位次 `position` 与预计等待秒数） |
| `cloudPcQueueConfirmation` (`#061`) | `(deviceID: String)` | `/cloud_pc/sessions/` (`0x10233f140`) | 排到席位后用户确认开机 |
| `cloudPcCancelQueue` (`#062`) | `(deviceID: String)` | `/cloud_pc/sessions/` (`0x10233f140`) | 主动退出算力排队队列 |
| `cloudPcShutDown` (`#063`) | `(deviceID: String)` | `/cloud_pc/offline/` (`0x10233f2d0`) | 请求云电脑关机停止计费 |
| `cloudPcRunningCostInfo` (`#064`) | `(deviceID: String)` | `/cloud_pc/sessions/` (`0x10233f140`) | `CloudPcRuningCostResponse`（`consumedCoins`、`startTime`、`price`） |
| `clouldPcStreamingConfigure` (`#075`) | `(deviceID: String)` | `/cloud_pc/streaming_configure/` (`0x10233f080`) | `CloudPcVideoConfigModel`（下发可用帧率、画质上限与最大分辨率面积） |
| `getCloudPcPinedAppList` (`#065`) / `getCloudPcAllAppList` (`#066`) | `(deviceID: String)` | `/app/pin/of/cpc_device/` (`0x10233f250`) / `/app/list/of/cpc_device/` (`0x10233f290`) | 获取云电脑预装与桌面置顶快捷启动应用列表 |
| `cloudPcBatchPinApp` (`#067`) / `cloudPcPinAppRecommend` (`#068`) | `(deviceID, appIDs)` | `/app/pin/of/cpc_device/.../by_recommendation` (`0x10233f270`) | 批量管理／按游戏推荐自动置顶云电脑应用（进流后通过 `gv_pb.LaunchCloudPcApp`：`dapp_id, cpc_app_id, name, target_path, args` @ `0x1024c915c` 启动） |
| `getCloudDiskList` (`#125`) | 无参 | `/api/v1/cloud_pc/disks` (`0x10233f120`) | 拉取用户名下全部云硬盘 `[CloudDiskInfo]` 及可挂载映射 |
| `updateCloudDiskName` (`#083`) / `bindCloudDisk` (`#084`) / `resetCloudDisk` (`#085`) | `(diskId, name)` / `(deviceId, diskId)` / `(diskId)` | `/cloud_pc/disks/` (`0x10233f0e0`) | 云硬盘重命名、绑定／解绑目标云电脑（运行中绑定标记为「下次开机生效」`showNextBootEffective`）、格式化重置云硬盘 |

#### 3.2.2 `NGPush` / `HomeRoomManager` 云电脑与云硬盘实时推送模型（`0x10233e780..0x10233e960`）

所有云电脑实时状态推送均继承自 `nrd_ios_client.RoomPushMessageData`，由 `NGPush`（`NiePush`）长连接或信令房间推送到达后按 `type` 路由：

| 推送 `type` 字符串 (`vmaddr`) | 绑定 Swift 模型类名 (`cd_vm`) | 反射字段列表 (`__swift5_fieldmd`) | 客户端响应行为 |
|---|---|---|---|
| `cpc_queue_info_changed` (`0x10233e940`) | `CloudPcQueueInfoChangedPushModel` (`0x10245633c`) | `deviceId: String?`, `deviceName: String?`, `status: Int?`, `waitingTime: Int?`, `msg: String?` | 实时更新排队进度条；当排到就绪时触发本地通知与确认弹窗 |
| `cpc_disk_mount_info` (`0x10233e7e0`) | `CloudDiskMountInfoPushModel` (`0x102423580`) | `diskId: String?`, `name: String?`, `type: Int?`, `result: Int?`, `deviceId: String?`, `msg: String?` | 更新 `CloudDiskManager` 挂载状态并在远控面板弹出挂载结果提示 |
| `cpc_schedule_shutdown` (`0x10233e8a0`) | `CloudPcScheduleShutdownPushModel` (`0x102456474`) | `deviceID: String?`, `deviceName: String?`, `nextSchedule: Int?`, `countdown: Int?`, `msg: String?` | 定时关机临近倒计时告警，提供「继续使用」延期入口 |
| `cpc_session_schedule_info_changed` (`0x10233e840`) | `CloudPcScheduleChangedPushModel` (`0x10245651c`) | `deviceID: String`, `delay: Int32?`, `isRepeat: Bool?`, `nextSchedule: Int32?`, `nowServerTime: Int32?` | 多端同步修改后的定时关机计划（更新 `CloudPCAccessoryDataCenter`） |
| `cpc_session_persistence_info_changed` (`0x10233e870`) | `CloudPcPersistenceChangedPushModel` (`0x1024564d4`) | `deviceID: String`, `mode: CloudPcBackgroundMode?` (`.none` / `.once` / `.always`) | 同步退出远控后云电脑后台保活模式变更 |
| `cpc_device_shutdown` (`0x10233e8c0`) | `CloudPcShutdownPushModel` (`0x10245642c`) | `deviceID: String?`, `deviceName: String?`, `messageTitle: String?`, `messageContent: String?`, `reason: String?` | 远端关机／欠费停机广播：断开 WebRTC、关闭 `AiChat` PiP 并展示原因 |
| `cpc_balance_alert` (`0x10233e920`) | `CloudPcBalanceAlertPushModel` (`0x10245639c`) | `alertBalance: Int?` | 远控面板内弹出 U 币余额不足预警及快捷充值入口 |
| `cpc_device_deleted` (`0x10233e8e0`) | `CloudPcDeletePushModel` (`0x1024563e4`) | `deviceID: String` | 从 `CloudPcDeviceDataManager` 移除实例并退回列表页 |
| `cpc_general_notify` (`0x10233e800`) | `CpcGeneralNotifyModel` (`0x102456674`) | `deviceId: String?`, `name: String?`, `notifyType: String?`, `messageTitle: String?`, `messageContent: String?` | 通用运维／维护公告弹窗或横幅通知 |
| `cpc_disk_about_to_expire_notify` (`0x10233e780`) | `CloudDiskAboutToExpirePushModel` (`0x1024237a8`) | `diskId: String?`, `name: String?`, `expiredAt: Double?`, `msg: String?`, `diskCount: Int?`, `title: String?` | 云硬盘临期续费提醒（首页红点与远控内横幅） |
| `cpc_disk_expired` (`0x10233e7c0`) | `CloudDiskExpiredPushModel` (`0x102423660`) | `deviceId: String?`, `diskId: String?`, `name: String?`, `expiredAt: Double?`, `msg: String?` | 云硬盘已过期卸载告警 |
| `cpc_disk_info_changed` (`0x10233e7a0`) | `CloudDiskInfoChangedPushModel` (`0x102423728`) | `diskId: String?`, `name: String?` | 触发 `CloudDiskManager` 刷新云盘元数据 |
| `cpc_device_binded` (`0x10233e900`) / `cpc_device_info_changed` (`0x10233e960`) / `cpc_ai_event_received` (`0x10233e820`) | 通用设备／AI 通知处理器 | 携带 `device_id` / AI 任务事件字典 | 刷新云电脑列表状态或触发端内横幅跳转 `CloudPcAiChatViewController` |

---

### 3.3 MuMu 模拟器多窗与性能配置远程控制子系统（`MuMuMultipleWindowsViewController` + `MumuSettings/*` + `gv_pb.MumuOperate`）

移动端在远控运行 MuMu 模拟器的 Windows 主机（支持 `mumu12` @ `0x102337980` 与 `mumunx` @ `0x102337987`）时，无需渲染整个 Windows 桌面，而是通过 **`CaptureMode_MUMU`（`0x1022fc770`）+ `gv_pb.MumuOperate` 控制协议 + `SendToRom`/`RomMessage` 模拟器桥接通道**，直接在 iOS 上提供原生的多开窗口网格管理、Android 三大金刚键悬浮球、专属多点触控坐标映射以及单实例显卡渲染器／CPU／内存／分辨率／DPI 调优。

#### 3.3.1 核心 Swift 控制器与视图模型布局

| Swift 类型全名 | `cd_vm` (`cd_fo`) | `field_vm` (`field_fo`) | 字段数 | 核心字段与职责 |
|---|---|---|---|---|
| `MuMuMultipleWindowsViewController` | `0x10242a310` (`0x242a310`) | `0x1024ca008` (`0x24ca008`) | 17 | 多开实例瀑布流面板（`landscapeRadio`、`portraitRadio`、`autoGetSnapshotTime: Double` 定时拉取实例缩略图、`newCreateMuMuButton`、`collectionView`、`viewModel: MuMuViewModel`） |
| `MuMuViewModel` | `0x1024360e8` (`0x24360e8`) | `0x1024d04d4` (`0x24d04d4`) | 28 | 多开状态中枢：`currentVmIndex: Int32?`、`waitingFirstFrameBackVmIndex: Int32?`、`mumuActiveDisplayMap: [Int32: MuMuActiveDisplay]`、`mumuSnapShot: [Int32: UIImage]`、`mumuNotifyProcess: [Int32: GvPb_MumuNotifyProcess]`、`mumuList`、`runningMuMuList` |
| `MumuSettingsViewController` | `0x102451a04` (`0x2451a04`) | `0x1024df8bc` (`0x24df8bc`) | 6 | 实例设置页（支持多开列表进入 `.normal` 与流内侧边工具栏 `.toolStyle` 双样式 `MumuSettingsViewStyle`） |
| `MumuSettingsViewModel` | `0x10242bdfc` (`0x242bdfc`) | `0x1024cabc8` (`0x24cabc8`) | 9 | 持有 `sectionModel: MumuSettingsSectionModel`、`mumusettingData: GvPb_MumuSetting?`、`currentVmIndex: Int32`、`haveChange: Bool`、`needShowRestart: Bool` |
| `MumuSettingsSectionModel` | `0x1024503c0` (`0x24503c0`) | `0x1024dec94` (`0x24dec94`) | 56 | 完整映射 `GvPb_MumuSettingRange` 动态下发的渲染模式、性能预设与自定义 CPU/RAM 列表、分辨率预设及宽高/DPI 极值区间（`Min`..`Max`） |
| `MuMuGestureRecognizer` | `0x10245971c` (`0x245971c`) | `0x1024e3f38` (`0x24e3f38`) | 6 | 模拟器直连多点触控手势识别器，绑定 `MuMuActiveDisplay`（`displayId`, `width`, `height`, `rotation` @ `0x10243649c`），按 `{MuMuTouchPointInfo=idd}`（`0x102310a2e`）转换触点并直投 Android 实例 |

#### 3.3.2 `gv_pb.MumuOperate` 及全部关联子消息 `.proto` 完整定义

由 `__swift5_fieldmd`（`0x1024d6b54..0x1024d7210`、`0x1024e4be8`）及 `GvPb_MinMax`（`0x1024d6dd8`，`LC_DYLD_CHAINED_FIXUPS` 绑定符号 `_$ss5Int32VMn` 确认为 `int32`）核实的完整协议结构如下：

```protobuf
syntax = "proto3";
package gv_pb;

// 特性协商标志 (cd_vm = 0x10245acb8, field_vm = 0x1024e4be8, "ff_mumu_control" @ 0x102346a0f)
enum MuMu_Control {
  FF_MUMU_CONTROL_UNKNOWN = 0;
  FF_MUMU_CONTROL_INIT_VERION = 1;
}

// 嵌入于顶层 gv_pb.Message.which oneof:
//   MumuOperate mumu_operate = ...; // __cstring @ 0x10232a050 ("gv_pb.MumuOperate" @ 0x10231d530)
// field_vm = 0x1024d70a8; OneOf_Which field_vm = 0x1024d7210
message MumuOperate {
  oneof which {
    MumuPlayerList player_list = 1;       // 实例列表查询与状态返回 (双向)
    MumuControl control = 2;              // 实例生命周期操控指令 (iOS -> PC)
    MumuSetting setting = 3;              // 实例配置读取与修改提交 (双向)
    MumuSettingRange setting_range = 4;   // 实例可用配置项与硬件极值范围回传 (PC -> iOS)
    MumuNotifyProcess notify_process = 5; // 启动/创建/复制异步进度百分比推送 (PC -> iOS)
    MumuNotifySimple notify_result = 6;   // 操控最终成败与模拟器崩溃通知 (PC -> iOS)
  }
}

// 1. 多开列表与运行态 (field_vm = 0x1024d71d0 / 0x1024d6ba0 / 0x1024d6f60)
message MumuPlayerList {
  bool get_all = 1;                  // true = 拉取全部多开实例; false = 仅查询 list_vm_index 指定实例
  repeated MumuInfo list_info = 2;   // PC 端回填的实例详情数组
  repeated int32 list_vm_index = 3;
}

message MumuInfo {
  enum enumRunStatus {
    K_MUMU_RUN_STATUS_NOT_RUN = 0;                // 未启动
    K_MUMU_RUN_STATUS_PROCESS_START = 1;          // 进程已拉起
    K_MUMU_RUN_STATUS_COMPLETE_COMMUNICATION = 2; // IPC 通信就绪
    K_MUMU_RUN_STATUS_ANDROID_COMPLETE = 3;       // Android 系统启动完成 (可进入远控捕获)
    K_MUMU_RUN_STATUS_CLOSING = 4;                // 正在关闭中
    K_MUMU_RUN_STATUS_LAUNCH_FAILED = 5;          // 启动失败 (展示重试按钮)
  }
  int32 vm_index = 1;                // 多开实例槽位号 (0 为主实例, 1..N 为多开分身)
  string name = 2;                   // 实例显示名称
  enumRunStatus run_status = 3;
}

// 2. 多开实例生命周期控制 (field_vm = 0x1024d7134 / 0x1024d70d0)
message MumuControl {
  enum enumType {
    K_MUMU_CONTROL_LAUNCH = 0;       // 启动实例
    K_MUMU_CONTROL_SHUTDOWN = 1;     // 关闭实例
    K_MUMU_CONTROL_RESTART = 2;      // 重启实例 (配置修改 need_restart 后立即生效触发)
    K_MUMU_CONTROL_DELETE = 3;       // 删除实例
    K_MUMU_CONTROL_CREATE = 4;       // 新建模拟器分身
    K_MUMU_CONTROL_COPY = 5;         // 克隆既有实例 (运行中禁止复制 @ 0x1022f4bd0)
  }
  repeated int32 list_vm_index = 1;  // 支持单实例或批量 vm_index 操作
  enumType type = 2;
}

// 3. 性能/渲染/分辨率读写 (field_vm = 0x1024d6be0 / 0x1024d6fc4)
message MumuSetting {
  enum enumType {
    K_MUMU_SETTING_LOCAL = 0;        // 单实例独立配置 (指定 list_vm_index)
    K_MUMU_SETTING_GLOBAL = 1;       // 全局默认配置
  }
  repeated int32 list_vm_index = 1;
  enumType type = 2;
  bool set_or_get = 3;               // false = 读取当前配置; true = 写入 map_key_value 修改
  map<string, string> map_key_value = 4;
  bool get_setting_range = 5;        // 读取时置 true 请求附带 MumuSettingRange 硬件能力表
  MumuSettingRange setting_range = 6;
}

// 4. 主机硬件支持范围与多语言选项描述 (field_vm = 0x1024d6f38 / 0x1024d6b54)
message MumuSettingRange {
  int32 vm_index = 1;
  string language = 2;                              // 客户端当前语言代码，用于本地化档位文案
  OneKeyMultiValue render_list = 3;                 // 显卡渲染模式列表 (Vulkan / DirectX)
  SettingRangePerformance performance_list = 4;     // 性能档位与自定义 CPU 核数 / 内存 GB 范围
  SettingRangeResolution resolution_list = 5;       // 预设分辨率列表与自定义宽/高/DPI 最小最大值
}

message OneKeyMultiValue {                          // field_vm = 0x1024d6d10
  string key = 1;
  string current_value = 2;
  repeated LanguageValue list_value = 3;
}

message LanguageValue { string value = 1; string language_value = 2; } // field_vm = 0x1024d6eb8
message LanguageKeyValue { string key = 1; LanguageValue value = 2; }  // field_vm = 0x1024d7168
message KeyValue { string key = 1; string value = 2; }                 // field_vm = 0x1024d719c

message SettingRangePerformance {                   // field_vm = 0x1024d6d50
  string key = 1;                                   // 性能模式主键
  string key_custom_cpu = 2;                        // 自定义 CPU 核数键
  string key_custom_mem = 3;                        // 自定义内存容量键
  string current_value = 4;
  string current_custom_cpu = 5;
  string current_custom_mem = 6;
  repeated string list_range_custom_cpu = 7;        // 主机可选 CPU 核数列表
  repeated string list_range_custom_mem = 8;        // 主机可选 RAM 容量列表
  repeated Performance list_performance = 9;        // 低/中/高/自定义预设档位
}

message Performance {                               // field_vm = 0x1024d6eec
  string value = 1;
  string language_value = 2;
  string cpu_core_num = 3;
  string mem_value = 4;
}

message SettingRangeResolution {                    // field_vm = 0x1024d6e0c
  string key = 1;                                   // 分辨率模式主键 (支持平板/手机/跟随本机 followLocal / 自定义)
  string key_custom_resolution_width = 2;
  string key_custom_resolution_height = 3;
  string key_custom_resolution_dpi = 4;
  string current_value = 5;
  string current_custom_width = 6;
  string current_custom_height = 7;
  string current_custom_dpi = 8;
  MinMax range_resolution_width = 9;                // 自定义宽度允许区间 [min, max]
  MinMax range_resolution_height = 10;              // 自定义高度允许区间 [min, max]
  MinMax range_resolution_dpi = 11;                 // 自定义 DPI 允许区间 [min, max]
  repeated Resolution list_resolution = 12;         // 预设分辨率列表 (经 Windows C++ 描述符交叉校准)
}

message Resolution { string value = 1; string width = 2; string height = 3; string dpi = 4; } // 0x1024d6cc4
message MinMax { int32 min = 1; int32 max = 2; }    // field_vm = 0x1024d6dd8

// 5. 异步进度与异常/崩溃通知 (field_vm = 0x1024d6c44 / 0x1024d6c84 / 0x1024d6ff8 / 0x1024d7074)
enum enumMumuNotifyType {
  K_MUMU_NOTIFY_LAUNCH = 0;
  K_MUMU_NOTIFY_SHUTDOWN = 1;
  K_MUMU_NOTIFY_RESTART = 2;
  K_MUMU_NOTIFY_DELETE = 3;
  K_MUMU_NOTIFY_CREATE = 4;
  K_MUMU_NOTIFY_COPY = 5;
  K_MUMU_NOTIFY_PLAYER_CRASH = 6;                   // 模拟器前端渲染进程崩溃 (触发 showMumuCrashPopupView)
  K_MUMU_NOTIFY_PLAYER_HEADLESS_CRASH = 7;          // 无头后台模拟器进程崩溃
}

enum enumMumuErrorCode {
  K_MUMU_ERROR_CODE_SUCCESS = 0;
  K_MUMU_ERROR_CODE_FAILED = 1;
}

message MumuNotifyProcess {
  int32 vm_index = 1;
  enumMumuNotifyType type = 2;
  int32 progress = 3;                               // 0..100 进度百分比，驱动 MuMuCollectionCell.progressView
}

message MumuNotifySimple {
  int32 vm_index = 1;
  enumMumuNotifyType type = 2;
  enumMumuErrorCode error_code = 3;
}
```

#### 3.3.3 移动端操控 PC 端 MuMu 模拟器全链路协议交互还原

1. **多开实例枚举与实时缩略图轮询**：
   - 进入多开管理器（`MuMuMultipleWindowsViewController`）后，`MuMuViewModel.loadMuMuList()`（`0x1022f4e70`）通过 `TEXT_DATA_CHANNEL` 发送 `Message { mumu_operate: { player_list: { get_all: true } } }`。
   - 同时通过 `gv_pb.SendToRom` / `gv_pb.RomMessage`（`rom_message` @ `0x10232a083`、`send_to_rom` @ `0x10232a08f`）JSON 桥接指令（键名常量 `snapshot`、`active_display`、`ime`、`webview`、`textview`、`mumu_close` @ `0x1022f4bf2..0x1022f4c2a`）按 `autoGetSnapshotTime` 周期调用 `getMuMuSnapShotWith(size:)`（`0x1022f4d60`）拉取运行中实例的实时画面缩略图缓存至 `mumuSnapShot[vmIndex]`。

2. **多开创建／复制／启停与单窗口视频流无缝切入**：
   - 点击新建／启动／关闭／重启／删除／克隆时，发送 `MumuOperate { control: { list_vm_index: [idx], type: K_MUMU_CONTROL_* } }`；PC 端通过 `MumuNotifyProcess` 持续推送 `0..100` 进度（超时监控 `processTimeoutGap`），完成后下发 `MumuNotifySimple` 并刷新 `MumuPlayerList`。
   - 当用户点击某个 `K_MUMU_RUN_STATUS_ANDROID_COMPLETE` 实例时，调用 `captureMuMu(vmIndex:)`（`0x1022f4dd0`）下发 `gv_pb.SimpleAction`（`ACTION_TYPE_CAPTURE_MUMU` @ `0x1022d5060`），通知 PC 端 `streamer` 将采集源从桌面切换为指定 `vmIndex` 的 `CaptureMode_MUMU` 独立窗口帧缓冲，置 `waitingFirstFrameBackVmIndex = vmIndex`，待收到该 `sourceID` 首帧（`💚 MuMu模拟器第一帧返回来了 sourceID = ` @ `0x102313490`）后切换旋转方向（`rotationToMumuRotation()` @ `0x102331470`）、启用 `MuMuGestureRecognizer` 多点触控与悬浮虚拟导航栏（返回／桌面 `{"action":"go_home","params":{"id":"task:0"}}` @ `0x1022f4ca0`／多任务）。
   - **渲染互斥约束**：处于 MuMu 捕获模式时，客户端显式禁用超级屏帧率拦截（`0x1022e9780`）并禁止后台自动进入 PiP 小窗（`MuMu 模式不支持后台自动进入小窗` @ `0x10232c180`），切回普通桌面远控（`exitMuMu()` @ `0x1022f4d98`）后才恢复桌面 PiP 预热。

3. **显卡渲染器、性能档位（CPU/RAM）与分辨率／DPI 协商及热重启机制**：
   - **拉取配置与动态能力表**：打开 `MumuSettingsViewController` 时发送 `MumuSetting { list_vm_index: [idx], type: K_MUMU_SETTING_LOCAL, set_or_get: false, get_setting_range: true }`；PC 端返回当前键值表 `map_key_value` 及 `MumuSettingRange`（动态告知该 PC 支持的 Vulkan/DirectX 渲染器、CPU 核数上限、内存 GB 选项以及自定义分辨率宽高与 DPI 的 `MinMax` 边界）。
   - **特殊「跟随本机分辨率」适配**：`MumuSettingsSectionModel` 内置 `followLocal` 与 `kFollowLocalDpi` 选项（`0x1024dec94`），允许一键将 PC 端 Android 模拟器的渲染分辨率与 iOS 主控端屏幕物理长宽比对齐以消除黑边。
   - **提交保存与 `*_need_restart` 判定**：用户点击保存（`click_control_mumu_settings_save` @ `0x102337060`）时，发送 `MumuSetting { list_vm_index: [idx], type: K_MUMU_SETTING_LOCAL, set_or_get: true, map_key_value: {...} }`。客户端对比并检查以下 8 个重启敏感配置键（`__cstring` @ `0x1023370e0..0x102337200`）：
     - `renderer_mode_need_restart`（`0x1023370e0`，切换 Vulkan / DirectX 图形后端）
     - `performance_mode_need_restart`（`0x102337100`，切换低／中／高／自定义性能档位）
     - `performance_cpu_need_restart.custom`（`0x102337120`，自定义分配 CPU 核数）
     - `performance_mem_need_restart.custom`（`0x102337150`，自定义分配 RAM 容量）
     - `resolution_mode_need_restart`（`0x102337180`，切换预设／跟随本机／自定义分辨率模式）
     - `resolution_width_need_restart.custom` / `resolution_height_need_restart.custom` / `resolution_dpi_need_restart.custom`（`0x1023371a0..0x102337200`）
   - 若目标实例当前正在运行且命中任一 `need_restart` 变更，弹出「立即重启／稍后重启」确认框（`Mumu.Settings.saveRestart` @ `0x102305a50`）；用户选择「立即重启」（`click_mumu_multiple_restart_now` @ `0x102337df0`）则紧接着补发一帧 `MumuOperate { control: { list_vm_index: [idx], type: K_MUMU_CONTROL_RESTART } }` 完成闭环热重启。
