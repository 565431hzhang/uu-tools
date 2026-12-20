# iOS 4.52.0 位点移植与验证记录

## 基线

- 文件：`com.netease.uuremote-4.52.0-Decrypted.ipa`
- 大小：`47,416,268` 字节
- SHA-256：`c2d72708e985f4a185ec7a021f33a945ff0da3a5778cd428792600511606d30f`
- `CFBundleIdentifier=com.netease.uuremote`，`CFBundleShortVersionString=4.52.0`，`CFBundleVersion=215`
- 主程序 `Payload/nrd-ios-client.app/nrd-ios-client`：`47,279,920` 字节，thin arm64，`cryptid=0`
- 4 个内嵌框架 `NGPush`、`NGUFoundation`、`PurchaseKit`、`StreamerCore` 均为 `cryptid=0`
- ZIP 共 104 项，CRC 检查通过，无绝对路径、反斜杠或 `..` 成员
- 主程序动态库引用为系统框架/库以及原有 `NGUFoundation`、`NGPush`、`PurchaseKit`；未发现额外注入的 dylib

以上只能确认归档结构与目标版本匹配，不能替代对下载来源的信任判断。

## 位点迁移

对原 `scripts/sites.json` 的 11 条 `replaces` 签名逐一扫描 4.52.0 的 `__TEXT,__text`，每条均唯一命中：

| 位点 | 4.50.1 VA | 4.52.0 VA |
| --- | ---: | ---: |
| `MemberPermissionCenter.checkFeature.allow_all` | `0x1000164CC` | `0x100016470` |
| `MemberPermissionCenter.resolveOptionStatuses.skip_lookup` | `0x100016130` | `0x1000160D4` |
| `MemberPermissionCenter.resolveOptionStatuses.nonempty_dict` | `0x100016248` | `0x1000161EC` |
| `MemberPermissionCenter.resolveOptionStatuses.skip_dict_find` | `0x100016268` | `0x10001620C` |
| `MemberPermissionCenter.resolveOptionStatuses.force_allowed` | `0x100016280` | `0x100016224` |
| `FileTransferRateLimiter.unlimited` | `0x100231934` | `0x1002223EC` |
| `MemberPermissionCenter.exportEntitlementPayload.empty_failopen` | `0x10000C790` | `0x10000C7D8` |
| `PaidFeatureBadgeView.makeBadge.none` | `0x100025550` | `0x100023E58` |
| `MemberScreensaverEntitlement.presetStatus` | `0x100025BC4` | `0x1000244CC` |
| `MemberScreensaverEntitlement.customStatusZero` | `0x1000261A4` | `0x100024AAC` |
| `FileTransferViewModel.isSpeedLimited` | `0x100231CF8` | `0x1002227B0` |

`scripts/sites_4520.json` 记录 4.52.0 的新 VA，版本号设为 `4.52.0`。其余 10 条替换字节保持上游值；
分支相对位移在新地址解码后仍命中对应目标。

## `skip_lookup` 的差异

4.50.1 的前 3 条指令：

```asm
bl   #0x10000b880
tbz  w0, #0, #0x1000161fc
mov  x0, x21
```

4.52.0 在 `0x1000160D4` 的对应指令：

```asm
bl   #0x10000b8c8
tbz  w0, #0, #0x1000161a0
mov  x0, x21
```

首条 `BL` 的操作数因被调函数位置变化而改变，所以上游配置的 `old` 精确字节比对报告 `CHANGED`。
签名本身使用掩码忽略 `BL` 立即数并唯一命中 `0x1000160D4`；逐条核对后续分支、寄存器准备与
optionsArray 循环均保持对应关系。新配置把 `old` 更新为实际 4 字节：

```text
fdd5ff9740060036e00315aa
```

`new` 仍为上游的 12 字节：

```text
1b0080d21c0080d236000014
```

修补后 Capstone 解码：

```asm
0x1000160d4: mov x27, #0
0x1000160d8: mov x28, #0
0x1000160dc: b   #0x1000161b4
```

`0x1000161B4` 在 4.52.0 中仍是 `optionsArray` 遍历入口（原 4.50.1 目标 `0x100016210` 整体前移 `0x5c`）。

## 本地重打包验证

使用实际 4.52.0 基线运行：

```bash
python -B scripts/patch_ios_gates.py \
  --ipa samples/UU_4.52.0_decrypted.ipa \
  --sites scripts/sites_4520.json \
  --clean-sideload \
  --out scratch/ios_test/UU_4.52.0_gates_sideload.ipa

python -B scripts/uu_gate_replay.py \
  --ipa scratch/ios_test/UU_4.52.0_gates_sideload.ipa \
  --sites scripts/sites_4520.json \
  --verify-patched
```

本机结果：

- 修补命令退出码 `0`，写入 11/11 位点，清理 4 个 sideload 冗余归档成员。
- 回验退出码 `0`，11 个位点全部 `ALREADY_PATCHED`，输出
  `PATCH VERIFIED (11/11 writable sites patched, trampolines intact).`
- 主程序逐字节比较：只有 11 个预期修补区域中的 **115 字节**变化；各区域完整等于新配置的 `new`，
  其他二进制字节完全一致。
- 修补后逐位点 Capstone 解码确认返回常量、清零寄存器、存储结果和跳转目标均为预期 ARM64 指令。
- 本机 Windows/Python 3.14 输出：`48,203,005` 字节，SHA-256
  `9e876737b79d2d8e0b6288625471a00a518fa384be5f5ce8ae9e880eaad8d622`。不同 Python/zlib 环境产生的
  IPA 压缩字节与哈希可能不同，以每次运行附带的 `SHA256SUMS.txt` 为准。

验证范围限于静态特征匹配、控制流解码、重打包与回验。服务端权益、Apple 代码签名、真机安装与
各项功能表现需要另行测试。
