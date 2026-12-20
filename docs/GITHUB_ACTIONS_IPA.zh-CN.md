# 在 GitHub 免费 Runner 上构建 UU 4.52.0 修补版 IPA

本目录新增了以下构建资产：

- [`.github/workflows/build-ipa.yml`](../.github/workflows/build-ipa.yml)：手动触发的 GitHub Actions 工作流。
- [`scripts/sites_4520.json`](../scripts/sites_4520.json)：从上游 4.50.1 配置移植并逐位点核验的 4.52.0 配置。
- [4.52.0 移植与验证记录](IOS_4.52.0_PORT.md)：位点迁移、指令核对和本地构建结果。

上游原始 `scripts/sites.json`、`patch_ios_gates.py` 和 `uu_gate_replay.py` 保持原样；构建时通过
`--sites scripts/sites_4520.json` 选择新版本配置。工作流在 GitHub 托管的标准
`ubuntu-latest` runner 上运行，公开仓库免费；GitHub Free 私有仓库每月含 2,000 分钟额度，
标准 Linux runner 按 1 倍计费。脚本只依赖 Python 标准库，重打包 IPA 不需要 macOS 或 Xcode。

## 输入与产物

- 基线是 **4.52.0（Build 215）已脱壳 IPA**：
  - 归档内 `Payload/nrd-ios-client.app/Info.plist` 的 `CFBundleIdentifier` 为 `com.netease.uuremote`，
    `CFBundleShortVersionString` 为 `4.52.0`。
  - 主程序及 `NGPush`、`NGUFoundation`、`PurchaseKit`、`StreamerCore` 的 `cryptid` 均为 `0`。
  - 基线大小 `47,416,268` 字节，SHA-256 固定为
    `c2d72708e985f4a185ec7a021f33a945ff0da3a5778cd428792600511606d30f`。
- 工作流在修补前强制校验上述 SHA-256；不匹配立即失败。
- 输出文件名 `UU_4.52.0_gates_sideload.ipa`，并附带 `SHA256SUMS.txt`、
  `verification.txt`、`gate-patch.txt`、`BUILD-INFO.txt`。
- 输出是**未签名 IPA**。装到普通 iPhone 前仍需使用你自己的 Apple 签名证书、描述文件和对应设备。
- 工作流只有 `contents: read` 权限，Artifact 保留 7 天。

## 使用步骤

1. 将本仓库作为私有仓库或 Fork 放到自己的 GitHub 账户，确保默认分支包含工作流和
   `scripts/sites_4520.json`。
2. 提供脱壳基线，二选一：
   - 放到仓库 `samples/UU_4.52.0_decrypted.ipa`。`.gitignore` 忽略 `*.ipa`，只在自己的私有仓库中
     强制跟踪该文件。
   - 在仓库 Actions Secrets 中添加 `SOURCE_IPA_URL`，值为基线文件的 HTTPS 下载地址；如端点需要
     Bearer 鉴权，再添加 `SOURCE_IPA_BEARER`。若 URL 是**同一仓库**的私有 Release 资产 API 地址
     （`https://api.github.com/repos/OWNER/REPO/releases/assets/ASSET_ID`），工作流会自动使用本次运行的
     只读 `github.token` 和 `Accept: application/octet-stream`，不需要把个人令牌另存为 Secret。
3. 打开 `Actions → Build patched IPA (GitHub-hosted runner) → Run workflow`，在默认分支手动运行。
4. 下载 `uu-4.52.0-gates-sideload-<run>-<attempt>` Artifact，解压取 IPA。

命令行示例（把 `OWNER/REPO` 换成含基线的私有仓库或 Fork）：

```bash
gh workflow run build-ipa.yml --repo OWNER/REPO --ref main
gh run list --repo OWNER/REPO --workflow build-ipa.yml --limit 1
gh run watch RUN_ID --repo OWNER/REPO --exit-status
gh run download RUN_ID --repo OWNER/REPO \
  --pattern 'uu-4.52.0-gates-sideload-*' -D dist
```

## 验证边界

- 本地使用实际 4.52.0 基线成功生成修补包，回验输出 `PATCH VERIFIED (11/11 writable sites patched, trampolines intact)`。
- 逐字节比较确认主程序只有 11 个预期区域共 115 字节发生变化，其余字节完全一致。
- Capstone 反汇编确认所有修补后的 ARM64 指令和分支目标正常。
- 已在 GitHub 标准 `ubuntu-latest`（运行镜像 `ubuntu26`）完成一次实际云端构建：运行
  [`50580422974`](https://github.com/565431hzhang/uu-tools-4520-build/actions/runs/50580422974) 全部步骤成功。
  Artifact 下载后经独立检查：ZIP CRC 通过，主程序与本地修补结果逐字节一致，11/11 位点正确，
  仅有预期主程序区域和 4 个清理成员发生变化。云端 IPA 为 `47,406,640` 字节，SHA-256
  `059211684bd98ee5867fb810ad03c278cb5119b9c23c7d388ed833ddfa80f88b`。
- 上述是**静态与离线重打包验证**；未在越狱或自签真机上验证登录、会员权限展示和远控功能行为。
  服务端强制权益、Apple 签名及 4:4:4 渲染硬件边界不在这些客户端位点的覆盖范围内。
