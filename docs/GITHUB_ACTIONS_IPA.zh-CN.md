# 在 GitHub 免费 Runner 上构建修补版 IPA

本目录新增了一个手动触发的 GitHub Actions 工作流：
[`.github/workflows/build-ipa.yml`](../.github/workflows/build-ipa.yml)。

它在 GitHub 托管的标准 `ubuntu-latest` runner 上调用仓库现有的
`scripts/patch_ios_gates.py` 与 `scripts/uu_gate_replay.py`，产出修补后的未签名 IPA。
`ubuntu-latest` 对公开仓库免费；GitHub Free 私有仓库每月含 2,000 分钟额度，标准 Linux runner 按 1 倍计费。
脚本只用 Python 标准库，Linux runner 即可完成重打包，不需要 macOS 或 Xcode。

## 先了解输入与产物

- 上游仓库不包含 iOS 源码，也不包含可执行的原版或脱壳 IPA。它只包含研究笔记和
  二进制修补/重打包脚本，因此“构建”是把**你自行提供的已脱壳基线 IPA**重打包。
- 基线文件名为 `UU_4.50.1_decrypted.ipa`，大小 47,053,307 字节，SHA-256 固定为
  `d1927058b286d656aa4c447549cf4afb8c7b454b1d2caaa3b872c464aac1a1f8`。
  工作流会在修补前强制验证此哈希，版本或内容不符时立即失败。
- 产物的 SHA-256 由 runner 写入 `SHA256SUMS.txt`，并单独保存在 `BUILD-INFO.txt`。
- 产物是**未签名 IPA**。它可用于重签名工作流；直接安装到普通 iPhone 前仍需你自己的
  Apple 签名证书、描述文件和对应设备。GitHub 托管 runner 不附带个人 Apple 签名身份。
- 工作流只读取仓库令牌（`contents: read`），不上传 Release、不修改仓库，也不把
  签名凭据写入日志。Artifact 保留 7 天。

## 使用步骤

1. 在 GitHub 上 Fork `HarryPD168/uu-tools`，或使用自己的私有副本。
2. 把工作流文件放入默认分支的 `.github/workflows/build-ipa.yml` 并提交。
   若已取得本交付目录，其中的整个仓库副本已经包含该文件，可直接推送。
3. 选择一种方式提供基线 IPA：
   - **仓库本地文件**：把文件放到 `samples/UU_4.50.1_decrypted.ipa`。仓库的
     `.gitignore` 默认忽略 `*.ipa`，需要强制添加；建议只在自己的私有仓库这样做。
   - **HTTPS Secret URL（推荐）**：在仓库 `Settings → Secrets and variables → Actions`
     新建 Repository secret `SOURCE_IPA_URL`，值是可下载基线文件的 HTTPS 地址。
     若下载端点需要 Bearer 鉴权，再添加 `SOURCE_IPA_BEARER`。私有 GitHub Release
     资产、预签名对象存储链接等均可作为来源。工作流优先使用仓库内文件，其次使用此 URL。
4. 打开仓库 `Actions → Build patched IPA (GitHub-hosted runner) → Run workflow`，
     选择包含工作流的默认分支并运行。工作流只含 `workflow_dispatch`，不会在普通推送时自动跑。
5. 运行完成后，在该次运行页面底部下载 `uu-4.50.1-gates-sideload-<run>-<attempt>`
     Artifact，解压后取其中的 IPA。

命令行触发与下载示例（把 `OWNER/REPO` 换成自己的仓库）：

```bash
gh workflow run build-ipa.yml --repo OWNER/REPO --ref main
gh run list --repo OWNER/REPO --workflow build-ipa.yml --limit 1
gh run watch RUN_ID --repo OWNER/REPO --exit-status
gh run download RUN_ID --repo OWNER/REPO \
  --pattern 'uu-4.50.1-gates-sideload-*' -D dist
```

## 产物内容

解压 Artifact 后得到：

| 文件 | 用途 |
| --- | --- |
| `UU_4.50.1_gates_sideload.ipa` | 未签名修补版 IPA |
| `SHA256SUMS.txt` | IPA 的 SHA-256 |
| `verification.txt` | 逐位点回验结果，应包含 `PATCH VERIFIED` |
| `gate-patch.txt` | 每个补丁位点的 VA、文件偏移和替换前后字节 |
| `BUILD-INFO.txt` | 提交、运行编号、输入/输出哈希、构建时间 |

## 工作流行为

1. `actions/checkout@v4` 取源码，`actions/setup-python@v5` 安装 Python 3.12。
2. 从 `samples/` 复制文件，或通过 `SOURCE_IPA_URL` 下载到 `$RUNNER_TEMP`。
3. 强制核验输入 SHA-256。
4. 运行 `patch_ios_gates.py --clean-sideload`，输出到 `$RUNNER_TEMP/uu-ipa/dist`。
5. 对输出 IPA 运行 `uu_gate_replay.py --verify-patched`；非零退出会终止工作流。
6. 生成校验和、构建信息、步骤摘要，并用 `actions/upload-artifact@v4` 上传。

## 本机验证范围

- 工作流 YAML 可解析，所有内嵌 Bash 脚本均通过 `bash -n` 语法检查。
- 上游与修补/回验相关的无样本回归测试在本机通过；依赖本地 4.50.1 样本的用例按上游设计跳过。
- 本机没有基线 IPA，且 GitHub CLI 未登录，所以这里没有产生真实的云端运行记录或成品 IPA。
