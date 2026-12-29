# 获取帮助（SUPPORT）

感谢使用 ClearLink。本文说明遇到问题时的求助渠道、提交前如何收集**脱敏**诊断信息，以及响应预期。提交问题前请先阅读 [`README.md`](README.md)、[`docs/remote-collaboration.md`](docs/remote-collaboration.md) 与 [`docs/opencode-quickstart.md`](docs/opencode-quickstart.md)。

> **安全漏洞不走公开 Issue**：如果你发现的是安全漏洞（未授权读取、绕过审批、凭据泄露、审计链/锚点失效、XSS/CSRF/提权等），请立即停止公开讨论，按 [`SECURITY.md`](SECURITY.md) 第 4 节的 **GitHub Security Advisories 私密渠道**报告。不要提交公开 Issue、PR 或 Discussion。

## 1. 去哪里求助

| 场景 | 推荐入口 | 说明 |
| --- | --- | --- |
| 安装、依赖、Python 版本、`pip install -e .` 失败 | [安装求助模板](.github/ISSUE_TEMPLATE/install_help.md) | 请附操作系统、Python 版本、完整报错（先脱敏） |
| 网关 / 隧道 / 原生 TLS / 反向代理 / 手机访问 `/portal` | [安装求助模板](.github/ISSUE_TEMPLATE/install_help.md) 或 [缺陷报告](.github/ISSUE_TEMPLATE/bug_report.md) | 先按 [`docs/remote-collaboration.md`](docs/remote-collaboration.md) 排错表自查 |
| MCP 客户端（OpenCode / WorkBuddy / Claude Code 等）加载工具或调用失败 | [缺陷报告](.github/ISSUE_TEMPLATE/bug_report.md) | 说明客户端名称与版本、MCP 配置（**隐藏 Token 与路径中的个人信息**） |
| 审批、授权、吊销、通行模式或审计校验行为不符预期 | [缺陷报告](.github/ISSUE_TEMPLATE/bug_report.md) | 附最小复现步骤与虚构示例数据 |
| 新功能建议、文档改进 | [功能建议模板](.github/ISSUE_TEMPLATE/feature_request.md) | 说明使用场景与期望行为 |
| 安全漏洞 | [`SECURITY.md`](SECURITY.md) 第 4 节（GitHub Security Advisories） | **仅走私密渠道**，不要公开披露细节或利用代码 |

也可以在提交 Issue 前先搜索现有 Issue，避免重复。

## 2. 提交前如何收集脱敏诊断信息

请在**临时目录或演示数据**中复现，并只提供以下脱敏信息：

1. **环境**：操作系统与版本、Python 版本（`python --version`）、ClearLink 版本（如 `1.0.0` 或 commit 哈希）、使用的客户端及版本（OpenCode / WorkBuddy / Claude Code / 浏览器）。
2. **最小复现步骤**：执行的命令（可把本机路径替换为 `<repo-root>`、`<网关URL>`）、实际结果与期望结果。
3. **脱敏日志与输出**：
   - 终端报错文本（保留错误码与关键信息，删除本机用户名、主目录路径、私网 IP、真实域名）；
   - 审计事件摘要（仅事件类型、计数、哈希前缀等元数据；`clearlink audit_tail` 输出不含原文，但仍请检查无敏感信息）；
   - 如涉及 MCP，请说明工具名与传入参数结构（**不要贴出资源原文**）。
4. **复现环境说明**：是否使用 Tailscale / Cloudflare / 原生 TLS / 局域网临时 HTTP；是否启用 Presidio 等可选扩展。

**严禁粘贴以下内容**（包括截图、日志、配置和聊天记录）：

- 任何 Token、配对码、领取凭据（`cltok_...`、`clpair_...`、`clsec_...`）；
- `.env`、私钥、证书、`CLEARLINK_AUDIT_KEY`、`*.audit_key`、`*.audit_anchor.json`；
- `remote-profiles/` 下的 Profile 文件内容、`.knock-*.json`、Cookie、访问令牌 URL（`?token=...`）；
- 真实业务原文、真实个人敏感信息（身份证、手机号、邮箱、银行卡、真实密钥等）。

如果不确定日志是否敏感，请先用 `[已脱敏]` 替换可疑片段，或只描述现象与结构，不要直接粘贴原文。推荐使用仓库内置演示数据（`init-demo`）或虚构数据构造最小复现。

## 3. 响应预期

ClearLink 是开源项目，维护者按 **best-effort（尽力而为）** 原则处理 Issue 与安全报告，不承诺固定 SLA 或响应时限。通常我们会：

- 尽量在收到问题后确认是否可复现，并标注需要补充的信息；
- 对可复现的缺陷优先给出规避方式与修复计划；
- 安全漏洞按 [`SECURITY.md`](SECURITY.md) 的协调披露流程优先处理；
- 对缺少复现步骤、未脱敏或属于已知边界（见 [`README.md`](README.md) 第 5 节与 [`SECURITY.md`](SECURITY.md) 第 2.3 节）的问题，可能直接说明情况并关闭。

## 4. 相关文档

- 项目主页与快速开始：[`README.md`](README.md)
- 跨网络部署、隧道选择与排错：[`docs/remote-collaboration.md`](docs/remote-collaboration.md)
- OpenCode 本机快速上手：[`docs/opencode-quickstart.md`](docs/opencode-quickstart.md)
- 安全策略与漏洞报告：[`SECURITY.md`](SECURITY.md)
- 贡献指南：[`CONTRIBUTING.md`](CONTRIBUTING.md)
- 变更记录：[`CHANGELOG.md`](CHANGELOG.md)
