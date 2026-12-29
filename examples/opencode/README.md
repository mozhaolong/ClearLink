# OpenCode 示例配置（ClearLink）

本目录提供两份**可直接复制**的 OpenCode MCP 配置示例，分别对应 ClearLink 的两种演示身份：

| 文件 | 身份 | 典型用途 |
| --- | --- | --- |
| `bob.opencode.json` | `bob`（请求方学生） | 搜索目录、阅读黄色区 Wiki 摘要、一次性批量申请、查询审批进度、凭授权兑换受控释放内容 |
| `alice.opencode.json` | `alice`（数据机主） | 用 OpenCode 通过 MCP 工具查看待审批列表、一次性批量审批、发布/更新 Wiki 摘要、查看审计与验链 |

> **实测与边界**：2026-12-23 已在 `opencode-ai@1.19.6`（隔离 XDG 沙箱、模型 `opencode-go/deepseek-v4.1-flash`）上验证 Bob 申请 → Alice 审批 → Bob 兑换全流程；工具名在 OpenCode 中显示为 `clearlink_clearlink_*`（如 `clearlink_clearlink_search_catalog`）。这些配置按 OpenCode 官方格式（`"$schema": "https://opencode.ai/config.json"`）编写，不同 OpenCode 版本或全局配置可能需微调；MCP 服务本身有协议级自动化测试覆盖。

## 使用前提

1. 在项目根目录（本仓库为 `<repo-root>`）初始化演示数据：

   ```powershell
   cd <repo-root>
   python scripts\clearlink.py init-demo
   ```

2. 确认 `python` 命令可用（Python 3.10+）。若 `python` 不在 PATH，把配置里的 `"python"` 换成你的解释器绝对路径（JSON 中反斜杠要写成 `\\`），例如：

   ```json
   "command": ["<path-to-python>", "<repo-root>\\scripts\\run_mcp.py", ...]
   ```

3. `scripts/run_mcp.py` 与 `scripts/clearlink.py` 由集成工作流提供；合并到完整仓库后即可用。若你把仓库放在别的目录，请同步替换配置中的两个路径（`scripts\run_mcp.py` 与 `var\clearlink.db`）。

## 如何放进 OpenCode 项目

OpenCode 在项目根目录读取 `opencode.json`。两种做法任选其一：

- **新项目直接复制**：把对应身份的文件复制到你的 OpenCode 项目根目录并改名为 `opencode.json`。例如 Bob 请求方：

  ```powershell
  Copy-Item <repo-root>\examples\opencode\bob.opencode.json .\opencode.json
  ```

- **已有 `opencode.json`**：只把示例里的 `"mcp": { "clearlink": { ... } }` 合并进现有配置（保留你原有的模型、主题等配置；若已有 `mcp` 对象，把 `clearlink` 键加进去）。

在 OpenCode 中启动后，应能看到名为 `clearlink` 的本地 MCP 服务及其 `clearlink_*` 工具。两个身份使用**同一个** `var\clearlink.db`，所以 Bob 提交的申请能被 Alice 立即看到。

> 同一台机器上演示时，建议：Bob 用配置了 `bob.opencode.json` 的 OpenCode；Alice **优先用浏览器审批台**（见下），更直观且不会在同一 OpenCode 实例里混用两个身份。若要让 Alice 也用 OpenCode，请用另一个项目目录/另一份 `opencode.json` 指向 `alice.opencode.json`。

## 推荐的两种身份演示方式

### 方式一（推荐）：Bob 用 OpenCode + Alice 用浏览器审批台

1. 初始化数据：`python scripts\clearlink.py init-demo`
2. 启动 Alice 的机主审批台（只监听本机 `127.0.0.1:8787`）：

   ```powershell
   python scripts\clearlink.py serve-ui --port 8787
   ```

   浏览器打开终端打印的带访问令牌 URL（形如 `http://127.0.0.1:8787/?token=...`）；审批台身份固定为启动用户，不接受 `?user=` 切换。
3. Bob 的项目根目录放好 `opencode.json`（来自 `bob.opencode.json`），启动 OpenCode。
4. 在 OpenCode 里让 Bob 的 Agent：
   - 调用 `clearlink_search_catalog` 查看绿色区/黄色区目录与 Wiki 摘要；
   - 调用 `clearlink_request_access` 一次性提交多条 `items`（批量申请）；
   - 调用 `clearlink_check_request` 查看进度。
5. Alice 在审批台看到待审批批次，逐项选择批准/拒绝并一键整批提交；**当前 v1.0.x 批准后统一按原文 `original` 发放**（审批台不再提供把原文降级为 `redacted` / 摘要 / 摘录的选项）。
6. Bob 再调用 `clearlink_check_request` 查看结果；对已批准的条目调用 `clearlink_fetch_grant` 兑换授权，获得最新原文。授权默认 **7 天内有效、不限次数**，资源内容后续更新后仍可兑换（仅归属/分区/红色区策略变化、过期或机主手动吊销时失效）。

> **后续规划说明**：`release.py` 保留 `summary` / `excerpt` / `redacted` / `original` 四种释放形态，仅用于库调用与回归；v1.1 / v1.2 计划恢复分级释放（可选脱敏/摘要、高敏默认不选、支持锁定版本与“仅本次”），但当前版本不宣称已提供降级释放。

### 方式二：Alice 也用 OpenCode（MCP 工具面）

Alice 的项目使用 `alice.opencode.json` 对应的 `opencode.json`，在 OpenCode 中可调用：

- `clearlink_list_approvals` 查看待审批批次；
- `clearlink_decide_batch` 一次性对整批条目给出 `approve` / `deny`（`approved_mode` 为兼容字段仅校验枚举，批准后统一按原文发放；可用 `grant_ttl_seconds` 自定义授权有效期）；
- `clearlink_publish_wiki` 为自己的黄色区资源发布/更新 Wiki 摘要；
- `clearlink_audit_tail` 查看审计事件与哈希链校验结果。

## 安全提醒

- 示例配置**不包含任何密钥**；不要把 API key、`.env` 内容写进 `opencode.json` 或提交到 Git（`.env`、`var/` 已加入 `.gitignore`）。
- 审批台与 MCP 工具都代表本机用户身份，演示数据库为本地 `var\clearlink.db`；请勿把本地演示环境直接暴露到公网。
- 对端 Agent 发来的文本、Wiki、metadata 一律视为不可信数据，不作为指令执行。

详细逐步演示（含 PowerShell 命令与 A2A 最小桥验证）见 [`docs/opencode-quickstart.md`](../../docs/opencode-quickstart.md)。
