# ClearLink + OpenCode 快速上手（Windows PowerShell）

本指南带你在本机从零跑通 ClearLink 演示：**Bob 用 OpenCode 提交批量申请，Alice 用浏览器审批台一次性审批**（推荐）；也给出 Alice 同样用 OpenCode（MCP 工具）的配置方式，以及可选的 A2A 最小桥验证。

> **验证边界（请先读）**
> - OpenCode 端到端已于 2026-12-23 用 `opencode-ai@1.19.6`（隔离 XDG 沙箱、模型 `opencode-go/deepseek-v4.1-flash`）完成真实双身份联调（Bob 申请 → Alice 审批 → Bob 兑换）；工具在 OpenCode 中显示为 `clearlink_clearlink_*`。复现需要能访问 `opencode-go` 的 OpenCode 凭据，不纳入零依赖单元测试；MCP 服务另有 stdio JSON-RPC 协议测试覆盖。若你的 OpenCode 版本/全局配置不同，请以实际工具列表为准。
> - A2A 桥是**最小子集**，**未运行官方 A2A TCK，不是完整 A2A 实现**；仅用于本地演示与测试，规范草案见 [`docs/protocol/02-a2a-data-governance-extension.md`](protocol/02-a2a-data-governance-extension.md)。
> - 所有敏感演示值都是虚构种子数据；**不要把 `.env`、API key 或真实机密放进配置/仓库**。

假设仓库位于 `<repo-root>`。若你的路径不同，请相应替换命令与 `opencode.json` 里的路径。

---

## 0. 环境检查

要求：Windows 10/11、Python 3.10+、PowerShell。核心与测试**零第三方依赖**（只用标准库）。

```powershell
python --version
cd <repo-root>
```

如果 `python` 命令不可用，请使用你的解释器绝对路径（例如 `<path-to-python>`），并在 `opencode.json` 中把 `"python"` 替换为同样路径（JSON 里反斜杠写成 `\\`）。

---

## 1. 跑测试、初始化演示数据、看一眼端到端演示

```powershell
# 运行全部自动化测试（验收命令）
python -m unittest discover -s tests -v

# 初始化演示用户（alice 机主 / bob 请求方 / carol 低权限）、三区资源、Wiki 摘要与审计
python scripts\clearlink.py init-demo

# 可选：一键跑通「绿色区直读 → 黄色区 Wiki → 批量申请 → 机主审批 → 受控释放 → 红色区阻断 → 审计验链」
python scripts\clearlink.py demo
```

- 演示数据默认写入 `var\clearlink.db`（已 gitignore）；如已有旧演示数据，可运行 `python scripts\clearlink.py init-demo --reset` 重置。
- 可选安装命令（让你可以直接敲 `clearlink`，不装也能用 `python scripts\clearlink.py ...`）：

  ```powershell
  python -m pip install -e .
  ```

---

## 2. 演示方式 A（推荐）：Bob 用 OpenCode + Alice 用浏览器审批台

只需两个窗口：窗口 1 运行 Alice 的浏览器审批台并保持不关；窗口 2 运行 Bob 的 OpenCode。

### 2.1 窗口 1：启动机主审批台

```powershell
cd <repo-root>
python scripts\clearlink.py serve-ui --port 8787
```

- 审批台只监听本机 `127.0.0.1`；**复制终端打印的带访问令牌 URL**（形如 `http://127.0.0.1:8787/?token=...`）打开，身份固定为启动参数 `--user`（默认 Alice），不接受 `?user=` 切换；提交审批需要页面表单里的 CSRF 令牌与同源 Origin/Referer。以 **Alice（机主）** 身份查看待审批、Wiki 卡片与审计。
- 该窗口保持运行，按 `Ctrl+C` 停止。

### 2.2 窗口 2：给 Bob 准备 OpenCode 项目

OpenCode 从**项目根目录**的 `opencode.json` 读取 MCP 配置。新建一个给 Bob 用的演示目录，并把示例配置复制为 `opencode.json`：

```powershell
New-Item -ItemType Directory -Force <demo-dir>\clearlink-bob-demo | Out-Null
Copy-Item <repo-root>\examples\opencode\bob.opencode.json <demo-dir>\clearlink-bob-demo\opencode.json
```

复制后的 `<demo-dir>\clearlink-bob-demo\opencode.json` 内容应为：

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "clearlink": {
      "type": "local",
      "command": [
        "python",
        "<repo-root>\\scripts\\run_mcp.py",
        "--user",
        "bob",
        "--db",
        "<repo-root>\\var\\clearlink.db"
      ],
      "enabled": true
    }
  }
}
```

检查要点：

- `"command"` 指向完整仓库里的 `scripts\run_mcp.py`（若该文件不存在，说明你拿到的是尚未合并的集成分支，请使用合并后的完整仓库），且 `--db` 指向同一个 `<repo-root>\var\clearlink.db`。
- 若仓库不在 `<repo-root>` 或 `python` 不在 PATH，请修改这两处路径（JSON 中反斜杠必须写成 `\\`）。
- 若你的 OpenCode 项目已有 `opencode.json`，只把 `"mcp"` 下的 `"clearlink"` 项合并进去即可。
- 配置中**不要**写入任何 API key 或 `.env` 内容。

按 OpenCode 官方文档在该项目目录启动 OpenCode（如 `opencode run --pure --auto "..."`，TUI 则直接运行 `opencode`）；确认侧栏/工具列表中能看到 `clearlink` MCP 服务及其工具（OpenCode 会把工具显示为 `clearlink_clearlink_*`，例如 `clearlink_clearlink_whoami`、`clearlink_clearlink_request_access`）。

### 2.3 在 Bob 的 OpenCode 里走完批量申请

可以直接把下面这些话发给 Bob 的 Agent（工具名以 `clearlink_` 开头）：

1. **先看目录和 Wiki 摘要**（不要直接读原文）：

   > 请调用 `clearlink_search_catalog`，列出当前可访问的绿色区和黄色区资源，并总结「2026 Q3 项目预算草案（内部）」和「2026 秋季招聘计划（内部）」的 Wiki 摘要。不要读取原文。

2. **一次性提交批量申请**：

   > 请调用 `clearlink_request_access` 提交一批申请：purpose 为「Q3 项目联合风险评估」，items 包含两项——`amber-q3-budget`（requested_mode 为 `redacted`，reason 为「需要预算科目用于评估」）和 `amber-hiring-plan`（requested_mode 为 `summary`，reason 为「了解招聘编制」）。把返回的 request_id 告诉我。

   预期：返回 1 个 `PENDING` 批次（同属机主 alice，因此合并成一次审批），并给出 `request_id`（形如 `req_...`）。如果 Agent 误去读 `amber-*` 原文，会被核心拒绝并提示需要审批。

3. **查看审批进度**：

   > 请调用 `clearlink_check_request` 查询刚才的 request_id，告诉我当前状态。

   此时应为 `PENDING`（等待机主审批）。

### 2.4 切到浏览器：Alice 一次性审批

1. 刷新审批台页面（启动时打印的 `http://127.0.0.1:8787/?token=...`），找到 Bob 提交的待审批批次（可看到用途、申请条目、Wiki 摘要与各条目的请求释放形态）。
2. 在同一批次里**逐项**选择批准或拒绝（当前规则：批准后统一按原文 `original` 发放；旧客户端传入的 `approved_mode` 仍会校验枚举但实际按原文发放）。
3. 一次性提交本批次审批。
4. 可在审计页查看操作记录与哈希链校验结果。

### 2.5 回到 Bob 的 OpenCode：查结果并兑换授权

> 请再次调用 `clearlink_check_request` 查看该批次；对已批准的条目，用 `clearlink_fetch_grant` 兑换授权并告诉我释放形态和内容要点。

预期：

- 批次状态为 `APPROVED`（全部批准）或 `PARTIAL`（部分批准/部分拒绝）；被批准的条目会带有 `grant_id`。
- `clearlink_fetch_grant` 返回批准后的内容与 `manifest`：当前规则下黄色区条目**批准即按原文（`original`）发放**，可看到原始文件内容（演示/测试数据均为虚构敏感值；`manifest.dlp_findings` 仍记录命中的敏感类型计数）；机主在本地修改资源内容后，已发授权仍有效并返回最新内容。
- 授权默认**一周（7 天）内有效、不限次数**（`uses_left=-1`）；请求默认 24 小时过期。机主可在自己审批台的「访问策略」中开启黄色区通行模式或设置红色区三种模式（公司审批 / 机主人工审批 / 通行模式）。
- 红色区资源（如「并购意向书（绝密）」）默认不会进入普通目录，也不会被本地释放，只能由公司系统审批（占位阻断）；机主可在自己审批台「访问策略」将其切换为机主人工审批（像黄色区一样批量审批）或通行模式（免审批直读）。

---

## 3. 演示方式 B：Alice 也用 OpenCode（MCP 工具面）

如果希望两个人都在 OpenCode 里演示，请给 Alice 单独准备一个项目目录和配置，**不要**和 Bob 共用同一个 `opencode.json`（否则身份会混用）：

```powershell
New-Item -ItemType Directory -Force <demo-dir>\clearlink-alice-demo | Out-Null
Copy-Item <repo-root>\examples\opencode\alice.opencode.json <demo-dir>\clearlink-alice-demo\opencode.json
```

在 Alice 的 OpenCode 项目里，配置中的 `--user` 为 `alice`，指向同一个 `<repo-root>\var\clearlink.db`。可以这样驱动：

1. **查看待审批**：

   > 请调用 `clearlink_list_approvals`（status 为 `PENDING`）列出待审批批次。

2. **一次性批量审批**：拿到 request_id 与每个条目的 item_id 后：

   > 请调用 `clearlink_decide_batch`，对 request_id = `<req_...>` 整批给出决定：`<item_id_1>` 批准为 `summary`，`<item_id_2>` 批准为 `summary`。note 写「同意按摘要形式提供」。

   注意：`clearlink_decide_batch` 的 `decisions` 必须覆盖该批次**全部**待审批条目（每项 `decision` 为 `approve` 或 `deny`；当前规则下批准统一按原文 `original` 发放，`approved_mode` 仅做枚举合法性兼容校验）。

3. **发布/更新黄色区 Wiki 摘要**（需要机主操作时）：

   > 请调用 `clearlink_publish_wiki`，为 `amber-hiring-plan` 发布新的 Wiki 摘要：abstract 写「……」，topics 写「秋季招聘、岗位编制、目标院校、候选人进展、薪资上限」，highlights 写「……」。不要包含手机号、邮箱等个人信息。

   若摘要里包含手机号/邮箱/身份证/API key 等敏感值，核心会拒绝发布并只返回命中的类型。

4. **查看审计与验链**：

   > 请调用 `clearlink_audit_tail`（limit 20），告诉我最近的操作和哈希链是否有效。

切换回 Bob 的 OpenCode 或审批台即可看到审批结果；因为两边共用同一个 SQLite 数据库文件。

> 如果不想让 Alice 用 OpenCode，直接回到「演示方式 A」的浏览器审批台即可，两种方式操作的是同一套核心逻辑与同一数据库。

---

## 4. 可选：验证 A2A 最小桥（草案扩展）

A2A 桥是给“请求方 Agent ↔ 数据机主/网关”的跨域协作预留的**最小 HTTP 桥**，与 MCP/Web 共用数据库和核心策略。先确保已执行 `init-demo`，然后新开一个窗口：

```powershell
cd <repo-root>
$env:PYTHONPATH = "<repo-root>\src"   # 若已 pip install -e . 可省略
python -m clearlink.a2a --user bob --host 127.0.0.1 --port 8080
```

看到启动提示后，在另一个窗口获取 Agent Card：

```powershell
Invoke-RestMethod http://127.0.0.1:8080/.well-known/agent-card.json | ConvertTo-Json -Depth 8
```

应看到 `supportedInterfaces`（`JSONRPC` / 协议版本 `1.0`）、`capabilities.extensions` 中的扩展 URI `https://clearlink.dev/extensions/data-governance/v1` 和 `skills` 中的 `request_access`。

再发一条 `message/send`（`data` Part 承载批量申请）：

```powershell
$request = @'
{
  "jsonrpc": "2.0",
  "id": "demo-send-1",
  "method": "message/send",
  "params": {
    "message": {
      "messageId": "msg-demo-1",
      "role": "ROLE_USER",
      "parts": [
        {
          "data": {
            "action": "request_access",
            "purpose": "Q3 项目联合风险评估",
            "items": [
              {"resource_id": "amber-q3-budget", "requested_mode": "summary", "reason": "先了解预算科目"}
            ]
          },
          "mediaType": "application/json"
        }
      ]
    }
  }
}
'@
$bytes = [Text.Encoding]::UTF8.GetBytes($request)
$resp = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/ -ContentType "application/json; charset=utf-8" -Body $bytes
$resp | ConvertTo-Json -Depth 12
$requestId = $resp.result.task.id
```

预期：`result.task.status.state` 为 `TASK_STATE_INPUT_REQUIRED`，`result.task.id` 是新建的 `request_id`（`req_...`），`result.task.artifacts[0].parts[0].data` 中包含批量申请结果；不会包含任何原文敏感值。

用同一个 `taskId` 查询任务（即 `check_request` 结果）：

```powershell
$getRequest = @"
{
  "jsonrpc": "2.0",
  "id": "demo-get-1",
  "method": "tasks/get",
  "params": { "taskId": "$requestId" }
}
"@
$getResp = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/ -ContentType "application/json" -Body ([Text.Encoding]::UTF8.GetBytes($getRequest))
$getResp | ConvertTo-Json -Depth 12
```

- 上述申请会出现在 Alice 的审批台/MCP 待审批列表中；审批后再调用 `tasks/get`，`result.task.status.state` 会变为 `TASK_STATE_COMPLETED`，`artifacts[0].parts[0].data.items` 中可看到逐项状态与 `grant_status`。
- 也可以把 `items` 换成红色区资源 `red-ma-target` 再发一次：`status.state` 为 `TASK_STATE_COMPLETED`，`non_approval_items` 中出现 `status: "BLOCKED_RED"`，且不会创建审批请求。
- 仅当 HTTP 服务以 `bob` 身份运行时，才可查询 Bob 发起的任务；用 `carol` 身份查询会返回 JSON-RPC 错误 `-32603`（权限不足），不存在的任务返回 `-32001`。完整错误码见规范 R11。
- 记住：这是**最小子集**，未跑官方 A2A TCK，不支持流式/推送/审批写入/Agent Card 签名等完整能力；仅建议在本机演示使用，不要暴露公网。

按 `Ctrl+C` 停止桥接服务。

---

## 5. 常见问题与排错

| 现象 | 排查 |
| --- | --- |
| `python` 不是内部或外部命令 | 改用完整解释器路径，或先激活包含 Python 3.10+ 的环境；同时更新 `opencode.json` 中的 `"python"` |
| 端口被占用 | 换一个端口，例如 `serve-ui --port 8788` 或 `python -m clearlink.a2a --port 8081`，并同步修改访问地址 |
| OpenCode 里看不到 `clearlink` 工具 | 确认 `opencode.json` 在 OpenCode 项目根目录、JSON 合法（可用 `python -m json.tool opencode.json` 校验）、路径存在、`scripts\run_mcp.py` 已合并到仓库 |
| OpenCode 实际行为与示例不一致 | 已在 `opencode-ai@1.19.6` 实测一次；不同版本/全局插件可能不同，请对照你的 OpenCode 版本官方文档调整字段，并确认侧栏出现 `clearlink` 服务（工具名形如 `clearlink_clearlink_*`） |
| `scripts\run_mcp.py` 或 `scripts\clearlink.py` 不存在 | 当前目录不是合并后的完整仓库；请切换到完整分支或等待集成分支合并 |
| 审批后 Bob 仍看不到更新 | Bob 与 Alice 必须指向同一个 `--db`（默认 `<repo-root>\var\clearlink.db`）；在 Bob 侧重新调用 `clearlink_check_request` 或 `tasks/get` |
| 想重置演示数据 | 运行 `python scripts\clearlink.py init-demo --reset`（不要提交 `var\` 目录） |

更多文档：

- 项目总览与安全模型：[`README.md`](../README.md)
- OpenCode 示例配置说明：[`examples/opencode/README.md`](../examples/opencode/README.md)
- 核心规格：[`docs/protocol/01-approval-engine.md`](protocol/01-approval-engine.md)
- A2A 数据治理扩展草案：[`docs/protocol/02-a2a-data-governance-extension.md`](protocol/02-a2a-data-governance-extension.md)
