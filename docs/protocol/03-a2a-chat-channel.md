# Spec — A2A 实时聊天通道（v1，最小子集）

## 元信息
- 状态：active（最小实现；**未跑官方 A2A TCK，不是完整 A2A v1.0 实现**）
- 关联 Phase：3（双 Agent A2A 直连聊天）
- 最近更新：2026-12-23

## 目的
让两个独立 Agent peer（例如 Bob 的 Agent 与 Alice 的 Agent）通过 **A2A HTTP 端点直接对话**，不再由人类在中间转述消息。每个 peer 有自己的身份、Agent Card、上下文记忆与可插拔“大脑”；跨 Agent 消息走 JSON-RPC + SSE。

## 协议子集
- `GET /.well-known/agent-card.json`
  - `name`: `ClearLink Chat Agent ({user_id})`
  - `capabilities.streaming = true`
  - `capabilities.extensions[]`：
    - `https://clearlink.dev/extensions/a2a-chat/v1`（`messages`/`streaming`/`contextMemory`）
    - `https://clearlink.dev/extensions/data-governance/v1`（三区 + Wiki + 批量审批）
  - `skills[0].id = agent_chat`
- `POST /`（JSON-RPC 2.0）：
  - `message/send`：`params.message`（`messageId`、`contextId?`、`role`、`parts[].text`、可选 `metadata.sender`）→ 返回 `result.message`（`ROLE_AGENT` 文本回复 + `metadata.sender/senderName/inReplyTo/channel`）；
  - `message/stream`：同参数，响应 `Content-Type: text/event-stream`，按序发送 SSE `data:` 事件：
    1. `{"statusUpdate": {taskId, contextId, status:{state:"TASK_STATE_WORKING", timestamp}}}`
    2. `{"artifactUpdate": {taskId, contextId, artifact:{artifactId, name:"chat-reply", parts:[{text, mediaType:"text/plain"}], metadata:{sender, messageId, inReplyTo}}, append:false, lastChunk:true}}`
    3. `{"statusUpdate": {taskId, contextId, status:{state:"TASK_STATE_COMPLETED", timestamp, message:{...text reply...}}}}`
    - 校验失败（空 parts、过长、非法 contextId）在切换 SSE 前返回 JSON-RPC 错误；大脑失败则发送 `TASK_STATE_FAILED` 状态事件（只含安全错误文本）；
  - 错误：`-32700` 解析失败、`-32600` 非法请求、`-32601` 未知方法、`-32602` 参数错误、`-32603` 内部错误、`-32000` ClearLink 业务错误；错误消息不泄露内部异常/敏感值。
- 限制：`MAX_REQUEST_BYTES = 1 MiB`；单条消息 ≤ 8000 字符；contextId/messageId ≤ 128 字符。
- 上下文：peer 进程内按 `contextId` 保存对话历史（用户/助手/发送者），同一 context 的后续消息大脑可看到此前历史；进程退出即清空（非持久化）。

## 大脑适配
- `AgentBrain.reply(context_id, history, incoming, sender, user_id) -> str`
- `OpenCodeBrain`：在独立 OpenCode 项目目录（`opencode.json` 已配置 ClearLink MCP）调用
  `opencode run --pure --auto --format json <prompt>`；从 JSONL 中提取 `type=="text"` 文本；
  Windows 下把 npm `.cmd` shim 解析为真实 `opencode.exe`，避免 `cmd.exe` 破坏多行 prompt。
- `EchoBrain`：无外部依赖的通道自检。
- 生产提示：大脑调用为阻塞式；SSE 在调用前先发 `WORKING`，因此客户端可立即看到通道已接收并在处理。

## 双 Agent 对话驱动
`run_agent_dialogue(bob_peer, alice_url, initial_goal, rounds=2)`：
- 第 1 轮：Bob peer 以 `sender="local-user"` 生成首条消息 → `A2AChatClient.stream_message(..., sender="bob")` 直发 Alice peer 的 A2A 端点 → 读取 SSE artifact 文本；
- 第 2 轮：Bob peer 把 Alice 回复作为新消息生成下一条 → 再走 A2A `message/stream` → Alice 回复；
- 默认 2 轮 = 4 条消息（Bob 申请 → Alice 审批 → Bob 汇报 → Alice 确认）；每轮 SSE 事件在客户端回调/打印。

## 安全与边界
- 仅本地 demo：默认只监听 `127.0.0.1`，无认证/TLS/限流/Agent Card 签名；**禁止直接暴露公网**。
- Agent 聊天文本同样不应包含原文敏感值；演示脚本对对话文本做 DLP 泄漏检查，命中则失败退出。
- 数据治理仍由 ClearLink 核心与 MCP 工具强制执行：聊天本身不传递原始文件；审批/授权/释放仍走三区 + Wiki + 批量审批状态机。
- 未实现：A2A 官方 SDK/TCK 全量能力（gRPC/REST 绑定、tasks/get、cancel、push、多租户、签名、持久化任务库）、跨进程/跨机持久化聊天记忆、真实生产身份。

## 变更记录
| 日期 | 标记 | 摘要 |
| --- | --- | --- |
| 2026-12-23 | ADDED | 初始版本：A2A 实时聊天最小子集 + OpenCodeBrain + 双 peer 对话驱动 |
