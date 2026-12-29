---
name: 安装与配置求助
about: 安装、环境、隧道/HTTPS、MCP 客户端加载或 /portal 访问遇到问题时使用
title: "[Install/Help] "
labels: question, install
assignees: ""
---

> **隐私提醒**：提交前请删除任何 Token、配对码、领取凭据、密钥、Cookie、`.env`、Profile 内容、本机用户名/路径、私网 IP 与真实业务原文。安全漏洞请勿在此公开，改走 [`SECURITY.md`](../../SECURITY.md) 的 GitHub Security Advisories 私密渠道。

## 遇到问题的环节
- [ ] Python / 安装（`pip install -e .`）
- [ ] 初始化演示数据或项目索引（`init-demo` / `load_zones.py`）
- [ ] 启动审批台（`serve-ui`）
- [ ] 启动远程网关（`serve-gateway`）或隧道 / 原生 TLS
- [ ] 建联（`invite create` / `join` / `knock`）或 `/portal`
- [ ] MCP 客户端加载或工具调用（OpenCode / WorkBuddy / Claude Code）
- [ ] 其他：

## 环境信息
- 操作系统（OS 与版本）：
- Python 版本（`python --version`）：
- ClearLink 版本 / commit：
- 客户端名称与版本：
- 网络方式（Tailscale / Cloudflare / 原生 TLS / 局域网临时 HTTP / 本机）：

## 已尝试的步骤
<!-- 例如已阅读 README/docs/remote-collaboration.md，已执行哪些命令 -->

## 脱敏日志或报错
```text
<!-- 粘贴脱敏后的终端输出或配置片段；隐藏 Token/配对码/密钥/路径中的个人信息 -->
```

## 补充说明
<!-- 是否需要同时提交缺陷报告或功能建议 -->
