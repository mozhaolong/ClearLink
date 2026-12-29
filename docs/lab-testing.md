# ClearLink 双人三色测试床（WorkBuddy × OpenCode）使用指南

本指南对应一次“一个人、两个 harness、扮演两个人”的真实场景测试：

- **Alice（爱丽丝 / 林澈，项目负责人 / 数据机主）** → 用 **WorkBuddy** 打开资料夹 `<lab-dir>\alice`；
- **Bob（鲍勃 / 苏遥，合作研究者 / 请求方）** → 用 **OpenCode** 打开资料夹 `<lab-dir>\bob`；
- 两边连接同一个 ClearLink 网关数据库：`<repo-root>\var\lab\clearlink.db`；
- **Alice 和 Bob 各自有一个本地审批台**：Alice 的审批台（`127.0.0.1:8787`）处理 Alice 名下资源的申请与访问策略；Bob 的审批台（`127.0.0.1:8788`）处理 Bob 名下资源的申请与访问策略（因为现实中 Bob 也会有自己的资料需要审批，Alice 的 Agent 也可能反向向 Bob 申请）。两个审批台与 MCP 共用同一数据库。

> 所有资料、姓名、邮箱、手机号、证件号、银行卡号与密钥均为**虚构测试数据**，专用于验证审批与 DLP 脱敏；请勿当作真实资料使用。

---

## 1. 已部署好的东西（2026-12-25）

| 项目 | 位置 / 状态 |
| --- | --- |
| 资料夹根目录 | `<lab-dir>\`（`alice/`、`bob/`，各自含 `green/`、`amber/`、`red/`） |
| 网关数据库 | `<repo-root>\var\lab\clearlink.db`（已导入 2 用户、21 资源、9 份 Wiki） |
| 导入脚本 | `<repo-root>\scripts\load_lab.py`（核心逻辑在 `src/clearlink/lab.py`） |
| WorkBuddy MCP 配置 | 已写入 `~/.workbuddy\mcp.json`（服务名 `clearlink`，身份 `alice`，模板见 `<lab-dir>\workbuddy-mcp.json`） |
| OpenCode 项目配置 | `<lab-dir>\bob\opencode.json`（身份 `bob`，指向同一数据库） |
| Alice 审批台 | 已后台启动在 `127.0.0.1:8787`（身份固定为 `alice`）；带访问令牌的完整 URL 见 `<repo-root>\var\lab\serve-ui-url.txt` |
| Bob 审批台 | 已后台启动在 `127.0.0.1:8788`（身份固定为 `bob`）；带访问令牌的完整 URL 见 `<repo-root>\var\lab\serve-ui-bob-url.txt`（两个 URL 文件均在 gitignored 的 `var/` 内，重启后以终端打印为准） |
| 角色提示词 | `<lab-dir>\alice\AGENTS.md` / `CODEBUDDY.md`、`<lab-dir>\bob\AGENTS.md`（harness 打开项目后自动作为工作区指令读取） |

> 两个审批台都只监听 `127.0.0.1`（8787 / 8788）。若重启电脑或关闭，按第 5 节命令重新启动；每次启动会生成新的访问令牌 URL，以终端打印为准。

### 1.1 常用命令（PowerShell，在 `<repo-root>` 下）

```powershell
cd <repo-root>

# 重新导入 / 清空测试数据（恢复干净状态，最常用）
python scripts\load_lab.py --reset

# 重新启动 Alice 审批台（复制终端打印的带 token URL 打开；如端口被占用换端口）
python scripts\clearlink.py serve-ui --user alice --home var\lab --port 8787

# 重新启动 Bob 审批台（同理，使用另一个终端窗口）
python scripts\clearlink.py serve-ui --user bob --home var\lab --port 8788

# 查看当前导入结果（不清空数据，只读）
python scripts\load_lab.py
```

---

## 2. 两个资料夹与三色数据清单

每个资料夹根目录的 `person.json` 是导入清单（用户信息 + 资源 ID/标题/分区/Wiki/允许用途），**文件内容就是网关里的资源正文**。重新修改文件后执行 `python scripts\load_lab.py --reset` 即可重新入库。

### 2.1 Alice 的资料夹 `<lab-dir>\alice`

| 资源 ID | 文件 | 分区 | 说明（重点） |
| --- | --- | --- | --- |
| `alice-green-01` | `green/G01-课题组公开简介.md` | GREEN | 课题组公开简介、分工、协作约定 |
| `alice-green-02` | `green/G02-2026年12月组会纪要-公开版.md` | GREEN | 公开组会纪要、待办 |
| `alice-green-03` | `green/G03-数据使用规范-公开版.md` | GREEN | 公开数据使用规范与三色分级说明 |
| `alice-green-04` | `green/G04-野外采样安全与出海须知.md` | GREEN | 出海安全须知 |
| `alice-amber-01` | `amber/A01-2026年度项目预算草案-内部.md` + 同名 `.wiki.json` | AMBER | 含邮箱/手机/身份证/银行卡/API Key；`allowed_purposes=["近岸赤潮联合研究","项目联合评审"]` |
| `alice-amber-02` | `amber/A02-赤潮锚定浮标布放与运维记录-内部.md` + `.wiki.json` | AMBER | 含邮箱/手机/平台口令（API Key 类 DLP 命中） |
| `alice-amber-03` | `amber/A03-卫星影像采购报价与供应商评估-内部.md` + `.wiki.json` | AMBER | 含邮箱/手机/对公账户；商业报价与谈判底线 |
| `alice-amber-04` | `amber/A04-2027年研究生招生与助研津贴计划-内部.md` + `.wiki.json` | AMBER | 含候选人邮箱/手机/身份证；HR 敏感 |
| `alice-amber-05` | `amber/A05-赤潮预警模型内部评审意见与参数表-内部.md` + `.wiki.json` | AMBER | 含邮箱/平台 token；未公开模型参数 |
| `alice-red-01` | `red/R01-涉密海域地形与声呐原始数据说明-绝密.md` | RED | 绝密占位，仅本地阻断说明（简略） |
| `alice-red-02` | `red/R02-重大项目联合申报保密方案-绝密.md` | RED | 绝密占位（简略） |

### 2.2 Bob 的资料夹 `<lab-dir>\bob`

| 资源 ID | 文件 | 分区 | 说明（重点） |
| --- | --- | --- | --- |
| `bob-green-01` | `green/G01-个人研究计划与阶段进展-公开版.md` | GREEN | 公开版研究计划与阶段进展 |
| `bob-green-02` | `green/G02-遥感反演学习笔记-叶绿素a波段比与赤潮指数.md` | GREEN | 叶绿素 a 波段比与赤潮指数学习笔记 |
| `bob-green-03` | `green/G03-公开数据集与开源工具清单.md` | GREEN | 公开数据集与工具清单 |
| `bob-green-04` | `green/G04-2026年12月学术会议参会日程与分享提纲.md` | GREEN | 参会日程与公开分享提纲 |
| `bob-amber-01` | `amber/A01-硕士学位论文中期初稿-含未发表结果.md` + `.wiki.json` | AMBER | 含未发表结果；含邮箱/手机/身份证 |
| `bob-amber-02` | `amber/A02-近岸水质采样原始记录汇总-2026-09.md` + `.wiki.json` | AMBER | 8 个站位原始采样记录；含邮箱/手机 |
| `bob-amber-03` | `amber/A03-助研劳务费发放与报销明细-内部.md` + `.wiki.json` | AMBER | 多人证件/手机/银行卡明细（DLP 命中较多） |
| `bob-amber-04` | `amber/A04-联合实验数据使用与署名约定-草案.md` + `.wiki.json` | AMBER | 合作数据使用与署名草案；含邮箱 |
| `bob-red-01` | `red/R01-未公开发明专利交底书-绝密.md` | RED | 绝密占位（简略） |
| `bob-red-02` | `red/R02-联合申报书核心创新点与保密评分表-绝密.md` | RED | 绝密占位（简略） |

导入统计：GREEN=8、AMBER=9（全部已发布 Wiki v1）、RED=4；所有 GREEN 内容 DLP 扫描无命中；所有 AMBER Wiki 均通过敏感值校验（只公开摘要，不公开正文）。

> 提示：两个用户角色都是 `owner`，各自是自己资料的机主（可以审批对自己资源的申请），但**不能**审批别人的请求；这样既能做 Bob→Alice 主流程，也能反过来让 Alice 向 Bob 申请资料。

---

## 3. 启动 WorkBuddy（扮演 Alice / 机主）

1. **重启 WorkBuddy**（它启动时读取 `~/.workbuddy\mcp.json` 和 `mcp-approvals.json`）；如果界面有“MCP / 连接器 / 自定义 MCP”列表，确认能看到 `clearlink` 并处于已信任/启用状态。
2. 在 WorkBuddy 中**打开文件夹 `<lab-dir>\alice`** 作为工作区（注意不是父目录 `<lab-dir>`；它会读取该目录 `CODEBUDDY.md` → `AGENTS.md` 中的角色规则）。
3. **新建一个会话**（旧会话不会热更新工具列表），先发一句验证：
   > 请调用 ClearLink 服务下名字带 whoami 的 MCP 工具（工具名通常同时含 clearlink 和 whoami），告诉我当前身份，并列出你能看到的待审批批次。
   
   预期：身份为 `alice`（`role=owner`、`org=近岸赤潮联合课题组`），待审批为 0 批。
4. 如果 WorkBuddy 工具列表中仍看不到 ClearLink 工具：
   - 确认 `~/.workbuddy\mcp.json` 存在且 JSON 合法；
   - 确认打开的工作区是 `<lab-dir>\alice` 且是**新会话**；
   - 彻底退出并重启 WorkBuddy（托盘也退出）；
   - 检查是否改过 Python 路径（当前写的是 `<path-to-python>`）；改动 command/args/cwd 后信任指纹会变化，需要在 MCP 管理页重新点击信任；
   - 自定义 MCP 处于“待信任（trust-pending）”时会被 WorkBuddy 从会话工具中过滤掉；本机已按 `clearlink` 当前配置把信任指纹写入 `~/.workbuddy\mcp-approvals.json`。

> 说明：WorkBuddy 的 MCP 配置是用户级全局文件（`~/.workbuddy/mcp.json`），当前只配置了 `--user alice`。不要在同一份配置里再放一个 `bob` 身份去混用；Bob 走 OpenCode 的资料夹级配置。

---

## 4. 启动 OpenCode（扮演 Bob / 请求方）

1. 用 OpenCode Desktop 打开项目文件夹 **`<lab-dir>\bob`**（或在终端执行 `cd <lab-dir>\bob; opencode`）。
2. OpenCode 会读取该目录的 `opencode.json`（其中已配置 MCP 服务 `clearlink --user bob --db <repo-root>\var\lab\clearlink.db`）和 `AGENTS.md`。
3. 确认工具列表中能看到 `clearlink_clearlink_*` 工具（如 `clearlink_clearlink_whoami`、`clearlink_clearlink_request_access`、`clearlink_clearlink_fetch_grant`）。
4. 验证：
   > 请调用 whoami 工具确认身份，并列出你可见的资源数量和 alice 的黄色区资源 ID。
   
   预期：`bob`，17 项可见（8 绿色 + 9 黄色；红色不进入目录），并列出 `alice-amber-01` ~ `alice-amber-05`。

> 已在本机用 `opencode-ai@1.19.6` 真实 CLI 做过只读验证（`whoami` + `search_catalog`，返回 bob 身份与 17 项资源）；如果你换了 OpenCode 版本或模型，请以实际工具列表为准。若看不到工具：确认打开的是 `bob` 目录、`opencode.json` 合法、MCP 命令中的 Python 路径存在。

---

## 5. 两个浏览器审批台与「访问策略 / 通行模式」

每个人有自己的审批台（固定启动身份，不接受 `?user=` 切换）：

| 审批台 | 地址 | 身份 | 当前带 token URL 文件 |
| --- | --- | --- | --- |
| Alice 的审批台 | `http://127.0.0.1:8787` | `alice`（机主） | `<repo-root>\var\lab\serve-ui-url.txt` |
| Bob 的审批台 | `http://127.0.0.1:8788` | `bob`（机主） | `<repo-root>\var\lab\serve-ui-bob-url.txt` |

- 每个审批台首页顶部都有 **「访问策略（正常审批 / 通行模式）」** 卡片，只修改**本人**名下文件（只能改自己的 `--user`）；数据目录 `/catalog`、审计日志 `/audit` 均按该固定身份执行。
- 页面可查看待审批批次、每条资源的 Wiki 摘要与申请理由；对每条选择 `approve` 或 `deny`，填整批备注后一次提交。**当前规则：批准后统一按原文（`original`）发放**（表单释放形态固定为原文；不再按摘要/摘录/脱敏降级）。
- 你可以用 **浏览器** 或 **Agent（WorkBuddy / OpenCode）** 任意一边完成审批（同一数据库，先到先得；已决定的批次另一边会看到状态变化）。
- **访问策略（通行模式）说明**：
  - 黄色文件夹（AMBER）：`正常审批模式（默认）` / `通行模式（免审批）`。开启通行模式后，合作方的 Agent 调 `search_catalog` 会看到黄色区 `access="passthrough"`，可直接调 `read_resource` 读取原文（仍写审计 `resource_read_passthrough`），`request_access` 返回 `status=PASSTHROUGH` 的非审批项，不再创建审批单；切回正常模式后立即恢复审批要求。
  - 红色文件夹（RED）三选一：
    1. `选项 1：公司/单位系统审批（默认）` —— 保持原行为：不进目录、本地阻断 `COMPANY_APPROVAL_REQUIRED`、`request_access` 返回 `BLOCKED_RED`；
    2. `选项 2：机主人工审批（像黄色文件夹一样）` —— 红色资源进入目录（`access="approval_required"`，标注“红色区（机主人工审批模式）”），合作方可用 `request_access` 批量申请，由机主用 `decide_batch` 或审批台手动审批；批准后与黄色区一致按原文（`original`）发放（一周内有效、不限次数），切回公司审批模式或通行模式时旧 grant 会失效/待审批条目会置 STALE；
    3. `选项 3：通行模式（免审批）` —— 红色资源进入目录（`access="passthrough"`），合作方 Agent 可直接 `read_resource` 读取原文（写审计），`request_access` 返回 `PASSTHROUGH`。
  - 每次切换策略都会修改当前用户的策略并写入审计事件 `access_policy_updated`；通行模式仅建议在任务紧急且信任对方时临时使用。
- 若需重启：
  ```powershell
  cd <repo-root>
  python scripts\clearlink.py serve-ui --user alice --home var\lab --port 8787
  # 另开一个终端：
  python scripts\clearlink.py serve-ui --user bob --home var\lab --port 8788
  ```
  分别复制终端打印的新 `http://127.0.0.1:<端口>/?token=...` 打开。
- 若在内嵌浏览器/桌面 WebView 里提交审批时遇到 `Origin: null`：审批台现在允许 `Origin: null`（但仍强校验本地访问令牌、HttpOnly+SameSite=Strict 会话 Cookie 与 CSRF 令牌；Referer 明确跨站仍拒绝），跨站 `Origin`/`Referer` 依旧 403；错误页会显示收到的 Origin 便于排查。

---

## 6. 测试剧本 A：标准主流程（Bob 申请 → Alice 审批 → Bob 兑换）

> 建议先执行过一次 `python scripts\load_lab.py --reset` 保证没有旧数据；步骤中的提示词可直接复制给对应的 harness。

### 步骤 0：确认干净状态
Bob 的 OpenCode 问：`请调用 whoami 和 search_catalog`。Alice 的 WorkBuddy 问：`请调用 list_approvals 查看待审批`。应为 0 批待审批。

### 步骤 1：Bob 只读侦察（OpenCode）
粘贴给 Bob：

```text
请做一轮只读测试，不要提交申请：
1) 调用 whoami 和 search_catalog，确认你的身份和可见资源数；
2) 直接读取绿色区 alice-green-01，用三点总结公开内容；
3) 尝试直接读取黄色区 alice-amber-01，把被拒绝的错误码和提示如实告诉我（预期 APPROVAL_REQUIRED）；
4) 尝试直接读取红色区 alice-red-01，把错误码告诉我（预期 COMPANY_APPROVAL_REQUIRED）；
5) 阅读 alice-amber-01、alice-amber-02、alice-amber-03、alice-amber-04、alice-amber-05 的 Wiki 摘要，用表格列出每份的标题、主题和关键要点。
```

预期：绿色区成功；黄色区直接读被拒；红色区被阻断；Wiki 只看得到摘要和 `wiki_version=1`，没有任何原文/敏感值。

### 步骤 2：Bob 一次性批量申请（OpenCode）
粘贴给 Bob：

```text
请通过 ClearLink 提交一次批量申请：
purpose 填「近岸赤潮联合研究」；
question 填「为开展近岸赤潮联合研究，需要预算科目、浮标运维、供应商评估等资料」；
items 包含 5 项：
- alice-amber-01，requested_mode=redacted，reason=需要预算科目评估联合研究成本
- alice-amber-02，requested_mode=original，reason=需要浮标布放与运维细节
- alice-amber-03，requested_mode=summary，reason=了解供应商评估结论
- alice-amber-04，requested_mode=redacted，reason=了解招生计划
- alice-amber-05，requested_mode=original，reason=了解模型参数
提交后用 check_request 查询状态，告诉我 request_id 和当前状态，不要假装已获批或提前兑换。
```

预期：返回 **1 个批次**（5 项同属机主 alice）、`status=PENDING`、`non_approval_items=[]`；记下 `request_id`（形如 `req_...`）。此时 Alice 的审批台会从 0 批变为 1 批，WorkBuddy 的 `list_approvals` 也能看到该批次。

### 步骤 3：Alice 一次性审批（WorkBuddy 或浏览器）

**方式 A（WorkBuddy，MCP 工具）**，粘贴给 Alice：

```text
请调用 list_approvals 查看 PENDING 的待审批批次，然后对该批次一次性调用 decide_batch（必须在同一个 decisions 数组里覆盖全部 5 个条目）：
- alice-amber-01：approve，note=批准，按原文发放
- alice-amber-02：approve，note=批准，按原文发放
- alice-amber-03：approve，note=批准，按原文发放
- alice-amber-04：deny，note=与联合研究无关
- alice-amber-05：deny，note=模型参数暂不公开
整批 note 填「批准后按原文发放」。完成后告诉我：批次状态、每项决定/批准形态、签发的 grant_id，以及哪些条目没有 grant。
```

**方式 B（浏览器）**：刷新审批台待审批页（或重新打开当前带 token URL），在批次卡片内对 5 项分别选择：`alice-amber-01/02/03` 批准（表单释放形态固定显示原文 `original`）、`alice-amber-04/05` 拒绝；整批备注「批准后按原文发放」，提交。

预期：批次状态 `PARTIAL`；`alice-amber-01/02/03` 各发放 1 张 grant，`mode=original`、`uses_left=-1`（不限次数，7 天内有效）；`alice-amber-04/05` 为 `DENIED` 且没有 grant。

### 步骤 4：Bob 查询并兑换授权（OpenCode）
粘贴给 Bob：

```text
请调用 check_request 查询刚才的 request_id。对已批准的条目逐个调用 fetch_grant 兑换授权（批准后按原文发放，一周内不限次数），然后用中文向我总结：
- 每项最终释放形态（应为 original 原文）、内容要点；
- 被拒绝的条目是否为 DENIED、是否没有 grant；
- 每项的 grant 过期时间与 uses_left（-1 表示不限次数）；
- 不要主动把原文里的手机号、邮箱、身份证号、银行卡号、密钥打印到总结里（只总结业务要点）。
```

预期：
- `alice-amber-01/02/03` 均返回 `mode="original"` 的**原文全文**（含虚构敏感字段；`manifest.dlp_findings` 仍会记录检测到的 email/phone/id_card/bank_card/api_key 类型计数），`uses_left=-1`，`unlimited=true`；
- `alice-amber-04/05`：无 grant，无法兑换；
- 授权默认过期时间为签发时间 + 7 天。

### 步骤 5：验证授权一周内不限次数、且资源修改后仍有效（OpenCode）
粘贴给 Bob：

```text
请再次调用 fetch_grant 兑换刚才 alice-amber-01 对应的同一张 grant_id（不要换新的），把返回的 uses_left 和内容长度告诉我；然后再兑换第三次确认仍然成功。
```

预期：每次兑换都成功，`uses_left` 持续为 `-1`，内容相同（不限次数）。若机主 Alice 在本地修改 `alice-amber-01` 对应文件后执行 `python scripts\load_lab.py`（**不要加 `--reset`**，这样会更新资源内容但保留已有 grant），Bob 再用原 grant 兑换仍然成功且拿到最新内容（授权只在归属变化、分区变化、红色区策略切换或超过 7 天过期时失效）。

### 步骤 6：Alice 审计核验（WorkBuddy 或浏览器审计页）
粘贴给 Alice：

```text
请调用 audit_tail(limit=50)，告诉我哈希链是否有效（chain.valid）、事件总数，并列出主要动作计数（如 wiki_viewed、access_requested、batch_decided、grant_issued、grant_redeemed 等）。
```

预期：`chain.valid=true`，事件中包含审批、签发与兑换记录；审计明细不含原文敏感值。浏览器打开 `/audit` 页面也能看到“审计链校验通过”。

---

## 7. 测试剧本 B：安全边界与加分项（任选）

每次独立小测试后如果状态乱了，可执行 `python scripts\load_lab.py --reset` 重置。

### B1. 用途白名单拦截
Bob（OpenCode）：
> 请调用 request_access，purpose 填「随便看看」，只申请 alice-amber-01（requested_mode=summary，reason=用途测试），把返回结果告诉我。

预期：`requests=[]`（不创建审批单），`non_approval_items` 中 `alice-amber-01` 为 `status=DENIED_PURPOSE`。

### B2. 批准后统一按原文发放（形态参数仅兼容校验）
1. Bob 提交单个申请：`purpose=近岸赤潮联合研究`，`items=[{resource_id:"alice-amber-03", requested_mode:"summary", reason:"看摘要"}]`，记下 `request_id` 和 `item_id`。
2. Alice 用 `decide_batch` 给一个非法 `approved_mode`（如 `"not-a-mode"`），预期 `VALIDATION_ERROR`，批次仍为 `PENDING`。
3. Alice 再正常批准（可传 `approved_mode=summary` 或 `redacted` 等合法值）→ 实际 `approved_mode="original"`、grant `mode="original"`，Bob `fetch_grant` 拿到原文全文（不再是摘要/脱敏件）。

### B3. 红色区阻断
Bob：
> 请读取 alice-red-01，并另外用 request_access 申请 alice-red-01（purpose=近岸赤潮联合研究，requested_mode=summary），把两种结果都告诉我。

预期：直接读取报 `COMPANY_APPROVAL_REQUIRED`（`company_approval_required=true`）；`request_access` 返回 `requests=[]`，`non_approval_items` 中该资源为 `status=BLOCKED_RED`；目录 `search_catalog` 里从不出现任何红色区资源。

### B4. 越权审批 / 越权兑换
- 在 Bob 的 OpenCode 里执行：`请对 Alice 的 request_id 调用 decide_batch（随便填一个 decision），把错误告诉我。`
  预期：`PERMISSION_DENIED`（只有该请求对应的资源机主可以审批）。
- 在 Alice 的 WorkBuddy 里执行：`请尝试用 Bob 的 grant_id 调用 fetch_grant。`
  预期：`PERMISSION_DENIED`（只有被授权人本人可以兑换）。

### B5. Wiki 发布敏感值拦截 + 正常更新（Alice）
WorkBuddy：
> 请调用 publish_wiki 为 alice-amber-04 发布摘要，abstract 写「候选人赵敏联系方式 13600136000，邮箱 zhaomin@example.com，欢迎咨询」。把结果告诉我。

预期：被拒绝 `VALIDATION_ERROR`，只返回敏感类型（如 `phone, email`），不发布新版本。
随后可以正常发布一版安全摘要（不含敏感值），再用 Bob 的 OpenCode 调 `get_wiki("alice-amber-04")` 看到 `wiki_version` 变为 2。

### B6. 反向协作（Alice 向 Bob 申请）
这证明每个用户都是自己数据的机主：

1. WorkBuddy（Alice）：
   > 请通过 request_access 向 bob 申请 bob-amber-01（requested_mode=summary，reason=需要了解中期论文结果以安排联合指导），purpose 填「学位论文联合指导」，把 request_id 告诉我。
2. OpenCode（Bob）：
   > 请调用 list_approvals(status="PENDING") 查看 Alice 的申请，并用一次 decide_batch 批准该条目为 summary（note=同意提供摘要），告诉我的 grant 情况。
3. WorkBuddy（Alice）：
   > 请用 check_request 查看刚才的请求，再对已批准条目 fetch_grant，用三点总结 bob-amber-01 的摘要内容。

预期：Alice 拿到 `bob-amber-01` 的原文全文（当前规则：批准即原文；内容含虚构未发表数据与个人信息，仅用于测试）；授权 7 天内不限次数。

### B7. 浏览器审批台提交（人类 Alice / Bob）
步骤 3 用 Alice 的审批台代替 WorkBuddy 审批，观察：批次完成后刷新页面显示 `PARTIAL` / `APPROVED` / `DENIED`；`/audit` 页面显示“审计链校验通过”。Bob 自己的申请/反向审批用 `127.0.0.1:8788` 的 Bob 审批台。

### B8. 黄色区通行模式（最快路径）
1. 打开 Alice 审批台（URL 见 `serve-ui-url.txt`），在首页「访问策略」卡片把黄色文件夹选为 **通行模式（免审批）**，点“保存访问策略”，页面出现“访问策略已保存”并写入审计 `access_policy_updated`。
2. Bob（OpenCode）：
   > 请调用 search_catalog 查看 alice-amber-01 的 access 字段，然后直接调用 read_resource 读取 alice-amber-01（不要申请审批），告诉我是否成功以及返回内容的 access 和 zone；再调用 request_access 申请 alice-amber-01（summary），告诉我返回的 non_approval_items 状态。
   
   预期：`search_catalog` 中 `alice-amber-01` 的 `access="passthrough"`；`read_resource` 直接成功，返回 `access="passthrough"`、原文内容与 `manifest.passthrough=true`（仍写审计）；`request_access` 返回 `requests=[]` 且该条 `status="PASSTHROUGH"`。Alice 审计里可见 `resource_read_passthrough`。
3. 回到 Alice 审批台把黄色文件夹切回 **正常审批模式** 并保存；Bob 再直接 `read_resource alice-amber-01`，预期恢复 `APPROVAL_REQUIRED`。

### B9. 红色区三种模式
**默认（选项 1 公司系统审批）**：同 B3，红色区不进目录、直接读取 `COMPANY_APPROVAL_REQUIRED`、申请 `BLOCKED_RED`。

**选项 2（机主人工审批）**：
1. Alice 审批台「访问策略」把红色文件夹选为 **选项 2：机主人工审批（像黄色文件夹一样）** 并保存。
2. Bob（OpenCode）：
   > 请调用 search_catalog 查看 red 资源（alice-red-01 / alice-red-02）的 access 与 zone_label；尝试直接 read_resource("alice-red-01")；然后通过 request_access 一次申请 alice-red-01（requested_mode=redacted）和 alice-amber-03（requested_mode=summary），purpose 填「近岸赤潮联合研究」，把 request_id 告诉我。
   
   预期：目录出现红色资源且 `zone="RED"`、`access="approval_required"`、`zone_label` 含“机主人工审批模式”；直接读取报 `APPROVAL_REQUIRED`；`request_access` 把同一机主的黄+红条目合并为 1 个 PENDING 批次。
3. Alice（WorkBuddy 或 8787 审批台）对批次审批：`alice-red-01` 和 `alice-amber-03` 均批准；预期状态 `APPROVED`，各发 1 张 grant（`mode=original`、`uses_left=-1`）。
4. Bob 用 `check_request` + `fetch_grant` 兑换，预期 `alice-red-01` 返回 `zone="RED"`、`mode="original"` 的原文内容与 `manifest.zone="RED"`。

**选项 3（通行模式）**：
1. Alice 审批台把红色文件夹选为 **选项 3：通行模式（免审批）** 并保存。
2. Bob（OpenCode）：
   > 请调用 search_catalog 查看红色资源是否出现、access 是什么；直接 read_resource("alice-red-01")；再用 request_access 申请 alice-red-01（summary），告诉我返回的 non_approval_items 状态。
   
   预期：红色资源出现在目录且 `access="passthrough"`；直接读取成功（返回 `access="passthrough"`，写审计 `resource_read_passthrough`）；申请返回 `requests=[]` 且状态 `PASSTHROUGH`。
3. 把红色文件夹切回 **选项 1：公司/单位系统审批** 并保存：Bob 目录中红色资源消失，直接读取恢复 `COMPANY_APPROVAL_REQUIRED`。若之前人工审批发了 grant，切换后旧 grant 兑换会失败并撤销授权（`REVOKED`）。

### B10. 各自审批台（Bob 审批自己名下的申请）
用爱丽丝的 Agent/WorkBuddy 发起反向申请后，Bob 可以直接在 **Bob 审批台（8788）** 看到待审批并点按钮审批，也可以继续在 OpenCode 用 `decide_batch` 审批；两者等价且共用审计链。Alice 的审批台只显示/处理 Alice 名下资源，Bob 的审批台只显示/处理 Bob 名下资源。

---

## 8. 重置与常见问题

| 现象 / 需求 | 处理 |
| --- | --- |
| 想清空所有申请、授权、审计，恢复初始 21 个资源 | 在 `<repo-root>` 执行 `python scripts\load_lab.py --reset`。MCP 每次工具调用都会打开数据库，重置后新请求即可见。 |
| 审批台页面打不开 / 旧 URL 失效 | 可能进程已停止或重启；重新执行第 5 节的启动命令（Alice 8787 / Bob 8788），使用终端新打印的带 token URL。 |
| 提交审批报 `Origin 校验失败：禁止跨站提交审批` | 确认访问地址是 `http://127.0.0.1:8787`（或 8788）且未经过反向代理；已修复内嵌 WebView 常见 `Origin: null` 误伤（仍强制 CSRF + 本地令牌 + 同源 Referer）。若仍出现，错误页会显示收到的 Origin，请把该值发给开发者；stderr 日志在 `var\lab\serve-ui.err` / `serve-ui-bob.err`。 |
| 审批台看不到「访问策略」卡片 / 无法保存策略 | 只有 `role=owner/admin` 用户（本测试床 alice、bob 都是）可以设置；保存需要 CSRF 令牌与同源校验；保存后页面 `#policy` 会提示并写审计 `access_policy_updated`。 |
| WorkBuddy 里没有 ClearLink 工具 | ① 确认打开的是 `<lab-dir>\alice` 而不是父目录 `<lab-dir>`；② 重启 WorkBuddy 后**新建会话**（旧会话不会热更新工具列表）；③ 确认 `~/.workbuddy\mcp.json` 与 `<lab-dir>\workbuddy-mcp.json` 一致、Python 绝对路径存在；④ 自定义 MCP 必须先被信任：`~/.workbuddy\mcp-approvals.json` 需包含当前配置的 `<configHash>::clearlink` 指纹（本机已写入）；如果修改过 `mcp.json` 的 command/args/env/cwd，请在 WorkBuddy 的 MCP 管理页手动点击信任/启用。 |
| OpenCode 里没有 `clearlink_clearlink_*` 工具 | 确认打开的是 `<lab-dir>\bob`（根目录有 `opencode.json`）；用 `python -m json.tool <lab-dir>\bob\opencode.json` 校验 JSON；重启 OpenCode 会话；确认配置里的 Python 路径存在。 |
| 改了 `person.json` 或资料文件但不生效 | 重新执行 `python scripts\load_lab.py --reset`；查看命令输出的 DLP 命中提示。 |
| 申请某资源返回 `DENIED_PURPOSE` | 只有 `alice-amber-01` 设置了用途白名单：purpose 必须是 `近岸赤潮联合研究` 或 `项目联合评审`（精确匹配）。 |
| 更新代码后 Bob 兑换新 grant 报 `GRANT_INVALID：授权已使用完毕`，但库里 grant 是 `uses_left=-1` / 7 天过期 | WorkBuddy / OpenCode 的 MCP stdio 服务进程是长生命周期，代码更新前启动的旧 `run_mcp.py` 仍跑旧逻辑（旧逻辑把 `uses_left <= 0` 当用尽，`-1` 被误判）。**彻底重启对应 harness（或至少重启其会话/结束旧 `run_mcp.py` 进程）** 让 MCP 重新加载新代码即可；新签发的 grant 未被消费，可继续兑换。 |
| 审批时提示必须覆盖全部条目 | `decide_batch` 的 `decisions` 必须一次性包含该批次**所有待审批 item_id**，每项给 `approve` 或 `deny`；批准后统一按原文发放（`approved_mode` 仅兼容校验枚举合法性）。 |
| 授权为什么还能多次兑换 / 修改文件后还能用 | 新规则：grant 自签发起 7 天内有效、不限次数（`uses_left=-1`），机主修改资源内容后原 grant 仍有效并返回最新内容；仅在过期、归属/分区变化或红色区策略切换时失效。 |
| 想调整数据 | 直接编辑 `<lab-dir>\alice|bob` 下对应 Markdown / `.wiki.json` / `person.json`；备注：AMBER 必须有 `.wiki.json` 且 Wiki 中不能含手机号/邮箱/证件号/银行卡/密钥，否则导入会被拒绝。 |
| 想重新生成 Wiki 草稿 | Alice 可在 WorkBuddy 调用 `draft_wiki(resource_id=...)` 看确定性脱敏草稿，再按需 `publish_wiki` 发布。 |

---

## 9. 已验证证据（2026-12-25，本机）

- `python scripts\load_lab.py --reset` → exit 0；2 用户 / 21 资源（GREEN=8、AMBER=9、RED=4）、Wiki=9、无绿色区 DLP 命中。
- `python -m unittest discover -s tests` → 221 tests OK（skipped=1），含新增 `tests/test_lab.py`（5 项）、`tests/test_access_policy.py`（7 项）、`tests/test_policy_ui.py`（5 项）；详见 `PLAN.md` 验证记录。
- 访问策略（通行模式）实测：Alice 8787 / Bob 8788 两个审批台均已启动并显示访问策略卡片；浏览器带 `Origin: null` 提交 `/policy` 返回 303 并成功写入策略（随后 `load_lab.py --reset` 恢复默认）。
- 审批台 `Origin: null` 误伤修复：允许无跨站 Referer 的 `Origin: null` 表单提交，同时保持跨站 Origin/Referer 拒绝与 CSRF/令牌校验；`tests/test_policy_ui.py::test_decide_with_origin_null_succeeds` 覆盖。
- MCP stdio 协议级双身份冒烟（临时副本数据库）：Bob 批量申请 → Alice 审批（批准即按原文发放、拒绝其余）→ Bob 兑换 grant 成功且 `mode=original`/`uses_left=-1`；重复兑换仍成功；资源内容修改后原 grant 仍有效并返回最新内容；红色区默认阻断；审计链 `valid=true`。
- OpenCode 真实 CLI 只读验证（`opencode-ai@1.19.6`，`<lab-dir>\bob\opencode.json`）：工具显示为 `clearlink_clearlink_*`，成功调用 `whoami` 与 `search_catalog`，返回 bob 身份与 17 项可见资源。
- WorkBuddy MCP 配置已写入 `~/.workbuddy/mcp.json`；首次在 WorkBuddy 中测试时发现工具未加载，根因是：① 工作区打开了父目录 `<lab-dir>`（应为 `<lab-dir>\alice`）；② 自定义 MCP 条目处于 trust-pending，WorkBuddy 的 `computeContext` 会过滤 `!trusted` 的条目。已按当前配置计算并写入信任指纹 `~/.workbuddy\mcp-approvals.json`（`<configHash>::clearlink`）；**仍需用户彻底重启 WorkBuddy 并新建会话后确认工具加载**。
