# 行业分级 Profile 与通用判定矩阵

本文件提供 `clearlink-classify` 阶段 0~2 的起点模板：先看**通用判定矩阵**与**强红自动锁定清单**，再按项目类型选用一套 Profile（研发代码仓 / 科研课题组 / 商业咨询项目）。

> 使用方式：复制对应 Profile 的 YAML 到 `<项目根>/.clearlink/zones.yaml`，替换 `<机主ID>`、`<展示名>`、`<组织>` 等占位符；删除项目不存在的目录规则；所有规则仍须经阶段 1 只读初筛与阶段 3 机主确认后才生效。**任何 Profile 都不能替代“怀疑即升密”：拿不准一律 AMBER + `confidence: low`。**

---

## 1. 通用绿 / 黄 / 红判定矩阵

| 判定维度 | GREEN（自由区） | AMBER（机主审批区） | RED（企业审批区） |
| --- | --- | --- | --- |
| 判定标准 | 已公开或低敏；公开不会损害个人、组织或合作方利益 | 中敏/内部资料；只在合作目的内按需披露，泄露会造成一定损失但非致命 | 高敏/受控资料；涉及法律合规、核心资产、个人敏感信息或企业级秘密 |
| 典型资料（通用） | 公开文档、许可证、已发布论文、开源代码、公开模板、空表 | 内部方案草稿、未发表论文、原始/过程数据、预算、供应商评估、会议纪要 | 凭据与密钥、薪资人事、合同法务、并购融资、未公开财报、专利交底书、受试者/伦理原始材料、标底 |
| ClearLink 机制 | 成员 Agent 直接读取，无需审批 | 先看去除敏感信息的 Wiki 摘要 → 批量申请 → 机主一次审批 → 按原文发放（默认 7 天有效不限次、内容修改后仍有效，机主可按审批台能力调整/吊销） | 默认不进入普通目录、本地阻断走公司审批占位；机主可在审批台选择人工审批或通行模式（以当前版本为准） |
| Wiki 要求 | 不需要 | **必须**先发布 Wiki 摘要（未发布时申请被阻断）；本 Skill 只写 `.clearlink/wiki/<safe-id>.wiki.json` 草稿 | 不需要；本 Skill 不生成、不读取正文 |
| 初筛要求 | 逐文件零敏感命中（邮箱/手机号/身份证/银行卡/API Key/私钥均不可有）；一旦命中立即升密 | 允许含敏感原文，但 Wiki 草稿不得含任何敏感值 | 命中强红直接锁定；**禁止 Agent 读取正文**，只记录路径/类型计数/大小 |
| 默认 `confidence` | 仅零命中且语义明确公开时 `high` | 语义明确 `high`/`medium`；不确定 `low` 并列入必看清单 | 强红命中 `high`；人工判断 `medium` |
| 常见误判 | “公开目录所以全绿”（忽略目录内联系人表/预算附录） | 把低置信度直接标 GREEN 省事；Wiki 照抄原文敏感数值 | 只按扩展名判断（`notes.txt` 里也可能有私钥/薪资）；已确认虚构测试密钥未经机主确认就放松 |

### 1.1 强红自动锁定清单（三 Profile 通用，命中即 RED 候选）

以下命中时**默认直接锁定 `RED`，禁止读取正文**；只有机主在阶段 3 明确确认例外并记录原因后，才允许降为 `AMBER`（**绝不可降为 GREEN**）：

- **文件名/路径**：
  - `.env`、`.env.*`（如 `.env.local`；`.env.example`/`.env.sample` 也先锁定，仅当机主确认只含占位符后可 override 为 AMBER）
  - `*.pem`、`*.key`、`*.p12`、`*.pfx`、`*.jks`、`*.keystore`、`*.kdbx`、`*.ovpn`
  - `id_rsa`、`id_ed25519`、`id_ecdsa`、`credentials*`、`secrets*`、`.npmrc`、`.pypirc`、`.netrc`
  - 数据库/数据转储：`*.dump`、`*.sql`（含真实数据的导出）、`*.sqlite`、`*.db`、`*.bak`
  - 名称含敏感词：绝密、机密、保密、薪资、工资、薪酬、奖金、绩效、身份证、银行卡、护照、专利交底书、标底、底价、并购、财报、未公开、受试者、伦理
- **正文特征**：
  - 私钥块（`-----BEGIN ... PRIVATE KEY-----`）→ **RED**
  - API Key / 访问令牌形态（`sk-...`、`AKIA...`、`ghp_...`、`oc_sk_...`、`Bearer ...`、`api_key=...` 等）→ **RED**（机主确认是虚构测试值后可降为 AMBER）
  - 身份证、银行卡、手机号、邮箱 → **不得评 GREEN**；在公开目录中出现的，自动升为 AMBER（若同时含密钥则 RED）
- **未扫描/不确定**：图片、音视频、压缩包、Office 文档、超大文件、编码不明文件未做正文扫描 → 不得评 GREEN，默认 AMBER（或 `UNCLASSIFIED`）待机主确认。

### 1.2 三套 Profile 选择速查

| 项目类型 | 典型 GREEN | 典型 AMBER | 典型 RED | 选用 Profile |
| --- | --- | --- | --- | --- |
| 研发代码仓 | README、LICENSE、公开文档、开源子目录 | 内部源码、测试夹具、设计文档、配置样例 | `.env*`、密钥/证书、凭据目录、数据库转储、未公开漏洞报告 | A |
| 科研课题组 | 已发表论文、公开数据说明、公开代码 | 未发表草稿、原始/处理中数据、经费与申请书 | 伦理原始材料/受试者映射、专利交底书、未公示评审、劳务发放明细 | B |
| 商业/咨询项目 | 公开宣传资料、空白模板、已授权公开案例 | 方案草稿、报价/预算、供应商评估、会议纪要 | 合同/法务、并购融资、董事会/未公开财报、薪资绩效、标底 | C |

---

## 2. Profile A — 研发代码仓

**适用**：软件/算法/数据工程代码仓库，准备与外部协作者共享部分源码、文档或测试数据。
**阶段 0 第 3 题（红线）建议追问**：仓库里是否有生产凭据、客户数据、未公开漏洞、专有算法、数据库转储？是否允许公开源码子目录？

```yaml
version: 1
project: "<项目名：研发代码仓>"
owner:
  id: "<机主ID>"
  display_name: "<展示名>"
  role: owner
  org: "<组织或团队>"
  clearance: AMBER
defaults:
  unmatched_zone: "UNCLASSIFIED"
  wiki_dir: ".clearlink/wiki"
ignore:
  - ".git/**"
  - "node_modules/**"
  - "var/**"
  - "__pycache__/**"
  - ".venv/**"
  - "venv/**"
  - "dist/**"
  - "build/**"
  - ".idea/**"
  - ".vscode/**"
  - ".clearlink/**"
rules:
  - pattern: "**/.env*"
    zone: RED
    category: "secret"
    reason: "环境变量文件可能含真实凭据（强红锁定，禁止读取正文）"
    confidence: high
  - pattern: "**/*.pem"
    zone: RED
    category: "secret"
    reason: "证书/私钥文件（强红锁定）"
    confidence: high
  - pattern: "**/*.key"
    zone: RED
    category: "secret"
    reason: "密钥文件（强红锁定）"
    confidence: high
  - pattern: "**/id_rsa"
    zone: RED
    category: "secret"
    reason: "SSH 私钥（强红锁定）"
    confidence: high
  - pattern: "**/id_ed25519"
    zone: RED
    category: "secret"
    reason: "SSH 私钥（强红锁定）"
    confidence: high
  - pattern: "secrets/**"
    zone: RED
    category: "secret"
    reason: "凭据目录（强红锁定）"
    confidence: high
  - pattern: "**/*.dump"
    zone: RED
    category: "data-dump"
    reason: "数据库导出可能含用户数据与凭据（强红锁定）"
    confidence: high
  - pattern: "**/*.sqlite"
    zone: RED
    category: "data-dump"
    reason: "SQLite 数据文件可能含真实用户数据（强红锁定）"
    confidence: high
  - pattern: "README.md"
    zone: GREEN
    category: "public-doc"
    reason: "项目公开说明，初筛零命中并经机主确认"
    confidence: high
  - pattern: "LICENSE"
    zone: GREEN
    category: "public-doc"
    reason: "开源许可证文本"
    confidence: high
  - pattern: "docs/public/**"
    zone: GREEN
    category: "public-doc"
    reason: "对外公开文档；逐文件初筛零命中，有命中者走 overrides 升密"
    confidence: high
  - pattern: "docs/**"
    zone: AMBER
    category: "internal-doc"
    reason: "内部设计/评审文档，非公开资料"
    confidence: medium
  - pattern: "src/open/**"
    zone: GREEN
    category: "source-code"
    reason: "确定开源的源码子目录（命中敏感内容者由 overrides 升密）"
    confidence: medium
  - pattern: "src/**"
    zone: AMBER
    category: "source-code"
    reason: "内部源码/专有实现，机主审批后按原文共享"
    confidence: medium
  - pattern: "tests/**"
    zone: AMBER
    category: "test-code"
    reason: "测试与夹具；可能含内部接口、样例数据或敏感断言"
    confidence: medium
overrides:
  - path: "docs/public/contributors.md"
    zone: AMBER
    title: "贡献者名单（含联系方式）"
    category: "internal-doc"
    wiki: ".clearlink/wiki/docs-public-contributors-md.wiki.json"
    reason: "位于公开目录，但初筛命中邮箱/手机号，按 fail-closed 自动升密为 AMBER"
    confidence: high
  - path: "src/open/telemetry.py"
    zone: AMBER
    title: "遥测采样模块（含未公开策略）"
    category: "source-code"
    wiki: ".clearlink/wiki/src-open-telemetry-py.wiki.json"
    reason: "虽在开源目录，但内部评审发现嵌入未公开采样策略"
    confidence: medium
  - path: ".env.example"
    zone: AMBER
    title: "环境变量示例（占位符）"
    category: "config"
    wiki: ".clearlink/wiki/env-example.wiki.json"
    reason: "命中 .env* 强红规则，但经机主确认仅含占位符、无真实密钥与内网地址"
    confidence: high
```

**按需补充**：若存在 `config/**`、`deploy/**`、`infra/**`，在 `src/**` 之前追加 `AMBER` 规则；若有内部漏洞报告/渗透测试报告目录，追加 `RED` 规则；数据库转储若是纯 schema，经机主确认后可 override 为 `AMBER`。
**常见误判**：把整个 `src/**` 标 GREEN；`tests/fixtures` 里的假密钥导致误报 RED 时，须由机主确认后 override 为 AMBER，不可自动放绿。

---

## 3. Profile B — 科研课题组

**适用**：高校/研究所课题组资料库，含论文、实验数据、代码、经费与伦理材料，准备与联合研究方协作。
**阶段 0 第 3 题（红线）建议追问**：是否涉及人体受试者/伦理审批、涉密或军工项目、未公开专利、珍稀濒危物种精确点位、未公示基金评审？劳务/薪资明细是否在库内？

```yaml
version: 1
project: "<项目名：科研课题组>"
owner:
  id: "<机主ID>"
  display_name: "<展示名>"
  role: owner
  org: "<课题组/单位>"
  clearance: AMBER
defaults:
  unmatched_zone: "UNCLASSIFIED"
  wiki_dir: ".clearlink/wiki"
ignore:
  - ".git/**"
  - "node_modules/**"
  - "var/**"
  - "__pycache__/**"
  - ".venv/**"
  - "venv/**"
  - "dist/**"
  - "build/**"
  - ".idea/**"
  - ".vscode/**"
  - ".clearlink/**"
rules:
  - pattern: "**/.env*"
    zone: RED
    category: "secret"
    reason: "环境变量/计算平台凭据（强红锁定，禁止读取正文）"
    confidence: high
  - pattern: "**/*.pem"
    zone: RED
    category: "secret"
    reason: "证书/私钥文件（强红锁定）"
    confidence: high
  - pattern: "**/*.key"
    zone: RED
    category: "secret"
    reason: "密钥文件（强红锁定）"
    confidence: high
  - pattern: "secrets/**"
    zone: RED
    category: "secret"
    reason: "凭据目录（强红锁定）"
    confidence: high
  - pattern: "ethics/raw/**"
    zone: RED
    category: "ethics"
    reason: "伦理审批原始材料与受试者身份信息（强红锁定）"
    confidence: high
  - pattern: "patents/disclosures/**"
    zone: RED
    category: "ip"
    reason: "未公开专利交底书与技术秘密"
    confidence: high
  - pattern: "grants/review/**"
    zone: RED
    category: "grant-review"
    reason: "未公示基金评审意见与评审人信息"
    confidence: high
  - pattern: "admin/payroll/**"
    zone: RED
    category: "hr-finance"
    reason: "劳务发放/薪资明细含身份证与银行卡信息"
    confidence: high
  - pattern: "papers/published/**"
    zone: GREEN
    category: "publication"
    reason: "已正式发表论文与公开附件（初筛零命中后确认）"
    confidence: medium
  - pattern: "code/public/**"
    zone: GREEN
    category: "source-code"
    reason: "已随论文公开的代码（命中敏感内容者由 overrides 升密）"
    confidence: medium
  - pattern: "docs/public/**"
    zone: GREEN
    category: "public-doc"
    reason: "对外公开的项目介绍与数据说明"
    confidence: high
  - pattern: "papers/drafts/**"
    zone: AMBER
    category: "research-draft"
    reason: "未发表论文草稿、图表与审稿回复"
    confidence: high
  - pattern: "data/raw/**"
    zone: AMBER
    category: "research-data"
    reason: "原始观测/实验数据，可能含站点人员或受试者标识线索"
    confidence: low
  - pattern: "data/processed/**"
    zone: AMBER
    category: "research-data"
    reason: "处理后的科研数据，未公开结果"
    confidence: medium
  - pattern: "grants/**"
    zone: AMBER
    category: "grant"
    reason: "项目申请书、经费预算与结题草稿（未公示评审目录已由上方 RED 规则命中）"
    confidence: medium
overrides:
  - path: "data/raw/station_contacts.md"
    zone: AMBER
    title: "观测站点联系人表"
    category: "research-data"
    wiki: ".clearlink/wiki/data-raw-station-contacts-md.wiki.json"
    reason: "初筛命中邮箱/手机号，自动维持 AMBER；申请用途仅限联合研究"
    allowed_purposes:
      - "近岸赤潮联合研究"
    confidence: high
  - path: "papers/published/supplement-coordinates.csv"
    zone: AMBER
    title: "论文补充材料：站点精确坐标"
    category: "research-data"
    wiki: ".clearlink/wiki/papers-published-supplement-coordinates-csv.wiki.json"
    reason: "位于已发表目录，但含高精度采样点位，自动升密待机主确认是否可公开"
    confidence: medium
  - path: "code/public/analysis.ipynb"
    zone: AMBER
    title: "分析笔记本（含未发表输出）"
    category: "source-code"
    wiki: ".clearlink/wiki/code-public-analysis-ipynb.wiki.json"
    reason: "公开代码目录中，但笔记本保留了未发表结果输出"
    confidence: medium
```

**按需补充**：若另有 `finance/**`、`proposals/**`、`students/**`，按 `AMBER` 追加（放在强红规则之后）；涉密/军工/企业 NDA 项目整个仓库优先 `RED` 或 `UNCLASSIFIED`；受试者可识别数据（含姓名、身份证、联系方式、精确家庭住址）一律 `RED`。
**常见误判**：“已发表论文附件肯定能公开”——补充材料可能含精确坐标、受试者信息或未公开数据，仍须逐文件初筛，命中即升密。

---

## 4. Profile C — 商业 / 咨询项目

**适用**：咨询交付、市场研究、商务合作项目资料库，准备与外部顾问/合作方共享部分方案与模板。
**阶段 0 第 3 题（红线）建议追问**：是否有客户 NDA/未授权案例、合同原件、报价底价、员工薪资绩效、并购融资或未公开财报？哪些交付物已获客户书面授权可共享？

```yaml
version: 1
project: "<项目名：商业/咨询项目>"
owner:
  id: "<机主ID>"
  display_name: "<展示名>"
  role: owner
  org: "<公司/团队>"
  clearance: AMBER
defaults:
  unmatched_zone: "UNCLASSIFIED"
  wiki_dir: ".clearlink/wiki"
ignore:
  - ".git/**"
  - "node_modules/**"
  - "var/**"
  - "__pycache__/**"
  - ".venv/**"
  - "venv/**"
  - "dist/**"
  - "build/**"
  - ".idea/**"
  - ".vscode/**"
  - ".clearlink/**"
rules:
  - pattern: "**/.env*"
    zone: RED
    category: "secret"
    reason: "环境变量/系统凭据（强红锁定，禁止读取正文）"
    confidence: high
  - pattern: "**/*.pem"
    zone: RED
    category: "secret"
    reason: "证书/私钥文件（强红锁定）"
    confidence: high
  - pattern: "**/*.key"
    zone: RED
    category: "secret"
    reason: "密钥文件（强红锁定）"
    confidence: high
  - pattern: "secrets/**"
    zone: RED
    category: "secret"
    reason: "凭据目录（强红锁定）"
    confidence: high
  - pattern: "contracts/**"
    zone: RED
    category: "legal"
    reason: "合同原件与补充协议（法务/商业敏感）"
    confidence: high
  - pattern: "legal/**"
    zone: RED
    category: "legal"
    reason: "法务意见、诉讼与合规材料"
    confidence: high
  - pattern: "ma/**"
    zone: RED
    category: "corporate"
    reason: "并购/融资材料（内幕敏感）"
    confidence: high
  - pattern: "board/**"
    zone: RED
    category: "corporate"
    reason: "董事会材料与未公开财报"
    confidence: high
  - pattern: "hr/payroll/**"
    zone: RED
    category: "hr"
    reason: "薪资、绩效与个人证件/银行账户信息"
    confidence: high
  - pattern: "tenders/bid/**"
    zone: RED
    category: "bid"
    reason: "标底、底价与投标策略"
    confidence: high
  - pattern: "marketing/public/**"
    zone: GREEN
    category: "marketing"
    reason: "已公开发布的宣传资料（逐文件初筛零命中；未授权案例走 overrides 升密）"
    confidence: medium
  - pattern: "templates/**"
    zone: "AMBER"
    category: "template"
    reason: "模板可能残留真实客户名、电话、示例报价或内部条款；拿不准按 Fail-Closed 统一归 AMBER，由机主审批后按原文释放"
    confidence: "low"
  - pattern: "proposals/**"
    zone: AMBER
    category: "proposal"
    reason: "项目方案与建议书草稿，机主审批后按原文共享"
    confidence: high
  - pattern: "deliverables/drafts/**"
    zone: AMBER
    category: "deliverable"
    reason: "未定稿交付物，可能含客户信息与内部批注"
    confidence: medium
  - pattern: "finance/**"
    zone: AMBER
    category: "finance"
    reason: "报价、预算与成本测算草案"
    confidence: medium
overrides:
  - path: "marketing/public/case-study-alpha.md"
    zone: AMBER
    title: "客户案例（未获公开授权）"
    category: "marketing"
    wiki: ".clearlink/wiki/marketing-public-case-study-alpha-md.wiki.json"
    reason: "位于公开宣传目录，但客户公开授权未确认且初筛命中联系人邮箱，自动升密"
    confidence: high
  - path: "templates/internal-nda-template.md"
    zone: AMBER
    title: "内部 NDA 模板（含特殊条款）"
    category: "template"
    wiki: ".clearlink/wiki/templates-internal-nda-template-md.wiki.json"
    reason: "虽在模板目录，但属法务内部模板，含非公开条款"
    confidence: medium
  - path: "templates/org-roster-template.md"
    zone: AMBER
    title: "组织通讯录模板（含示例联系方式）"
    category: "template"
    wiki: ".clearlink/wiki/templates-org-roster-template-md.wiki.json"
    reason: "低置信度：模板目录初筛命中邮箱/手机号，需机主确认是否为虚构示例"
    confidence: low
```

**按需补充**：若存在 `hr/**`（除 `hr/payroll/**`）、`suppliers/**`、`meetings/**`，追加 `AMBER`（必须放在 RED 规则之后）；`board/**`、`ma/**`、`contracts/**` 不得降为 GREEN；客户提供的原始数据默认 `AMBER` 起，含个人信息/未授权数据时 `RED`。
**常见误判**：`templates/**` 不能整目录放 GREEN 而不看内容（模板里常残留真实客户名、电话、示例报价）；宣传材料中的客户 logo/案例也需授权确认。

---

## 5. Profile 之外（其他项目类型）

若项目不属于以上三类：
1. 按通用判定矩阵逐目录归类，仍保持 8~15 条 `rules` 与少量 `overrides`；
2. 通用强红自动锁定清单照常置顶；
3. 未覆盖目录保持 `UNCLASSIFIED`，在阶段 3 请机主确认后再补充；
4. 仍拿不准的文件一律 `AMBER` + `confidence: low` 并列入必看清单，绝不标 GREEN。
