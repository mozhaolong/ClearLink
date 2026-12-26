# `.clearlink/zones.yaml` 规范（v1）

本文件是 `clearlink-classify` 与 ClearLink 分区加载器之间的**唯一契约**。加载器按本规范读取 `<项目根>/.clearlink/zones.yaml`，把相对路径映射为 ClearLink 分区（`GREEN` / `AMBER` / `RED`），未匹配项落入 `UNCLASSIFIED`（拒绝公开）。Schema 与 ClearLink 加载器 v1 保持 100% 一致，禁止私自增删字段。

## 1. 存放位置与书写约定

- 位置：`<项目根>/.clearlink/zones.yaml`；同一目录下的 `.clearlink/wiki/` 存放 Wiki 草稿。
- 编码：UTF-8（无 BOM 亦可），LF 换行。
- YAML 子集：只使用**块状映射、块状列表、字符串、整数**；不使用锚点/别名（`&` `*`）、标签（`!!`）、多文档分隔（`---`）、自定义类型或注释依赖。模式含 `*`、`?`、`[`、`{` 等字符时必须加双引号。
- 路径写法：一律使用**相对项目根目录的 POSIX 风格路径**（`/` 分隔，不带前导 `./` 或 `/`，不使用 `..` 越出项目根，不写 Windows 反斜杠 `\`）。
- `.clearlink/` 是工具元数据目录，不属于业务文件，也不参与分区。

## 2. 顶层结构与字段表

```yaml
version: 1
project: "项目名称"
owner:
  id: "alice"
  display_name: "Alice"
  role: owner
  org: "组织或团队"
  clearance: AMBER
defaults:
  unmatched_zone: "UNCLASSIFIED"
  wiki_dir: ".clearlink/wiki"
ignore:
  - ".git/**"
rules:
  - pattern: "**/.env*"
    zone: RED
    category: "secret"
    reason: "可能含真实凭据的强红文件"
    confidence: high
overrides:
  - path: "docs/public/field-contacts.md"
    zone: AMBER
    title: "观测站联系人表"
    category: "internal-doc"
    wiki: ".clearlink/wiki/docs-public-field-contacts-md.wiki.json"
    allowed_purposes:
      - "近岸赤潮联合研究"
    reason: "公开目录中初筛命中邮箱/手机号，自动升密"
    confidence: high
```

### 2.1 顶层字段

| 字段 | 类型 | 必填 | 约束与说明 |
| --- | --- | --- | --- |
| `version` | 整数 | 是 | 必须为 `1`。 |
| `project` | 字符串 | 是 | 项目名称/标识，1~200 字符；仅作展示与审计标识。 |
| `owner` | 映射 | 是 | 机主身份，子字段见 2.2。 |
| `defaults` | 映射 | 是 | 默认值，子字段见 2.3。 |
| `ignore` | 字符串列表 | 是 | Glob 列表，可为 `[]`；命中即完全忽略（不参与任何分区）。 |
| `rules` | 映射列表 | 是 | 目录/Glob 批量规则，可为 `[]`（推荐 8~15 条）；**自上而下首次命中生效**。 |
| `overrides` | 映射列表 | 是 | 精确路径例外，可为 `[]`；优先级高于 `rules`，低于 `ignore`。 |

### 2.2 `owner` 子字段

| 字段 | 类型 | 必填 | 约束与说明 |
| --- | --- | --- | --- |
| `id` | 字符串 | 是 | 机主在 ClearLink 中的用户 ID（如 `alice`）。 |
| `display_name` | 字符串 | 是 | 展示名。 |
| `role` | 字符串 | 是 | 用户角色枚举，推荐 `owner`（允许 `owner` / `admin`）。 |
| `org` | 字符串 | 是 | 所属组织/团队；未知时填 `"未指定"`。 |
| `clearance` | 枚举 | 是 | `GREEN` / `AMBER` / `RED`，机主通常为 `AMBER` 或更高；决定该机主账号的密级许可。 |

### 2.3 `defaults` 子字段

| 字段 | 类型 | 必填 | 约束与说明 |
| --- | --- | --- | --- |
| `unmatched_zone` | 枚举 | 是 | **必须为 `"UNCLASSIFIED"`**（fail-closed：未命中规则的新增文件默认不公开、拒绝直读，须重新分级）。 |
| `wiki_dir` | 字符串 | 是 | Wiki 草稿目录，固定为 `".clearlink/wiki"`。 |

### 2.4 `rules[]` 条目

| 字段 | 类型 | 必填 | 约束与说明 |
| --- | --- | --- | --- |
| `pattern` | 字符串 | 是 | Glob 模式（语义见第 3 节），匹配相对项目根的路径。 |
| `zone` | 枚举 | 是 | `GREEN` / `AMBER` / `RED`（不能是 `UNCLASSIFIED`）。 |
| `category` | 字符串 | 否 | 资源分类标签，≤80 字符（如 `public-doc`、`source-code`、`research-data`、`finance`、`hr`、`secret`）。 |
| `allowed_purposes` | 字符串列表 | 否 | 允许的申请用途白名单，≤20 项、每项 ≤200 字符；空列表/省略表示不限制用途。 |
| `reason` | 字符串 | 是 | 人类可读分级理由（不得写入敏感原文值）。 |
| `confidence` | 枚举 | 是 | `high` / `medium` / `low`。`low` 必须进入机主“必看清单”。 |

### 2.5 `overrides[]` 条目

| 字段 | 类型 | 必填 | 约束与说明 |
| --- | --- | --- | --- |
| `path` | 字符串 | 是 | 精确相对路径（**精确字符串匹配，不支持 Glob**），如 `docs/public/field-contacts.md`。 |
| `zone` | 枚举 | 是 | `GREEN` / `AMBER` / `RED`。 |
| `title` | 字符串 | 否 | 资源标题，≤200 字符；省略时加载器回退为文件名。 |
| `category` | 字符串 | 否 | 资源分类标签，≤80 字符。 |
| `wiki` | 字符串 | 否 | Wiki 草稿相对路径（`.clearlink/wiki/<safe-id>.wiki.json`）；**仅 `AMBER` 可填写**，`GREEN`/`RED` 必须省略。 |
| `allowed_purposes` | 字符串列表 | 否 | 同 `rules[].allowed_purposes`；覆盖 `rules` 中的同名字段。 |
| `reason` | 字符串 | 是 | 人类可读例外理由（不得写入敏感原文值）。 |
| `confidence` | 枚举 | 是 | `high` / `medium` / `low`。 |

## 3. Glob 语义

加载器对 `ignore[].pattern` 与 `rules[].pattern` 按下列规则匹配相对路径：

- `*`：匹配**单个路径段内**的任意字符（不含 `/`，可匹配点文件如 `.env`）。
- `?`：匹配单个路径段内的任意 1 个字符（不含 `/`）。
- `**`：匹配**零个或多个**完整路径段；只能作为独立路径段出现（`**/` 或 `/**`）。
  - `**/foo.md` 同时匹配根目录的 `foo.md` 与 `a/b/foo.md`；
  - `src/**` 匹配 `src` 下任意层级的文件；
  - `**/.env*` 匹配任意层级（含根目录）的 `.env`、`.env.local` 等。
- 模式必须匹配完整相对路径，不能只匹配文件名片段（需要跨目录时用 `**/` 前缀）。
- 匹配按路径字符串进行（`/` 分隔）；建议规则大小写与磁盘实际路径一致，避免跨平台歧义。
- `overrides[].path` 不做 Glob 解析，只做精确路径相等匹配。

## 4. 匹配优先级（铁律）

```text
ignore（命中即完全忽略，不进入任何分区、不参与后续匹配）
  > overrides（精确相对路径，最高分类优先级）
  > rules（按列表顺序自上而下，首次命中即生效）
  > defaults.unmatched_zone（必须为 UNCLASSIFIED，拒绝公开）
```

说明与推论：
1. 若某路径命中 `ignore`，即使同时存在同名 `overrides` 条目，也按忽略处理（不会进入 ClearLink 资源目录）。
2. `overrides` 可以覆盖 `rules`：用于“公开目录里的敏感文件自动升密”或“强红文件经机主确认后降为 AMBER”等少数例外；**绝不能用来把强红规则批量放松为 GREEN**。
3. `rules` 是**首次命中**而非“最优命中”：宽泛规则如果排在强红规则之前，会吞掉敏感文件。因此：
   - 强红规则（`.env*`、`*.pem`、`*.key`、`id_rsa`、`secrets/**` 等）必须放在 `rules` 列表最前面；
   - 窄目录规则放在宽目录规则之前（如 `docs/public/**` 在 `docs/**` 之前；`docs/**` 在 `**/*` 之前）。
4. `rules` 与 `overrides` 都不应命中 `.clearlink/**`；该目录须写入 `ignore`。
5. `GREEN` 文件若初筛命中任何敏感类型（邮箱/手机号/身份证/银行卡/API Key/私钥等），必须通过 `overrides` 升密为 `AMBER`（密钥/私钥类为 `RED`），不得保留 GREEN。

## 5. 分区语义速查

| zone | 含义 | ClearLink 行为（当前规则） |
| --- | --- | --- |
| `GREEN` | 自由区（公开/低敏） | 成员 Agent 可直接读取，无需审批。 |
| `AMBER` | 机主审批区（中敏） | 目录只展示元数据与 Wiki 摘要；请求方先读 Wiki → 一次性批量申请 → 机主一次性审批（批准后按原文发放，默认 7 天有效、不限次数，内容修改后仍有效）；发布 Wiki 前申请会被阻断。 |
| `RED` | 企业审批区（高敏） | 默认不进入普通目录，本地阻断走公司审批占位；机主可在审批台选择人工审批或通行模式（以当前 ClearLink 版本为准）；本 Skill 只分级、不放行。 |
| `UNCLASSIFIED` | 未分级 | 仅作为 `defaults.unmatched_zone` 兜底值，不是合法 `rules`/`overrides` 目标；加载器按拒绝公开处理，需重新走分级。 |

## 6. `<safe-id>` 与 Wiki 草稿路径约定

- AMBER 文件的 Wiki 草稿固定放在 `.clearlink/wiki/<safe-id>.wiki.json`。
- `<safe-id>` 由资源相对路径确定性生成：
  1. 相对路径转为 POSIX 风格并转小写；
  2. 将所有非 `[a-z0-9]` 的连续字符合并替换为单个 `-`；
  3. 去掉首尾 `-`；
  4. 截断到 64 字符；
  5. 若清洗结果为空或可能与其他路径冲突（如含中文/非 ASCII 路径），使用 `<safe-id>-<sha256(相对路径)前8位>.wiki.json`（`<safe-id>` 为空时取 `item`，哈希取 SHA-256 十六进制前 8 位）。
- 示例：
  - `docs/public/field-contacts.md` → `docs-public-field-contacts-md`
  - `src/coastal_alert.py` → `src-coastal-alert-py`
  - `.env.example` → `env-example`
  - `docs/中文报告.md` → `<safe-id>-<sha256前8位>.wiki.json`（清洗后无可用 ASCII slug，按冲突消解命名）
- 加载器解析 AMBER 的 Wiki 路径时：若 `overrides[].wiki` 显式提供则以其为准；否则按上述 `<safe-id>` 约定自动发现 `.clearlink/wiki/<safe-id>.wiki.json`（含上述冲突消解命名）。`rules` 批量命中的 AMBER 文件只需按该约定放置草稿，加载器会自动匹配，**不需要**把每个 AMBER 文件都写进 `overrides`；仅当需要自定义非默认 Wiki 路径、自定义 `title` 或单文件覆盖分区时才使用 `overrides[].wiki`。该命名规则与 `zones.py` 加载器自动发现候选完全对齐。
- Wiki JSON 只包含 6 个字段：`abstract`（10~800 字）、`topics`（0~12 项，每项 ≤60 字）、`entities`（0~20 项，每项 ≤80 字）、`highlights`（0~10 项，每项 ≤300 字）、`suggested_questions`（0~8 项，每项 ≤200 字）、`generated_by`（≤80 字）；全部文本总长 ≤4000 字符；**严禁包含手机号/邮箱/身份证/银行卡/API Key/私钥等敏感值**。`wiki_version`、`updated_at`、`updated_by` 由 ClearLink 发布时生成，草稿不要填写。
- 草稿文件只是给机主抽检的产出；须由机主通过 ClearLink 导入/发布（如 `clearlink_publish_wiki`）后，`wiki_version >= 1` 才可接受 AMBER 申请。

## 7. 完整可用示例

以下示例可直接作为海洋遥感联合研究项目的 `.clearlink/zones.yaml` 起点（替换 `owner` 信息后使用）：

```yaml
version: 1
project: "近岸赤潮联合研究资料库"
owner:
  id: "alice"
  display_name: "Alice（项目机主）"
  role: owner
  org: "海洋遥感课题组"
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
    reason: "已对外公开的说明与图件（逐文件初筛零命中；有命中者走 overrides 升密）"
    confidence: high
  - pattern: "docs/internal/**"
    zone: AMBER
    category: "internal-doc"
    allowed_purposes:
      - "近岸赤潮联合研究"
    reason: "内部方案/报告草稿，机主审批后按原文释放"
    confidence: high
  - pattern: "papers/drafts/**"
    zone: AMBER
    category: "research-draft"
    allowed_purposes:
      - "近岸赤潮联合研究"
      - "项目联合评审"
    reason: "未发表论文草稿与图表"
    confidence: high
  - pattern: "data/processed/**"
    zone: AMBER
    category: "research-data"
    reason: "整理后的科研数据，含未公开观测结果"
    confidence: medium
  - pattern: "data/raw/**"
    zone: AMBER
    category: "research-data"
    reason: "原始观测数据，可能含站点/人员信息，需机主复核"
    confidence: low
  - pattern: "finance/**"
    zone: AMBER
    category: "finance"
    allowed_purposes:
      - "项目联合评审"
    reason: "预算与经费草案"
    confidence: medium
  - pattern: "src/**"
    zone: GREEN
    category: "source-code"
    reason: "已确定对外开源的脚本源码（命中敏感内容者由 overrides 升密）"
    confidence: medium
overrides:
  - path: "docs/public/field-contacts.md"
    zone: AMBER
    title: "观测站联系人表"
    category: "internal-doc"
    wiki: ".clearlink/wiki/docs-public-field-contacts-md.wiki.json"
    allowed_purposes:
      - "近岸赤潮联合研究"
    reason: "位于公开目录，但初筛命中邮箱/手机号，按 fail-closed 自动升密为 AMBER"
    confidence: high
  - path: "src/coastal_alert.py"
    zone: AMBER
    title: "近岸赤潮预警核心算法"
    category: "source-code"
    wiki: ".clearlink/wiki/src-coastal-alert-py.wiki.json"
    reason: "含未公开核心算法，不随公开源码目录直接共享"
    confidence: medium
  - path: "data/raw/tide_gauge.csv"
    zone: AMBER
    title: "潮位计原始观测记录"
    category: "research-data"
    wiki: ".clearlink/wiki/data-raw-tide-gauge-csv.wiki.json"
    reason: "低置信度：初筛命中站点联系人邮箱，需机主复核"
    confidence: low
```

> 注意：示例中 `scripts/`、`tests/` 等未列出的目录会落入 `UNCLASSIFIED`（拒绝公开），需要机主确认后再补充规则或覆盖，这是有意的 fail-closed 行为。

## 8. 常见错误

| 错误写法 | 后果 | 正确做法 |
| --- | --- | --- |
| 把强红规则排在 `src/**` 后面 | `src/.env` 先命中 GREEN，密钥文件被误公开 | 强红规则始终置顶 |
| 把 `defaults.unmatched_zone` 改为 `GREEN` | 新增文件未经审查即公开 | 固定 `"UNCLASSIFIED"` |
| 用 `overrides[].path` 写 `docs/**/*.md` | 加载器按精确路径匹配，无法生效 | 批量用 `rules[].pattern`，单文件用精确 `path` |
| 给 GREEN/RED 写 `wiki` 字段 | 与 Wiki 仅服务 AMBER 的规则冲突 | 仅 AMBER 填 `wiki` |
| 在 `reason` 里写“命中 sk-xxxx 或 138xxxx” | 敏感值写入映射文件 | 只写“命中 API Key 形态/手机号形态（计数）” |
| 路径写成 `docs\\public\\a.md` 或 `./docs/a.md` | 与加载器 POSIX 相对路径不匹配 | 统一 `/` 分隔、无 `./` 前缀 |
