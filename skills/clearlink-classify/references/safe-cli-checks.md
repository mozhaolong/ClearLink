# 安全只读命令行检查（阶段 0 盘点 + 阶段 1 初筛）

本文件提供**可直接复制执行**的只读命令，覆盖 Windows PowerShell 5.1 与 macOS/Linux Bash 两套环境。命令遵循三条原则：

1. **只读**：不创建/修改/删除/移动任何文件；只枚举路径、读取文件字节做内存计数，不写盘。
2. **不回显敏感原文**：特征扫描输出严格限定为 `相对路径 | 字节数 | 命中敏感类型数`（`path | size | hit_types_count`）；只统计“命中了几种类型”，**绝不打印匹配到的值、匹配行、上下文或文件正文**。
3. **强红不回读**：文件名命中强红/敏感词的文件，直接输出 `1` 并跳过正文读取；正文只用于非强红候选文件的存在性计数。

> 执行前先 `cd` 到项目根目录（或给脚本传项目根路径）。不要把项目内 `.env`、私钥等文件内容复制到命令行、聊天或报告中。
> 扫描结果只是确定性线索：**零命中 ≠ 安全**（全角数字、编码/加密、压缩包、图片、Office 文档、大文件未扫描都可能漏报），未覆盖项按 Fail-Closed 处理。

---

## 1. 统一输出契约与剪枝范围

### 1.1 输出格式

```text
相对路径 | 字节数 | 命中敏感类型数
```

- `path`：相对项目根的 POSIX 风格路径（`/` 分隔）。
- `size`：文件字节数。
- `hit_types_count`：命中的**敏感类型个数**（去重计数，不是出现次数）：
  - 文件名命中强红/敏感词时输出 `1`（且不读取正文）；
  - 正文命中 `private_key` / `api_key` / `id_card` / `bank_card` / `phone` / `email` 中的 N 类时输出 N。
- 未命中任何特征的文件不输出（零命中），可用下方「清单盘点」看全量统计。

### 1.2 自动忽略（剪枝）

- 忽略目录（任意层级同名目录）：`.git`、`node_modules`、`var`、`__pycache__`、`.venv`、`venv`、`dist`、`build`、`.idea`、`.vscode`、`.clearlink`。
- 跳过扩展名（视为二进制/非文本，不读正文）：
  `.png .jpg .jpeg .gif .webp .bmp .ico .pdf .zip .gz .tar .tgz .7z .rar .doc .docx .xls .xlsx .ppt .pptx .exe .dll .so .dylib .bin .class .jar .wasm .mp3 .mp4 .mov .avi .woff .woff2 .ttf .otf`
- 跳过 `size = 0` 或 `size > 10485760`（10 MB）的文件，以及正文含 NUL 字节的文件；这些文件**不得评 GREEN**，按 AMBER 或 `UNCLASSIFIED` 人工确认。
- 以上未扫描的二进制/超大文件若目录语义上可能敏感（数据库、压缩包、Office、图片截图），按 Fail-Closed 默认 AMBER（强红文件名仍按 RED）。

---

## 2. Windows PowerShell 5.1

> 兼容 Windows PowerShell 5.1（不使用 `??`、三元运算符、`-AsByteStream` 等 PowerShell 7 语法）。先 `cd` 到项目根目录，再整段粘贴到 PowerShell 窗口运行；若保存到**项目外**临时目录为 `.ps1`，可用 `powershell -NoProfile -ExecutionPolicy Bypass -File <脚本路径>` 运行。

### 2.1 清单盘点（阶段 0，零读正文）

```powershell
# === ClearLink 只读清单盘点（PowerShell 5.1）：只枚举目录/文件与扩展名，不打开任何文件内容 ===
$Root = (Get-Location).Path
$RootPrefix = $Root.TrimEnd([char[]]@('\','/')) + [System.IO.Path]::DirectorySeparatorChar
$SkipDir = '^(\.git|node_modules|var|__pycache__|\.venv|venv|dist|build|\.idea|\.vscode|\.clearlink)$'
$SkipExt = '\.(png|jpe?g|gif|webp|bmp|ico|pdf|zip|gz|tar|tgz|7z|rar|docx?|xlsx?|pptx?|exe|dll|so|dylib|bin|class|jar|wasm|mp3|mp4|mov|avi|woff2?|ttf|otf)$'

function Get-ClearLinkFiles {
    param([string]$StartDir)
    $stack = New-Object System.Collections.Stack
    $stack.Push($StartDir)
    while ($stack.Count -gt 0) {
        $cur = [string]$stack.Pop()
        try {
            foreach ($d in [System.IO.Directory]::GetDirectories($cur)) {
                $name = [System.IO.Path]::GetFileName($d)
                if ($name -notmatch $SkipDir) { $stack.Push($d) }
            }
            foreach ($f in [System.IO.Directory]::GetFiles($cur)) { Write-Output $f }
        } catch { }
    }
}

$all = @(Get-ClearLinkFiles -StartDir $Root)
$kept = @($all | Where-Object {
    $rel = $_.Substring($RootPrefix.Length).Replace('\','/')
    ($rel -notmatch $SkipExt)
})
Write-Output ("纳入分级文件数: {0}" -f $kept.Count)
Write-Output "扩展名分布 Top 15:"
$kept | ForEach-Object {
    $e = [System.IO.Path]::GetExtension($_).ToLowerInvariant()
    if ([string]::IsNullOrEmpty($e)) { "(无扩展名)" } else { $e }
} | Group-Object | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object {
    Write-Output ("  {0}: {1}" -f $_.Name, $_.Count)
}
Write-Output "顶层分布:"
$kept | ForEach-Object {
    $rel = $_.Substring($RootPrefix.Length).Replace('\','/')
    if ($rel.Contains('/')) { $rel.Split('/')[0] + '/' } else { '(根目录)' }
} | Group-Object | Sort-Object Count -Descending | ForEach-Object {
    Write-Output ("  {0}: {1}" -f $_.Name, $_.Count)
}
```

### 2.2 特征扫描（阶段 1，只输出 `path | size | hit_types_count`）

```powershell
# === ClearLink 只读特征扫描（PowerShell 5.1）===
# 只读、不写盘；输出严格为：相对路径 | 字节数 | 命中敏感类型数（不输出任何命中值或匹配行）
$Root = (Get-Location).Path
$MaxBytes = 10485760
$RootPrefix = $Root.TrimEnd([char[]]@('\','/')) + [System.IO.Path]::DirectorySeparatorChar
$SkipDir = '^(\.git|node_modules|var|__pycache__|\.venv|venv|dist|build|\.idea|\.vscode|\.clearlink)$'
$SkipExt = '\.(png|jpe?g|gif|webp|bmp|ico|pdf|zip|gz|tar|tgz|7z|rar|docx?|xlsx?|pptx?|exe|dll|so|dylib|bin|class|jar|wasm|mp3|mp4|mov|avi|woff2?|ttf|otf)$'

# 文件名强红/敏感词：命中即锁定 RED，只输出计数，不读取正文
$NameRed = '(^|/)\.env($|\.)|(^|/)[^/]*\.(pem|key|p12|pfx|jks|keystore|kdbx|ovpn|dump|sqlite|db|bak)$|(^|/)id_(rsa|ed25519|ecdsa)$|(^|/)(credentials|secrets)(\.|$)|(^|/)\.(npmrc|pypirc|netrc)$|绝密|机密|保密|薪资|工资|薪酬|奖金|绩效|专利交底书|标底|底价|并购|财报|未公开|身份证|银行卡|护照|受试者|伦理'

# 正文特征类型（每个类型只判断“是否存在”，不输出命中值）
$Types = [ordered]@{
    private_key = '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'
    api_key     = '(?i)(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|oc_sk_[A-Za-z0-9_-]{12,}|Bearer\s+[A-Za-z0-9._-]{16,}|api[_-]?key\s*[:=]\s*[A-Za-z0-9_-]{12,})'
    id_card     = '(?<![0-9])[1-9][0-9]{5}(19|20)[0-9]{2}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx](?![0-9])'
    bank_card   = '(?<![0-9])([0-9][ -]?){15,18}[0-9](?![0-9])'
    phone       = '(?<![0-9])(86[ -]?)?1[3-9][0-9]{9}(?![0-9])'
    email       = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
}

function Get-ClearLinkFiles {
    param([string]$StartDir)
    $stack = New-Object System.Collections.Stack
    $stack.Push($StartDir)
    while ($stack.Count -gt 0) {
        $cur = [string]$stack.Pop()
        try {
            foreach ($d in [System.IO.Directory]::GetDirectories($cur)) {
                $name = [System.IO.Path]::GetFileName($d)
                if ($name -notmatch $SkipDir) { $stack.Push($d) }
            }
            foreach ($f in [System.IO.Directory]::GetFiles($cur)) { Write-Output $f }
        } catch { }
    }
}

foreach ($full in @(Get-ClearLinkFiles -StartDir $Root)) {
    $rel = $full.Substring($RootPrefix.Length).Replace('\','/')
    if ($rel -match $SkipExt) { continue }
    $size = 0
    try { $size = (New-Object System.IO.FileInfo($full)).Length } catch { continue }
    if ($size -le 0 -or $size -gt $MaxBytes) { continue }

    # 1) 文件名/敏感词命中：不打开正文，直接输出计数 1
    if ($rel -match $NameRed) {
        Write-Output ("{0} | {1} | {2}" -f $rel, $size, 1)
        continue
    }

    # 2) 正文特征计数：只输出命中类型数，不输出任何匹配内容
    try {
        $bytes = [System.IO.File]::ReadAllBytes($full)
        $text  = [System.Text.Encoding]::UTF8.GetString($bytes)
    } catch { continue }
    if ($text.IndexOf([char]0) -ge 0) { continue }   # 含 NUL 视为二进制，跳过

    $hits = 0
    foreach ($t in $Types.Keys) {
        $pattern = [string]$Types[$t]
        if ([regex]::Matches($text, $pattern).Count -gt 0) { $hits++ }
    }
    if ($hits -gt 0) {
        Write-Output ("{0} | {1} | {2}" -f $rel, $size, $hits)
    }
}
```

---

## 3. macOS / Linux Bash

> 只用 POSIX 工具与 Bash 3.2 兼容语法（macOS 自带 bash 3.2 可运行）；不依赖 `jq`、`rg`、`python` 等可选工具。先 `cd` 到项目根目录，整段粘贴到终端（或保存到项目外临时目录执行 `bash <脚本路径> [项目根]`）。

### 3.1 清单盘点（阶段 0，零读正文）

```bash
#!/usr/bin/env bash
# === ClearLink 只读清单盘点（macOS / Linux Bash）：只枚举路径与扩展名，不读取文件内容 ===
set -u
ROOT="${1:-.}"
ROOT="$(cd "$ROOT" 2>/dev/null && pwd)" || { echo "无法进入项目根目录" >&2; exit 2; }
ROOT_PREFIX="$ROOT/"
[ "$ROOT" = "/" ] && ROOT_PREFIX="/"

list_files() {
  find "$ROOT" \( -type d \( \
      -name .git -o -name node_modules -o -name var -o -name __pycache__ \
      -o -name .venv -o -name venv -o -name dist -o -name build \
      -o -name .idea -o -name .vscode -o -name .clearlink \
    \) -prune \) -o -type f -print 2>/dev/null
}

echo "纳入分级文件数: $(list_files | wc -l | tr -d '[:space:]')"
echo "扩展名分布 Top 15:"
list_files | while IFS= read -r f; do
  b="${f##*/}"
  case "$b" in
    *.*) printf '%s\n' "${b##*.}" | tr 'A-Z' 'a-z' ;;
    *) echo "(无扩展名)" ;;
  esac
done | sort | uniq -c | sort -rn | head -15
echo "顶层分布:"
list_files | while IFS= read -r f; do
  rel="${f#"$ROOT_PREFIX"}"
  case "$rel" in
    */*) printf '%s/\n' "${rel%%/*}" ;;
    *) echo "(根目录)" ;;
  esac
done | sort | uniq -c | sort -rn
```

### 3.2 特征扫描（阶段 1，只输出 `path | size | hit_types_count`）

```bash
#!/usr/bin/env bash
# === ClearLink 只读特征扫描（macOS / Linux Bash）===
# 只读、不写盘；输出严格为：相对路径 | 字节数 | 命中敏感类型数（不输出命中值或匹配行）
set -u
ROOT="${1:-.}"
ROOT="$(cd "$ROOT" 2>/dev/null && pwd)" || { echo "无法进入项目根目录" >&2; exit 2; }
ROOT_PREFIX="$ROOT/"
[ "$ROOT" = "/" ] && ROOT_PREFIX="/"
MAX_BYTES="${MAX_BYTES:-10485760}"

SKIP_EXT_RE='\.(png|jpe?g|gif|webp|bmp|ico|pdf|zip|gz|tar|tgz|7z|rar|docx?|xlsx?|pptx?|exe|dll|so|dylib|bin|class|jar|wasm|mp3|mp4|mov|avi|woff2?|ttf|otf)$'
# 文件名强红/敏感词：命中即锁定 RED，只输出计数，不读取正文
NAME_RED_RE='(^|/)\.env($|\.)|(^|/)[^/]*\.(pem|key|p12|pfx|jks|keystore|kdbx|ovpn|dump|sqlite|db|bak)$|(^|/)id_(rsa|ed25519|ecdsa)$|(^|/)(credentials|secrets)(\.|$)|(^|/)\.(npmrc|pypirc|netrc)$|绝密|机密|保密|薪资|工资|薪酬|奖金|绩效|专利交底书|标底|底价|并购|财报|未公开|身份证|银行卡|护照|受试者|伦理'

# 正文特征类型（ERE）；每个类型只做存在性判断，绝不打印命中行
TYPE_NAMES=(private_key api_key id_card bank_card phone email)
TYPE_PATTERNS=(
  '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'
  '(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|oc_sk_[A-Za-z0-9_-]{12,}|[Bb]earer[[:space:]]+[A-Za-z0-9._-]{16,}|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy][[:space:]]*[:=][[:space:]]*[A-Za-z0-9_-]{12,})'
  '(^|[^0-9])[1-9][0-9]{5}(19|20)[0-9]{2}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx]([^0-9]|$)'
  '(^|[^0-9])([0-9][ -]?){15,18}[0-9]([^0-9]|$)'
  '(^|[^0-9])(86[ -]?)?1[3-9][0-9]{9}([^0-9]|$)'
  '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
)

# 剪枝：不进入忽略目录，不枚举构建产物
find "$ROOT" \( -type d \( \
    -name .git -o -name node_modules -o -name var -o -name __pycache__ \
    -o -name .venv -o -name venv -o -name dist -o -name build \
    -o -name .idea -o -name .vscode -o -name .clearlink \
  \) -prune \) -o -type f -print 2>/dev/null | while IFS= read -r f; do
  rel="${f#"$ROOT_PREFIX"}"
  printf '%s' "$rel" | LC_ALL=C grep -Eiq "$SKIP_EXT_RE" && continue

  size="$(wc -c < "$f" 2>/dev/null | tr -d '[:space:]')"
  [ -n "$size" ] || continue
  [ "$size" -gt 0 ] || continue
  [ "$size" -le "$MAX_BYTES" ] || continue

  # 1) 文件名/敏感词命中：直接输出计数 1，不读取正文
  if printf '%s' "$rel" | LC_ALL=C grep -Eq "$NAME_RED_RE" 2>/dev/null; then
    printf '%s | %s | 1\n' "$rel" "$size"
    continue
  fi

  # 2) 正文特征计数：grep -q 只返回真假，不输出匹配内容
  hits=0
  i=0
  while [ "$i" -lt "${#TYPE_NAMES[@]}" ]; do
    if LC_ALL=C grep -IqE -- "${TYPE_PATTERNS[$i]}" "$f" 2>/dev/null; then
      hits=$((hits + 1))
    fi
    i=$((i + 1))
  done
  if [ "$hits" -gt 0 ]; then
    printf '%s | %s | %s\n' "$rel" "$size" "$hits"
  fi
done
```

---

## 4. 结果判读与分区动作

| 输出情况 | 含义 | 必须采取的动作 |
| --- | --- | --- |
| 文件名命中（`hit_types_count = 1`，脚本已跳过正文） | 命中 `.env*`、`*.pem`、`*.key`、`id_rsa`、`*.dump`、敏感词等强红 | **直接锁定 `RED`**，标记 `NEVER_READ`，**禁止 Agent 读取正文**；只有机主在阶段 3 明确确认后才可降为 `AMBER`（绝不可 GREEN），并记录 `reason` 与 `confidence` |
| 正文命中含 `private_key` 或 `api_key` 类型 | 疑似私钥块/API Key/令牌 | 默认锁定 `RED`，不读取正文；机主确认是测试虚构值后最多降为 `AMBER`（附 `overrides` 与理由），绝不标 GREEN |
| 正文仅命中 `id_card` / `bank_card` / `phone` / `email` | PII 类命中 | **不得评 GREEN**；位于公开目录自动升密为 `AMBER`（写入 `overrides`）；若属薪资/人事/受试者/合同类目录按 RED 规则处理 |
| 未出现在输出中 | 零命中，或文件被跳过（二进制扩展名/超大/含 NUL/空文件） | 零命中也只是“可继续评估”，仍按目录语义与机主确认；被跳过的文件默认 `AMBER` 或 `UNCLASSIFIED`，不得标 GREEN |
| 多文件同名目录被忽略 | 命中剪枝列表（`.git`、`node_modules`、`dist` 等） | 不属于业务资料，写入 `zones.yaml` 的 `ignore`，不参与分级 |

补充说明：

- 脚本按“类型是否存在”计数：例如同一文件同时命中 `phone` 与 `email`，输出 `2`；不统计出现次数。
- 文件名/敏感词命中的输出恒为 `1`（可能是文件模式与敏感词同时命中，仍只表示“强红候选”）。
- 正则覆盖常见 ASCII 形态；**全角数字、零宽字符、编码/加密文本、压缩包、OCR 图片不在覆盖范围**。发现疑似敏感但未命中的文件时，按 Fail-Closed 判 `AMBER` 并请机主人工确认。
- 扫描命令不写任何文件、不调用网络、不执行项目内脚本；它是纯只读检查，不替代阶段 3 的机主确认。
- 若命令输出中出现任何疑似敏感原文字样（正常不应出现），立即停止、不要复述或写入报告，并告知机主更换/检查扫描环境。
