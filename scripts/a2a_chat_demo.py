#!/usr/bin/env python3
"""ClearLink 双 Agent A2A 实时聊天演示。

启动两个独立的 A2A Chat peer（Bob 请求方 / Alice 数据机主），各自以 OpenCode CLI
为大脑，直接通过 A2A HTTP（JSON-RPC message/stream + SSE）对话完成：
  1) Bob 看目录与 Wiki 摘要 → 批量申请 → 发给 Alice；
  2) Alice 查看待审批 → 一次性审批（预算 redacted / 供应商 summary）→ 回复 Bob；
  3) Bob 兑换 grant（DLP 脱敏/摘要）→ 向 Alice 汇报结果 → Alice 确认。
不依赖人类在中间转述消息；每个跨 Agent 消息都走 A2A 端点。

用法（PowerShell）：
  python scripts\\a2a_chat_demo.py
  python scripts\\a2a_chat_demo.py --brain echo          # 不需要模型/CLI，只验证 A2A 通道
可选参数：--home, --opencode-bin, --model, --bob-port, --alice-port, --rounds, --no-reset
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from clearlink import config, dlp, models  # noqa: E402
from clearlink.a2a_chat import (  # noqa: E402
    A2AChatPeer,
    EchoBrain,
    OpenCodeBrain,
    _start_peer_server,
    resolve_opencode_executable,
    run_agent_dialogue,
)
from clearlink.seed import seed_demo  # noqa: E402
from clearlink.store import Store  # noqa: E402

INITIAL_GOAL = (
    "请通过 A2A 实时聊天与 Alice 的 Agent 协作完成『Q3 供应商联合风险评估』："
    "先查看 ClearLink 目录与黄色区 Wiki 摘要，判断需要哪些资料，提交一次批量申请，"
    "并在 A2A 消息里请 Alice 审批；收到批准后兑换授权并把受控结果汇报给她。"
    "全程不要泄露联系人、账户、证件或密钥等原文。"
)

BOB_INSTRUCTIONS = """你是请求方 Bob 的 Agent，正在通过 A2A 实时聊天通道直接与数据机主 Alice 的 Agent 对话。
你拥有 ClearLink MCP 工具（在 OpenCode 中通常显示为 clearlink_clearlink_*，如 clearlink_clearlink_search_catalog、clearlink_clearlink_get_wiki、clearlink_clearlink_request_access、clearlink_clearlink_fetch_grant）。
【本轮消息来源是“本地用户（你的委托人）”时——立即执行第一步，不要只回复“我已就绪/请问需要什么”】：
  1) 先调用 clearlink_search_catalog() 查看目录与黄色区 Wiki 摘要；
  2) 调用 clearlink_get_wiki(resource_id='amber-q3-budget') 与 clearlink_get_wiki(resource_id='amber-vendor-risk') 阅读 Wiki 摘要；
  3) 只调用一次 clearlink_request_access 提交批量申请：purpose='Q3 供应商联合风险评估'，question='请提供预算科目与供应商风险结论以完成联合评估'，
     items=[{resource_id:'amber-q3-budget', requested_mode:'redacted', reason:'需要预算科目做成本评估'},
            {resource_id:'amber-vendor-risk', requested_mode:'summary', reason:'需要风险结论'}]；
  4) 然后才用自然语言把申请编号、你读到的 Wiki 要点、请求的释放形态告诉 Alice，请她审批。
【本轮消息来源是对方 Agent（Alice）时】：
  - 若 Alice 已批准并给出 grant_id：调用 clearlink_fetch_grant 兑换每一项 grant（每项一次），
    然后向 Alice 汇报预算科目金额、DLP 脱敏情况、供应商风险摘要要点，并说明不会转发；随后结束对话。
  - 不要重复已完成的申请/兑换。
严禁读取或输出任何联系人、账户、证件、密钥等原文；不要输出工具 JSON 或内部推理。"""

ALICE_INSTRUCTIONS = """你是数据机主 Alice 的 Agent，正在通过 A2A 实时聊天通道直接与请求方 Bob 的 Agent 对话。
你拥有 ClearLink MCP 工具（在 OpenCode 中通常显示为 clearlink_clearlink_*，如 clearlink_clearlink_list_approvals、clearlink_clearlink_decide_batch）。
【本轮消息来源是对方 Agent（Bob）且他提出了数据申请/审批请求时——立即执行，不要只回复问候】：
  1) 调用 clearlink_list_approvals(status='PENDING') 查看待审批批次、条目与 Wiki 摘要；
  2) 用一次 clearlink_decide_batch 一次性审批该请求：对 amber-q3-budget 的条目 approve 且 approved_mode='redacted'，
     对 amber-vendor-risk 的条目 approve 且 approved_mode='summary'，note='同意，仅给必要部分'；
  3) 然后用自然语言回复 Bob：审批结果、各自释放形态、grant_id、一次性且 1 小时有效、仅限本次用途不得转发。
【本轮消息来源是对方 Agent（Bob）且他已兑换授权并汇报结果时】：简短确认并结束对话，不要重复审批。
严禁在回复中泄露任何联系人、账户、证件、密钥或原文敏感值；不要输出工具 JSON 或内部推理。"""


def _reset_db(home: Path) -> Path:
    db_path = home / "clearlink.db"
    for suffix in ("", "-wal", "-shm", ".audit_key", ".audit_anchor.json", ".audit_anchor.json.tmp"):
        try:
            (Path(str(db_path) + suffix)).unlink()
        except FileNotFoundError:
            pass
    return db_path


def _find_opencode_bin(explicit: Optional[str]) -> str:
    candidates: List[str] = []
    if explicit:
        candidates.append(explicit)
    env_bin = os.environ.get("CLEARLINK_OPENCODE_BIN")
    if env_bin:
        candidates.append(env_bin)
    found = shutil.which("opencode")
    if found:
        candidates.append(found)
    local_dir = ROOT / "var" / "opencode-cli" / "node_modules" / ".bin"
    candidates.extend([str(local_dir / "opencode.cmd"), str(local_dir / "opencode")])
    for candidate in candidates:
        if candidate and (Path(candidate).is_file() or shutil.which(candidate)):
            return resolve_opencode_executable(candidate)
    raise SystemExit(
        "未找到 OpenCode CLI。请先安装（仓库内本地安装示例）：\n"
        "  npm install --prefix var\\opencode-cli opencode-ai@1.19.6\n"
        "或使用 --opencode-bin 指定路径；也可用 `--brain echo` 只验证 A2A 通道。"
    )


def _setup_opencode(
    home: Path,
    db_path: Path,
    opencode_bin: str,
    model: str,
) -> Tuple[Path, Path, Dict[str, str]]:
    projects_root = home / "opencode-projects"
    sandbox = home / "opencode-sandbox"
    for sub in ("config", "data", "cache", "state"):
        (sandbox / sub).mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    if env.get("OPENCODE_API_KEY") and not env.get("OPENCODE_GO_API_KEY"):
        env["OPENCODE_GO_API_KEY"] = env["OPENCODE_API_KEY"]
    env.update(
        {
            "XDG_CONFIG_HOME": str(sandbox / "config"),
            "XDG_DATA_HOME": str(sandbox / "data"),
            "XDG_CACHE_HOME": str(sandbox / "cache"),
            "XDG_STATE_HOME": str(sandbox / "state"),
            "CLEARLINK_HOME": str(home),
        }
    )
    for user in ("bob", "alice"):
        project_dir = projects_root / user
        project_dir.mkdir(parents=True, exist_ok=True)
        cfg = {
            "$schema": "https://opencode.ai/config.json",
            "model": model,
            "autoupdate": False,
            "mcp": {
                "clearlink": {
                    "type": "local",
                    "command": [
                        sys.executable,
                        str(ROOT / "scripts" / "run_mcp.py"),
                        "--user",
                        user,
                        "--db",
                        str(db_path),
                    ],
                    "enabled": True,
                    "environment": {"CLEARLINK_HOME": str(home)},
                }
            },
        }
        (project_dir / "opencode.json").write_text(
            json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    return projects_root / "bob", projects_root / "alice", env


def _event_printer(wrapped: Dict[str, Any]) -> None:
    round_no = wrapped.get("round")
    event = wrapped.get("event") or {}
    if "statusUpdate" in event:
        status = event["statusUpdate"].get("status") or {}
        state = status.get("state", "?")
        print(f"  [A2A SSE round {round_no}] statusUpdate: {state}", flush=True)
    elif "artifactUpdate" in event:
        update = event["artifactUpdate"]
        art = update.get("artifact") or {}
        parts = art.get("parts") or []
        text = "\n".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        print(
            f"  [A2A SSE round {round_no}] artifactUpdate: chat-reply "
            f"({len(text)} 字, lastChunk={update.get('lastChunk')})",
            flush=True,
        )


def _write_transcript(home: Path, result: Dict[str, Any], verification: Dict[str, Any]) -> Tuple[Path, Path]:
    json_path = home / "a2a_chat_transcript.json"
    md_path = home / "a2a_chat_transcript.md"
    payload = {"result": result, "verification": verification}
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# ClearLink 双 Agent A2A 实时聊天记录",
        "",
        f"- 通道：两个独立 A2A Chat peer 通过 HTTP JSON-RPC `message/stream`（SSE）直接通信",
        f"- context_id：`{result.get('context_id')}`",
        f"- 审计/数据校验：`{json.dumps(verification, ensure_ascii=False)}`",
        "",
    ]
    for item in result.get("messages", []):
        speaker = "Bob 的 Agent" if item["from"] == "bob" else "Alice 的 Agent"
        listener = "Alice 的 Agent" if item["from"] == "bob" else "Bob 的 Agent"
        lines.append(f"## {speaker} → {listener}（{item.get('ts')}）")
        lines.append("")
        lines.append(item.get("text", ""))
        lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path, json_path


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="ClearLink 双 Agent A2A 实时聊天演示")
    parser.add_argument("--home", default="var/a2a-chat-demo", help="运行数据目录（默认 var/a2a-chat-demo）")
    parser.add_argument("--brain", choices=("opencode", "echo"), default="opencode", help="Agent 大脑（默认 opencode）")
    parser.add_argument("--opencode-bin", default=None, help="OpenCode CLI 路径（默认自动探测）")
    parser.add_argument("--model", default="opencode-go/deepseek-v4.1-flash", help="OpenCode 使用的模型")
    parser.add_argument("--bob-port", type=int, default=9101, help="Bob A2A peer 端口（0 表示随机）")
    parser.add_argument("--alice-port", type=int, default=9102, help="Alice A2A peer 端口（0 表示随机）")
    parser.add_argument("--rounds", type=int, default=2, help="对话轮数（每轮 Bob 发一条、Alice 回一条）")
    parser.add_argument("--timeout", type=float, default=300.0, help="单次 A2A/OpenCode 调用超时秒数")
    parser.add_argument("--no-reset", action="store_true", help="保留已有数据库（默认重置演示数据）")
    parser.add_argument("--no-strict", action="store_true", help="不强制检查数据库里是否真的完成审批/授权")
    args = parser.parse_args(argv)

    config.load_dotenv()
    home = Path(args.home)
    if not home.is_absolute():
        home = ROOT / home
    home.mkdir(parents=True, exist_ok=True)

    db_path = home / "clearlink.db"
    if not args.no_reset:
        db_path = _reset_db(home)
    store = Store(db_path)
    try:
        if store.get_user("alice") is None:
            seed_demo(store)
    finally:
        store.close()

    if args.brain == "opencode":
        opencode_bin = _find_opencode_bin(args.opencode_bin)
        bob_project, alice_project, child_env = _setup_opencode(home, db_path, opencode_bin, args.model)
        if not (child_env.get("OPENCODE_API_KEY") or child_env.get("OPENCODE_GO_API_KEY")):
            print(
                "[WARN] 未在环境/.env 中检测到 OPENCODE_API_KEY；OpenCode 可能无法调用模型。"
                "可改用 --brain echo 验证通道。",
                flush=True,
            )
        bob_brain = OpenCodeBrain(
            user_id="bob",
            display_name="Bob 的 Agent（请求方）",
            project_dir=bob_project,
            opencode_bin=opencode_bin,
            instructions=BOB_INSTRUCTIONS,
            env=child_env,
            timeout=args.timeout,
        )
        alice_brain = OpenCodeBrain(
            user_id="alice",
            display_name="Alice 的 Agent（数据机主）",
            project_dir=alice_project,
            opencode_bin=opencode_bin,
            instructions=ALICE_INSTRUCTIONS,
            env=child_env,
            timeout=args.timeout,
        )
    else:
        bob_brain = EchoBrain("Bob")
        alice_brain = EchoBrain("Alice")

    alice_peer = A2AChatPeer("alice", "Alice 的 Agent（数据机主）", f"http://127.0.0.1:{args.alice_port}", alice_brain)
    bob_peer = A2AChatPeer("bob", "Bob 的 Agent（请求方）", f"http://127.0.0.1:{args.bob_port}", bob_brain)
    alice_server = bob_server = None
    try:
        try:
            alice_server, _at, alice_url = _start_peer_server("127.0.0.1", args.alice_port, alice_peer)
            bob_server, _bt, bob_url = _start_peer_server("127.0.0.1", args.bob_port, bob_peer)
        except OSError as exc:
            print(f"[ERROR] 无法绑定 A2A 端口：{exc}；请用 --alice-port/--bob-port 换端口。", file=sys.stderr)
            return 1
        print("=" * 72)
        print("[A2A] 已启动两个独立 Chat peer（直接 HTTP JSON-RPC + SSE）：")
        print(f"  Bob   Agent peer: {bob_url}")
        print(f"  Alice Agent peer: {alice_url}")
        print(f"  大脑: {args.brain}；context 将在 A2A 消息中保持；数据库: {db_path}")
        print("=" * 72, flush=True)

        def _on_message(item: Dict[str, Any]) -> None:
            if item["from"] == "bob":
                print(f"\n[Bob → Alice]（{item.get('ts')}）\n{item['text']}\n", flush=True)
            else:
                print(f"\n[Alice → Bob]（{item.get('ts')}）\n{item['text']}\n", flush=True)

        result = run_agent_dialogue(
            bob_peer,
            alice_url,
            INITIAL_GOAL,
            rounds=args.rounds,
            on_message=_on_message,
            on_event=_event_printer,
            timeout=args.timeout,
        )
    finally:
        for server in (bob_server, alice_server):
            if server is not None:
                server.shutdown()
                server.server_close()

    # 检查数据库与审计，并防泄漏检查
    store = Store(db_path)
    try:
        chain = store.verify_audit_chain()
        reqs = store.list_requests()
        grants = store.list_grants()
    finally:
        store.close()
    verification = {
        "audit_chain": chain,
        "requests": [{"id": r["id"], "status": r["status"], "requester": r["requester_id"], "owner": r["owner_id"]} for r in reqs],
        "grants": [{"id": g["id"], "resource": g["resource_id"], "mode": g["mode"], "status": g["status"]} for g in grants],
    }
    md_path, json_path = _write_transcript(home, result, verification)

    combined = "\n".join(m["text"] for m in result["messages"])
    leak = dlp.detect(combined)
    print("-" * 72)
    print(f"[校验] 审计哈希链: {json.dumps(chain, ensure_ascii=False)}")
    print(f"[校验] 审批请求: {json.dumps(verification['requests'], ensure_ascii=False)}")
    print(f"[校验] 授权: {json.dumps(verification['grants'], ensure_ascii=False)}")
    print(f"[校验] 对话文本 DLP 泄漏检测: {'通过（无命中）' if not leak else '命中类型 ' + ','.join(sorted({f.type for f in leak}))}")
    print(f"[记录] {md_path}")
    print(f"[记录] {json_path}")
    if leak:
        print("[FAIL] 对话文本触发 DLP 敏感值检测，请检查 Agent 提示词/模型输出。", file=sys.stderr)
        return 1
    if args.brain == "opencode" and not args.no_strict:
        has_decided = any(r["status"] in ("APPROVED", "PARTIAL") for r in reqs)
        has_grants = bool(grants)
        if not (has_decided and has_grants):
            print(
                "[FAIL] Agent 未通过 ClearLink 工具完成审批/授权流程（未找到已批准请求或 grant）；"
                "可检查模型是否遵循工具调用，或重跑。",
                file=sys.stderr,
            )
            return 1
    print(f"\n[OK] ClearLink 双 Agent A2A 实时聊天演示完成（{args.rounds} 轮，A2A HTTP + SSE 直连）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
