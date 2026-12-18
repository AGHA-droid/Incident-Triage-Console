from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from typing import Any

from vision_mcp.console_bridge import ConsoleApprovalError, HostContext
from vision_mcp.console_client import ConsoleClient, ConsoleClientConfig, ensure_windows_selector_policy


def _load_json_obj(args_json: str | None, args_file: str | None) -> dict[str, Any]:
    if args_file and args_json:
        raise ValueError("Provide either --args-file or --args-json, not both.")

    if args_file:
        raw = Path(args_file).read_text(encoding="utf-8-sig")
    elif args_json and args_json.startswith("@"):
        raw = Path(args_json[1:]).read_text(encoding="utf-8-sig")
    elif args_json is not None:
        raw = args_json
    else:
        raise ValueError("Provide --args-file, @path in --args-json, or --args-json.")

    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("JSON payload must be a JSON object.")
    return parsed


async def _run(args: argparse.Namespace) -> int:
    ctx = HostContext(actor=args.actor, incident_id=args.incident_id)
    config = ConsoleClientConfig(stderr_log_path=args.stderr_log)
    client = ConsoleClient(ctx, config=config)

    if args.command == "clips":
        result = await client.call_read_tool("list_clips", {"limit": args.limit})
        print(result.content[0].text if result.content else "{}")
        return 1 if getattr(result, "is_error", False) else 0

    if args.command == "audit":
        result = await client.call_read_tool(
            "query_vision_audit_logs",
            {"incident_id": args.incident_id, "limit": args.limit},
        )
        print(result.content[0].text if result.content else "{}")
        return 1 if getattr(result, "is_error", False) else 0

    if args.command in {"escalate", "attach"}:
        tool_name = (
            "propose_camera_escalation"
            if args.command == "escalate"
            else "attach_evidence_to_incident"
        )
        try:
            model_args = _load_json_obj(args.args_json, args.args_file)
            result = await client.call_gated_write_tool(tool_name, model_args)
        except (ConsoleApprovalError, ValueError, OSError, json.JSONDecodeError) as exc:
            print(json.dumps({"status": "blocked", "error": str(exc)}))
            return 2
        print(result.content[0].text if result.content else "{}")
        return 1 if getattr(result, "is_error", False) else 0

    return 1


def _add_payload_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--args-json", help="Inline JSON object or @path/to/payload.json")
    group.add_argument("--args-file", help="Path to a UTF-8 JSON object file")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Incident-Triage-Console CLI")
    parser.add_argument("--actor", required=True)
    parser.add_argument("--incident-id", required=True)
    parser.add_argument("--stderr-log", default="logs/incident-console-stderr.log")

    sub = parser.add_subparsers(dest="command", required=True)

    p_clips = sub.add_parser("clips")
    p_clips.add_argument("--limit", type=int, default=10)

    p_audit = sub.add_parser("audit")
    p_audit.add_argument("--limit", type=int, default=10)

    p_esc = sub.add_parser("escalate")
    _add_payload_args(p_esc)

    p_att = sub.add_parser("attach")
    _add_payload_args(p_att)

    return parser


def main() -> None:
    ensure_windows_selector_policy()
    parser = build_parser()
    args = parser.parse_args()
    raise SystemExit(asyncio.run(_run(args)))


if __name__ == "__main__":
    main()
