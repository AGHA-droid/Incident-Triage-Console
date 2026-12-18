import asyncio
import json
import os
import sys
from typing import Any, Callable, Awaitable

sys.path.insert(0, os.path.dirname(__file__))
from mcp_bridge import SocMcpBridge  # noqa: E402

MUTATING_TOOLS = {"update_alert_status", "append_audit_entry"}

ApprovalFn = Callable[[str, dict[str, Any]], Awaitable[bool]]


def prompt_approval(tool_name: str, arguments: dict[str, Any]) -> bool:
    print(f"\n[APPROVAL REQUIRED] Tool: {tool_name}")
    print(json.dumps(arguments, indent=2))
    answer = input("Approve mutation? [y/N]: ").strip().lower()
    return answer in ("y", "yes")


async def execute_tool_with_guardrails(
    bridge: SocMcpBridge,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    session_actor: str,
    incident_id: str,
    approve_mutation: Callable[[str, dict[str, Any]], bool] = prompt_approval,
) -> dict[str, Any]:
    args = dict(arguments)

    if tool_name in MUTATING_TOOLS:
        # Host-enforced identity & correlation (don't let the model spoof them)
        args["actor"] = session_actor
        args["incident_id"] = incident_id
        args.setdefault("reason", "Approved via Incident-Triage-Console")

        if not approve_mutation(tool_name, args):
            return {"status": "rejected", "tool": tool_name, "reason": "Operator declined mutation"}

    result = await bridge.call_tool(tool_name, args)
    return {"status": "ok", "tool": tool_name, "result": result}


async def run_agent_demo(
    planned_calls: list[tuple[str, dict[str, Any]]],
    *,
    incident_id: str = "inc-agent-001",
    session_actor: str = "analyst-01",
) -> None:
    bridge = SocMcpBridge(
        server_dir=os.environ["SOC_MCP_DIR"],
        ro_dsn=os.environ["RO_DSN"],
        rw_dsn=os.environ["RW_DSN"],
    )
    async with bridge.connect():
        # Convert MCP schemas into your LLM provider's tool declarations
        schemas = await bridge.list_tool_schemas()
        model_tools = [
            {
                "type": "function",
                "function": {
                    "name": s["name"],
                    "description": s["description"],
                    "parameters": s["input_schema"],
                },
            }
            for s in schemas
        ]
        print(f"Prepared {len(model_tools)} model tool declarations.")

        for tool_name, arguments in planned_calls:
            outcome = await execute_tool_with_guardrails(
                bridge,
                tool_name,
                arguments,
                session_actor=session_actor,
                incident_id=incident_id,
            )
            print(json.dumps(outcome, indent=2, default=str))


if __name__ == "__main__":
    # Replace planned_calls with your model's tool_calls loop
    demo_calls = [
        ("list_alerts", {"severity": "high", "limit": 5}),
        ("get_device_posture", {"device_id": "dev-01"}),
        ("update_alert_status", {"alert_id": "alt-1001", "new_status": "triaging"}),
    ]
    asyncio.run(run_agent_demo(demo_calls))