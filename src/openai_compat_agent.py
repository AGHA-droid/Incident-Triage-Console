import asyncio
import json
import os
import sys
from typing import Any

from openai import AsyncOpenAI

sys.path.insert(0, os.path.dirname(__file__))
from agent_loop import MUTATING_TOOLS, execute_tool_with_guardrails  # noqa: E402
from mcp_bridge import SocMcpBridge  # noqa: E402

SYSTEM_PROMPT = """
GUARDRAILS: Write concise English-only reasons (ASCII only). Never propose false_positive for open/triaging alerts without explicit analyst confirmation. If a mutation is rejected, do not retry the same mutation; provide a concise final summary.You are a SOC incident triage assistant.
Use the MCP tools to inspect alerts, device posture, and audit logs before proposing mutations.
Never fabricate alert IDs, device IDs, or audit entries.
For update_alert_status, only propose valid state transitions (e.g., open -> triaging -> contained).
Do not include actor or incident_id in your arguments; the host console injects them."""


def _mcp_schemas_to_openai_tools(schemas: list[dict[str, Any]]) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    for schema in schemas:
        name = schema["name"]
        params = dict(schema.get("input_schema") or {})

        if name in MUTATING_TOOLS and isinstance(params.get("properties"), dict):
            props = dict(params["properties"])
            props.pop("actor", None)
            props.pop("incident_id", None)
            params["properties"] = props
            if isinstance(params.get("required"), list):
                params["required"] = [
                    req for req in params["required"] if req not in {"actor", "incident_id"}
                ]

        tools.append(
            {
                "type": "function",
                "function": {
                    "name": name,
                    "description": schema.get("description", ""),
                    "parameters": params,
                },
            }
        )
    return tools


async def run_local_triage_loop(
    *,
    incident_id: str = "inc-local-001",
    session_actor: str = "analyst-01",
    model: str = "qwen3:8b",
    base_url: str = "http://localhost:11434/v1",
    max_steps: int = 6,
) -> None:
    api_key = os.environ.get("OPENAI_API_KEY") or "ollama"
    client = AsyncOpenAI(base_url=base_url, api_key=api_key, timeout=60.0)

    bridge = SocMcpBridge(
        server_dir=os.environ["SOC_MCP_DIR"],
        ro_dsn=os.environ["RO_DSN"],
        rw_dsn=os.environ["RW_DSN"],
    )

    print("[mcp] connecting bridge...", flush=True)
    async with bridge.connect():
        print("[mcp] connected.", flush=True)
        schemas = await bridge.list_tool_schemas()
        tools = _mcp_schemas_to_openai_tools(schemas)

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"Triage high-severity alerts for incident {incident_id}. "
                    "Check device posture for any affected device, then propose the next "
                    "valid status update if appropriate."
                ),
            },
        ]

        for _step in range(max_steps):
            print(f"[step {_step + 1}] calling {model}...", flush=True)
            resp = await client.chat.completions.create(
                model=model,
                messages=messages,
                tools=tools,
                temperature=0.1,
                max_tokens=1024,
            )
            choice = resp.choices[0]
            msg = choice.message
            tool_calls = msg.tool_calls or []

            assistant_entry: dict[str, Any] = {
                "role": "assistant",
                "content": msg.content or "",
            }
            if tool_calls:
                assistant_entry["tool_calls"] = [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in tool_calls
                ]
            messages.append(assistant_entry)

            if choice.finish_reason == "length" and not tool_calls:
                print("[warn] model hit max_tokens before emitting tool_calls/summary; retrying with concise prompt.", flush=True)
                messages.append({"role": "user", "content": "Call the tool directly now without long reasoning."})
                continue
            if not tool_calls:
                print("\n[FINAL SUMMARY]\n" + (msg.content or ""))
                return

            for tc in tool_calls:
                name = tc.function.name
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}

                if name in MUTATING_TOOLS:
                    args.pop("actor", None)
                    args.pop("incident_id", None)

                outcome = await execute_tool_with_guardrails(
                    bridge,
                    name,
                    args,
                    session_actor=session_actor,
                    incident_id=incident_id,
                )

                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(outcome, default=str),
                    }
                )

        print(f"Stopped after max_steps={max_steps}.")


if __name__ == "__main__":
    model_name = os.environ.get("LOCAL_LLM_MODEL", "qwen3:8b")
    base_url = os.environ.get("OPENAI_BASE_URL", "http://localhost:11434/v1")
    asyncio.run(run_local_triage_loop(model=model_name, base_url=base_url))