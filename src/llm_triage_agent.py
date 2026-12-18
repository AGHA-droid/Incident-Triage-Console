import asyncio
import json
import os
import sys
from typing import Any

from google import genai
from google.genai import types

sys.path.insert(0, os.path.dirname(__file__))
from agent_loop import MUTATING_TOOLS, execute_tool_with_guardrails  # noqa: E402
from mcp_bridge import SocMcpBridge  # noqa: E402

SYSTEM_PROMPT = """You are a SOC incident triage assistant.
Use the MCP tools to inspect alerts, device posture, and audit logs before proposing mutations.
Never fabricate alert IDs, device IDs, or audit entries.
For update_alert_status, only propose valid state transitions (e.g., open -> triaging -> contained).
Do not include actor or incident_id in your arguments; the host console injects them."""


def _mcp_schemas_to_gemini_tools(schemas: list[dict[str, Any]]) -> list[types.Tool]:
    declarations: list[types.FunctionDeclaration] = []
    for schema in schemas:
        name = schema["name"]
        params = dict(schema.get("input_schema") or {})

        # Strip host-owned audit metadata so the model cannot self-assign identity
        if name in MUTATING_TOOLS and isinstance(params.get("properties"), dict):
            props = dict(params["properties"])
            props.pop("actor", None)
            props.pop("incident_id", None)
            params["properties"] = props
            if isinstance(params.get("required"), list):
                params["required"] = [
                    req for req in params["required"] if req not in {"actor", "incident_id"}
                ]

        declarations.append(
            types.FunctionDeclaration(
                name=name,
                description=schema.get("description", ""),
                parameters_json_schema=params,
            )
        )
    return [types.Tool(function_declarations=declarations)]


def _get_gemini_client() -> genai.Client:
    api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if api_key:
        return genai.Client(api_key=api_key)
    return genai.Client()


async def run_llm_triage_loop(
    *,
    incident_id: str = "inc-llm-001",
    session_actor: str = "analyst-01",
    model: str = "gemini-2.5-flash",
    max_steps: int = 6,
) -> None:
    bridge = SocMcpBridge(
        server_dir=os.environ["SOC_MCP_DIR"],
        ro_dsn=os.environ["RO_DSN"],
        rw_dsn=os.environ["RW_DSN"],
    )
    client = _get_gemini_client()

    async with bridge.connect():
        schemas = await bridge.list_tool_schemas()
        gemini_tools = _mcp_schemas_to_gemini_tools(schemas)

        contents: list[types.Content] = [
            types.Content(
                role="user",
                parts=[
                    types.Part.from_text(
                        text=(
                            f"Triage high-severity alerts for incident {incident_id}. "
                            "Check device posture for any affected device, then propose the next "
                            "valid status update if appropriate."
                        )
                    )
                ],
            )
        ]

        config = types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            tools=gemini_tools,
            temperature=0.1,
        )

        for _step in range(max_steps):
            response = await client.aio.models.generate_content(
                model=model,
                contents=contents,
                config=config,
            )

            candidate = response.candidates[0] if response.candidates else None
            model_content = candidate.content if candidate else None
            if not model_content or not model_content.parts:
                print("\n[FINAL SUMMARY]\n" + (response.text or "No response returned."))
                return

            contents.append(model_content)

            function_calls = [
                part.function_call
                for part in model_content.parts
                if getattr(part, "function_call", None) is not None
            ]

            if not function_calls:
                print("\n[FINAL SUMMARY]\n" + (response.text or ""))
                return

            response_parts: list[types.Part] = []
            for call in function_calls:
                name = call.name
                args = dict(call.args or {})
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

                response_parts.append(
                    types.Part.from_function_response(
                        name=name,
                        response=outcome,
                    )
                )

            contents.append(types.Content(role="user", parts=response_parts))

        print(f"Stopped after max_steps={max_steps}.")


if __name__ == "__main__":
    model_name = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
    asyncio.run(run_llm_triage_loop(model=model_name))