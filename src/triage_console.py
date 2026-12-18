import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from mcp_bridge import SocMcpBridge  # noqa: E402


async def run_triage_pass(incident_id: str, actor: str = "triage-console") -> None:
    bridge = SocMcpBridge(
        server_dir=os.environ["SOC_MCP_DIR"],
        ro_dsn=os.environ["RO_DSN"],
        rw_dsn=os.environ["RW_DSN"],
    )
    async with bridge.connect():
        schemas = await bridge.list_tool_schemas()
        print(f"Loaded {len(schemas)} MCP tools: {[s['name'] for s in schemas]}")

        alerts = await bridge.call_tool("list_alerts", {"severity": "high", "limit": 10})
        alert_list = alerts if isinstance(alerts, list) else [alerts]
        target = next((a for a in alert_list if a["status"] in ("open", "triaging")), alert_list[0])
        print(f"Target alert: {target['id']} ({target['status']})")

        posture = await bridge.call_tool("get_device_posture", {"device_id": target["device_id"]})
        print(f"Device posture: {posture['hostname']} isolation={posture['isolation_status']}")

        if target["status"] == "open":
            updated = await bridge.call_tool(
                "update_alert_status",
                {
                    "alert_id": target["id"],
                    "new_status": "triaging",
                    "actor": actor,
                    "incident_id": incident_id,
                    "reason": "Console triage pass started",
                },
            )
            print(f"Updated alert -> {updated['status']}")

        logs = await bridge.call_tool("query_audit_logs", {"incident_id": incident_id, "limit": 20})
        print(f"Audit entries for {incident_id}: {logs}")


if __name__ == "__main__":
    inc_id = os.environ.get("INCIDENT_ID", "inc-console-001")
    asyncio.run(run_triage_pass(inc_id))