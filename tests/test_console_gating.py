import asyncio

from unittest.mock import AsyncMock, patch



from vision_mcp.console_bridge import ConsoleApprovalError, HostContext

from vision_mcp.console_client import ConsoleClient





def test_declined_write_never_opens_stdio_session() -> None:

    ctx = HostContext(actor="soc-analyst-07", incident_id="INC-2026-901")

    client = ConsoleClient(ctx, prompt_fn=lambda _: "n")



    with patch.object(client, "session", new=AsyncMock()) as mocked_session:

        try:

            asyncio.run(

                client.call_gated_write_tool(

                    "propose_camera_escalation",

                    {

                        "camera_id": "cam-gate-north-01",

                        "frame_sha256": "a" * 64,

                        "reason": "Confirmed tailgating after badge denial",

                    },

                )

            )

            raise AssertionError("Expected ConsoleApprovalError")

        except ConsoleApprovalError:

            pass



        mocked_session.assert_not_called()

