import asyncio
import json
import os
import sys
from contextlib import asynccontextmanager
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class SocMcpBridge:
    def __init__(self, server_dir: str, ro_dsn: str, rw_dsn: str):
        self.server_dir = server_dir
        self.ro_dsn = ro_dsn
        self.rw_dsn = rw_dsn
        self._session: ClientSession | None = None

    @asynccontextmanager
    async def connect(self):
        if sys.platform == "win32":
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

        env = {
            **os.environ,
            "RO_DSN": self.ro_dsn,
            "RW_DSN": self.rw_dsn,
        }
        params = StdioServerParameters(
            command="uv",
            args=["run", "--directory", self.server_dir, "python", "-m", "soc_mcp.server"],
            env=env,
        )
        async with stdio_client(params, errlog=sys.stderr) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                self._session = session
                try:
                    yield self
                finally:
                    self._session = None

    async def list_tool_schemas(self) -> list[dict[str, Any]]:
        assert self._session is not None, "Bridge not connected"
        listing = await self._session.list_tools()
        return [
            {
                "name": t.name,
                "description": t.description or "",
                "input_schema": t.input_schema,
            }
            for t in listing.tools
        ]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        assert self._session is not None, "Bridge not connected"
        result = await self._session.call_tool(name, arguments)
        texts = [c.text for c in result.content if getattr(c, "text", None)]
        joined = "\n".join(texts)
        if result.is_error:
            raise RuntimeError(f"MCP tool '{name}' failed: {joined}")
        try:
            return json.loads(joined)
        except json.JSONDecodeError:
            return joined