"""Exercise the wheel from its isolated installation via make wheel-check."""

import asyncio
import json
import subprocess
import sysconfig
from importlib.resources import files
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def check_wheel() -> None:
    """Verify packaged typing data, bundled rules, and both installed commands."""
    assert files("oneleaks").joinpath("py.typed").is_file(), "wheel is missing py.typed"
    scripts = Path(sysconfig.get_path("scripts"))
    source = "key=sk-proj-" + "a" * 20 + " contact=person@example.org"
    expected = "key=<OPENAI_API_KEY_1> contact=<EMAIL_1>"
    result = subprocess.run(
        [scripts / "oneleaks", "sanitize", "-"],
        input=source,
        text=True,
        stdout=subprocess.PIPE,
        check=True,
        timeout=30,
    )
    assert result.stdout.rstrip("\n") == expected, result.stdout

    server = StdioServerParameters(command=str(scripts / "oneleaks-mcp"))
    async with (
        asyncio.timeout(30),
        stdio_client(server) as (reader, writer),
        ClientSession(reader, writer) as session,
    ):
        await session.initialize()
        result_mcp = await session.call_tool("sanitize_text", {"content": source})
        assert not result_mcp.isError, result_mcp.content
        assert json.loads(result_mcp.content[0].text)["text"] == expected


if __name__ == "__main__":
    asyncio.run(check_wheel())
