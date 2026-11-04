"""Check STDIO initialization/catalog against loopback, never a real EVE server."""
from __future__ import annotations

import argparse
import asyncio
import importlib.metadata
import json
import os
import socket
import sys
import tempfile
from datetime import datetime,timezone
from pathlib import Path

REQUIRED_TOOLS={"test_connection","get_server_info","list_labs","get_lab_details",
    "list_node_templates","list_nodes","get_node_details","list_network_types",
    "list_lab_networks","get_lab_topology"}


async def smoke(launcher):
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters,stdio_client

    # Fail rather than send fixture credentials to an unexpected local service.
    with socket.socket() as probe:
        probe.settimeout(.2)
        if probe.connect_ex(("127.0.0.1",9))==0:
            raise RuntimeError("Loopback port 9 is in use; refusing the catalog fixture")
    with tempfile.TemporaryDirectory(prefix="eveng-catalog-") as temporary:
        root=Path(temporary)
        connection=root/"fixture.env"
        connection.write_text("EVENG_HOST=127.0.0.1\nEVENG_PORT=9\nEVENG_PROTOCOL=http\n"
            "EVENG_USERNAME=catalog-fixture\nEVENG_PASSWORD=nonproduction-fixture-only\n"
            "EVENG_TIMEOUT=1\nEVENG_MAX_RETRIES=0\nMCP_LOG_LEVEL=CRITICAL\n",encoding="utf-8")
        # mcp's transport inherits only a minimal OS environment. Do not pass any
        # real connection settings, proxy credentials or user connection file.
        environment={"EVENG_CONNECTION_FILE":str(connection),"EVENG_TOOL_ROOT":str(root),
            "PYTHONUTF8":"1","PYTHONUNBUFFERED":"1","NO_PROXY":"127.0.0.1,localhost",
            "no_proxy":"127.0.0.1,localhost"}
        parameters=StdioServerParameters(command=sys.executable,args=[str(launcher.resolve())],
            env=environment,cwd=root)
        with (root/"stderr.log").open("w+",encoding="utf-8") as errors:
            try:
                async with asyncio.timeout(30):
                    async with stdio_client(parameters,errlog=errors) as (read,write):
                        async with ClientSession(read,write) as session:
                            initialized=await session.initialize()
                            catalog=await session.list_tools()
                            names={tool.name for tool in catalog.tools}
                            missing=sorted(REQUIRED_TOOLS-names)
                            if missing:raise RuntimeError("Required catalog tools missing: "+", ".join(missing))
                            disconnected=await session.call_tool("disconnect_eveng_server",{})
                            if disconnected.isError:raise RuntimeError("MCP disconnect fixture returned an error")
            except BaseException:
                # Only fixture settings are used, but do not publish raw logs.
                errors.flush();errors.seek(0)
                diagnostics=errors.read()
                if "TypeError" in diagnostics or "Traceback" in diagnostics:
                    print("Upstream startup failed; inspect fixture stderr locally before claiming compatibility.",file=sys.stderr)
                raise
        return {"status":"passed","scope":"catalog_smoke_only","transport":"stdio",
            "checked_at_utc":datetime.now(timezone.utc).isoformat(),
            "fixture_endpoint":"loopback closed port 9","eve_api_compatibility_verified":False,
            "initialization":True,"tool_count":len(names),"required_tools":sorted(REQUIRED_TOOLS),
            "disconnect_tool":True,"child_process_lifecycle":"stdio context closed",
            "server_name":initialized.serverInfo.name,"server_version":initialized.serverInfo.version,
            "dependencies":{package:importlib.metadata.version(package) for package in ("mcp","eve-ng","python-dotenv")}}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launcher",type=Path,default=Path(__file__).with_name("run_eveng_stdio.py"))
    parser.add_argument("--output",type=Path,default=Path(r"F:\Recherche\tools\eveng-mcp\catalog-smoke.json"))
    args=parser.parse_args()
    result=asyncio.run(smoke(args.launcher))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(result,indent=2))


if __name__=="__main__":main()
