"""Start the pinned EVE-NG MCP package over native STDIO.

Credentials stay in a local dotenv file or process environment. This launcher
does not expose an HTTP listener or accept credentials on the command line.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

DEFAULT_TOOL_ROOT=Path(r"F:\Recherche\tools\eveng-mcp")
REQUIRED=("EVENG_HOST","EVENG_USERNAME","EVENG_PASSWORD")


class ConfigurationError(ValueError):
    """Configuration is incomplete; messages contain field names, never values."""


def prepare_environment(environment, file_values):
    """Merge explicit process overrides and local file values, then fail closed."""
    result={key:str(value) for key,value in file_values.items() if value is not None}
    result.update(environment)
    missing=[key for key in REQUIRED if not isinstance(result.get(key),str) or not result[key].strip()]
    if missing:raise ConfigurationError("Missing required local settings: "+", ".join(missing))
    result.setdefault("EVENG_SSL_VERIFY","true")
    result.setdefault("SECURITY_DISABLE_SSL_WARNINGS","false")
    result.setdefault("MCP_LOG_LEVEL","WARNING")
    result["MCP_TRANSPORT"]="stdio"
    return result


def main():
    # python-dotenv must be applied before upstream imports instantiate AppConfig.
    from dotenv import dotenv_values

    root=Path(os.environ.get("EVENG_TOOL_ROOT",str(DEFAULT_TOOL_ROOT))).expanduser().resolve()
    connection=Path(os.environ.get("EVENG_CONNECTION_FILE",str(root/"connection.env"))).expanduser()
    try:
        values=dotenv_values(connection,encoding="utf-8-sig",interpolate=False) if connection.is_file() else {}
        environment=prepare_environment(os.environ,values)
        if not root.is_dir():raise ConfigurationError("The local EVE-NG MCP tool directory is missing")
        if (root/".env").exists():
            raise ConfigurationError("Tool working directory must not contain .env; use connection.env")
    except (ValueError,OSError):
        # Never print exception details from the dotenv parser or file contents.
        print("EVE-NG MCP configuration unavailable. Set explicit EVENG_HOST, EVENG_USERNAME and EVENG_PASSWORD in the local connection file or environment; use a tool directory without .env.",file=sys.stderr)
        return 2
    os.environ.update(environment)
    os.chdir(root)
    from eveng_compat import install_ca_bundle_compat,install_http_timeout_compat,install_template_response_compat,install_network_response_compat,install_read_tool_bootstrap
    try:
        install_ca_bundle_compat()
    except (ValueError,OSError):
        print("EVE-NG MCP CA bundle is unavailable; certificate verification remains required.",file=sys.stderr)
        return 2
    install_http_timeout_compat()
    install_template_response_compat()
    install_network_response_compat()
    install_read_tool_bootstrap()
    from eveng_mcp_server.cli import run
    run(transport="stdio",host="127.0.0.1",port=8000,config_file=None,debug=False)
    return 0


if __name__=="__main__":raise SystemExit(main())
