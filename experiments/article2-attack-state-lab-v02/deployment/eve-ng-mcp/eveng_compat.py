"""Scoped CA-bundle compatibility for the pinned eve-ng SDK's prepared requests.

The SDK sends prepared requests without Requests' environment merge. Supplying
the CA file to its constructor keeps Session.verify effective for those calls.
"""
from __future__ import annotations

import inspect
import os
from functools import wraps
from pathlib import Path


def install_ca_bundle_compat(environment=None,client_module=None):
    """Adapt only the MCP module's SDK factory; never disable certificate checks."""
    environment=os.environ if environment is None else environment
    configured=environment.get("REQUESTS_CA_BUNDLE")
    if configured is None:return False
    if not isinstance(configured,str) or not configured.strip():
        raise ValueError("REQUESTS_CA_BUNDLE must identify a readable CA file")
    path=Path(configured).expanduser().resolve()
    try:
        if not path.is_file():raise OSError("not a regular file")
        with path.open("rb") as handle:
            if not handle.read(1):raise OSError("empty file")
    except OSError as error:
        raise ValueError("REQUESTS_CA_BUNDLE must identify a readable CA file") from error
    if client_module is None:
        from eveng_mcp_server.core import eveng_client as client_module
    original=getattr(client_module.EvengClient,"_eveng_sdk_original",client_module.EvengClient)
    signature=inspect.signature(original)

    @wraps(original)
    def with_ca_bundle(*args,**kwargs):
        bound=signature.bind_partial(*args,**kwargs)
        if bound.arguments.get("ssl_verify",True) is not False:
            bound.arguments["ssl_verify"]=str(path)
        return original(*bound.args,**bound.kwargs)

    with_ca_bundle._eveng_sdk_original=original
    client_module.EvengClient=with_ca_bundle
    return True


def normalize_template_response(response):
    """Accept EVE 7 display-name strings without inventing template capabilities."""
    if not isinstance(response,dict) or not isinstance(response.get("data"),dict):
        raise ValueError("Unsupported EVE node template response shape")
    data={}
    for identifier,details in response["data"].items():
        if isinstance(details,str):data[identifier]={"name":details}
        elif isinstance(details,dict):data[identifier]=details
        else:raise ValueError("Unsupported EVE node template entry shape")
    return {**response,"data":data}


def install_template_response_compat(client_module=None):
    """Adapt only MCP's template-list method; template details stay authoritative."""
    if client_module is None:
        from eveng_mcp_server.core import eveng_client as client_module
    cls=client_module.EVENGClientWrapper
    original=getattr(cls.list_node_templates,"_eveng_template_original",cls.list_node_templates)

    @wraps(original)
    async def list_templates(self,*args,**kwargs):
        return normalize_template_response(await original(self,*args,**kwargs))

    list_templates._eveng_template_original=original
    cls.list_node_templates=list_templates
