"""Scoped compatibility for the pinned eve-ng SDK's prepared requests.

The SDK sends prepared requests without Requests' environment merge. Supplying
the CA file to its constructor keeps Session.verify effective for those calls.
HTTP timeouts are applied to each client's own Session.send, including login.
"""
from __future__ import annotations

import inspect
import os
from functools import wraps
from pathlib import Path


DEFAULT_HTTP_TIMEOUT=(5,30)
READ_TOOL_NAMES=frozenset({"test_connection","get_server_info","list_labs","list_node_templates",
                          "list_network_types","list_lab_networks","list_nodes","get_node_details",
                          "get_lab_details","get_lab_topology"})


def _install_sdk_factory(client_module,*,ca_bundle=None,http_timeout=None):
    """Compose scoped adaptations without replacing the SDK class globally."""
    factory=client_module.EvengClient
    original=getattr(factory,"_eveng_sdk_original",factory)
    ca_bundle=ca_bundle if ca_bundle is not None else getattr(factory,"_eveng_ca_bundle",None)
    http_timeout=http_timeout if http_timeout is not None else getattr(factory,"_eveng_http_timeout",None)
    signature=inspect.signature(original)

    @wraps(original)
    def adapted_client(*args,**kwargs):
        bound=signature.bind_partial(*args,**kwargs)
        if ca_bundle is not None and bound.arguments.get("ssl_verify",True) is not False:
            bound.arguments["ssl_verify"]=ca_bundle
        client=original(*bound.args,**bound.kwargs)
        if http_timeout is not None:_bound_client_http(client,http_timeout)
        return client

    adapted_client._eveng_sdk_original=original
    adapted_client._eveng_ca_bundle=ca_bundle
    adapted_client._eveng_http_timeout=http_timeout
    client_module.EvengClient=adapted_client


def _new_http_session():
    # Import lazily: a disconnected client need not create an HTTP session.
    from requests import Session
    return Session()


def _bound_client_http(client,timeout):
    """Bound only this client's session; keep lazy creation and reconnect safe."""
    def prepare_session(*,create=False):
        session=getattr(client,"session",None)
        if not session:
            if not create:return
            session=_new_http_session()
            session.verify=getattr(client,"ssl_verify",True)
            client.session=session
        original=getattr(session,"send",None)
        if not callable(original):
            raise RuntimeError("EVE-NG SDK HTTP session does not support bounded requests")
        if getattr(original,"_eveng_http_timeout",None)==timeout:return
        original=getattr(original,"_eveng_timeout_original",original)

        @wraps(original)
        def bounded_send(*args,**kwargs):
            if kwargs.get("timeout") is None:kwargs["timeout"]=timeout
            return original(*args,**kwargs)

        bounded_send._eveng_timeout_original=original
        bounded_send._eveng_http_timeout=timeout
        session.send=bounded_send

    prepare_session()
    login=getattr(client,"login",None)
    if callable(login):
        login=getattr(login,"_eveng_timeout_original",login)

        @wraps(login)
        def bounded_login(*args,**kwargs):
            # The pinned SDK creates its session inside login and immediately
            # sends auth. Prepare the instance first so auth is bounded too.
            prepare_session(create=True)
            result=login(*args,**kwargs)
            prepare_session()
            return result

        bounded_login._eveng_timeout_original=login
        client.login=bounded_login


def install_http_timeout_compat(client_module=None):
    """Default missing/None HTTP timeouts to 5s connect and 30s read."""
    if client_module is None:
        from eveng_mcp_server.core import eveng_client as client_module
    _install_sdk_factory(client_module,http_timeout=DEFAULT_HTTP_TIMEOUT)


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
    _install_sdk_factory(client_module,ca_bundle=str(path))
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


def normalize_network_type_response(response):
    """Accept EVE 7 network catalog labels, retaining the actual type keys."""
    if not isinstance(response,dict) or not isinstance(response.get("data"),dict):
        raise ValueError("Unsupported EVE network type response shape")
    data={}
    for identifier,details in response["data"].items():
        if isinstance(details,str):data[identifier]={"description":details,"type":identifier}
        elif isinstance(details,dict):data[identifier]=details
        else:raise ValueError("Unsupported EVE network type entry shape")
    return {**response,"data":data}


def normalize_topology_response(response):
    """Adapt a connection array without changing endpoint IDs or link evidence."""
    if not isinstance(response,dict):
        raise ValueError("Unsupported EVE topology response shape")
    entries=response.get("data")
    if isinstance(entries,list):data={str(index):entry for index,entry in enumerate(entries)}
    elif isinstance(entries,dict):data=dict(entries)
    else:raise ValueError("Unsupported EVE topology response shape")
    if any(not isinstance(entry,dict) for entry in data.values()):
        raise ValueError("Unsupported EVE topology connection shape")
    return {**response,"data":data}


def install_network_response_compat(client_module=None):
    """Adapt only MCP network catalog/topology reads, leaving SDK data raw."""
    if client_module is None:
        from eveng_mcp_server.core import eveng_client as client_module
    cls=client_module.EVENGClientWrapper

    def adapt(method_name,normalizer):
        method=getattr(cls,method_name)
        original=getattr(method,"_eveng_network_response_original",method)

        @wraps(original)
        async def normalized(self,*args,**kwargs):
            return normalizer(await original(self,*args,**kwargs))

        normalized._eveng_network_response_original=original
        setattr(cls,method_name,normalized)

    adapt("list_network_types",normalize_network_type_response)
    adapt("get_lab_topology",normalize_topology_response)


def _read_session_expired(response):
    """Recognize the SDK's exact expired-auth failure, never ordinary page data."""
    if not isinstance(response,(list,tuple)):return False
    for block in response:
        text=getattr(block,"text",None)
        if (isinstance(text,str) and text.startswith(("Failed ","Error ")) and
                "(90001)" in text and any(f"Error: {status} " in text for status in (401,412))):
            return True
    return False


def install_read_tool_bootstrap(server_module=None):
    """Authenticate configured read tools before upstream's disconnected guard."""
    if server_module is None:
        from eveng_mcp_server import server as server_module
    original=getattr(server_module.register_tools,"_eveng_read_bootstrap_original",
                     server_module.register_tools)

    @wraps(original)
    def register_tools(mcp,client):
        original_tool=mcp.tool

        def tool(*args,**kwargs):
            register=original_tool(*args,**kwargs)

            def decorate(handler):
                if handler.__name__ not in READ_TOOL_NAMES:return register(handler)

                async def authenticate(*,refresh=False):
                    try:
                        if refresh:await client.disconnect()
                        if not client.is_connected:await client.ensure_connected()
                    except Exception:
                        raise RuntimeError("EVE-NG read authentication bootstrap failed; check configured endpoint, credentials and trusted CA.") from None
                    if not client.is_connected:
                        raise RuntimeError("EVE-NG read authentication bootstrap did not establish a session.")

                @wraps(handler)
                async def ready(*call_args,**call_kwargs):
                    await authenticate()
                    response=await handler(*call_args,**call_kwargs)
                    if _read_session_expired(response):
                        # The SDK flag can outlive its cookie when EVE expires
                        # the session. Replay this read once, never a write.
                        await authenticate(refresh=True)
                        response=await handler(*call_args,**call_kwargs)
                    return response

                return register(ready)
            return decorate

        # Adapt only this registration's instance, preserving schemas and all
        # tool names. The client's existing policy still decides which may run.
        mcp.tool=tool
        try:return original(mcp,client)
        finally:mcp.tool=original_tool

    register_tools._eveng_read_bootstrap_original=original
    server_module.register_tools=register_tools
