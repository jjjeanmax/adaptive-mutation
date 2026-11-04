"""Prepared-request verification uses the explicit CA rather than system roots."""
import asyncio
import copy
import importlib.util
import inspect
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

path=Path(__file__).resolve().parents[1]/"deployment"/"eve-ng-mcp"/"eveng_compat.py"
spec=importlib.util.spec_from_file_location("eveng_compat",path)
compat=importlib.util.module_from_spec(spec)
spec.loader.exec_module(compat)


class FakeSdkClient:
    def __init__(self,host=None,protocol="http",log_file=None,log_level="INFO",port=None,
                 disable_insecure_warnings=False,ssl_verify=True):
        self.host=host
        self.session=SimpleNamespace(verify=ssl_verify)
        self.disable_insecure_warnings=disable_insecure_warnings


class EvengCaCompatibilityTests(unittest.TestCase):
    def test_prepared_request_session_uses_explicit_ca_with_verification_enabled(self):
        with tempfile.TemporaryDirectory() as directory:
            ca=Path(directory)/"local-ca.pem";ca.write_text("fixture-ca")
            module=SimpleNamespace(EvengClient=FakeSdkClient)
            self.assertTrue(compat.install_ca_bundle_compat({"REQUESTS_CA_BUNDLE":str(ca)},module))
            client=module.EvengClient(host="192.0.2.1",ssl_verify=True)
            self.assertEqual(client.session.verify,str(ca.resolve()))
            self.assertEqual(client.host,"192.0.2.1")
            self.assertFalse(client.disable_insecure_warnings)
            self.assertEqual(module.EvengClient().session.verify,str(ca.resolve()))

    def test_explicit_false_is_preserved_for_keyword_and_positional_sdk_calls(self):
        with tempfile.TemporaryDirectory() as directory:
            ca=Path(directory)/"local-ca.pem";ca.write_text("fixture-ca")
            module=SimpleNamespace(EvengClient=FakeSdkClient)
            compat.install_ca_bundle_compat({"REQUESTS_CA_BUNDLE":str(ca)},module)
            self.assertIs(module.EvengClient(ssl_verify=False).session.verify,False)
            self.assertIs(module.EvengClient(None,"http",None,"INFO",None,False,False).session.verify,False)

    def test_missing_empty_directory_and_unreadable_ca_fail_before_factory_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            empty=Path(directory)/"empty.pem";empty.touch()
            for value in ("",str(Path(directory)/"missing.pem"),directory,str(empty)):
                module=SimpleNamespace(EvengClient=FakeSdkClient)
                with self.subTest(value=value),self.assertRaises(ValueError):
                    compat.install_ca_bundle_compat({"REQUESTS_CA_BUNDLE":value},module)
                self.assertIs(module.EvengClient,FakeSdkClient)

    def test_no_bundle_leaves_the_sdk_untouched_and_reinstall_replaces_prior_bundle(self):
        module=SimpleNamespace(EvengClient=FakeSdkClient)
        self.assertFalse(compat.install_ca_bundle_compat({},module))
        self.assertIs(module.EvengClient,FakeSdkClient)
        with tempfile.TemporaryDirectory() as directory:
            for name in ("a.pem","b.pem"):
                ca=Path(directory)/name;ca.write_text("fixture-ca")
                compat.install_ca_bundle_compat({"REQUESTS_CA_BUNDLE":str(ca)},module)
                self.assertEqual(module.EvengClient().session.verify,str(ca.resolve()))


class RecordingSession:
    """Requests Session-shaped fake; all sends stay in memory."""
    def __init__(self):
        self.verify=True
        self.calls=[]

    def send(self,request,**kwargs):
        self.calls.append((request,kwargs))
        return {"status":"success"}

    def post(self,url,**kwargs):return self.send(url,**kwargs)
    def get(self,url,**kwargs):return self.send(url,**kwargs)


class LazySdkClient:
    def __init__(self,host=None,ssl_verify=True):
        self.host=host
        self.ssl_verify=ssl_verify
        self.session=None

    def login(self,username,password,**kwargs):
        if not self.session:
            self.session=RecordingSession()
            self.session.verify=self.ssl_verify
        return self.session.post("/auth/login",**kwargs)

    def logout(self):
        self.session.get("/auth/logout")
        self.session=None


class EagerSdkClient(LazySdkClient):
    def __init__(self,host=None,ssl_verify=True):
        super().__init__(host,ssl_verify)
        self.session=RecordingSession()
        self.session.verify=ssl_verify


class EvengHttpTimeoutCompatibilityTests(unittest.TestCase):
    def test_actual_send_boundary_defaults_missing_and_none_but_preserves_explicit(self):
        module=SimpleNamespace(EvengClient=EagerSdkClient)
        original_send=RecordingSession.send
        compat.install_http_timeout_compat(module)
        client=module.EvengClient(host="192.0.2.1")
        for supplied in ({},{"timeout":None},{"timeout":7},{"timeout":(2,8)}):
            result=client.session.send("prepared-request",**supplied)
            self.assertEqual(result,{"status":"success"})
            expected=(5,30) if supplied.get("timeout") is None else supplied["timeout"]
            self.assertEqual(client.session.calls[-1][1]["timeout"],expected)
        self.assertIsInstance(client,EagerSdkClient)
        self.assertIs(RecordingSession.send,original_send)
        unrelated=EagerSdkClient()
        unrelated.session.send("unrelated-request")
        self.assertNotIn("timeout",unrelated.session.calls[-1][1])
        self.assertNotIn("send",unrelated.session.__dict__)

    def test_lazy_login_and_logout_relogin_bound_first_auth_with_ca_intact(self):
        module=SimpleNamespace(EvengClient=LazySdkClient)
        with tempfile.TemporaryDirectory() as directory:
            ca=Path(directory)/"local-ca.pem";ca.write_text("fixture-ca")
            compat.install_ca_bundle_compat({"REQUESTS_CA_BUNDLE":str(ca)},module)
            compat.install_http_timeout_compat(module)
            client=module.EvengClient()
            self.assertIsNone(client.session)
            with patch.object(compat,"_new_http_session",side_effect=RecordingSession) as factory:
                self.assertEqual(client.login("fixture-user","fixture-password"),{"status":"success"})
                first=client.session
                self.assertEqual(first.verify,str(ca.resolve()))
                self.assertEqual(first.calls[0][1]["timeout"],(5,30))
                client.logout()
                self.assertIsNone(client.session)
                self.assertEqual(first.calls[-1],("/auth/logout",{"timeout":(5,30)}))
                client.login("fixture-user","fixture-password",timeout=(1,9))
                self.assertIsNot(client.session,first)
                self.assertEqual(client.session.verify,str(ca.resolve()))
                self.assertEqual(client.session.calls[0][1]["timeout"],(1,9))
                self.assertEqual(factory.call_count,2)

    def test_factory_adaptations_compose_in_both_orders_and_reinstall_without_layers(self):
        with tempfile.TemporaryDirectory() as directory:
            a=Path(directory)/"a.pem";a.write_text("fixture-ca")
            b=Path(directory)/"b.pem";b.write_text("fixture-ca")
            for ca_first in (True,False):
                module=SimpleNamespace(EvengClient=EagerSdkClient)
                if ca_first:compat.install_ca_bundle_compat({"REQUESTS_CA_BUNDLE":str(a)},module)
                compat.install_http_timeout_compat(module)
                compat.install_ca_bundle_compat({"REQUESTS_CA_BUNDLE":str(b)},module)
                compat.install_http_timeout_compat(module)
                compat.install_http_timeout_compat(module)
                self.assertIs(module.EvengClient._eveng_sdk_original,EagerSdkClient)
                client=module.EvengClient()
                self.assertEqual(client.session.verify,str(b.resolve()))
                client.session.send("prepared-request",timeout=None)
                self.assertEqual(client.session.calls,[("prepared-request",{"timeout":(5,30)})])
                self.assertNotIn("_eveng_timeout_original",
                                 vars(client.session.send._eveng_timeout_original))
                self.assertIs(module.EvengClient(ssl_verify=False).session.verify,False)

    def test_disconnected_stub_can_be_constructed_without_http_or_session(self):
        class Stub:
            def __init__(self):self.session=None
        module=SimpleNamespace(EvengClient=Stub)
        compat.install_http_timeout_compat(module)
        self.assertIsNone(module.EvengClient().session)

    def test_unsupported_existing_session_fails_before_any_request(self):
        module=SimpleNamespace(EvengClient=FakeSdkClient)
        compat.install_http_timeout_compat(module)
        with self.assertRaisesRegex(RuntimeError,"does not support bounded requests"):
            module.EvengClient()


class EvengTemplateCompatibilityTests(unittest.TestCase):
    def test_eve7_display_names_preserve_ids_metadata_without_claiming_images_or_type(self):
        raw={"code":200,"status":"success","message":"Templates","data":{
            "linux":"Linux","docker":"Docker container"},"extra":{"source":"api"}}
        before=copy.deepcopy(raw)
        result=compat.normalize_template_response(raw)
        self.assertEqual(set(result["data"]),{"linux","docker"})
        self.assertEqual(result["data"]["linux"],{"name":"Linux"})
        self.assertEqual(result["extra"],raw["extra"])
        self.assertEqual({k:v for k,v in result.items() if k!="data"},
                         {k:v for k,v in raw.items() if k!="data"})
        self.assertEqual(raw,before)
        self.assertIsNot(result,raw)
        self.assertIsNot(result["data"],raw["data"])

    def test_legacy_objects_and_mixed_responses_keep_authoritative_details_unchanged(self):
        details={"type":"qemu","description":"Vendor detail","listimages":["linux-test"]}
        for data in ({"linux":details},{"linux":details,"vpcs":"Virtual PC"}):
            with self.subTest(data=data):
                raw={"data":data};before=copy.deepcopy(raw)
                result=compat.normalize_template_response(raw)
                self.assertEqual(result["data"]["linux"],details)
                self.assertEqual(raw,before)
                if "vpcs" in data:self.assertEqual(result["data"]["vpcs"],{"name":"Virtual PC"})

    def test_unknown_data_or_entry_shapes_fail_closed(self):
        for raw in (None,[],{}, {"data":None},{"data":[]},{"data":{"linux":1}},
                    {"data":{"linux":["image"]}},{"data":{"linux":None}}):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                compat.normalize_template_response(raw)
        self.assertEqual(compat.normalize_template_response({"data":{}}),{"data":{}})

    def test_scoped_async_wrapper_normalizes_actual_method_result_without_touching_raw(self):
        class Client:
            async def list_node_templates(self):return self.response
        module=SimpleNamespace(EVENGClientWrapper=Client)
        client=Client();client.response={"code":200,"data":{"vpcs":"Virtual PC"}}
        before=copy.deepcopy(client.response)
        compat.install_template_response_compat(module)
        compat.install_template_response_compat(module)
        result=asyncio.run(client.list_node_templates())
        self.assertEqual(result,{"code":200,"data":{"vpcs":{"name":"Virtual PC"}}})
        self.assertEqual(client.response,before)


class EvengNetworkCompatibilityTests(unittest.TestCase):
    def test_eve7_network_labels_retain_type_ids_and_response_metadata(self):
        raw={"code":200,"status":"success","data":{"bridge":"bridge","pnet0":"Cloud0"},
             "icons":{"Cloud.svg":"Cloud.svg"},"nat_only":0}
        before=copy.deepcopy(raw)
        result=compat.normalize_network_type_response(raw)
        self.assertEqual(result["data"],{
            "bridge":{"description":"bridge","type":"bridge"},
            "pnet0":{"description":"Cloud0","type":"pnet0"}})
        self.assertEqual(result["icons"],raw["icons"])
        self.assertEqual(result["nat_only"],0)
        self.assertEqual(raw,before)

    def test_legacy_network_entries_and_empty_catalog_keep_authoritative_fields(self):
        raw={"data":{"bridge":{"type":"bridge","description":"Isolated L2","custom":7}}}
        before=copy.deepcopy(raw)
        self.assertEqual(compat.normalize_network_type_response(raw),raw)
        self.assertEqual(raw,before)
        self.assertEqual(compat.normalize_network_type_response({"data":{}}),{"data":{}})

    def test_actual_topology_array_keeps_endpoint_ids_labels_and_all_link_metadata(self):
        connection={"type":"ethernet","source":"node1","source_type":"node",
                    "source_node_name":"SOC","source_interfaceId":0,"source_label":"e0",
                    "destination":"network1","destination_type":"network",
                    "destination_interfaceId":"network","destination_label":"port_256",
                    "network_id":1,"source_loss":0,"destination_delay":0,"width":"2"}
        raw={"code":"200","status":"success","message":"Topology loaded","data":[connection]}
        before=copy.deepcopy(raw)
        result=compat.normalize_topology_response(raw)
        self.assertEqual(result,{**raw,"data":{"0":connection}})
        self.assertEqual(raw,before)
        self.assertEqual(result["data"]["0"]["source_interfaceId"],0)
        self.assertEqual(result["data"]["0"]["destination"],"network1")

    def test_legacy_topology_mapping_and_empty_arrays_remain_valid(self):
        raw={"code":200,"data":{"link-3":{"source":"node1","destination":"network1"}}}
        self.assertEqual(compat.normalize_topology_response(raw),raw)
        self.assertEqual(compat.normalize_topology_response({"data":[]}),{"data":{}})
        self.assertEqual(compat.normalize_topology_response({"data":{}}),{"data":{}})

    def test_unknown_catalog_or_topology_shapes_fail_closed(self):
        for raw in (None,{}, {"data":[]},{"data":{"pnet0":None}},{"data":{"pnet0":1}}):
            with self.subTest(catalog=raw),self.assertRaises(ValueError):
                compat.normalize_network_type_response(raw)
        for raw in (None,{}, {"data":"ethernet"},{"data":[None]},
                    {"data":{"link-1":"node1"}},{"data":[["node1","network1"]]}):
            with self.subTest(topology=raw),self.assertRaises(ValueError):
                compat.normalize_topology_response(raw)

    def test_wrappers_are_scoped_idempotent_and_do_not_modify_raw_api_results(self):
        class Wrapper:
            async def list_network_types(self):return self.networks
            async def get_lab_topology(self,lab_path):
                self.lab_path=lab_path
                return self.topology
        module=SimpleNamespace(EVENGClientWrapper=Wrapper)
        client=Wrapper()
        client.networks={"data":{"pnet0":"pnet0"}}
        client.topology={"data":[{"source":"node1","destination":"network1"}]}
        original_networks=copy.deepcopy(client.networks)
        original_topology=copy.deepcopy(client.topology)
        compat.install_network_response_compat(module)
        compat.install_network_response_compat(module)
        self.assertEqual(asyncio.run(client.list_network_types())["data"]["pnet0"]["type"],"pnet0")
        self.assertEqual(asyncio.run(client.get_lab_topology("/Lab02.unl"))["data"],
                         {"0":original_topology["data"][0]})
        self.assertEqual(client.lab_path,"/Lab02.unl")
        self.assertEqual(client.networks,original_networks)
        self.assertEqual(client.topology,original_topology)


class BootstrapClient:
    def __init__(self):
        self.is_connected=False
        self.attempts=0
        self.failure=None
        self.establish_session=True
        self.disconnects=0
        self.read_calls=0
        self.read_results=[]

    async def ensure_connected(self):
        self.attempts+=1
        if self.failure:raise self.failure
        self.is_connected=self.establish_session

    async def disconnect(self):
        self.disconnects+=1
        self.is_connected=False


class ToolRegistry:
    def __init__(self):self.tools={}

    def tool(self):
        def register(handler):
            self.tools[handler.__name__]=handler
            return handler
        return register


class EvengReadBootstrapTests(unittest.TestCase):
    def register(self,client):
        handlers={}

        def original(mcp,current):
            @mcp.tool()
            async def list_labs(path: str="/"):
                """Read the configured lab directory."""
                if not current.is_connected:return "Not connected; use connect first"
                current.read_calls+=1
                if current.read_results:return current.read_results.pop(0)
                return {"path":path,"labs":["Lab02.unl"]}
            handlers["read"]=list_labs

            @mcp.tool()
            async def start_node(node_id: str):return {"fixture_only":node_id}
            handlers["mutation"]=start_node
        module=SimpleNamespace(register_tools=original)
        compat.install_read_tool_bootstrap(module)
        compat.install_read_tool_bootstrap(module)
        registry=ToolRegistry()
        original_tool=registry.tool
        module.register_tools(registry,client)
        self.assertEqual(registry.tool,original_tool)
        self.assertIs(module.register_tools._eveng_read_bootstrap_original,original)
        return registry,handlers

    def test_first_read_bootstraps_before_disconnected_guard_and_preserves_schema(self):
        client=BootstrapClient()
        registry,handlers=self.register(client)
        self.assertEqual(set(registry.tools),{"list_labs","start_node"})
        read=registry.tools["list_labs"]
        self.assertEqual(str(inspect.signature(read)),"(path: str = '/')")
        self.assertEqual(read.__doc__,"Read the configured lab directory.")
        self.assertEqual(asyncio.run(read(path="/existing")),
                         {"path":"/existing","labs":["Lab02.unl"]})
        self.assertEqual(client.attempts,1)
        self.assertEqual(asyncio.run(read())["labs"],["Lab02.unl"])
        self.assertEqual(client.attempts,1)

    def test_later_disconnected_read_bootstraps_again_without_connection_tool(self):
        client=BootstrapClient()
        registry,_=self.register(client)
        read=registry.tools["list_labs"]
        asyncio.run(read())
        client.is_connected=False
        self.assertEqual(asyncio.run(read())["labs"],["Lab02.unl"])
        self.assertEqual(client.attempts,2)
        self.assertNotIn("connect_eveng_server",registry.tools)

    def test_authentication_failure_is_redacted_and_does_not_reach_guarded_read(self):
        client=BootstrapClient()
        client.failure=RuntimeError("password=fixture-secret endpoint=private-details")
        registry,_=self.register(client)
        with self.assertRaisesRegex(RuntimeError,"bootstrap failed") as error:
            asyncio.run(registry.tools["list_labs"]())
        self.assertNotIn("fixture-secret",str(error.exception))
        self.assertNotIn("private-details",str(error.exception))
        self.assertFalse(client.is_connected)
        client.failure=None
        self.assertEqual(asyncio.run(registry.tools["list_labs"]())["labs"],["Lab02.unl"])

    def test_bootstrap_does_not_fabricate_a_connected_session(self):
        client=BootstrapClient()
        client.establish_session=False
        registry,_=self.register(client)
        with self.assertRaisesRegex(RuntimeError,"did not establish a session"):
            asyncio.run(registry.tools["list_labs"]())
        self.assertFalse(client.is_connected)

    def test_unselected_handlers_and_registration_failures_are_unchanged(self):
        client=BootstrapClient()
        registry,handlers=self.register(client)
        self.assertIs(registry.tools["start_node"],handlers["mutation"])
        self.assertEqual(asyncio.run(registry.tools["start_node"]("fixture")),{"fixture_only":"fixture"})
        self.assertEqual(client.attempts,0)
        original_tool=registry.tool

        def failed(mcp,current):raise ValueError("fixture-registration-error")
        module=SimpleNamespace(register_tools=failed)
        compat.install_read_tool_bootstrap(module)
        with self.assertRaisesRegex(ValueError,"fixture-registration-error"):
            module.register_tools(registry,client)
        self.assertEqual(registry.tool,original_tool)

    def test_cached_expired_cookie_refreshes_and_replays_only_this_read_once(self):
        client=BootstrapClient()
        client.is_connected=True
        client.read_results=[[SimpleNamespace(text=
            "Failed to list labs: Failed to list labs: Error: 412 User is not authenticated or session timed out (90001).")]]
        registry,_=self.register(client)
        self.assertEqual(asyncio.run(registry.tools["list_labs"]())["labs"],["Lab02.unl"])
        self.assertEqual((client.disconnects,client.attempts,client.read_calls),(1,1,2))

    def test_repeated_expiry_is_returned_without_an_authentication_loop(self):
        client=BootstrapClient()
        client.is_connected=True
        expired=[SimpleNamespace(text="Failed to list labs: Error: 401 User is not authenticated (90001).")]
        client.read_results=[expired,expired]
        registry,_=self.register(client)
        self.assertIs(asyncio.run(registry.tools["list_labs"]()),expired)
        self.assertEqual((client.disconnects,client.attempts,client.read_calls),(1,1,2))

    def test_generic_api_errors_and_successful_data_never_trigger_session_refresh(self):
        cases=["Failed to list labs: Error: 500 internal error (90001).",
               "Failed to list labs: Error: 412 Unknown lab (90002).",
               "Labs in /: Error: 412 User is not authenticated (90001).",
               "Failed to list labs: connection timeout"]
        for text in cases:
            with self.subTest(text=text):
                client=BootstrapClient()
                client.is_connected=True
                response=[SimpleNamespace(text=text)]
                client.read_results=[response]
                registry,_=self.register(client)
                self.assertIs(asyncio.run(registry.tools["list_labs"]()),response)
                self.assertEqual((client.disconnects,client.attempts,client.read_calls),(0,0,1))


if __name__=="__main__":unittest.main()
