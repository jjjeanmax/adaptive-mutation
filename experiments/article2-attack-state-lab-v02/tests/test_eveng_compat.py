"""Prepared-request verification uses the explicit CA rather than system roots."""
import asyncio
import copy
import importlib.util
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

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


if __name__=="__main__":unittest.main()
