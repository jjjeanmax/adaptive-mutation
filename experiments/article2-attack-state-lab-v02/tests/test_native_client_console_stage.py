import base64
import copy
import hashlib
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

OPERATOR = Path(__file__).resolve().parents[1] / 'deployment/eve-ng-operator'
sys.path.insert(0, str(OPERATOR))
import stage_native_client_console as stage


def fixture():
    files={name:(stage.SOURCE/name).read_bytes().replace(b'\r\n',b'\n') for name in stage.PUBLIC}
    files.update({'ca.crt':b'unit-public-ca','client.crt':b'unit-public-certificate',
                  'client.key':b'-----BEGIN PRIVATE KEY-----\nunit-secret-not-real-key\n'})
    return {name:base64.b64encode(raw).decode() for name,raw in files.items()}


class NativeClientConsoleStageTests(unittest.TestCase):
    def setUp(self):
        self.payload=fixture(); self.pin=hashlib.sha256(b'unit-DER').hexdigest()
        self.ca=patch.object(stage,'CA_SHA',hashlib.sha256(b'unit-public-ca').hexdigest())
        self.der=patch.object(stage.ssl,'PEM_cert_to_DER_cert',return_value=b'unit-DER')
        self.ca.start();self.der.start();self.addCleanup(self.ca.stop);self.addCleanup(self.der.stop)

    def test_payload_is_only_reviewed_source_and_client2_leaf_material(self):
        self.assertEqual(set(stage.validate_payload(self.payload,self.pin)),stage.FILES)
        for alteration in ('path','source','ca','key'):
            payload=copy.deepcopy(self.payload)
            if alteration=='path':payload['../server.key']=payload.pop('client.key')
            else:
                name={'source':'service.py','ca':'ca.crt','key':'client.key'}[alteration]
                payload[name]=base64.b64encode(b'unreviewed').decode()
            with self.subTest(alteration=alteration),self.assertRaises(stage.Refused):
                stage.validate_payload(payload,self.pin)

    def test_wrong_node_refuses_before_network(self):
        with patch.object(stage,'connect') as connect,self.assertRaisesRegex(stage.Refused,'users_only'):
            stage.stage(SimpleNamespace(node=7),self.payload,self.pin)
        connect.assert_not_called()

    def test_private_stdin_is_sent_only_after_acknowledged_echo_off(self):
        console=stage.NativeClientConsole(None)
        with patch.object(console,'_fixed_frame',side_effect=[{'terminal_echo':False},{'status':'ok'}]) as frame:
            result=console.stage(self.payload,self.pin)
        self.assertEqual(result,{'status':'ok'})
        self.assertIn('set +o history; unset HISTFILE',frame.call_args_list[0].args[0])
        body=frame.call_args_list[1].args[0]
        self.assertTrue(body.startswith("/usr/bin/python3 - <<'LAB02_PRIVATE_STDIN_"))
        self.assertNotIn('unit-secret-not-real-key',body)
        self.assertTrue(all(len(line)<1024 for line in body.splitlines()))
        self.assertTrue(frame.call_args_list[1].kwargs['restore_echo'])

    def test_failed_echo_preparation_never_transmits_private_payload(self):
        console=stage.NativeClientConsole(None)
        with patch.object(console,'_fixed_frame',return_value={'terminal_echo':True}) as frame:
            with self.assertRaisesRegex(stage.Refused,'echo_must_be_disabled'):
                console.stage(self.payload,self.pin)
        self.assertEqual(frame.call_count,1)


if __name__=='__main__':unittest.main()
