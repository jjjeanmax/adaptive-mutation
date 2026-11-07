"""Exact epoch-control fixtures; no real unit, authority, key or VM action."""
import ast
import base64
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/eve-ng-operator'))
import native_actor_epoch_v4 as epoch


class Stream:
    def __init__(self,reply,code=0):self.reply=reply;self.channel=self;self.code=code
    def write(self,text):self.request=json.loads(text)
    def flush(self):pass
    def shutdown_write(self):pass
    def makefile(self,mode):return self
    def readline(self,maximum):return self.reply[:maximum]
    def read(self,maximum):return b''
    def recv_exit_status(self):return self.code
    def close(self):pass


class Connection:
    def __init__(self,asset,fail=False):self.asset=asset;self.fail=fail;self.requests=[]
    def exec_command(self,command,**kwargs):
        parent=self
        class Input(Stream):
            def write(self,text):
                super().write(text);parent.requests.append(self.request)
                if self.request['phase']=='preflight':self.reply=b'{"fixed_preflight":"fixture"}\n'
                elif parent.fail:self.reply=b'{"status":"HOLD_constructed_failure"}\n';self.code=21
                else:self.reply=epoch.canonical({'status':'exact_native_actor_epoch_active','old_context_and_key_preserved':True,
                    'actual_source':dict(self.request['expected_source'],producer_id=self.request['new_producer_id'])})+b'\n'
        stream=Input(b'');return stream,stream,Stream(b'')


class Actor:
    actor_id='actor-opaque';principal='u'+'a'*24
    certificate_DER_sha256='c'*64;certificate_PEM=b'public-fixture'
    def validate(self):return self


class Config:
    component_id='DEV-fixture'
    def validate(self):return self


class NativeActorEpochV4Tests(unittest.TestCase):
    def collect(self,fail=False):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        sources={asset:{'asset_id':asset,'producer_id':'old'}for asset in epoch.ASSETS}
        connections={asset:Connection(asset,fail and asset=='DMZ')for asset in epoch.ASSETS}
        registry=b'public signed fixture';issuer=b'public issuer fixture'
        with patch.object(epoch,'native_providers'),patch.object(epoch,'load_actual_native_sources',return_value=(sources,time.time()+1000)), \
             patch.object(epoch,'_validate_connections'),patch.object(epoch,'ISSUER_SHA',epoch.sha(issuer)):
            result=epoch.rotate_exact_actor('fixture-source',expected_source_sha256='a'*64,actor=Actor(),
                signed_registry_raw=registry,expected_registry_sha256=epoch.sha(registry),issuer_public_raw=issuer,
                activity_not_after_epoch=time.time()+1000,connections=connections,config=Config(),output_directory=Path(temp.name)/'epoch')
        return result,connections

    def test_both_actual_preimages_precede_first_mutation_and_each_rotates_once(self):
        result,connections=self.collect()
        self.assertEqual(result['result']['status'],'both_native_listeners_ACTUAL_verified')
        for asset,connection in connections.items():
            self.assertEqual([r['phase']for r in connection.requests],['preflight','rotate'])
            self.assertEqual(connection.requests[1]['expected_preflight'],{'fixed_preflight':'fixture'})
            self.assertEqual(connection.requests[0]['new_producer_id'],connection.requests[1]['new_producer_id'])
        self.assertNotEqual(connections['DMZ'].requests[0]['new_producer_id'],connections['INTERNAL'].requests[0]['new_producer_id'])
        self.assertTrue(result['result']['old_contexts_journals_and_keys_preserved'])

    def test_first_partial_failure_holds_preserving_raw_and_does_not_rotate_second_source(self):
        result,connections=self.collect(True)
        self.assertEqual(result['result']['status'],'HOLD')
        self.assertEqual([r['phase']for r in connections['INTERNAL'].requests],['preflight'])
        folder=Path(result['path']).parent
        self.assertTrue((folder/'DMZ-rotate.raw').is_file())
        self.assertEqual(json.loads((folder/'DMZ-rotate-receipt.json').read_bytes())['exit_code'],21)

    def test_remote_program_is_fixed_with_no_stimulus_or_widened_peer_contract(self):
        ast.parse(epoch.REMOTE)
        self.assertIn("transport['allowed_peers']=[{'ip':'10.10.20.10','certificate_sha256':fp}",epoch.REMOTE)
        self.assertIn("c.validate_config(transport)",epoch.REMOTE)
        self.assertIn("p.validate_enrollment(new)",epoch.REMOTE)
        self.assertNotIn("auditctl',",epoch.REMOTE)
        self.assertNotIn('native_client_v3.run',epoch.REMOTE)
        self.assertNotIn("systemctl','restart'",epoch.REMOTE)
        self.assertNotIn('shutil.rmtree',epoch.REMOTE)
        self.assertIn("os.rename(DEST,archive)",epoch.REMOTE)


if __name__=='__main__':unittest.main()
