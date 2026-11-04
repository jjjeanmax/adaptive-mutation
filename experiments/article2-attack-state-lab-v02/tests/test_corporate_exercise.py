"""Bounded stimulus tests; no sockets, credentials, native sessions or traffic."""
import importlib.util
import io
import json
from pathlib import Path
import signal
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1] / 'deployment/corporate-services/exercise_client.py'
SPEC = importlib.util.spec_from_file_location('fixed_https_exercise', SOURCE)
client = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(client)
SECRET = 'PRIVATE_OWN_ACCOUNT_VALUE_NEVER_PRINT'


class Response:
    def __init__(self, status):self.status_code=status;self.closed=False
    @property
    def text(self):raise AssertionError('body must not be accessed')
    @property
    def content(self):raise AssertionError('body must not be accessed')
    @property
    def headers(self):raise AssertionError('headers must not be emitted')
    def close(self):self.closed=True


class Session:
    def __init__(self, statuses):self.statuses=iter(statuses);self.calls=[];self.responses=[];self.closed=False
    def request(self, method, url, **kwargs):
        self.calls.append((method,url,kwargs))
        response=Response(next(self.statuses));self.responses.append(response);return response
    def close(self):self.closed=True


class CorporateExerciseTests(unittest.TestCase):
    def test_fixed_modes_enforce_counts_statuses_tls_no_redirects_and_no_labels(self):
        for mode,count in (('normal',3),('normal_retry',4),('route_probe',9),('credential_probe',9)):
            with self.subTest(mode=mode):
                operations=client.plan(mode,SECRET);session=Session([x[3] for x in operations])
                result=client.run(mode,SECRET,session_factory=lambda:session)
                self.assertEqual(result['status'],'bounded_https_sequence_completed')
                self.assertEqual(len(session.calls),count);self.assertLessEqual(count,12)
                self.assertIs(session.trust_env,False);self.assertEqual(session.verify,str(client.CA))
                self.assertTrue(session.closed);self.assertTrue(all(x.closed for x in session.responses))
                for method,url,kwargs in session.calls:
                    self.assertTrue(url.startswith('https://api.lab.test/'))
                    self.assertIs(kwargs['allow_redirects'],False);self.assertIs(kwargs['stream'],True)
                    self.assertEqual(set(kwargs),{'json','timeout','allow_redirects','stream'})
                    self.assertNotIn('mode',kwargs.get('json') or {})
                self.assertNotIn(SECRET,json.dumps(result))

    def test_retry_and_credential_probe_only_use_own_alice_and_guaranteed_invalid_candidate(self):
        for password in (SECRET,'lab02-invalid-login-candidate'):
            retry=client.plan('normal_retry',password)
            self.assertNotEqual(retry[1][2]['password'],password)
            self.assertEqual(retry[2][2],{'username':'alice','password':password})
            probe=client.plan('credential_probe',password)
            self.assertEqual(len(probe),9)
            self.assertTrue(all(body['username']=='alice' and body['password']!=password for _,_,body,_ in probe[1:]))

    def test_unexpected_status_or_redirect_stops_sequence_as_failure(self):
        for status in (500,302,403):
            session=Session([status,200,200]);result=client.run('normal',SECRET,session_factory=lambda:session)
            self.assertEqual(result['status'],'bounded_https_sequence_failed')
            self.assertEqual(len(session.calls),1);self.assertEqual(result['observations'][0]['status'],status)
            self.assertTrue(session.responses[0].closed)

    def test_request_exception_text_and_factory_exception_never_escape_into_receipt(self):
        for factory in (Mock(side_effect=RuntimeError(SECRET)), lambda:SimpleNamespace(request=Mock(side_effect=RuntimeError(SECRET)),close=lambda:None)):
            result=client.run('normal',SECRET,session_factory=factory)
            self.assertEqual(result,{'status':'bounded_https_sequence_failed','observations':[]})
            self.assertNotIn(SECRET,json.dumps(result))

    def test_deadline_prevents_later_requests(self):
        values=iter((0.,0.,0.,29.,29.));session=Session([200,200,200])
        result=client.run('normal',SECRET,session_factory=lambda:session,clock=lambda:next(values))
        self.assertEqual(result['status'],'bounded_https_sequence_failed')
        self.assertEqual(len(session.calls),1)

    def test_arbitrary_mode_or_invalid_password_is_refused_before_session_creation(self):
        factory=Mock()
        for mode,password in (('normal; id',SECRET),('https://other.example',SECRET),('normal',None),('normal','')):
            with self.assertRaises(ValueError):client.run(mode,password,session_factory=factory)
        factory.assert_not_called()

    def test_credential_file_must_be_private_owned_regular_single_link_bounded(self):
        source=Mock();source.is_symlink.return_value=False
        metadata=SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_nlink=1,st_uid=1234,st_size=80)
        source.lstat.return_value=metadata
        source.open.side_effect=lambda *args:io.BytesIO(json.dumps({'alice':SECRET}).encode())
        with patch.object(client,'Path',return_value=source),patch.object(client.os,'geteuid',return_value=1234,create=True):
            self.assertEqual(client.load_password('fixed-test-file'),SECRET)
            for field,value in (('st_mode',stat.S_IFREG|0o644),('st_nlink',2),('st_uid',5678),('st_size',4097)):
                previous=getattr(metadata,field);setattr(metadata,field,value)
                with self.assertRaises(ValueError):client.load_password('fixed-test-file')
                setattr(metadata,field,previous)
            source.is_symlink.return_value=True
            with self.assertRaises(ValueError):client.load_password('fixed-test-file')

    def test_cli_emits_fixed_failure_without_secret_or_error_string_and_cancels_only_own_alarm(self):
        import contextlib
        output=io.StringIO()
        with patch('sys.argv',['exercise_client.py','--mode','normal']), \
                patch.object(client,'load_password',side_effect=RuntimeError(SECRET)), \
                patch.object(signal,'getitimer',return_value=(0,0),create=True), \
                patch.object(signal,'ITIMER_REAL',0,create=True), \
                patch.object(signal,'SIGALRM',14,create=True), \
                patch.object(signal,'signal'),patch.object(signal,'setitimer',create=True) as timer, \
                contextlib.redirect_stdout(output):
            self.assertEqual(client.main(),2)
        self.assertNotIn(SECRET,output.getvalue())
        self.assertEqual(json.loads(output.getvalue()),{'status':'bounded_https_sequence_failed','observations':[]})
        self.assertEqual(timer.call_args_list[-1].args,(0,0))


if __name__=='__main__':unittest.main()
