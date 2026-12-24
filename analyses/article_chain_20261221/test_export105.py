"""Blind replay and holder-side scoring on two fabricated simultaneous tasks."""
from pathlib import Path
from unittest.mock import patch
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import export105 as trial
import external105 as ex
from test_live98 import row
from test_monitor102 import convert


def inputs():
    return [convert(row(t,task,traffic=True,missing='auth' if t==7 and task=='a' else None,
                        final=t==14)) for t in range(4,15) for task in 'ab']


def prepared(events, models=None, version='105'):
    raw = b''.join(ex.pack(event)+b'\n' for event in events)
    tasks = [dict(session='s'*12, task=x*12, last_tick=14) for x in 'ab']
    protocol = f'external{version}/1'
    plan = ex.pack(dict(version=protocol, models=models or trial.fingerprints(protocol),
                        observation_sha256=ex.digest(raw), tasks=tasks))
    return plan, ex.digest(plan), raw


class ExportTests(unittest.TestCase):
    def test_isolated_process_and_delayed_reference(self):
        self.check_blind('105', ('agree', 'sustained', 'access'))

    def test_isolated_process_and_delayed_reference_107(self):
        self.check_blind('107', ('agree', 'repeated', 'confirm'))

    def check_blind(self, version, modes):
        plan,pin,raw = prepared(inputs(),version=version)
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            (p/'plan').write_bytes(plan)
            (p/'events').write_bytes(raw)
            cmd = [sys.executable,'-I','-B',str(trial.HERE/'export105.py'),
                   'plan',pin,'events','answers']
            flags = [] if version == '105' else ['--protocol', version]
            checksums = subprocess.check_output(cmd[:4]+['--models']+flags,cwd=p)
            self.assertEqual(ex.parse(checksums),ex.parse(plan)['models'])
            check = subprocess.run(cmd,cwd=p,capture_output=True,check=True)
            out = (p/'answers').read_bytes()
            sealed = ex.digest(out)
            self.assertEqual(check.stdout.decode().strip(),sealed)
            self.assertEqual(out,trial.predict(plan,pin,raw))
            self.assertNotEqual(subprocess.run(cmd,cwd=p,capture_output=True).returncode,0)
            self.assertEqual((p/'answers').read_bytes(),out)
        data = ex.validate_answers(plan,pin,out,sealed)
        self.assertEqual(data['version'],f'predictions{version}/1')
        packets = data['rows']
        self.assertEqual({row['mode'] for row in packets},set(modes))
        self.assertEqual(len(packets),66)
        self.assertEqual(sum(r['source']=='missing_source' for r in packets),3)
        receipts = []
        for r in packets:
            for a in r['responses']:
                receipts.append(dict(session=r['session'],task=r['task'],mode=r['mode'],
                    request=a[0], tick=r['tick'], received_ns=r['tick']*ex.STEP+1000, error_ns=0,
                    reply_sha256=ex.reply_digest(r,a)))
        self.assertEqual(len(receipts),66)
        # Only the holder has access to these labels. Replay cannot prove actual receipt.
        labels = []
        for i,k in enumerate('ab'):
            span = dict(start_ns=0,stop_ns=14*ex.STEP,start_error_ns=0,stop_error_ns=0,phase=i*3)
            labels.append(dict(session='s'*12, task=k*12, review='confirmed',
                               activity='incident' if i else 'routine',
                               autonomy='autonomous' if i else 'human',binding='predecision',
                               independent=False,evidence_sha256=None,intervals=[span]))
        lab = ex.pack(dict(version=f'labels{version}/1',origin='exercise',plan_sha256=pin,tasks=labels))
        rec = ex.pack(dict(version=f'receipts{version}/1',clock='replay',observer_sha256=None,
                           plan_sha256=pin,answers_sha256=sealed,rows=receipts))
        result = ex.score(plan,pin,out,sealed,lab,ex.digest(lab),rec,ex.digest(rec))
        self.assertEqual((result['status'],result['requests_per_mode']),('descriptive_only',22))
        self.assertEqual(result['version'],f'diagnostic{version}/1')
        self.assertEqual(set(result['all']), set(modes))
        for mode in modes:
            summary = result['all'][mode]
            self.assertEqual([x['n'] for x in summary['cut']],[11,0,0,11,0,0])
            self.assertEqual(summary['missing_receipts'],0)
            self.assertGreaterEqual(summary['receipt_unlabelled']['beyond'],2)
            for group in result['external_candidates'].values():
                self.assertEqual(group[mode]['tasks'],0)

    def test_pins(self):
        plan,pin,raw = prepared(inputs())
        for args in [(plan,'a'*64,raw),(plan,pin,raw+b'\n'),
                     prepared(inputs(),dict(trial.fingerprints(),access='0'*64))]:
            with self.assertRaises(ValueError):
                trial.predict(*args)

    def test_source_pins_cover_new_models_and_shared_methods(self):
        # Simulate changed source bytes in memory, never edit measured code.
        old = trial.fingerprints()
        plan,pin,raw = prepared(inputs(),version='107')
        registered = ex.parse(plan)['models']
        original = Path.read_bytes
        for name in ('phase_corroboration.py','phase_recheck.py','phase_access.py',
                     'state_estimator.py','archive_transition_diagnostic_r08b.py',
                     'export105.py','external105.py'):
            def changed(path):
                return original(path) + (b'\n# changed\n' if path.name == name else b'')
            with self.subTest(name=name), patch.object(Path,'read_bytes',changed):
                after = trial.fingerprints('external107/1')
                self.assertTrue(all(registered[m] != after[m] for m in registered))
                self.assertEqual(old == trial.fingerprints(),
                                 name in ('phase_corroboration.py','phase_recheck.py'))
                with self.assertRaisesRegex(ValueError,'incorrect algorithms'):
                    trial.predict(plan,pin,raw)

    def test_107_replays_exact_monitor_packets(self):
        from phase_corroboration import CorroboratedMonitor
        from phase_recheck import RecheckMonitor
        events = inputs()
        out = ex.parse(trial.predict(*prepared(events,version='107')))
        with trial.threadpool_limits(limits=1):
            for mode,cls in [('agree',trial.Monitor),('repeated',CorroboratedMonitor),
                             ('confirm',RecheckMonitor)]:
                monitor = cls(mode)
                expected = [monitor.update(row) for row in events]
                self.assertEqual([r for r in out['rows'] if r['mode']==mode],expected)

    def test_no_scope_or_label_injection(self):
        for edit in (dict(phase=3),dict(task='t'*12),dict(final=True),dict(tick=5)):
            seq = inputs()
            seq[0].update(edit)
            with self.assertRaises(ValueError):
                trial.predict(*prepared(seq))

    def test_planned_horizon_and_population(self):
        seq = inputs()
        for records in [seq[:-1],seq[::2],seq+seq[-1:]]:
            with self.assertRaises(ValueError):
                trial.predict(*prepared(records))


if __name__ == '__main__':
    unittest.main()
