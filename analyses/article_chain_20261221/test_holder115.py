"""Fictional concurrent tasks. No real data, real times or corporate claims."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import holder115 as h
import external105 as ex
from test_external105 import receipt, interval, sealed
from test_matched114 import sample,parameters
from test_export105 import inputs,prepared


def example():
    return [dict(row,returns_available=True,returns=[]) for row in inputs()]


def command(name,*args):
    return [sys.executable,'-I','-B',str(Path(h.__file__).resolve()),name,*args]


class Holder(unittest.TestCase):
    def test_interleaved_and_isolated_processes(self):
        with tempfile.TemporaryDirectory() as folder:
            cwd=Path(folder)
            models=ex.parse(subprocess.check_output(command('models'),cwd=cwd))
            self.assertEqual(models,h.fingerprints())
            src=example()
            for row in src:
                tick=row['tick']
                if row['task']=='a'*12:
                    row['returns']=[[tick*ex.STEP-2,tick*ex.STEP-4,9,200]]
                else:
                    row['returns_available']=False
            plan,pin,raw=prepared(src,models,'115')
            (cwd/'plan').write_bytes(plan)
            (cwd/'data').write_bytes(raw)
            out=subprocess.check_output(command('predict','plan',pin,'data','out'),cwd=cwd)
            sealed=(cwd/'out').read_bytes()
            self.assertEqual(ex.digest(sealed),out.decode().strip())
            self.assertEqual(h.predict(plan,pin,raw),sealed)
            self.assertNotIn(h.VERSION,ex.CONTRACTS)
            result=ex.parse(sealed)
            self.assertEqual(len(result['rows']),88)
            rx=receipt(result)
            lab=dict(plan_sha256=pin,version='labels115/1',origin='exercise',tasks=[])
            for j,task in enumerate(ex.parse(plan)['tasks']):
                lab['tasks'].append(dict(session=task['session'],task=task['task'],
                    activity='incident' if j else 'routine',autonomy='unknown',independent=False,
                    evidence_sha256=None,binding='unknown',review='unconfirmed',
                    intervals=[interval(3*j,stop=700_000_000)]))
            _,_,_,_,roster=sample()
            roster.update(plan_sha256=pin,labels_sha256=ex.digest(ex.pack(lab)))
            for side in ('routine','incident'):
                roster['pairs'][0][side]['session']='s'*12
            args=[]
            for i,blob in enumerate((plan,sealed,ex.pack(lab),ex.pack(rx),ex.pack(roster))):
                name=str(i)
                (cwd/name).write_bytes(blob)
                if i==4:
                    args.append('--pairs')
                args.extend((name,ex.digest(blob)))
            raw=subprocess.check_output(command('score',*args),cwd=cwd)
            self.assertNotIn(b'ssssssssssss',raw)
            self.assertNotIn(b'aaaaaaaaaaaa',raw)
            summary=ex.parse(raw)
            self.assertEqual(summary['status'],'descriptive_only')
            self.assertEqual(summary['paired']['eligible'],0)
            for name in ('intervals','events'):
                self.assertEqual(summary[name]['requests_per_mode'],22)
                self.assertEqual(set(summary[name]['all']),set(h.MODES))
                self.assertTrue(all(v['tasks']==0 for group in
                    summary[name]['external_candidates'].values() for v in group.values()))

    def test_rejects_wrong_pins_and_bad_input(self):
        models=h.fingerprints()
        src=example()
        valid=prepared(src,models,'115')
        invalid=[(valid[0],'a'*64,valid[2]), (*valid[:2],valid[2]+b'\n'),
                 prepared(src,dict(models,linked='0'*64),'115'),
                 prepared([dict(row,phase=3) for row in src],models,'115'),
                 prepared([dict(row,returns_available=False,returns=[[0,0,1,200]]) for row in src],models,'115')]
        for arg in invalid:
            with self.assertRaises(ValueError):
                h.predict(*arg)
            self.assertNotIn(h.VERSION,ex.CONTRACTS)

    def test_fingerprints_cover_new_paths(self):
        base=h.fingerprints()
        old=Path.read_bytes
        for filename in ('phase_linked_return.py','phase_returns.py','phase_recheck.py',
                         'holder115.py','external105.py','matched115.py','intervals112.py'):
            def version(p):
                return old(p)+(b' ' if p.name==filename else b'')
            with patch.object(Path,'read_bytes',version):
                self.assertTrue(all(v!=base[k] for k,v in h.fingerprints().items()))

    def test_no_positive_label_and_ineligible_pair(self):
        with h.protocol():
            p,a,l,r,k=sample('115')
        l['tasks'][1]['intervals']=[interval(0)]
        k['labels_sha256']=sealed(l)[1]
        z=h.evaluate(*parameters(p,a,l,r,k))
        self.assertEqual(z['confirmed_autonomous_tasks_without_positive_interval'],1)
        self.assertEqual(z['paired']['eligible'],0)
        self.assertEqual(z['paired']['excluded'],{'incident_0':1})
        self.assertNotIn(h.VERSION,ex.CONTRACTS)

    def test_observer_does_not_replace_clock(self):
        with h.protocol():
            p,a,l,r,k=sample('115')
        r['clock']='replay'
        self.assertEqual(h.evaluate(*parameters(p,a,l,r,k))['paired']['eligible'],0)
        self.assertIsNone(h.evaluate(*parameters(p,a,l,r))['paired'])
        self.assertNotIn(h.VERSION,ex.CONTRACTS)

    def test_strict_contracts(self):
        with self.assertRaises(ValueError):
            h.evaluate(*parameters(*sample('107')))
        self.assertNotIn(h.VERSION,ex.CONTRACTS)


if __name__=='__main__':
    unittest.main()
