"""Cross-check saved predictions, feature overlap and score projections."""
import unittest
from pathlib import Path
import json
import score247e as trial
from capture247 import fit, HERE, NUM, signature
from phase_request_handler_history import COUNT
from phase_request_two_lines import DEPTH, METHOD

def support(name):
    model = json.loads(fit.OUT.read_bytes())
    extra, prior = [fit.unpack(model[key]) for key in ('added','prior')]
    runs = json.loads((HERE/(name+'.json')).read_bytes())['runs']
    signatures = []
    chains = set()
    for rec in runs:
        past = ()
        reads = []
        for method,service,kind,status,scored in rec['events']:
            if scored:
                reads.append(signature(past,method,service,kind))
            code = 1 if 200<=status<300 else 2
            past = (*past,(METHOD[method],code,service*COUNT+kind))[-DEPTH:]
        signatures.extend(reads)
        chains.add(tuple(reads))
    return (len(set(signatures)),len(chains),sum(x in extra for x in signatures),
            sum(x in prior for x in signatures),sum(x not in extra and x not in prior for x in signatures))

class DomainTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = json.loads(trial.OUT.read_bytes())
        cls.raw = trial.sealed()

    def test_histories(self):
        self.assertEqual(support(NUM[0]),(160,76,684,64,8196))
        self.assertEqual(support(NUM[1]),(92,50,135,36,534))

    def test_routine(self):
        data = self.saved
        self.assertEqual(data['seal'],trial.LOCK)
        self.assertEqual(data['script'],trial.digest(Path(trial.__file__)))
        self.assertEqual(data['ordinary'],trial.ordinary(dict(self.raw['records']),self.raw['arms']))
        self.assertIsNone(data['corporate'])
        self.assertIsNone(data['delivery'])
        z = data['ordinary']
        self.assertEqual(z['clean/domain/ordinary247b']['gain'],984)
        self.assertEqual(z['clean/domain/ordinary247b']['loss'],0)
        self.assertEqual(z['clean/domain/ordinary247b_catalog_repeat_new']['correct'],332)
        self.assertEqual(z['clean/exact/ordinary247b_catalog_repeat_new']['correct'],0)
        self.assertEqual(z['clean/domain/ordinary247c']['gain'],93)

    def test_scope_and_order(self):
        control,_ = trial.prev.sealed()
        counts = {}
        for k,info in self.raw['records'].items():
            part,_,mode = k.split('/')
            before = trial.c.decode(control.pop(k))
            after = trial.c.decode(info)
            self.assertEqual(len(after),len(before))
            if part not in (*NUM,'r08b'):
                self.assertEqual(after,[(r[0],r[0],r[0],r[1]) for r in before])
                continue
            counter = counts.setdefault(part+'/'+mode,[0,0])
            for pre,post in zip(before,after,strict=True):
                base,full,unseen,early = pre[:4]
                old,domain,exact,late = post[:4]
                self.assertEqual(old,base)
                self.assertEqual(late,base|unseen)
                self.assertIn(domain,(base,full))
                self.assertIn(exact,(base,domain))
                if part=='r08b':
                    self.assertEqual((domain,exact),(base,base))
                else:
                    self.assertEqual(pre[4],post[4])
                    self.assertEqual(exact,full if pre[4] else base)
                counter[0] += int(early&base!=base)
                counter[1] += int(early!=late)
        self.assertEqual(self.saved['union'],counts)
        self.assertEqual(counts['r08b/clean'],[9,9])
        self.assertEqual(counts['r08b/both_bursts'],[9,10])
        self.assertEqual(len(control),363)

    def test_archives(self):
        a = self.saved['archive']
        for mode in trial.MODES:
            n = 0
            for part in ('r08b',*trial.a.PARTS):
                name = part+'/'+mode+'/'
                n += a[name+'original']['totals']['n']
                for which in ('domain','exact'):
                    self.assertEqual(a[name+which],a[name+'original'])
            self.assertEqual(n,229250)
            merged = a['r08b/'+mode+'/merged']
            self.assertEqual(merged['totals']['max_extra'],0)
            self.assertEqual(merged['cells']['known']['new_errors'],0)
            self.assertEqual(merged['cells']['pair_q3']['correct'],0)
            self.assertEqual(merged['totals']['passed'],2)
