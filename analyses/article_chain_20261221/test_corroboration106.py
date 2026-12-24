"""Independent prefix, isolation and wire checks using only synthetic event streams."""
from copy import deepcopy
from itertools import product
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import measure106
from choose106 import RULES, select
from live106 import Combined, receiver, parse, pack
from phase_corroboration import Corroboration, CorroboratedMonitor, CorroboratedReceiver, MODES
from phase_early import Early
from phase_history import Evidence
from phase_access import Support
from phase_monitor import STEP, ALL
from test_live98 import row
from test_monitor102 import convert


KEY = ('session','first')
EMPTY = (6,6,0)
GAP = (6,6,-1)
TICKS = range(4,26)


def stream_row(tick, job, *, blind=False, rename=False):
    """Last read identical, preceding activity and loss of telemetry differ."""
    a = job == 'a'
    record = row(tick, job, final=tick == TICKS[-1],
                 missing='flow' if not a and tick == 13 else None,
                 traffic=a or tick % 3 == 0 or tick == TICKS[-1])
    if rename:
        record.update(session='z'*12, task=('b' if a else 'a')*12)
    if record['events']:
        read = record['events'][0]
        if blind:
            del read['local_ref']
        else:
            ids = [tick % 2, (tick // 2) % 4]
            read['local_ref'] = [1009 - x*13 for x in ids] if rename else ids
    if a and tick in (4,7,10):
        stamp = (tick-1)/20
        record['events'].append(dict(source='auth',success=True,occurred_s=stamp,received_s=stamp))
    return record


def replay(sequence, *, blind=False, rename=False):
    engine = Combined()
    selected = {}
    seen = {m: set() for m in RULES}
    for t,job in sequence:
        r = stream_row(t, job, blind=blind, rename=rename)
        got = parse(pack(engine.update(parse(pack(r)))))
        for k in ('session','task','tick','final'):
            if got[k] != r[k]:
                raise AssertionError('key changed')
        if set(got['responses']) != set(RULES):
            raise AssertionError('missing channel')
        for mode, responses in got['responses'].items():
            for request, _, _ in responses:
                if (job,request) in seen[mode]:
                    raise AssertionError('duplicate answer')
                seen[mode].add((job,request))
        selected[job,t] = got['source'],got['scores'],got['responses']
    if any(v != selected.keys() for v in seen.values()):
        raise AssertionError('request coverage')
    if engine.filter.past or engine.support.entries or any(v.entries for v in engine.checks.values()):
        raise AssertionError('history retained after final')
    return selected


class CorroborationTests(unittest.TestCase):
    def assert_prefix(self, seq):
        base, history, access = Early('both'), Evidence('sustained'), Support('access')
        checks = {m:Corroboration(m) for m in MODES}
        seen = {m:{} for m in MODES}
        log = []
        for i,(current,onset,p) in enumerate(seq):
            args = KEY,i+4,current,onset,p
            flags = dict(final=i == len(seq)-1,available=True)
            log.append([0]*3+[current,onset]+[0]*17+[p])
            initial = base.update(KEY,i+4,current,onset,0,**flags)
            sustained = history.apply(*args,initial,**flags)
            control = access.apply(*args,sustained,**flags)
            snapshot = tuple(control)
            for m,rule in checks.items():
                replies = rule.apply(*args,control,**flags)
                self.assertEqual(tuple(control),snapshot)
                self.assertEqual([x[0] for x in replies],[x[0] for x in control])
                for request,q,_ in replies:
                    j = request-4
                    self.assertNotIn(j,seen[m])
                    self.assertEqual(select(log,j,m),(i,q),(m,seq,j))
                    seen[m][j] = i,q
        self.assertFalse(base.active or history.past or access.entries)
        for m,rule in checks.items():
            self.assertFalse(rule.entries)
            self.assertEqual(seen[m],{j:select(log,j,m) for j in range(len(log))},(m,seq))

    def test_all_prefixes_against_flat_replay(self):
        alphabet = (EMPTY,GAP,(0,0,0),(3,6,0),(6,3,200),(3,3,0),
                    (4,4,9000),(4,6,8999),(6,5,12000),(5,6,30000))
        for size in range(1,5):
            for seq in product(alphabet,repeat=size):
                self.assert_prefix(seq)
        for prefix in [((1,6,0),)*6, ((6,2,0),EMPTY,(2,6,0))]:
            self.assert_prefix(prefix+(EMPTY,EMPTY,(3,3,0)))

    def codes(self, seq, *, missing=(), reason='uncertain'):
        values = {}
        for m in MODES:
            rule = Corroboration(m)
            for tick,pair in enumerate(seq,4):
                final = tick == 3+len(seq)
                ready = [(4,6,reason)] if final else []
                out = rule.apply(KEY,tick,*pair,ready,available=tick not in missing,final=final)
            values[m] = out[0][1]
            self.assertFalse(rule.entries)
        return values

    def test_each_confirmation_rule(self):
        for q in (3,4,5):
            cases = [
                ((EMPTY,EMPTY,(q,q,10)),set(MODES)),
                (((6,q,0),EMPTY,(q,6,0)),{'repeated','latest','extended'}),
                ((EMPTY,EMPTY,(q,6,0)),{'latest','extended'}),
                ((EMPTY,(q,6,0),(6,q,0)),{'extended'}),
                ((EMPTY,EMPTY,(6,q,0)),set()),
                (((q,q,0),(q,6,0),EMPTY),set()),
                (((6,0,0),EMPTY,(q,q,0)),set()),
                ((EMPTY,EMPTY,(q,1,0)),set()),
            ]
            for seq,active in cases:
                self.assertEqual(self.codes(seq),{m:q if m in active else 6 for m in MODES})
        for q in (0,1,2):
            self.assertEqual(set(self.codes(((q,q,0),)*3).values()),{6})

    def test_competing_threshold_is_inclusive_at_every_position(self):
        for scores in product((8999,9000,9001),repeat=3):
            values = self.codes(tuple((4,4,p) for p in scores))
            self.assertEqual(set(values.values()),{6 if min(scores)>=9000 else 4})
            self.assertEqual(set(self.codes(tuple((3,3,p) for p in scores)).values()),{3})

    def test_reject_short_missing_or_aborted(self):
        for n in (1,2,4):
            self.assertEqual(set(self.codes(((3,3,10),)*n).values()),{6})
        for j in range(3):
            seq = [(3,3,0)]*3
            self.assertEqual(set(self.codes(seq,missing=(4+j,)).values()),{6})
            seq[j] = GAP
            self.assertEqual(set(self.codes(seq).values()),{6})
        for why in ('competing','missing_source','no_followup'):
            self.assertEqual(set(self.codes(((3,3,0),)*3,reason=why).values()),{6})

    def test_only_oldest_unresolved_response_is_eligible(self):
        for mode in MODES:
            rule = Corroboration(mode)
            for t in (4,5,6):
                raw = [(4,6,'uncertain'),(5,6,'uncertain'),(6,6,'no_followup')] if t==6 else []
                out = rule.apply(KEY,t,3,3,2,raw,available=True,final=t==6)
            self.assertEqual(out,[(4,3,'observed'),*raw[1:]])
            self.assertEqual(raw[0],(4,6,'uncertain'))
        rule = Corroboration('latest')
        for t in (4,5,6):
            out = rule.apply(KEY,t,3,3,0,[(4,2,'observed')],available=True,final=t==6)
        self.assertEqual(out,[(4,2,'observed')])

    def test_history_is_local_to_both_keys(self):
        keys = (KEY, ('session','second'), ('other','first'))
        for m in MODES:
            rule = Corroboration(m)
            for tick in (4,5,6):
                for i,key in enumerate(keys):
                    q = 3+i
                    value = GAP if i==1 and tick==5 else (q,q,100)
                    raw = [(4,6,'uncertain')] if tick==6 else []
                    got = rule.apply(key,tick,*value,raw,available=True,final=tick==6)
                    if tick==6:
                        self.assertEqual(got[0][1],6 if i==1 else q)
            self.assertFalse(rule.entries)

    def test_invalid_or_nonconsecutive_sample(self):
        with self.assertRaises(ValueError):
            Corroboration('access')
        c = Corroboration('repeated')
        c.apply(KEY,4,*EMPTY,[],available=True,final=False)
        for t,x,y,p in [(4,6,6,1),(6,6,6,0),(5,True,6,0),(5,3,3,-1),(5,6,6,1000001)]:
            with self.assertRaises(ValueError):
                c.apply(KEY,t,x,y,p,[],available=True,final=False)
        c.apply(KEY,5,*EMPTY,[],available=True,final=True)
        self.assertFalse(c.entries)

    def test_independent_tasks_bijection_and_blind(self):
        for blind in (False,True):
            baseline = {}
            for job in 'ab':
                baseline.update(replay(((t,job) for t in TICKS),blind=blind))
            self.assertNotEqual([baseline['a',t] for t in TICKS],[baseline['b',t] for t in TICKS])
            for rename,order in [(False,'ab'),(True,'ba')]:
                self.assertEqual(replay(product(TICKS,order),blind=blind,rename=rename),baseline)
            # Vary only the pseudonyms, preserving the delivery order.
            self.assertEqual(replay(product(TICKS,'ab'),blind=blind,rename=True),baseline)

    def test_monitor_and_transport_receipt(self):
        engine = Combined()
        monitors = {m:CorroboratedMonitor(m) for m in MODES}
        rx = {m:receiver(m) for m in MODES}
        for tick,job in product(TICKS,'ab'):
            record = stream_row(tick,job,blind=job=='b')
            got = parse(pack(engine.update(record)))
            for m,monitor in monitors.items():
                msg = monitor.update(convert(record))
                self.assertEqual(msg['responses'],got['responses'][m])
                self.assertEqual(msg['source'],got['source'])
                self.assertEqual(msg['mode'],m)
                self.assertIsInstance(rx[m],CorroboratedReceiver)
                view = rx[m].receive(msg,tick*STEP+2)
                if msg['final'] or msg['source']=='missing_source':
                    self.assertEqual(view.possible,ALL)
        for model in monitors.values():
            self.assertFalse(model.corroboration.entries or model.support.entries or model.evidence.past)

    def test_isolated_worker_receives_only_synthetic_observations(self):
        requests = [stream_row(t,job,blind=job=='b',rename=True)
                    for t,job in product(TICKS,'ba')]
        process = subprocess.run([sys.executable,'-I','-B',str(measure106.HERE/'live106.py')],
                                 input=b''.join(pack(r) for r in requests),
                                 stdout=subprocess.PIPE,timeout=60,check=True)
        first,*packets = map(parse,process.stdout.splitlines())
        self.assertEqual(first,'ready')
        engine = Combined()
        for r,msg in zip(requests,packets,strict=True):
            self.assertEqual(msg,parse(pack(engine.update(r))))

    def test_preserve_chain_when_local_ref_is_omitted(self):
        seq = [dict(index=i,source='http',occurred_s=i*.01,received_s=i*.01,
                    method='GET',status=200,bytes=100) for i in range(250)]
        original = deepcopy(seq)
        def attach(events,records,factor):
            return [dict(e,local_ref=[e['index']%4,0]) for e in events]
        with patch.object(measure106,'transform',return_value=(seq,measure106.DENSE,1)), \
                patch.object(measure106,'attach',side_effect=attach) as wrapped:
            def sample(mode):
                return next(measure106.streams([{}],mode))[1:]
            blind,n = sample('blind')
            wrapped.assert_not_called()
            chain,m = sample('chain')
            drop,_ = sample('drop')
            self.assertEqual(n,m)
            self.assertTrue(all('local_ref' in e for e in chain))
            self.assertTrue(all('local_ref' not in e for e in blind))
            self.assertEqual(blind,[{k:v for k,v in e.items() if k!='local_ref'} for e in chain])
            self.assertNotEqual([e['index'] for e in drop],[e['index'] for e in chain])
            self.assertEqual(seq,original)


if __name__ == '__main__':
    unittest.main()
