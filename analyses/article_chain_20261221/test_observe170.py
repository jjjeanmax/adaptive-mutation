"""Synthetic holder-side checks. No access to incident or archive data."""
from io import StringIO
import json
import unittest

import observe170 as n
from prepare135 import pack


def sample(at, *, redacted=False, task='a', session='s', version=1, key='key',
           after=None, service=1, method='GET', late=False, suffix=''):
    name = f'r{at}'+suffix
    c = dict(session=session,task=task,version=version,request=name,before=key)
    if not redacted:
        c.update(resource=0,method=method,service=service)
    p = dict(c,received=at+1 if late else at-4,expires=at+9)
    return [dict(at=at,calls=[c],assignments=[] if late else [p]),
            dict(at=at,delivered=at+2,links=[dict(request=name,after=key if after is None else after)],
                 confirmations=[p] if late else [])]


def combine(left,right):
    for i,fields in enumerate((('calls','assignments'),('links','confirmations'))):
        for k in fields:
            left[i][k].extend(right[i][k])
    return left


def execute(records,u=0,engine=n):
    sink = StringIO()
    limits,groups = engine.run((pack(row)+b'\n' for row in records),sink,u)
    assert groups*2==len(records)
    return list(map(json.loads,sink.getvalue().splitlines()))


def summary(records,u=0,engine=n):
    return [(v['bound'],v['mask']) for v in execute(records,u,engine)]


class Input(unittest.TestCase):
    def test_strict_redactions(self):
        for fields in (dict(resource=0),dict(service=0,method='GET'),dict(status=200),
                       dict(phase=0),dict(before=''),dict(session='bad name'),
                       dict(version=True),dict(version=0),dict(task=None)):
            for kind in ('calls','assignments'):
                a,b = sample(10,redacted=True)
                a[kind][0].update(fields)
                with self.assertRaises(ValueError):
                    execute([a,b])
        a,b = sample(10,redacted=True)
        for k in ('received','expires'):
            with self.assertRaises(ValueError):
                n.assignment({key:v for key,v in a['assignments'][0].items() if key!=k})

    def test_either_shape_requires_matching_proof(self):
        for hidden in (True,False):
            a,b = sample(10,redacted=hidden)
            a['assignments'] = sample(10,redacted=not hidden)[0]['assignments']
            self.assertEqual(summary([a,b]+sample(20,service=2)),[(False,63)]*2)
            a,b = sample(10,redacted=hidden,late=True)
            b['confirmations'] = sample(10,redacted=not hidden,late=True)[1]['confirmations']
            self.assertEqual(summary([a,b]+sample(20,service=2)),[(False,63)]*2)

    def test_complete_replays_match_bound_semantics(self):
        for late in (True,False):
            tape = sample(10,late=late)+sample(20,service=2)+sample(30,service=1)
            self.assertEqual(summary(tape),summary(tape,engine=n.previous))
            self.assertEqual(summary(tape)[:2],[(not late,63),(True,2)])
        a,b = sample(10)
        a['assignments'].clear()
        tape = [a,b]+sample(20)+sample(30,version=2)+sample(40)
        self.assertEqual(summary(tape),summary(tape,engine=n.previous))
        self.assertEqual(summary(tape),[(False,63),(False,63),(True,63),(False,63)])

    def test_explicit_redaction_is_still_bound(self):
        rows = sample(10,redacted=True)
        self.assertEqual(summary(rows),[(True,63)])
        with self.assertRaises(ValueError):
            execute(rows,engine=n.previous)
        self.assertEqual(summary(sample(10,redacted=True,late=True)+sample(20)),
                         [(False,63),(True,63)])
        a,b = sample(10,redacted=True)
        a['assignments'] = []
        self.assertEqual(summary([a,b]+sample(20)),[(False,63)]*2)

    def test_actual_bridge_masks_including_missing(self):
        engine = n.make_observer()
        rows = []
        expected = []
        for j in range(20):
            at = 100+20*j
            a,b = sample(at,key=f'k{j}',after=f'k{j+1}',redacted=j in (3,7,9,10,16),
                         service=j%2,method='GET' if j%5<3 else 'POST')
            rows.extend([a,b])
            item = n.intake(n.call(a['calls'][0]))
            if j in (3,7,9,10,16):
                self.assertIs(type(item),n.Missing)
            value, = engine.begin(at,(item,),complete=True)
            expected.append((True,value.chosen))
            self.assertTrue(engine.finish((n.Link(**b['links'][0]),)))
        self.assertEqual(summary(rows),expected)
        self.assertTrue(any(v!=63 for _,v in expected))

    @staticmethod
    def support():
        rows = []
        for at,service,resource in ((10,1,1),(20,3,2),(30,1,2)):
            a,b = sample(at,service=service)
            a['calls'][0]['resource'] = a['assignments'][0]['resource'] = resource
            rows.extend([a,b])
        return rows

    def test_redacted_estimate_requires_binding_and_does_not_vote(self):
        rows = self.support()
        a,b = sample(40,redacted=True)
        self.assertFalse(hasattr(n.intake(n.call(a['calls'][0])),'method'))
        self.assertEqual(summary(rows+[a,b]+sample(50,redacted=True))[-2:],
                         [(True,2),(True,63)])
        a['assignments'].clear()
        self.assertEqual(summary(rows+[a,b])[-1],(False,63))
        self.assertEqual(summary(rows+sample(40,redacted=True,late=True))[-1],(False,63))
        self.assertEqual(summary(rows+sample(40,redacted=True,version=2))[-1],(True,63))

    def test_clock_margin_is_propagated_to_the_observer(self):
        from phase_request_history import LIMIT
        rows = self.support()+sample(30+LIMIT-1,redacted=True)
        self.assertEqual(summary(rows,u=0)[-1],(True,2))
        self.assertEqual(summary(rows,u=1)[-1],(True,63))

    def test_group_before_closure(self):
        a,b = sample(10,redacted=True,late=True)
        out = StringIO()
        def stream():
            yield pack(a)+b'\n'
            before = json.loads(out.getvalue())
            self.assertEqual((before['bound'],before['mask']),(False,63))
            yield pack(b)+b'\n'
        limits,count = n.run(stream(),out,0)
        self.assertEqual((dict(limits),count),({},1))

    def test_cross_task_independence(self):
        a,b = combine(sample(10,redacted=True,late=True),
                      sample(10,task='other',suffix='b'))
        b['confirmations'][0]['task']='other'
        tape = [a,b]+sample(20,service=2)+sample(30,task='other',service=2)
        self.assertEqual(summary(tape),[(False,63),(True,63),(False,63),(True,2)])
        self.assertEqual(summary(sample(10)+sample(20,session='other',service=2))[-1],(True,63))

    def test_one_missing_proof_quarantines_only_its_group(self):
        a,b = combine(sample(20,service=2),sample(20,redacted=True,late=True,suffix='b'))
        first = sample(10)+[a,b]+sample(30,service=2)
        answers = summary(first)
        self.assertEqual(answers[1:3],[(False,63)]*2)
        self.assertTrue(answers[-1][0])
        b['confirmations'].clear()
        self.assertEqual(summary(first)[-1],(False,63))

    def test_valid_same_group_with_mixed_inputs(self):
        a,b = combine(sample(20,service=2),sample(20,redacted=True,suffix='b'))
        items = execute(sample(10)+[a,b]+sample(30))
        self.assertTrue(all(x['bound'] for x in items))
        self.assertEqual(items[1]['mask'],2)
        for key in ('calls','assignments'):
            a[key].reverse()
        b['links'].reverse()
        self.assertEqual({x['request']:x for x in items},
                         {x['request']:x for x in execute(sample(10)+[a,b]+sample(30))})

    def test_rotation_and_retirement(self):
        tape = sample(10,after='next')+sample(20,key='next',service=2)
        self.assertEqual(summary(tape)[-1],(True,2))
        tape += sample(30,redacted=True)+sample(40,key='next')+sample(50,version=2)
        self.assertEqual(summary(tape)[-3:],[(False,63),(False,63),(True,63)])

    def test_conflicting_versions_and_proofs(self):
        a,b = combine(sample(10),sample(10,version=2,redacted=True,suffix='z'))
        tape = [a,b]+sample(20,version=2)+sample(30,version=1)+sample(40,version=3)
        self.assertEqual(summary(tape),[(False,63)]*4+[(True,63)])
        a,b = sample(10,redacted=True)
        a['assignments']*=2
        self.assertEqual(summary([a,b]+sample(20)),[(False,63)]*2)

    def test_bad_link_join_cannot_supply_history(self):
        tape = combine(sample(10,after='end'),sample(10,key='other',after='end',
                                                       redacted=True,suffix='b'))
        self.assertEqual(summary(tape+sample(20,key='end'))[-1],(False,63))

    def test_repeated_id_and_bad_wire(self):
        a,b = sample(10,redacted=True)
        for tape in ([],[a],[a,dict(b,status=200)],[a,dict(b,links=[])],
                     [a,dict(b,links=b['links']*2)],combine(sample(10),sample(10,task='z'))):
            with self.assertRaises(ValueError):
                execute(tape)
        with self.assertRaises(ValueError):
            n.run([b'{"at":10,"at":10,"calls":[],"assignments":[]}'],StringIO(),0)
        c,d = sample(20)
        for obj in (c['calls'][0],c['assignments'][0],d['links'][0]):
            obj['request']='r10'
        with self.assertRaises(ValueError):
            execute([a,b,c,d])

    def test_bounds_and_expiry(self):
        self.assertEqual(summary(sample(10,redacted=True),u=2),[(False,63)])
        a,b = sample(10,redacted=True)
        a['assignments'][0]['expires']=12
        self.assertEqual(summary([a,b],u=1),[(False,63)])
        with self.assertRaises(ValueError):
            execute(sample(10)+sample(14),u=1)
        for stamp in (9,13):
            a,b = sample(10,late=True,redacted=True)
            b['confirmations'][0]['received']=stamp
            with self.assertRaises(ValueError):
                execute([a,b])
        for change in (dict(expires=14),dict(version=2),dict(before='other')):
            a,b = sample(10,late=True,redacted=True)
            b['confirmations'][0].update(change)
            self.assertEqual(summary([a,b]+sample(20),u=1),[(False,63)]*2)


if __name__ == '__main__':
    unittest.main()
