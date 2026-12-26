import itertools
from io import BytesIO, StringIO
import json
import unittest

import observe191
from observe191 import old, Origins, Binding
from phase_request_composition import Variant, Snapshot, estimate, ALL
from test_review177 import sample, read, rows

SOURCES = Origins('dispatcher', 'owner', 'service')
SUBJECT = dict(actor='operator', recipient='registry', environment='prod')
PART = ('normal', 'a', 'lib')
X = Variant('1', frozenset([PART]))
Y = Variant('1', frozenset([('normal', 'b', 'lib')]))
Z = Variant('2', Y.parts)
W = Variant('2', X.parts)
CALL = dict(before='key', service=1, session='s', task='t', version=1,
            resource=0, request='r', method='POST')
BINDING = Binding(old.wire.call(CALL), **SUBJECT)


def facts(*options):
    return [Snapshot(src, BINDING, 70, 90, 120, 'current', frozenset(allowed))
            for src, allowed in zip(SOURCES, options or ([X], [X], [X]), strict=True)]


def choose(records, mask=1, binding=BINDING):
    return estimate(mask, binding, SOURCES, records, at=100, uncertainty=1)


class TestComposition(unittest.TestCase):
    def test_all_masks(self):
        for m in range(1, 64):
            self.assertEqual(choose(facts(), m), (m, 'supported'))
            self.assertEqual(choose(facts([X], [X], [Y]), m), (ALL, 'composition'))
            self.assertEqual(choose(facts([X], [X], [W]), m), (ALL, 'edition'))
            self.assertEqual(choose([], m), (ALL, 'missing'))

    def test_alternatives(self):
        self.assertEqual(choose(facts([X, Z], [X, Z], [Y])), (ALL, 'composition'))
        self.assertEqual(choose(facts([X, Z], [Y, W], [Y])), (ALL, 'disjoint'))
        self.assertEqual(choose(facts([X, Z], [Z, W], [Z])), (1, 'supported'))
        self.assertEqual(choose(facts([X], [X], [X, Y])), (ALL, 'invalid'))
        empty = Variant('1', frozenset())
        self.assertEqual(choose(facts([empty], [empty], [empty])), (1, 'supported'))

    def test_set_intersection_oracle(self):
        # Enumerate 15 x 15 x 4 possibilities, independently checking whole pairs.
        options = [tuple(itertools.compress((X,Y,Z,W), bits))
                   for bits in itertools.product((0,1), repeat=4) if any(bits)]
        for a,b,v in itertools.product(options, options, (X,Y,Z,W)):
            truth = any(left == v == right for left in a for right in b)
            self.assertEqual(choose(facts(a,b,[v])).mask, 1 if truth else ALL)

    def test_scope_and_time(self):
        for role in range(3):
            for change in (dict(received=98), dict(received=100), dict(expires=102),
                           dict(received=101), dict(status='gap'), dict(status='revoked'),
                           dict(issued=91), dict(issued=True), dict(origin='outsider')):
                records = facts()
                records[role] = records[role]._replace(**change)
                self.assertEqual(choose(records).mask, ALL)
            for k,v in {**CALL, **SUBJECT}.items():
                alt = v+1 if type(v) is int else 'GET' if k=='method' else 'other'
                different = (BINDING._replace(**{k:alt}) if k in SUBJECT else
                             Binding(old.wire.call({**CALL, k:alt}), **SUBJECT))
                records = facts()
                records[role] = records[role]._replace(binding=different)
                self.assertEqual(choose(records), (ALL,'binding'))
        records = [s._replace(received=97, expires=103) for s in facts()]
        self.assertEqual(choose(records), (1,'supported'))

    def test_new_and_missing(self):
        a,b,c = facts()
        for order in itertools.permutations([a,b,c,b._replace(received=100,status='revoked')]):
            self.assertEqual(choose(order), (ALL,'boundary'))
        self.assertEqual(choose([a,b,c,b._replace(received=101,status='revoked')]),
                         (1,'supported'))
        self.assertEqual(choose([a,b,c,b]), (ALL,'duplicate'))
        for role in range(3):
            self.assertEqual(choose(facts()[:role]+facts()[role+1:]), (ALL,'missing'))
        with self.assertRaises(ValueError):
            estimate(1, BINDING, SOURCES._replace(owner='service'), facts(),
                     at=100, uncertainty=0)


def fixture():
    trace = read(sample()[1]['stream'])
    for row in trace[::2]:
        row['evidence'] = {}
        for call in row['calls']:
            current = row['at']
            records = [dict(origin=origin, issued=current-10, received=current-8,
                            expires=current+10, status='current', binding={**call, **SUBJECT},
                            variants=[dict(edition='1', parts=[list(PART)])])
                       for origin in SOURCES]
            row['evidence'][call['request']] = dict(**SUBJECT, snapshots=records)
    return trace


def process(trace):
    out = StringIO()
    observe191.run(BytesIO(rows(trace)), out, 1, SOURCES)
    return [json.loads(x) for x in out.getvalue().splitlines()]


class TestReader(unittest.TestCase):
    def test_preserve_behaviour(self):
        source = sample()[1]['stream']
        out = StringIO()
        old.run(BytesIO(source), out, 1)
        expected = [json.loads(x) for x in out.getvalue().splitlines()]
        actual = process(fixture())
        self.assertEqual(actual, [dict(x,reason='supported') for x in expected])
        self.assertTrue(all(x['mask']==ALL and not x['bound'] for x in process(read(source))))

    def test_same_size_and_edition(self):
        trace = fixture()
        observed = trace[2]['evidence']['r200']['snapshots'][2]
        observed['variants'][0]['parts'][0][1] = 'b'
        result = process(trace)
        self.assertEqual((result[1]['mask'], result[1]['reason']), (ALL,'composition'))
        self.assertEqual(result[4]['mask'], 2)

    def test_future_and_malformed(self):
        for key in ('status','binding','variants'):
            trace = fixture()
            records = trace[2]['evidence']['r200']['snapshots']
            records[0][key] = None
            self.assertEqual(process(trace)[1]['mask'], ALL)
        for t,reason in ((201,'supported'), (200,'boundary'), (197,'revoked')):
            trace = fixture()
            records = trace[2]['evidence']['r200']['snapshots']
            records.append(dict(records[1],received=t,status='revoked'))
            self.assertEqual(process(trace)[1]['reason'],reason)
        trace = fixture()
        trace[2]['evidence']['r200']['snapshots'][0]['phase'] = 1
        self.assertEqual(process(trace)[1]['reason'],'invalid')

    def test_edition_replaced_at_decision(self):
        for tick, reason in ((199,'boundary'),(200,'boundary'),(201,'supported')):
            trace = fixture()
            ev = trace[2]['evidence']['r200']['snapshots']
            ev.append(dict(ev[1], received=tick, variants=[dict(edition='2',parts=[])]))
            actual = process(trace)[1]
            self.assertEqual(actual['reason'], reason)
            self.assertEqual(actual['mask'], 2 if tick>200 else ALL)

    def test_silent_loss_is_not_detectable(self):
        clean = fixture()
        dispute = fixture()
        evidence = dispute[2]['evidence']['r200']['snapshots']
        evidence.append(dict(evidence[1], status='revoked', received=197))
        self.assertEqual(process(dispute)[1]['mask'], ALL)
        evidence.pop()
        self.assertEqual(process(dispute), process(clean))
        self.assertEqual(process(dispute)[1]['mask'], 2)

    def test_isolate_history(self):
        for field in ('actor', 'recipient', 'environment', 'revoked', 'missing'):
            trace = fixture()
            ev = trace[0]['evidence']['r100']
            if field == 'missing':
                del trace[0]['evidence']
            elif field == 'revoked':
                ev['snapshots'][0]['status'] = 'revoked'
            else:
                ev[field] = 'other'
                for s in ev['snapshots']:
                    s['binding'][field] = 'other'
            actual = process(trace)
            self.assertEqual(actual[1]['mask'], ALL, field)
            self.assertEqual(actual[1]['reason'], 'supported', field)
            self.assertEqual(actual[4]['mask'], 2, field)

    def test_concurrent_cases(self):
        for neighbour in ('other', 'r'):
            trace = fixture()
            row = trace[2]
            extra = dict(row['calls'][0], task=neighbour, request='new', before='alt')
            row['calls'].append(extra)
            row['assignments'].append(dict(row['assignments'][0], **extra))
            trace[3]['links'].append(dict(request='new',after='alt'))
            result = process(trace)
            self.assertEqual(result[1]['mask'], ALL if neighbour=='r' else 2)
            self.assertEqual(result[2]['mask'], ALL)
            self.assertEqual(result[2]['reason'], 'missing')
            self.assertEqual(result[-1]['mask'], 2)

    def test_emits_before_close(self):
        trace = fixture()
        flushed = []
        class Output(StringIO):
            def flush(self):
                flushed.append(self.getvalue())
        out = Output()
        def feed():
            for i, row in enumerate(trace):
                if i%2:
                    self.assertEqual(len(flushed), 1+i//2)
                    self.assertEqual(json.loads(flushed[-1].splitlines()[-1])['at'], row['at'])
                yield rows([row])
        observe191.run(feed(), out, 1, SOURCES)


if __name__ == '__main__':
    unittest.main()
