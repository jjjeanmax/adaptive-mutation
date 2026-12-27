"""250. Сверка групповой выдачи с зафиксированной версией 249 без архивов."""
from itertools import product
import unittest
from unittest.mock import patch

import test_phase_request_revision_receiver as old
from phase_request_group_receiver import GroupReceiver
from phase_request_revision_receiver import Receiver, UNKNOWN


class ReceiverRegression(old.ReceiverTests):
    """Те же проверки полномочий, времени и учёта для нового получателя."""
    def setUp(self):
        target = patch.object(old, 'Receiver', GroupReceiver)
        target.start()
        self.addCleanup(target.stop)


class Model:
    """Сохраняет аргументы, выдаёт разные маски в зависимости от истории."""
    def __init__(self):
        self.seen = []

    def infer(self, history, method, service, kind):
        self.seen.append((history, method, service, kind))
        return (2, 6) if history[-1][1] == 1 else (9, 17)


def replay(cls, edit=None, indices=(0,), *, receipts=True, reissue=False):
    seats = [dict(op='seat', session='s', at=1, issued=0, until=10**11,
                  slot=f'w{k}', generation=1, **old.owner(k)) for k in range(2)]
    model = Model()
    clock = old.Clock()
    operands = (bytes(bytearray(32)), bytes(bytearray(32)))
    r = cls(seats, model, operands, 2, (old.GRANT, old.GRANT), old.COMMON,
            clock=clock)
    first, evidence, ready, _ = old.group(r, 20)
    ready['results'][1]['status'] = 409
    initial = r.begin(first, evidence, 500)
    closed = r.finish(ready, 510)
    events, samples, close, args = old.group(r, 40, indices)
    issue = events[-1]
    if receipts:
        issue['receipts'] = [dict(token=q['token'], after=q['after'], available=25)
                             for q in ready['results']]
    if edit:
        edit(events, samples, close)
    if len(events[-1].get('calls',()))==len(args):
        args = [(q.get('token'), frame, operand)
                for q,(_,frame,operand) in zip(events[-1]['calls'], args)]
    answers = r.begin(events, samples, 600)
    second = r.begin(events, samples, 601) if reissue else ()
    results = [r.record(*a, j+1) for j,a in enumerate(args)]
    duplicate = r.record(*args[0], 5)
    ended = r.finish(close, 650)
    # Следующий запрос показывает, сохранилась ли правильная история после отказа.
    events, samples, close, args = old.group(r, 60, (0, 1))
    clock.tick = 700
    next_answers = r.begin(events, samples, 700)
    next_results = [r.record(*a, 3) for a in args]
    final = r.finish(close, 730)
    return r, dict(initial=initial, closed=closed, answers=answers, second=second,
                   results=results, duplicate=duplicate, ended=ended,
                   next_answers=next_answers, next_results=next_results,
                   final=final, totals=dict(r.totals()), inputs=model.seen)


def fields(events, samples, close):
    return dict(bind=events[0], accept=events[1], work=events[2],
                issue=events[-1], call=events[-1]['calls'][0],
                receipt=events[-1]['receipts'][0], close=close, result=close['results'][0])


class Compare(unittest.TestCase):
    def compare(self, *args, **kwargs):
        _, expected = replay(Receiver, *args, **kwargs)
        obj, actual = replay(GroupReceiver, *args, **kwargs)
        self.assertEqual(actual, expected)
        return obj, actual

    def test_complete_ordered_inputs_and_distinct_masks(self):
        for order, receipts in product(((0,), (1,), (1,0), (0,1), (0,0,1)), (False, True)):
            with self.subTest(order=order, receipts=receipts):
                obj, row = self.compare(indices=order, receipts=receipts)
                self.assertIs(type(obj.fast), bool)
                self.assertEqual([a[:2] for a in row['initial']], [UNKNOWN, UNKNOWN])
                self.assertEqual([a.index for a in row['answers']], list(order))
                self.assertEqual([a[:2] for a in row['answers']], [(2,6) if k==0 else (9,17)
                                                                   for k in order])
                self.assertTrue(row['closed'] and row['ended'] and row['final'])
                self.assertTrue(all(v.accepted for v in row['results']))
                self.assertFalse(row['duplicate'].accepted)

    def test_parser_selected_only_when_available(self):
        obj, _ = self.compare()
        if obj.fast:
            self.assertGreater(obj.optimized, 0)
        else:
            self.assertEqual(obj.optimized, 0)

    def test_large_group_has_same_fallback(self):
        _, row = self.compare(indices=(1, 0, 0, 1, 0))
        self.assertTrue(row['ended'] and row['final'])
        self.assertEqual([a.index for a in row['answers']], [1, 0, 0, 1, 0])

    def test_missing_documents_and_local_observation(self):
        for missing in range(16):
            def drop(events, samples, close):
                if missing & 8:
                    samples[0] = None
                for k in (2,1,0):
                    if missing & (1<<k):
                        del events[k]
            with self.subTest(mask=missing):
                _, row = self.compare(drop)
                self.assertEqual(row['results'][0].accepted, not (missing & 13))
                self.assertTrue(row['ended'])

    def test_input_structure(self):
        r, _ = old.open_receiver()
        events, samples, close, _ = old.group(r, 40, (0,))
        events[-1]['receipts'] = [dict(token='tok20_0', after='x0', available=25)]
        template = fields(events, samples, close)
        for source, example in template.items():
            for key in (*example, None):
                def edit(*args):
                    obj = fields(*args)[source]
                    if key is None:
                        obj['extra'] = 1
                    else:
                        del obj[key]
                with self.subTest(source=source, key=key):
                    self.compare(edit)

    def test_wrong_key_same_number_of_fields(self):
        for source, key in (('bind','issued'), ('work','generation'), ('bind','session'),
                            ('issue','change'), ('accept','attempt'), ('receipt','after'),
                            ('call','service'), ('call','before'), ('result','version')):
            def edit(*args):
                obj = fields(*args)[source]
                obj[key+'_'] = obj.pop(key)
            with self.subTest(source=source, key=key):
                _, row = self.compare(edit)
                self.assertFalse(row['ended'])

    def test_invalid_or_boundary_field(self):
        cases = {
            'bind': {'task': ('t1', 't0 ', '\x00', 'т0'), 'version': (True, 0, 2, 1<<63),
                     'attempt': ('a1', '', 1), 'service': (True, 2), 'session': ('s2',),
                     'op': ('bindX',), 'token': ('other',), 'method': ('POST',),
                     'until': (34, 40, 41, 44, 45, 1<<63), 'issued': (False, 23, 24, 35)},
            'accept': {'issued': (33, 34, 38), 'at': (33, 40), 'until': (40, 44, 45),
                       'task': ('t1',), 'attempt': ('a1',), 'version': (True, 2),
                       'service': (True, 2), 'method': ('POST',)},
            'work': {'slot': ('w1', 'other'), 'generation': (True, 0, 2, 1<<63),
                     'at': (40, 41), 'issued': (33, 34, 39), 'before': ('x1',),
                     'kind': (True, 1, 7), 'service': (True, 2), 'method': ('POST',)},
            'call': {'available': (23, 24, 40, True), 'kind': (True, 7, -1),
                     'method': ('', 'POST'), 'before': ('x1', '', 'x'*129),
                     'service': (-1, True, 2**65), 'token': ('tok20_0', 'x\n', 'x'*129)},
            'issue': {'at': (24, 39, True), 'change': (dict(service=1, ended=28, available=39),
                                                      dict(service=1, ended=28, available=40))},
            'receipt': {'token': ('tok40_0',), 'after': ('x1',), 'available': (19, 20, 39, 40)},
            'result': {'witness': (None, False, True, 1), 'task': ('t1',),
                       'joined': (0, True), 'status': (99, 600, 409, False, None),
                       'after': ('x1', '', 'next'), 'before': ('x1',), 'token': ('other',)},
            'close': {'at': (39, 40, 61), 'session': ('other',)}
        }
        for source, changes in cases.items():
            for field, variants in changes.items():
                for value in variants:
                    def edit(*args):
                        fields(*args)[source][field] = value
                    with self.subTest(source=source, field=field, value=value):
                        self.compare(edit)

    def test_sample(self):
        for i in range(5):
            def edit(events, samples, close):
                frame, obj, stamp = samples[0]
                samples[0] = ((frame, bytes(bytearray(obj)), stamp),
                              (frame, obj, 38), (frame, obj, 40),
                              (frame, obj, False), (None, obj, stamp))[i]
            with self.subTest(i=i):
                self.compare(edit)

    def test_mixed_group_and_changed_alias(self):
        for missing in (None, 'bind', 'accept', 'work'):
            def edit(events, samples, close):
                call = events[-1]['calls'][1]
                call.update(method='POST', kind=3, service=9)
                close['results'][1].update(after='rotated', witness=True)
                for doc in events[:-1]:
                    if doc['token'] == call['token']:
                        doc.update(method='POST', service=9)
                        if doc['op'] == 'work':
                            doc['kind'] = 3
                events[:] = [doc for doc in events if doc['op']!=missing
                             or doc['token']!=call['token']]
            with self.subTest(missing=missing):
                _, row = self.compare(edit, (0,1))
                self.assertTrue(row['results'][0].accepted and row['ended'])
                self.assertEqual(row['results'][1].accepted, missing in (None,'accept'))

    def test_long_valid_identifiers_and_multiple_verb_classes(self):
        for method, kind in product(('GET','POST'), range(7)):
            def edit(events, samples, close):
                for doc in events[:-1]:
                    doc['method'] = method
                    if doc['op']=='work':
                        doc['kind'] = kind
                for call in events[-1]['calls']:
                    call.update(method=method, kind=kind)
                # Второй токен проверяет допустимую длину без подмены локального образца.
                for doc in (*events[:-1], *events[-1]['calls'], *close['results']):
                    if doc['token']=='tok40_1':
                        doc['token']='a-._'*32
            with self.subTest(method=method, kind=kind):
                _, row = self.compare(edit, (0,1))
                self.assertTrue(row['ended'])
                self.assertTrue(all(v.accepted for v in row['results']))

    def test_same_token_in_group_or_previous_group(self):
        for reused in ('tok20_0', 'tok40_1'):
            def edit(events, samples, close):
                for event in events[:-1]:
                    if event['token']=='tok40_0':
                        event['token']=reused
                events[-1]['calls'][0]['token']=reused
                close['results'][0]['token']=reused
            _, row = self.compare(edit, (0,1))
            self.assertFalse(row['ended'] or row['final'])

    def test_duplicate_observation_or_receipt(self):
        for i in range(4):
            def edit(events, samples, close):
                if i < 3:
                    events.insert(i, dict(events[i]))
                else:
                    ack = events[-1]['receipts']
                    ack.append(dict(ack[0]))
            _, row = self.compare(edit)
            self.assertFalse(row['ended'] or row['final'])

    def test_double_issue_without_completion(self):
        _, row = self.compare(reissue=True)
        self.assertFalse(row['ended'] or row['final'])
        self.assertFalse(row['results'][0].accepted)


if __name__ == '__main__':
    unittest.main()
