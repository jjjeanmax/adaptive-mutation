"""Passive comparisons to an exhaustive replay of the unbranched observer."""
from itertools import product
import unittest

from phase_request_alternatives import AlternativeStream, Decision, alternatives
from phase_request_history import Query, LIMIT, ALL
from phase_request_prefix import Prefix
from phase_request_streaming import PhaseStream, Hint, Completed, Link, Intake
from test_phase_request_omission_ready import trained

SCOPE = ('session','task',2)
DISAGREE = (200, 409)
AGREE = (200, 200)


def observer(factory=AlternativeStream, **kwargs):
    # Small invented lookup, with different, nonempty votes on both codes.
    table = {}
    for same in (True, False):
        for code, phase in [(200,3),(409,5)]:
            train = tuple(10*int(i==phase) for i in range(6))
            table[Prefix('GET',(('GET',code,same),))] = train,train,3
    joint = {('service','GET',(),(('GET',True),)):(2,10,3,1)}
    for code in DISAGREE:
        joint['joint','GET',(),(('GET',code,True),)] = (2,10,3,1)
    return factory(SCOPE, joint, (table,{},{}), ({},{}), *trained(True)[:3],
                   (100,)*5, **kwargs)


def row(name='a', after=None, service=0, obj=0, method='GET', hidden=False):
    return name, after or name, service, obj, method, hidden


def step(stream,tick,rows,codes,*,invert=False):
    fields, links, service_codes, receipts = [], [], {}, []
    for pos,(line,(server,other)) in enumerate(zip(rows,codes,strict=True)):
        name, after, service, obj, method, hidden = line
        request = f'{tick}.{pos}'
        fields.append(Hint(request,name,method,service) if hidden else
                      Intake(Query(request,name,obj,method),service))
        links.append(Link(request,after))
        if server is not None:
            service_codes[request] = server
        if other is not None:
            receipts.append(Completed(SCOPE,request,name,after,other,tick*10+1))
    stream.begin(tick,tick*10,tuple(fields),complete=True)
    issued = stream.issue(tick+1,{},trusted=True)
    if not stream.close(tuple(links),tick+2,service_codes,verified=True):
        raise AssertionError('invalid synthetic closure')
    for record in (reversed(receipts) if invert else receipts):
        if not stream.receipt(record,verified=True):
            raise AssertionError('invalid synthetic delivery')
    return issued


def one(stream,tick,codes=AGREE,**attributes):
    return step(stream,tick,(row(**attributes),),(codes,))[0]


def play(stream, batches, pairs, invert=False):
    # A decision is taken before the receipt pair for that row is available.
    seq = iter(pairs)
    out = []
    for group,rows in enumerate(batches,1):
        choices = [next(seq) for _ in rows]
        out.extend(step(stream,10*group,rows,choices,invert=invert))
    if next(seq,None) is not None:
        raise AssertionError('extra outcomes')
    return out


class TestUnion(unittest.TestCase):
    def compare(self,batches,pairs,*,allow_single=False):
        actual = play(observer(allow_single=allow_single),batches,pairs)
        # Independent Cartesian expansion. A source may be wrong at any
        # position. Both copies sent to each reference are always identical.
        choices = []
        for pair in pairs:
            if None in pair and not allow_single:
                choices.append((None,))
            else:
                present = [v for v in pair if v is not None]
                choices.append(tuple(dict.fromkeys(present)) or (None,))
        expected = [0]*len(pairs)
        for variant in product(*choices):
            reference = play(observer(PhaseStream),batches,[(v,v) for v in variant])
            for i,answer in enumerate(reference):
                expected[i] |= answer.phases
        self.assertEqual([x.phases for x in actual],expected)
        self.assertFalse(any(x.overflow for x in actual))
        self.assertEqual(play(observer(allow_single=allow_single),batches,
                              [(b,a) for a,b in pairs],True),actual)
        return actual

    def test_all_subsets_of_six_conflicts(self):
        batches = [(row(obj=i),) for i in range(7)]
        for positions in product((False,True),repeat=6):
            pairs = [DISAGREE if split else AGREE for split in positions]+[AGREE]
            actual = self.compare(batches,pairs)
            self.assertEqual([x.histories for x in actual],
                             [1<<sum(positions[:i]) for i in range(7)])
            if all(positions):
                self.assertEqual(actual[1].phases,8|32)
                self.assertEqual(actual[-1].phases,1|2)
                self.assertEqual(actual[-1].histories,64)

    def test_single_loss_at_every_position_with_more_later_conflicts(self):
        batches = [(row(obj=k),) for k in range(6)]
        for allow in (False,True):
            for lost in ((None,409),(409,None),(None,None)):
                for pos in range(4):
                    pairs = [DISAGREE]*4+[AGREE]*2
                    pairs[pos] = lost
                    actual = self.compare(batches,pairs,allow_single=allow)
                    if pos==0:
                        expected = 32 if allow and lost!=(None,None) else ALL
                        self.assertEqual(actual[1].phases,expected)
                        self.assertEqual(actual[2].histories,2)

    def test_jointly_wrong_sources_are_still_a_single_history(self):
        good,bad = observer(),observer()
        one(good,10,AGREE)
        one(bad,10,(409,409))
        self.assertEqual(one(good,20),Decision(8,1))
        self.assertEqual(one(bad,20),Decision(32,1))

    def test_two_simultaneous_calls_then_two_new_groups(self):
        for method in ('GET','POST'):
            simultaneous = (row(service=0),row(service=1,method=method))
            for batch in (simultaneous,simultaneous[::-1]):
                outputs = self.compare([batch,(row(),),(row(),),(row(),)],
                                       [DISAGREE]*2+[AGREE]*3)
                # A POST is already a marked group in both resolutions.
                self.assertEqual(outputs[2].histories,2 if method=='GET' else 1)

    def test_transfer_separate_owners_and_hidden_objects(self):
        batches = [(row(after='x'),row('b')), (row('b'),),
                   (row('x',after='y'),), (row('y',hidden=True),),
                   (row('y',service=2),row('b',service=3)), (row('y'),)]
        decisions = self.compare(batches,
            [DISAGREE,AGREE,AGREE,DISAGREE,DISAGREE,DISAGREE,AGREE,AGREE])
        self.assertEqual(decisions[2],Decision(8,1))
        self.assertEqual(decisions[3],Decision(40,2))
        self.assertEqual(decisions[4].histories,4)
        self.assertEqual(decisions[6].histories,1)

    def test_simultaneous_transfer_chain_does_not_invent_an_order(self):
        pair = (row('a','x'),row('x','z'))
        for batch in (pair,pair[::-1]):
            result = self.compare([batch,(row('z'),),(row('z'),)],
                                  [DISAGREE]*2+[AGREE]*2)
            self.assertEqual(result[2],Decision(ALL,2))

    def test_collapse_only_after_last_distinguishing_object_is_overwritten(self):
        for same in (True,False):
            state = observer()
            # Both choices have the same success flag. Beyond six events,
            # the more distant code can only survive in an earlier object.
            one(state,10,(200,201),obj=1)
            for i in range(2,8):
                one(state,i*10,obj=1 if same else 2)
            result = one(state,80,obj=1)
            self.assertEqual(result.histories,1 if same else 2)
            self.assertEqual(one(state,90,obj=2).histories,1)

    def test_overflow_is_sticky_through_rotation_until_strict_gap(self):
        state = observer()
        for i in range(1,8):
            out = one(state,10*i,DISAGREE,obj=i)
            self.assertEqual(out.histories,1<<(i-1))
        overflow = Decision(ALL,0,True)
        self.assertEqual(one(state,80,after='x'),overflow)
        self.assertEqual(one(state,90,name='b'),Decision(ALL,1))
        self.assertEqual(one(state,100,name='b'),Decision(8,1))
        self.assertEqual(one(state,80+LIMIT,name='x'),overflow)
        self.assertEqual(one(state,81+2*LIMIT,name='x'),Decision(ALL,1))
        self.assertEqual(one(state,91+2*LIMIT,name='x'),Decision(8,1))


class TestEvidence(unittest.TestCase):
    def test_bad_identity_and_out_of_window_receipts(self):
        event = Completed(SCOPE,'r','a','b',200,100)
        conflict = event._replace(code=409,arrived=120)
        for allow in (True,False):
            def codes(a,b):
                return alternatives(a,b,200,allow_single=allow)
            self.assertEqual(codes(event,conflict),(200,409))
            self.assertEqual(codes(event,conflict._replace(arrived=100)),(200,409))
            for change in (dict(scope=('session','task',3)),dict(scope=('other','task',2)),
                           dict(scope=('session','other',2)),dict(request='s'),
                           dict(before='x'),dict(after='z'),dict(code=600),
                           dict(arrived=99),dict(arrived=200),dict(arrived=210)):
                self.assertEqual(codes(event,conflict._replace(**change)),(None,),change)
            for invalid in (None,False,{},event._replace(request=''),
                            event._replace(before=''),event._replace(code=True),
                            event._replace(arrived=200)):
                self.assertEqual(codes(invalid,conflict),(None,))

    def test_duplicate_quarantined_even_in_diagnostic_mode(self):
        for allow in (True,False):
            for second in (200,409):
                state = observer(allow_single=allow)
                one(state,10)
                e = Completed(SCOPE,'10.0','a','a',second,105)
                self.assertFalse(state.receipt(e,verified=True))
                self.assertEqual(one(state,20),Decision(ALL,1))
                self.assertEqual(state.counts['missing'],1)
                self.assertFalse(state.receipt(e,verified=True))

    def test_previous_registration_cannot_be_repaired_after_begin(self):
        state = observer()
        one(state,10,(200,None))
        state.begin(20,200,(Intake(Query('next','a',0,'GET'),0),),complete=True)
        self.assertFalse(state.receipt(Completed(SCOPE,'10.0','a','a',409,101),verified=True))
        self.assertEqual(state.issue(21,{},trusted=True),(Decision(ALL,1),))

    def test_clashing_request_ids_and_invalid_lineage_retire(self):
        for targets in (('x','x'),('b','a')):
            state = observer()
            fields = tuple(Intake(Query(name,name,0,'GET'),0) for name in ('a','b'))
            state.begin(10,100,fields,complete=True)
            state.issue(11,{},trusted=True)
            links = tuple(Link(name,after) for name,after in zip(('a','b'),targets))
            self.assertFalse(state.close(links,12,{},verified=True))
            self.assertFalse(state.valid)
            self.assertEqual(state.issue(13,{},trusted=True),(Decision(),)*2)
        state = observer()
        one(state,10,DISAGREE)
        repeated = Intake(Query('10.0','a',0,'GET'),0)
        state.begin(20,200,(repeated,),complete=True)
        self.assertEqual(state.issue(21,{},trusted=True),(Decision(),))
        self.assertFalse(state.valid)
