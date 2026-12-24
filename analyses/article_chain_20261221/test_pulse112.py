"""Synthetic tests for pulse timing, delayed inputs and one reply per request."""
from itertools import product
from pathlib import Path
from random import Random
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
from live112 import Combined, MODES, RULES, receiver, parse, pack
from choose112 import marks, selector
from phase_pulse import ReadHistory, ReadDecision, PulseMonitor, token, MS
from phase_early import Early
from phase_history import Evidence
from phase_access import Support
from phase_corroboration import Corroboration
from phase_recheck import Recheck
from phase_monitor import STEP, ALL
from test_corroboration106 import KEY, TICKS, stream_row, convert


def event(kind,stamp,at=None,status=200):
    row=dict(occurred_s=stamp/MS/1000,received_s=(stamp if at is None else at)/MS/1000)
    if kind=='flow':
        return dict(row,source='flow',bytes=100)
    if kind=='auth':
        return dict(row,source='auth',success=True)
    return dict(row,source='http',method=kind,status=status,bytes=100,local_ref=[0,1])


def triple(end,span=3*MS):
    return [event('GET',end-span),event('flow',end-MS),event('GET',end)]


def history(events,n):
    obj=ReadHistory()
    out=[]
    k=0
    for i in range(n):
        tick=i+4
        j=k
        while k<len(events) and events[k]['received_s']<tick/20:
            k+=1
        batch=[(round(e['occurred_s']*1e9),token(e)) for e in events[j:k]]
        age=obj.update(KEY,tick,batch,available=True,final=i+1==n)
        out.append(0 if age is None else 2 if age<=100*MS else 1)
    if obj.entries:
        raise AssertionError('history after close')
    return out


class Pulse(unittest.TestCase):
    def assert_history(self,events,expected):
        self.assertEqual(history(events,len(expected)),expected)
        self.assertEqual(marks(events,len(expected)),expected)

    def test_exact_span_age_post_and_retention(self):
        end=100*MS
        self.assert_history(triple(end),[2,1,1,0])
        self.assert_history(triple(end-1),[1,1,0,0])
        self.assert_history(triple(end,3*MS+1),[0,0,0,0])
        self.assert_history([event('POST',80*MS)]+triple(end),[0,0,0,0])
        self.assert_history([event('POST',80*MS-1)]+triple(end),[2,1,1,0])
        self.assert_history([event('POST',80*MS,status=201)]+triple(end),[2,1,1,0])

    def test_arrival_exactly_at_cut(self):
        events=triple(190*MS)
        events[-1]['received_s']=.2
        self.assert_history(events,[0,2,1,1,0])
        self.assert_history(triple(300*MS),[0,0,0,2,2,1,1,0])

    def test_late_post_and_intervening_auth(self):
        events=triple(190*MS)
        self.assert_history(events+[event('POST',170*MS,210*MS)],[2,0,0,0])
        self.assert_history(events+[event('POST',170*MS-1,210*MS)],[2,2,1,1])
        self.assert_history(events+[event('auth',188*MS,210*MS)],[2,0,0,0])

    def test_equal_occurrence_uses_delivery_order(self):
        events=[event(k,180*MS) for k in ('GET','flow','GET','POST')]
        self.assert_history(events,[2,2,1])
        self.assert_history(events[-1:]+events[:-1],[0,0,0])
        self.assert_history([events[i] for i in (0,2,1)],[0,0,0])

    def test_newest_valid_match_and_no_filtering_of_other_events(self):
        first=triple(90*MS)
        self.assert_history(first+triple(180*MS),[2,2,1])
        self.assert_history(first+[event('POST',170*MS)]+triple(180*MS),[1,1,0])
        self.assert_history(triple(180*MS)[:2]+[event('GET',180*MS,status=404)],[0])
        self.assert_history([event('GET',175*MS),event('auth',176*MS),
                             event('flow',177*MS),event('GET',178*MS)],[0])

    def test_task_isolation_and_source_reset(self):
        obj=ReadHistory()
        ids=[KEY,('session','second'),('other','first')]
        signal=[(t*MS,k) for t,k in [(180,'G'),(181,'F'),(182,'G')]]
        for k in ids:
            self.assertEqual(obj.update(k,4,signal,available=True,final=False),18*MS)
        self.assertIsNone(obj.update(KEY,5,signal,available=False,final=False))
        self.assertNotIn(KEY,obj.entries)
        self.assertIsNone(obj.update(KEY,6,[],available=True,final=False))
        for k in ids[1:]:
            self.assertEqual(obj.update(k,5,[],available=True,final=True),68*MS)
        self.assertEqual(obj.update(KEY,7,[(t+150*MS,k) for t,k in signal],
                                    available=True,final=True),18*MS)
        self.assertFalse(obj.entries)

    def test_dispute_q0_q4_at_delivery(self):
        for mode,q,onset,p,age in product(MODES,(0,3,4,5),(6,0,4),(49999,50000),
                                           (None,200*MS,200*MS+1)):
            rule=ReadDecision(mode)
            out=rule.apply(KEY,6,q,onset,p,[(4,q,'observed')],age,
                           available=True,final=False)
            dispute=(mode!='prompt' and q in (0,4) and onset==6
                     and p==50000 and age==200*MS)
            self.assertEqual(out,[(4,6,'competing') if dispute else (4,q,'observed')])

    def test_prompt_thresholds_competition_and_resolved(self):
        for mode,(x,y),p,age in product(MODES,((6,6),(5,6),(6,5),(0,6),(6,4),(4,5)),
                                         (499999,500000),(None,100*MS,100*MS+1)):
            rule=ReadDecision(mode)
            out=rule.apply(KEY,4,x,y,p,[],age,available=True,final=False)
            early=(mode!='dispute' and x>=5 and y>=5 and p==500000 and age==100*MS)
            self.assertEqual(out,[(4,5,'observed')] if early else [])
        for mode in MODES:
            obj=ReadDecision(mode)
            self.assertEqual(obj.apply(KEY,4,5,5,500000,[(4,5,'observed')],0,
                                       available=True,final=False),[(4,5,'observed')])
            self.assertFalse(obj.entries)
            self.assertEqual(obj.apply(KEY,5,6,6,500000,[(5,6,'no_followup')],0,
                                       available=True,final=True),[(5,6,'no_followup')])

    def test_cancel_two_replies_on_loss_or_close(self):
        for mode in ('prompt','pulse'):
            for lost in (True,False):
                obj=ReadDecision(mode)
                for tick in (4,5):
                    self.assertEqual(obj.apply(KEY,tick,6,6,500000,[],0,available=True,
                                               final=False),[(tick,5,'observed')])
                self.assertEqual(obj.entries[KEY],{4,5})
                why='missing_source' if lost else 'no_followup'
                replies=[(4,6,'missing_source' if lost else 'uncertain'),(5,6,why),(6,6,why)]
                out=obj.apply(KEY,6,6,6,500000,replies,0,available=not lost,final=not lost)
                self.assertEqual(out,[(6,6,why)])
                self.assertFalse(obj.entries)
                if lost:
                    self.assertEqual(obj.apply(KEY,7,6,6,500000,[],None,available=True,final=False),[])

    def test_no_old_code_reappears_for_another_task(self):
        obj=ReadDecision('pulse')
        other='other',KEY[1]
        obj.apply(KEY,4,6,6,700000,[],0,available=True,final=False)
        self.assertEqual(obj.apply(other,4,6,6,700000,[],None,available=True,final=False),[])
        for ident,expected in [(KEY,[]),(other,[(4,0,'observed')])]:
            self.assertEqual(obj.apply(ident,5,0,6,10000,[(4,0,'observed')],None,
                                       available=True,final=False),expected)
        self.assertFalse(obj.entries)

    def test_delivery_gap_after_early_reply(self):
        for mode in ('prompt','pulse'):
            obj,target=ReadDecision(mode),receiver(mode)
            for tick,replies in [(4,[(4,0,'observed')]),(5,[]),(6,[]),
                                 (7,[(5,6,'uncertain'),(6,5,'observed'),(7,5,'observed')]),
                                 (8,[(8,6,'no_followup')])]:
                final=tick==8
                out=obj.apply(KEY,tick,6,6,600000,replies,0 if tick==5 else None,
                              final=final,available=True)
                if tick==5:
                    self.assertEqual(out,[(5,5,'observed')])
                    continue
                if tick==7:
                    self.assertEqual([x[0] for x in out],[6,7])
                msg=dict(session='s'*12,task='t'*12,mode=mode,source='observed',
                         tick=tick,final=final,responses=[list(v) for v in out])
                view=target.receive(msg,tick*STEP+2)
                if tick==6:
                    self.assertEqual((view.possible,view.reason),(ALL,'delivery_gap'))
                if tick==7:
                    self.assertEqual((view.possible,view.request_ns),((5,),7*STEP))
                if final:
                    self.assertEqual(view.possible,ALL)
            self.assertFalse(obj.entries)

    def assert_formula(self,sequence):
        early=Early('both')
        checks=[Evidence('sustained'),Support('access'),Corroboration('repeated'),Recheck('confirm')]
        filters={m:ReadDecision(m) for m in MODES}
        seen={m:{} for m in MODES}
        choose=selector([mark for _,_,_,mark in sequence])
        log=[]
        for i,(current,onset,p5,mark) in enumerate(sequence):
            log.append([0]*3+[current,onset]+[0]*17+[p5])
            args=KEY,i+4,current,onset,p5
            flags=dict(available=True,final=i+1==len(sequence))
            answers=early.update(KEY,i+4,current,onset,0,**flags)
            for rule in checks:
                answers=rule.apply(*args,answers,**flags)
            for mode,obj in filters.items():
                age=(None,200*MS,100*MS)[mark]
                for request,q,_ in obj.apply(*args,answers,age,**flags):
                    self.assertNotIn(request,seen[mode])
                    seen[mode][request]=i,q
        for mode,obj in filters.items():
            self.assertFalse(obj.entries)
            self.assertEqual(seen[mode],{j+4:choose(log,j,mode) for j in range(len(log))},
                             (mode,sequence))

    def test_short_prefixes(self):
        symbols=((6,6,-1,0),(6,6,500000,2),(5,6,500000,2),(6,5,500000,2),
                 (5,5,600000,0),(0,6,50000,1),(4,6,50000,2),(4,4,0,1))
        for size in (1,2,3):
            for seq in product(symbols,repeat=size):
                self.assert_formula(seq)

    def test_continuous_random_streams(self):
        rng=Random(112)
        for _ in range(80):
            self.assert_formula([(rng.randrange(7),rng.randrange(7),rng.choice(
                (0,49999,50000,499999,500000,999999)),rng.randrange(3)) for _ in range(100)])

    def test_random_delayed_events(self):
        rng=Random(113)
        events=[]
        for k in range(4,304):
            end=k*STEP-rng.randint(1,40)*MS
            if rng.randrange(3):
                events.extend(triple(end))
            for _ in range(rng.randrange(4)):
                t=end-rng.randint(0,22)*MS
                events.append(event(rng.choice(('POST','auth','GET','flow')),t,
                                    t+rng.randint(0,220)*MS))
        events.sort(key=lambda e:e['received_s'])
        self.assertEqual(history(events,300),marks(events,300))

    def test_shared_and_standalone_monitors(self):
        shared=Combined()
        separate={m:PulseMonitor(m) for m in MODES}
        targets={m:receiver(m) for m in RULES}
        seen={(m,job):set() for m in RULES for job in 'ab'}
        for tick in TICKS:
            for job in 'ab':
                r=stream_row(tick,job)
                if job=='a' and tick in (4,9,13,16):
                    r['events'].extend(triple(tick*STEP-5*MS))
                if job=='b' and tick==12:
                    r['events'].extend(triple(tick*STEP-5*MS))
                if tick==5 and job=='a':
                    r['events'].append(event('POST',180*MS,215*MS))
                msg=parse(pack(shared.update(parse(pack(r)))))
                self.assertEqual(set(msg['responses']),set(RULES))
                for m,obj in separate.items():
                    packet=obj.update(convert(r))
                    self.assertEqual(packet['responses'],msg['responses'][m])
                    self.assertEqual(packet['source'],msg['source'])
                    self.assertEqual(obj.history112.entries,shared.recent.entries)
                for m,target in targets.items():
                    for request,_,_ in msg['responses'][m]:
                        self.assertNotIn(request,seen[m,job])
                        seen[m,job].add(request)
                    view=target.receive(dict(packet,mode=m,responses=msg['responses'][m]),tick*STEP+2)
                    if r['final'] or not all(r['sources'].values()):
                        self.assertEqual(view.possible,ALL)
        self.assertTrue(all(v==set(TICKS) for v in seen.values()))
        self.assertFalse(shared.recent.entries)
        for m,obj in separate.items():
            self.assertFalse(obj.history112.entries or obj.decision.entries or shared.decisions[m].entries)

    def test_reject_invalid(self):
        with self.assertRaises(ValueError):
            ReadDecision('invalid')
        with self.assertRaises(ValueError):
            selector([])([],0,'invalid')
        for age in (-1,True,0.5):
            with self.assertRaises(ValueError):
                ReadDecision('pulse').apply(KEY,4,6,6,100000,[],age,available=True,final=False)
        obj=ReadHistory()
        obj.update(KEY,4,[],available=True,final=False)
        with self.assertRaises(ValueError):
            obj.update(KEY,6,[],available=True,final=False)
