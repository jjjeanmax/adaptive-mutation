"""Synthetic tests and post hoc controls on the unchanged committed pairs."""
from collections import Counter,defaultdict
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys
import unittest

import prior172 as p


def prior_history(history,items,t,identity,mate):
    # Reconstruct the latest facts, skipping all events of the partner case.
    latest = {}
    for (_,kind,_),obj in items:
        key = obj if identity else kind
        if key in latest:
            continue
        n = 0
        for stamp,group in reversed(history.get(key,())):
            tokens = [token for case,token in group if case!=mate]
            if not tokens:
                continue
            n += 1
            if n==1:
                entry = stamp,{token[0] for token in tokens},{token[2] for token in tokens}
            if n>=3:
                break
        if n:
            latest[key] = (*entry,n)
    return p.prior(latest,items,t,identity)


def stripped(rows,cutoffs,partners):
    seen = set()
    plain,typed = defaultdict(list),defaultdict(list)
    for t,batch in groupby(sorted(rows,key=lambda x:x[0]),key=lambda x:x[0]):
        now,updates,by_type = defaultdict(set),defaultdict(set),defaultdict(set)
        for _,case,token,obj in batch:
            if not obj or (obj in cutoffs and cutoffs[obj]<t):
                obj = None
            if case not in seen:
                now[case].add((token,obj))
            if obj:
                updates[obj].add((case,token))
                by_type[token[1]].add((case,token))
        for case,events in now.items():
            if case not in partners:
                continue
            items = {(token,obj) for token,obj in events if obj}
            yield case,(prior_history(typed,items,t,False,partners[case]),
                        prior_history(plain,items,t,True,partners[case]))
        for obj,group in updates.items():
            plain[obj].append((t,group))
        for kind,group in by_type.items():
            typed[kind].append((t,group))
        seen.update(now)


def sensitivity(path):
    by_org,labels,signals,lasts = p.read(path)
    cutoffs = p.filler_cutoffs(path)
    pairing = p.select(by_org)
    records = {(org,case):(stamp,profile) for org,rows in signals.items()
               for case,stamp,profile in p.observe(rows,cutoffs)}
    train = {k:(y,lasts[k]) for k,y in labels.items() if p.h.base.sample(k[0])=='fit' and y!=p.FP}
    _,pin = p.forecast(records,train)
    p.check(pin==json.loads(p.RESULT.read_bytes())['lock']['forecasts'],'drift')
    mates = defaultdict(dict)
    for pairs in pairing.values():
        for a,b in pairs:
            mates[a[0]][a[1]] = b[1]
            mates[b[0]][b[1]] = a[1]
            # Use only the reference table available at the earlier time.
            p.check(a[0]==b[0] and records[a][0]<records[b][0],'wrong order')
            records[b] = records[a][0],records[b][1]
    same,_ = p.forecast(records,train)
    masked = dict(records)
    for org,partners in mates.items():
        seen = 0
        for case,(ctrl,ident) in stripped(signals[org],cutoffs,partners):
            at,(sig,features) = masked[org,case]
            masked[org,case] = at,(sig,((),ctrl,ident,features[3]))
            seen += 1
        p.check(seen==len(partners),'lost partner')
    removed,_ = p.forecast(masked,train)
    ref = json.loads((p.h.HERE/'prefix171.json').read_bytes())['groups']
    for side,pairs in pairing.items():
        mixed = [(a,b) if labels[a]==p.TP else (b,a) for a,b in pairs
                 if {labels[a],labels[b]}=={p.BP,p.TP}]
        digest = sha256(json.dumps(mixed,separators=(',',':')).encode()).hexdigest()
        p.check(digest==ref[side]['mixed'],'wrong pairs')
        groups = {side:mixed}
        if side=='test':
            largest,n = Counter(a[0] for a,b in mixed).most_common(1)[0]
            p.check(n==132,'wrong organization')
            groups['other'] = [(a,b) for a,b in mixed if a[0]!=largest]
        for group,items in groups.items():
            for subset,answers,rec in (('same',same,records),('stripped',removed,masked)):
                for i,view in enumerate(p.VIEWS[:3]):
                    v = p.measure(items,answers,rec,i)
                    print(group,subset,view,*(v['half'][k] for k in ('both','opposite')),
                          v['strict']['both'], *(v[k] for k in ('correct','reversed','tied','unscored',
                          'any_prior','both_prior','role_or_category_changed','feature_changed')))


class Previous(unittest.TestCase):
    def item(self,t,i,obj='a',role='target',category='C'):
        return t,i,(category,'User',role),('User',obj)

    def test_strict_order_other_cases_only(self):
        rows = [self.item(4,3),self.item(4,2),self.item(5,2,role='later'),self.item(7,4)]
        observed = {i:f[1][2] for i,t,f in p.observe(rows,{})}
        self.assertEqual(observed[2],(0,0,0,0,0))
        self.assertEqual(observed[3],observed[2])
        self.assertEqual(observed[4],(1,1,0,3,2))
        self.assertEqual(observed,{i:f[1][2] for i,t,f in p.observe(list(reversed(rows)),{})})

    def test_identity_removed_and_filler_time(self):
        rows = [self.item(2,1,'b',category='D'),self.item(4,2),self.item(6,3)]
        observed = {i:f[1] for i,t,f in p.observe(rows,{('User','a'):5})}
        self.assertEqual(observed[2][1],(1,0,1,3,1))
        self.assertEqual(observed[2][2],(0,0,0,0,0))
        self.assertEqual(observed[3][2],(0,0,0,0,0))

    def test_day_lag_strict_and_count_saturation(self):
        rows = [self.item(i,i) for i in range(1,5)] + [self.item(p.DAY+i,i+5) for i in range(1,3)]
        observed = {i:f[1] for i,t,f in p.observe(rows,{})}
        self.assertEqual(observed[6][2][-1],3)
        self.assertEqual(observed[6][3][-1],0)
        self.assertEqual(observed[7][3][-1],1)

    def test_eligible_training_only(self):
        features = ('s',((),(),(),()))
        records = {(5,k):(1,features) for k in range(20)}
        train = {k:(p.TP,60) for k in records}
        records[4,1] = p.DAY+60,features
        records[4,2] = p.DAY+61,features
        answers,_ = p.forecast(records,train)
        self.assertEqual(answers[4,1][2],(0,0,False))
        self.assertEqual(answers[4,2][2],(20,20,True))
        train[4,1] = p.BP,p.DAY+61
        with self.assertRaises(ValueError):
            p.forecast(records,train)

    def test_no_grade_from_future_and_no_forced_choice(self):
        self.assertEqual(p.choice((0,0,False),False),3)
        self.assertEqual(p.choice((10,20,True),False),2)
        self.assertEqual(p.choice((10,20,True),True),3)
        self.assertEqual(p.choice((19,20,True),True),2)
        self.assertEqual(p.choice((1,20,True),True),1)

    def test_no_mate_information(self):
        rows = [self.item(2,1),self.item(4,1,category='D'),self.item(6,2)]
        values = dict(stripped(rows,{}, {1:2,2:1}))
        self.assertEqual(values[2],((0,0,0,0,0),)*2)
        rows.append(self.item(4,3,role='source'))
        values = dict(stripped(rows,{}, {1:2,2:1}))
        self.assertEqual(values[2],((1,1,0,3,1),)*2)

    def test_monotonic_published_signal(self):
        rows = [self.item(1,3),self.item(4,5,role='secondary'),self.item(4,2,category='E')]
        old = {i:f for i,t,f in p.observe(rows,{})}
        new = {i:f for i,t,f in p.observe(rows+[self.item(5,2),self.item(6,7)],{})}
        self.assertEqual(old,{k:new[k] for k in old})


if __name__=='__main__':
    if len(sys.argv)==2 and not sys.argv[1].startswith('-'):
        sensitivity(Path(sys.argv[1]))
    else:
        unittest.main()
