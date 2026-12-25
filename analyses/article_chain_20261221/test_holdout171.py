"""Only synthetic GUIDE-like observations and grades."""
import unittest
import holdout171 as h


class Holdout(unittest.TestCase):
    def item(self,t,case,sig='A',ids=('same',)):
        return t,case,h.pc.Observation((sig,),frozenset(('Machine',v) for v in ids))

    def test_strictly_earlier_same_org_and_window(self):
        day = h.base.DAY
        records = [self.item(1,1),self.item(1,2,'B'),self.item(day+1,3,'A'),
                   self.item(day+2,4,'A'),self.item(day+2,5,'B',ids=('other',)),
                   self.item(day+3,6,'A')]
        out = {case:(control,exact) for case,_,_,_,_,control,exact in h.project(records)}
        self.assertEqual(out,{1:(0,0),2:(0,0),3:(1,1),4:(0,0),5:(1,0),6:(1,0)})
        self.assertEqual([(i,c,e) for i,_,_,_,_,c,e in h.project([records[-1]])],[(6,0,0)])

    def test_no_grade_or_id_selection(self):
        records = [self.item(10,1),self.item(10,2),self.item(30,3),
                   self.item(50,5),self.item(70,7),self.item(80,8,ids=()),
                   self.item(90,9,ids=('different',))]
        guards = {(4,c):3 for _,c,_ in records}
        a = h.prepare({4:records},guards,'test')
        b = h.prepare({4:list(reversed(records))},guards,'test')
        self.assertEqual(a,b)
        lock,pairs,_,_ = a
        self.assertEqual(pairs,[((4,3),(4,5))])
        self.assertEqual((lock['eligible'],lock['ties'],lock['unpaired']),(6,2,2))
        self.assertEqual(h.prepare({4:records},guards,'control')[0]['eligible'],0)

    def test_identical_counts_different_tokens(self):
        records = [self.item(10,1),self.item(20,2,'B',ids=('other',)),self.item(30,3)]
        lock,pairs,predictions,evidence = h.prepare({4:records},{(4,k):3 for k in (1,2,3)},'test')
        self.assertEqual(lock['pairs'],1)
        self.assertEqual(evidence[4,3],(1,0))
        self.assertEqual(predictions[4,3],(3,2,3))
        results = h.classify(pairs,predictions,evidence,{(4,1):h.BP,(4,3):h.TP})
        self.assertEqual(results['ranking']['counts']['correct'],1)
        self.assertEqual(results['ranking']['identity']['tied'],1)
        self.assertFalse(results['passed'])

    def test_grades_are_joined_after_matching(self):
        records = [self.item(10,1),self.item(20,2,'B'),self.item(30,3)]
        _,pairs,predictions,evidence = h.prepare({4:records},{(4,1):1,(4,2):2,(4,3):3},'test')
        self.assertEqual(predictions[4,2],(2,2,2))
        for first,last,kind,n in ((h.TP,h.BP,'tp_first',1),(h.BP,h.TP,'bp_first',1),
                                  (h.FP,h.TP,'fp',0),(h.BP,h.BP,'same_bp',0)):
            outcome = h.classify(pairs,predictions,evidence,{(4,1):first,(4,3):last})
            self.assertEqual(outcome['composition'],{kind:1})
            self.assertEqual(outcome['mixed'],n)
            self.assertEqual(outcome['decisions']['identity']['both_correct'],int(kind=='bp_first'))

    def test_two_recent_distinct_signatures_suffice(self):
        records = [self.item(t,t,s) for t,s in enumerate('ABCBCCBAACAAABAC')]
        for c,t,s,objects,shape,control,exact in h.project(records):
            naive = any(a<t and value.signature!=s for a,_,value in records)
            self.assertEqual((control,exact),(naive,naive))


def independent(path):
    """Second extraction from the public CSV. Does not use 148, 169 or 171 grouping."""
    from collections import Counter, defaultdict
    import csv
    from hashlib import file_digest
    import json
    from guide import stamp_of

    with path.open('rb') as f:
        h.check(file_digest(f,'sha256').hexdigest()==h.base.SHA,'different archive')
    records = {}
    seen = {}
    skip = set()
    cache = {}
    with path.open('r',encoding='utf-8-sig',newline='') as stream:
        reader = csv.reader(stream,strict=True)
        headers = next(reader)
        fields = {k:headers.index(v) for k,v in h.old.FIELDS.items()}
        indices = [headers.index(k) for k in ('Category','DetectorId','AlertTitle',
                                               'MitreTechniques','EntityType','EvidenceRole')]
        for row in reader:
            org = int(row[1])
            entity = row[indices[4]]
            if org%5<3:
                for kind,col in fields.items():
                    value = row[col]
                    if kind!=entity and value and seen.setdefault((kind,value),org)!=org:
                        skip.add((kind,value))
                continue
            at = stamp_of(row[4])
            event = org,int(row[2])
            if event not in records or records[event][0]>at:
                records[event] = at,row[9],set(),set()
            start,grade,sigs,objects = records[event]
            h.check(row[9]==grade,'grade mismatch')
            if at==start:
                token = tuple(row[i] for i in indices)
                sigs.add(cache.setdefault(token,token))
                if entity in fields and row[fields[entity]].strip():
                    objects.add((entity,row[fields[entity]]))
    with path.open('rb') as f:
        h.check(file_digest(f,'sha256').hexdigest()==h.base.SHA,'changed archive')
    report = json.loads(h.OUTPUT.read_bytes())
    for i,side in ((3,'control'),(4,'test')):
        hist = defaultdict(lambda:defaultdict(list))
        for (org,_),(start,grade,sigs,objects) in records.items():
            kept = objects-skip
            if org%5==i and kept:
                hist[org,frozenset(sigs),frozenset(kept)][start].append(grade)
        tally,org_counts = Counter(), Counter()
        for (org,_,_),times in hist.items():
            timeline = [times[t][0] for t in sorted(times) if len(times[t])==1]
            for j in range(1,len(timeline),2):
                x,y = timeline[j-1:j+1]
                if h.FP in (x,y):
                    tally['fp'] += 1
                elif x==y:
                    tally['same_tp' if x==h.TP else 'same_bp'] += 1
                else:
                    tally['tp_first' if x==h.TP else 'bp_first'] += 1
                    org_counts[org] += 1
        h.check(dict(tally)==report['results'][side]['composition'],'composition drift')
        h.check(len(org_counts)==report['results'][side]['mixed_orgs'],'organization drift')
        print(side,dict(tally),'organizations',len(org_counts),'largest',max(org_counts.values()))


def sensitivity(path):
    """Post hoc diagnostic excluding the single most represented organization."""
    from collections import Counter
    import json
    organizations,labels = h.ctx.read(path)
    keys,codes = h.ctx.extract(organizations)
    train = {k:int(labels[k]==h.TP) for k in keys
             if h.base.sample(k[0])=='fit' and labels[k]!=h.FP}
    old,_,guards = h.ctx.forecast(train,keys,codes)
    h.check(old==json.loads(h.ctx.LOCK.read_bytes()),'148 drift')
    lock,pairs,predictions,evidence = h.prepare(organizations,guards['context'],'test')
    h.check(lock==json.loads(h.OUTPUT.read_bytes())['lock']['groups']['test'],'171 drift')
    mixed = Counter(a[0] for a,b in pairs if {labels[a],labels[b]}=={h.TP,h.BP})
    first,second = mixed.most_common(2)
    h.check(first[1]>second[1],'no unique maximum')
    reduced = [(a,b) for a,b in pairs if a[0]!=first[0]]
    print(json.dumps(h.classify(reduced,predictions,evidence,labels),sort_keys=True))


if __name__=='__main__':
    import sys
    from pathlib import Path
    if len(sys.argv)==2 and not sys.argv[1].startswith('-'):
        independent(Path(sys.argv[1]))
    elif len(sys.argv)==3 and sys.argv[1]=='--drop-largest':
        sensitivity(Path(sys.argv[2]))
    else:
        unittest.main()
