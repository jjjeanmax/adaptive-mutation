import json,sys
from collections import Counter
G=json.load(open(sys.argv[1]))
files={'ordered':'src/traces/delivery_trace.json','background':'src/traces/background_trace.json','pace':'src/traces/pace86_trace.json'}
for m,f in files.items():
    d=json.load(open(f))
    ids=[r[0] for r in d['runs']]
    assert ids==sorted(ids) and len(set(ids))==216
    per=Counter(); unk=Counter(); ans=Counter(); s0=Counter()
    for rid,obs in d['runs']:
        p=rid.split('-')[1]; per[p]+=len(obs)
        assert len(obs)==120
        unk[p]+=sum(c==6 for _,c in obs); ans[p]+=sum(c!=6 for _,c in obs)
        if '-S0-' in rid:
            s0['runs']+=1; s0['n']+=len(obs); s0['fp']+=sum(0<c<6 for _,c in obs); s0['unk']+=sum(c==6 for _,c in obs)
    for p in per:
        rows=G['ages'][m][p]
        u=sum(c['unknown'] for r in rows for c in r.values()); a=sum(c['correct']+c['wrong'] for r in rows for c in r.values())
        print(m,p,'windows',per[p],'trace unknown',unk[p],'lag86 unknown',u,'trace answered',ans[p],'lag86 correct+wrong',a, 'OK' if (unk[p]==u and ans[p]==a) else 'MISMATCH')
    print(m,'S0',dict(s0))
