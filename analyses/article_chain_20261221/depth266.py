"""Same page, two requested depths, actual quotations and order-only control."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import re
import sys
import version_score266 as b
from version_score266 import a,t,check,verify_or_write

DEST = t.HERE/'depth266.json'


def depths(table,question,text):
    request = re.findall(r'depth=(\d+)%',question)
    check(len(request)==1)
    target = int(request[0])
    check(target in (50,95))
    found = {(v,d)for (v,d),tag in table.items()
             if re.search(r'(?<![A-Za-z0-9])'+re.escape(tag)+r'(?![A-Za-z0-9])',text)}
    return target,found


def profile(folder):
    check(a.c.digest(t.DEST)==b.LOCK)
    issued = json.loads(t.DEST.read_bytes())['records']
    tokens = b.dictionary(folder)
    traffic = t.histories(folder)
    cohorts = defaultdict(Counter)
    for group,origin,p in t.pages(folder):
        table = tokens.pop((origin,p['page_id']))
        slot = issued.pop(t.identity(p))['full']
        w,r = p['warm'],p['reasks'][0]
        u,x = depths(table,w['question'],w.get('answer',''))
        v,y = depths(table,r['question'],r.get('answer',''))
        check((u,v)==(95,50))
        from phase_request_document_version import versions
        old,new = p['etag_a'],p['etag_b']
        items = traffic.get(p['url'],())
        t0,t1,switch,start,stop = t.windows(p)
        prior,count = versions(p['url'],old,new,t0,t1,items)
        check(prior==slot[1]==1 and count>0)
        direct = {(version,depth)for (version,depth)in x if depth==u}
        after = {(version,depth)for (version,depth)in y if depth==v}
        hits = len(direct)==len(after)==1
        exact = hits and len(x)==len(y)==1
        same = hits and next(iter(direct))[0]==next(iter(after))[0]
        both = slot[2]>0
        # Both questions have one GET of equal byte length, possibly different ETags.
        equivalent = False
        if slot[2]==count==1:
            left, = [e for e in items if t0<e.time<t1]
            right, = [e for e in items if start<e.time<stop]
            equivalent = left.length==right.length
        for tag in ('all','main' if group in ('b2','b3') else 'earlier'):
            c = cohorts[tag]
            c.update(pages=1,order_matches=int(u==95 and v==50),requested_both=int(hits),
                     exact_depth_only=int(exact),same_version_two_depths=int(same),
                     both_seen=int(both),both_seen_exact=int(both and exact),
                     same_version_two_deliveries=int(both and same),
                     two_matching_gets=int(equivalent),matching_requested=int(equivalent and hits),
                     matching_exact=int(equivalent and exact),
                     matching_same_version=int(equivalent and same),
                     matching_exact_same_version=int(equivalent and same and exact))
    check(not issued and len(tokens)==4)
    return dict(result=cohorts,source=b.LOCK,method=a.c.digest(Path(__file__)),
                retrospective=True,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,profile(Path(sys.argv[1])),len(sys.argv)==3))
