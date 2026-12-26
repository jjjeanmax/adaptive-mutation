"""Cross-check transition membership, routine collisions and timing limits."""
from collections import Counter
import sys
from pathlib import Path
import score200c as stream
from score200c import c, digest, check, HERE, archives, reference, firsts, save
from phase_request_prefix import LIMIT
from predict200 import contexts


def collisions(raw,refs):
    rows = dict(contexts(raw))
    result = Counter()
    seen = {}
    for t,batch in c.r.batches(raw):
        for j,x,_ in batch:
            q = x.query
            prev = seen.get(q.before,())
            if q.method!='GET' or not prev or len(prev)>1:
                continue
            at,m,service,status = prev[0]
            if t-at>LIMIT or service==x.service or m!='GET' or status!=200:
                continue
            result[f'q{refs[j][3]}']+=1
            if refs[j][3]==0:
                result['simultaneous_post']+=int(any(z.query.method=='POST' and
                    z.query.before==q.before for _,z,_ in batch))
                result['routine_used']+=int(rows[j][0] is not None)
        for j,x,link in batch:
            q = x.query
            prev = seen.get(q.before,())
            if prev and t-prev[-1][0]>LIMIT:
                prev = ()
            seen[link.after] = (*prev[-1:],(t,q.method,x.service,raw[j][2][1]))
    return result


def audit(root):
    check(digest(HERE/'score200c.json')=='d3b06499370e25e2799682c98178d6ea18427bf4a25eef7fdc8049f6d4709d6d')
    recorded = c.read('score200c')
    check(recorded['seal']==stream.SEAL)
    clock = Counter()
    pairs = Counter()
    for rec in archives.m.source(root):
        refs = reference(rec)
        first = firsts(rec,refs)
        pairs.update(collisions(archives.m.incoming(rec),refs))
        for j,row in enumerate(refs):
            equal = row[0]==row[9]
            check(equal==(row[0]==row[1]))
            clock.update(n=1,coincident=int(equal),first=int(j in first),
                         first_coincident=int(equal and j in first),
                         initial_coincident=int(equal and j in first and row[3]==1))
    for group in recorded['counts'].values():
        check(clock['n']==group['all']['n'] and clock['first']==group['first']['n'])
        check(clock['n']-clock['coincident']==group['all']['possible'])
        check(group['first']['n']-clock['first_coincident']==group['first']['possible'])
        check(group['first_q1']['n']-clock['initial_coincident']==group['first_q1']['possible'])
    check(pairs['q0']==pairs['simultaneous_post']==2 and not pairs['routine_used'])
    return dict(client_clock=clock,loose_two_reads=pairs)


if __name__ == '__main__':
    save('audit200',audit(Path(sys.argv[1])),sys.argv[2:])
