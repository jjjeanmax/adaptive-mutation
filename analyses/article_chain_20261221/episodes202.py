"""Post hoc carry-over audit. Episode boundaries are for scoring only.

Never condition a prediction on the reference. Instead attribute an already
issued q1 to evidence strictly inside or outside the current episode.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score202b as frozen
from score200c import SEAL as PRIOR, unpack
from score138 import clock
from score202 import c, digest, check, HERE, b, MODES, save, archives


def prior_groups(raw,refs):
    history = {}
    out = [None]*len(raw)
    for t,batch in c.r.batches(raw):
        moves = {}
        witnessed = {}
        for j,field,link in batch:
            name = field.query.before
            out[j] = history.get(name,())
            if name != link.after:
                check(name not in moves)
                moves[name] = link.after
            witnessed.setdefault(name,[])
            if field.query.method=='POST' or not 200<=raw[j][2][1]<300:
                witnessed[name].append(refs[j][0])
        seen = set()
        for start in witnessed.keys()-set(moves.values()):
            before = history.pop(start,())
            k = start
            times = []
            while k in witnessed:
                check(k not in seen)
                seen.add(k)
                times.extend(witnessed[k])
                if k not in moves:
                    break
                k = moves[k]
            history[k] = (*before,max(times))[-2:] if times else before
        check(len(seen)==len(witnessed))
    return out


def measure(root):
    check(digest(HERE/'sealed202b.json')==frozen.SEAL and digest(HERE/'stream200.json')==PRIOR)
    report = c.read('score202b')
    check(report['seal']==frozen.SEAL)
    sealed = c.read('sealed202b')['records']
    old = c.read('stream200')['records']
    grid = defaultdict(Counter)
    for i,rec in enumerate(archives.m.source(root)):
        raw = archives.m.incoming(rec)
        refs = b.reference(rec)
        first = b.firsts(rec,refs)
        episodes = [(clock(e['started_s']),clock(e['ended_s'])) for e in rec['episodes']]
        witnesses = prior_groups(raw,refs)
        n,rows = sealed[f'r08b/{i}']
        flags = dict(rows)
        check(n==len(raw)==len(refs))
        for mode in MODES:
            base = unpack({'masks':old[f'{mode}/{i}/true']['columns'][1]},n)
            for j,ref in enumerate(refs):
                if ref[3]!=1:
                    continue
                (start,) = [t for t,end in episodes if t<=ref[0]<=end]
                prev = witnesses[j]
                check(all(t<ref[0] for t in prev))
                read = ref[8][2]=='GET'
                good = base[j]==2
                keep = good and (not read or len(prev)==2)
                if good:
                    check(keep==(not flags[j] & 4))
                inside = keep and (not read or min(prev)>=start)
                for label in ('all','first') if j in first else ('all',):
                    v = grid[f'{mode}/{label}']
                    v.update(n=1,correct=int(keep),base=int(good),within=int(inside),
                             earlier=int(keep and not inside),non_read=int(keep and not read),
                             all_earlier=int(keep and read and max(prev)<start),
                             at_boundary=int(keep and read and start in prev))
    for mode in MODES:
        for label,target in (('all','q1'),('first','first_q1')):
            v = grid[mode+'/'+label]
            reference = report['archives'][f'r08b/{mode}/two'][target]
            check(v['n']==reference['n'] and v['correct']==reference['correct'])
    return dict(counts=grid,seal=frozen.SEAL,reference_boundaries_used_for_audit_only=True)


if __name__ == '__main__':
    save('episodes202',measure(Path(sys.argv[1])),sys.argv[2:])
