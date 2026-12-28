"""Grade sealed order evidence. Retrospective lane diagnostics are isolated here."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture258 as c
from capture258 import EXACT, SERVICE, ANY_TIME, a, HERE, MODES, PARTS, ARMS
from phase_request_handler_history import OPEN
from capture258 import check, old, prior, verify_or_write

LOCK = 'ff365ddc2c63151d7b7a9e78dbe1393db518c075ad6ecd4ff39984afba0fc54b'
DEST = HERE/'score258.json'


def retrospective(rec,i,mode,refs):
    """Use only actually resolved calls. Reset evidence after ambiguous ownership.

    Later replies can resolve past ownership in the archive. This is a label-side
    diagnostic, not issued data. Re-establish the ledger on each closed ambiguous
    block. Never infer a return by a matching code alone.
    """
    ledger = c.Bound()
    objects = {}
    pending = {}
    flags = []
    lost = iter(a.ARCH.m.losses(len(refs),mode.removeprefix('both_'),i))
    unresolved = 0
    for at,j,data,status in old.cap.p.timed(rec):
        if j is None:
            if data in pending:
                call,code = pending.pop(data)
                check(code is None or code==status)
                changed = call.kind==OPEN and code==200
                ledger.returned(data,at,call,code,changed)
            else:
                check(unresolved>0)
                unresolved -= 1
                ledger = c.Bound()
            continue
        lane = refs[len(flags)][0]
        verb,site,_ = data
        missing = next(lost)
        call = c.request(objects,verb,site,rec['events'][j]['path'],missing)
        if lane is None:
            unresolved += 1
            ledger = c.Bound()
            flags.append(0)
        else:
            check(lane not in pending)
            flags.append(ledger.observe(lane,at,call))
            pending[lane] = call,None if missing else status
    check(len(flags)==len(refs))
    return flags


def count(flags,diagnostic,key):
    return dict(n=1, must=int(bool(flags[0]&key)), may=int(bool(flags[1]&key)),
                diagnostic=int(bool(diagnostic&key)))


def score(folder,root):
    check(a.c.digest(c.DEST)==LOCK)
    data = json.loads(c.DEST.read_bytes())
    check(data['pins']==c.pins() and data['arms']==list(ARMS))
    control = json.loads(prior.DEST.read_bytes())['results']
    other = json.loads(old.OUT.read_bytes())['results']
    tables = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(Counter)
    clues = defaultdict(lambda:defaultdict(Counter))
    risk = defaultdict(list)
    for part in PARTS:
        main = part=='r08b'
        source = a.ARCH.m.source(root) if main else a.source(folder,part)
        for i,rec in enumerate(source):
            labels,pairs,first,(known,joint,info) = old.evaluation(rec,part)
            refs = prior.s.s.reference(rec) if main else list(old.b.prev.reference(rec))
            for mode in MODES:
                name = f'{part}/{mode}'
                rows = c.unpack(data['records'].pop(f'{part}/{i}/{mode}'))
                base = [v[0] for v in rows]
                check(len(rows)==info['n']==len(refs))
                diag = [r[5] for r in rows] if main else retrospective(rec,i,mode,refs)
                evidence = clues[name]
                targets = dict(labels)
                for j,entry in enumerate(rows):
                    phase = targets.get(j,'unknown')
                    flags = entry[5:]
                    for tag,bit in [('exact',EXACT),('service',SERVICE),('any_time',ANY_TIME)]:
                        detail = count(flags,diag[j],bit)
                        evidence[tag].update(detail)
                        evidence[f'{tag}/q{phase}'].update(detail)
                        if entry[0]==25:
                            evidence[f'{tag}/25/q{phase}'].update(detail)
                for q,l,h in pairs:
                    if q!=3:
                        continue
                    order = 'routine_first' if l<h else 'other_first'
                    if main and refs[l][0]==refs[h][0]:
                        order = 'tied'
                    for j,side in [(l,'routine'),(h,'other')]:
                        evidence[f'pairs/{order}/{side}'].update(count(rows[j][5:],diag[j],EXACT))
                for arm,col in zip(ARMS,zip(*(r[:5] for r in rows),strict=True),strict=True):
                    ident = name+'/'+arm
                    cells = tables[ident]
                    limits = old.bounds.extrema(known,joint,col)
                    delta = Counter(old.change(known,joint,base,col))
                    full = all(r[4][0] for r in limits)
                    passed = full and all(map(old.bounds.robust,limits))
                    delta.update(n=len(rows),unresolved=len(rows)-len(labels),
                                 complete=int(full),passed=int(passed),
                                 changed=sum(x!=y for x,y in zip(base,col,strict=True)))
                    changes[ident].update(delta)
                    risk[ident].append(dict(full=full,passed=passed,
                                worst=[(r[0],r[2]) for r in limits]))
                    for j,q in labels:
                        tags = ['all',f'q{q}']
                        if j in first:
                            tags.append('first')
                        if main and refs[j][5]:
                            tags.append('boundary')
                        for tag in tags:
                            cell = cells[tag]
                            old.b.tally(cell,col[j],q,base[j])
                            if main:
                                positive = refs[j][0]<refs[j][1]
                                cell.update(positive=int(positive),
                                    potential=int(positive and col[j]==1<<q))
                    for q,l,h in pairs:
                        ok = col[l]==1 and col[h]==1<<q
                        prev = base[l]==1 and base[h]==1<<q
                        for tag in ('pairs',f'pair_q{q}'):
                            cells[tag].update(n=1,correct=int(ok),gain=int(ok and not prev),
                                         loss=int(prev and not ok))
                            if main:
                                cells[tag].update(potential=int(ok and all(
                                               refs[u][1]>refs[u][0] for u in (l,h))))
        print(part,flush=True)
    check(not data['records'])
    for name,evidence in clues.items():
        part,mode = name.split('/')
        main = part=='r08b'
        previous = control[mode+'/receipt'] if main else other[name+'/base']
        ref = previous['cells']
        totals = changes[name+'/base']
        check(totals['n']==evidence['exact']['n']==(6088 if main else a.N[part]))
        for tag in ['pairs','first','pair_q3']+[f'q{i}' for i in range(6)]:
            variant = 'pairs_q3' if main and tag=='pair_q3' else tag
            for key in ('correct','n','excluded'):
                saved = ref.get(variant,{})
                if key in saved:
                    check(saved[key]==tables[name+'/base'][tag][key])
        check(totals['passed']==(previous if main else previous['totals'])['passed'])
    return dict(counts=tables,changes=changes,per_run=risk,evidence=clues,
                script=a.c.digest(Path(__file__)),seal=LOCK,corporate=None,delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
