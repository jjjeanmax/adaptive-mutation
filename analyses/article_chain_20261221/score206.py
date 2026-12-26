"""Join the two frozen outputs with references. Never combine unrelated clocks."""
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import sys
import stream206 as t
import score204c as prior
from score204b import unpack, decode, variant
from stream206 import v, check, HERE, digest, save
from predict206 import c
from phase_request_history import LIMIT

TIMES = '1bf65cbb3b8f89d4194ca36bd2371adc26a1e967d19799a1f6108310a9eeac72'


def verified():
    check(digest(HERE/'sealed206.json')==t.FROZEN and digest(HERE/'stream206.json')==TIMES
          and digest(HERE/'sealed204c.json')==prior.SEAL)
    frozen = c.read('sealed206')
    timed = c.read('stream206')
    prev = c.read('sealed204c')
    check(frozen['pins']==t.p.pins() and timed['pins']==t.pins()
          and prev['pins']==v.pins())
    return frozen['jobs'],timed['records'],prev['jobs']


def predictions(record,n,old=None,shared=False):
    a,b,raw = record['columns']
    values = unpack({'masks':raw},n)
    check(list(values)==variant(decode([a,b],n),2))
    if old is not None:
        columns,stats = old
        fields = record['counts']
        check([a,b]==columns and all(fields[k]==stats[k] for k in ('n','marked','retained')))
        check(stats['incorrect']==(fields['retained_hidden'] if shared else 0))
    return list(values)


def verify_times(row,job,groups,values):
    trace = t.unpack(row['trace'])
    check(0<row['origin']<row['finished'] and row['received']==v.m.p.coded(values))
    end = row['finished']-row['origin']
    lengths = []
    sha = t.sha256()
    closed_last = receipt_last = 0
    durations = []
    for g,((at,batch),stamps) in enumerate(zip(groups,trace,strict=True)):
        start,issued,sent,closed,entered,received = stamps
        check(all(type(x) is int for x in stamps) and
              closed_last<=start<=issued<=sent<=closed<=end and
              max(issued,receipt_last)<=entered<=received<=end)
        packet = t.encode(job,g,len(lengths),[values[j] for j,_,_ in batch])
        check([j for j,_,_ in batch]==list(range(len(lengths),len(lengths)+len(batch))))
        sha.update(packet)
        lengths.extend([received-start]*len(batch))
        durations.append((issued-start,received-start,closed-start,received-issued,sent-issued))
        closed_last,receipt_last = closed,received
    check(sha.hexdigest()==row['packets'] and len(values)==len(lengths))
    return lengths,durations


def summary(samples):
    v = sorted(samples)
    return dict(n=len(v),median=median(v),p95=v[(95*len(v)+99)//100-1],maximum=v[-1])


def results(values,refs,first,pairs,delay,base):
    cells = defaultdict(Counter)
    for j,(mask,ref,ns) in enumerate(zip(values,refs,delay,strict=True)):
        q = ref[3]
        bit = 1<<q
        hit = mask==bit
        uncertain = mask.bit_count()!=1
        for tag in ('all',f'q{q}',*([f'first_q{q}'] if j in first else [])):
            cells[tag].update(n=1,correct=int(hit),excluded=int(not mask&bit),
                              uncertain=int(uncertain),wrong=int(not (hit or uncertain)),
                              before_250=int(ns<LIMIT),correct_250=int(hit and ns<LIMIT),
                              past_label_possible=int(ref[1]>ref[0] and hit),
                              changed=int(mask!=base[j]),lost=int(not hit and base[j]==bit),
                              gained=int(hit and base[j]!=bit))
    for phase,x,y,_ in pairs:
        for tag in ('pairs',f'pair_q{phase}'):
            hit = values[x]==1 and values[y]==1<<phase
            cells[tag].update(n=1,correct=int(hit),correct_250=int(hit and max(delay[x],delay[y])<LIMIT))
    return cells


def audit(root):
    jobs,times,previous = verified()
    old = c.read('score204c')['counts']
    archive = defaultdict(Counter)
    cells = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(list)
    by_run = {}
    seq = last = replayed = 0
    for i,rec in enumerate(v.p.archives.m.source(root)):
        groups = v.c.r.batches(v.p.archives.m.incoming(rec))
        refs = prior.b.reference(rec)
        first = prior.b.firsts(rec,refs)
        pairs,_ = prior.b.groups(refs)
        for ref in refs:
            check(ref[0]<=ref[1]<=ref[-1])
            for tag in ('all',f'q{ref[3]}'):
                archive[tag].update(n=1,zero_window=int(ref[0]==ref[1]),
                                    equal_client=int(ref[0]==ref[-1]),
                                    strict_ceiling=int(ref[0]<ref[1]))
        for mode in v.MODES:
            for case in t.p.CASES:
                name = f'{mode}/{i}/{case}'
                tag = f'{mode}/{case}'
                raw = jobs.pop(name)
                row = times.pop(name)
                check(row['origin']>=last)
                last = row['finished']
                old_run = previous.pop(name) if case in v.CASES else None
                values = predictions(raw,len(refs),old_run,case=='shared')
                if old_run is not None:
                    replayed += len(values)
                if case=='pair':
                    base = values
                ns,d = verify_times(row,seq,groups,values)
                seq += 1
                delays[tag].extend(d)
                local = results(values,refs,first,pairs,ns,base)
                for k,sub in local.items():
                    cells[tag][k].update(sub)
                cells[tag]['service'].update(raw['counts'])
                cells[tag]['service'].update(questions=raw['questions'])
                by_run[name] = {k:dict(r) for k,r in local.items() if not k.startswith('pair_q')}
    check(not jobs and not times and not previous and replayed==6088*8 and seq==168)
    for name,table in cells.items():
        check(table['all']['n']==6088 and table['pairs']['n']==524 and len(delays[name])==5120)
        if name.split('/')[1] in v.CASES:
            earlier = old[name+'/failed']
            for k,sub in table.items():
                if k!='service':
                    check(all(sub[f]==earlier[k][f] for f in ('n','correct','excluded') if f in earlier[k]))
    clocks = {k:dict(zip(('issued','received','closed','transfer','send'),
                         map(summary,zip(*samples,strict=True)),strict=True))
              for k,samples in delays.items()}
    return dict(frozen=t.FROZEN,timing=TIMES,reference=prior.SEAL,verified=replayed,
                counts=cells,by_run=by_run,archive=archive,group_ns=clocks,
                real_operation_use=None,independent_corporate=None)


if __name__=='__main__':
    save('score206',audit(Path(sys.argv[1])),sys.argv[2:])
