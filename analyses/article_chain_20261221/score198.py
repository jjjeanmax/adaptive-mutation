"""Join frozen exchange-history predictions with the r08b reference after issue."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import predict198 as p
from score197 import check, c, saved, save, digest, HERE, unpack, count, phase_gate, compare
from score197b import adverse

SEAL = '10e24e03de18b7670181590015cd2adc04497aa6e992f0ac2077cf43f2553b27'


def project(a,b,bits):
    check(set(bits)<={'0','1'} and len(a)==len(b)==len(bits))
    for x,y,bit in zip(a,b,bits,strict=True):
        if bit=='1':
            check(x!=y and 16 in (x,y))
            yield 16,16
        else:
            yield x,y


def score(root):
    check(digest(HERE/'sealed198.json')==SEAL)
    doc = c.read('sealed198')
    check(doc['pins']==p.pins())
    prior = c.read('sealed197b')
    check(prior['pins']==p.prior.pins())
    cells = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(Counter)
    activity = defaultdict(Counter)
    for i,tag,groups,tape,refs,matched,missing in saved.verified(root):
        if not tag.endswith('/256') or tag.startswith('clean/'):
            continue
        mode = tag.split('/')[0]
        key = f'{mode}/{i}'
        rec = doc['records'].pop(key)
        bits = rec['arms']
        check(set(bits)==set(p.ARMS))
        a,b = (unpack({'masks':v},len(refs)) for v in prior['records'].pop(key)['columns'])
        activity[mode].update(rec['input'])
        for arm,markers in dict(base='0'*len(a),**bits).items():
            arm_key = mode+'/'+arm
            activity[arm_key].update(
                selected=markers.count('1'),
                differs=sum(x!=y for x,y in zip(markers,bits['paired'],strict=True)))
            out = tuple(project(a,b,markers))
            for j,(row,(x,y)) in enumerate(zip(refs,out,strict=True)):
                q = row[3]
                truth = 1<<q
                names = ('all',f'q{q}','boundary' if row[5] else 'interior')
                if markers[j]=='1':
                    check(missing[j])
                    activity[arm_key].update({f'q{q}':1,'boundary':int(bool(row[5]))})
                for scenario,mark,delta in (
                    ('truthful',count(x,truth),compare(a[j],x,truth)),
                    ('worst',adverse(x,y,truth),dict(
                        gained=int(x==y==truth and not a[j]==b[j]==truth),
                        lost=int(a[j]==b[j]==truth and not x==y==truth),
                        newly_excluded=int(bool(a[j]&b[j]&truth) and not x&y&truth),
                        restored=int(bool(x&y&truth) and not a[j]&b[j]&truth)))):
                    idx = arm_key+'/'+scenario
                    for name in names:
                        cells[idx][name].update(mark)
                        changes[idx][name].update(delta)
                    runs[idx+'/'+str(i)].update(delta)
            for q,left,right in matched:
                for scenario,cols in (('truthful',(0,)),('worst',(0,1))):
                    idx = arm_key+'/'+scenario
                    correct = all(out[left][k]==1 and out[right][k]==1<<q for k in cols)
                    for name in ('pairs',f'pairs_q{q}'):
                        cells[idx][name].update(n=1,both=int(correct))
    check(not doc['records'] and not prior['records'])
    prev = c.read('score197b')['scores']
    for mode in ('single','bursts'):
        for scenario in ('truthful','worst'):
            base = cells[mode+'/base/'+scenario]
            check(base['all']['n']==6088)
            for k in ('all',*(f'q{q}' for q in range(6))):
                check(base[k]==prev[mode+'/'+scenario][k])
            check(base==cells[mode+'/absent/'+scenario])
    return dict(seal=SEAL,activity=activity,counts=cells,delta=changes,runs=runs,
                phase_only={k:phase_gate(v) for k,v in cells.items()},
                external_incidents=None,received_before_use=None)


if __name__ == '__main__':
    save('score198',score(Path(sys.argv[1])),sys.argv[2:])
