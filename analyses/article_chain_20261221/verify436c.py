"""Check timing receipts, unchanged content, per-phase totals and comparisons."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify436 import check, main as original


def validate():
    v = json.loads((HERE/'results436c.json').read_bytes())
    seal = json.loads((HERE/'seal436c.json').read_bytes())
    check(v['seal']==seal and seal['blocks']==276 and seal['pairs']==41295 and
          seal['admissions']==seal['pairs']*14, 'coverage')
    clock = json.dumps(v['timing_ns'],sort_keys=True,separators=(',',':')).encode()
    check(sha256(clock).hexdigest()==seal['timing'],'clock')
    prior = json.loads((HERE/'results436.json').read_bytes())
    for mode,methods in v['results'].items():
        for m,obs in methods.items():
            ref = prior['results'][mode]['consumed' if m=='prepared' else m]
            for group,row in obs['calls'].items():
                check(row[:7]==ref['calls'][group][:7] and
                      row[12]==ref['calls'][group][12],(mode,m,group))
                n,hit,exc,many,wrong,unknown,own,immediate,start,ready,both,strict,wrong_one = row
                check(0<=strict<=own<=hit and strict<=both<=min(immediate,start,ready)
                      and max(immediate,start,ready)<=n,group)
            for group,row in obs['pairs'].items():
                check(row[:3]+row[4:]==ref['pairs'][group][:3]+ref['pairs'][group][4:],
                      (mode,m,group))
                check(0<=row[3]<=row[2] and 2*row[3]<=obs['calls'][group][11],group)
            for key,view in obs.items():
                cuts = [['rotate0','rotate1'], ['same','different'], ['r04','r05','r06'],
                        [f'change{i}/rotate{j}' for i in range(2) for j in range(2)]]
                if key=='calls':
                    cuts.append([f'q{q}' for q in range(6)])
                for cut in cuts:
                    check([sum(row) for row in zip(*(view[k] for k in cut))]==view['all'],cut)
        candidate = methods['prepared']
        for key in ('rotate0','rotate1','change1/rotate0','change1/rotate1'):
            for m in ('last','consumed'):
                check(candidate['pairs'][key][3]>methods[m]['pairs'][key][3] and
                      candidate['calls'][key][2]<=methods[m]['calls'][key][2],(mode,key,m))
        for k in range(6):
            row = candidate['calls']['q'+str(k)]
            print(mode,k,row[0],row[1],row[2],row[11],
                  'pass' if row[11]*5>=row[0]*4 and row[2]*20<=row[0] else 'fail')


if __name__=='__main__':
    original()
    validate()
