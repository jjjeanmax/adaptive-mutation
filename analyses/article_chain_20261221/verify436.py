"""Read the sealed aggregates alone. Reconcile cross-sections and controls."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent


def check(ok,key):
    if not ok:
        raise ValueError(key)


def main():
    v = json.loads((HERE/'results436.json').read_bytes())
    seal = json.loads((HERE/'seal436.json').read_bytes())
    check(v['seal']==seal and seal['blocks']==276 and seal['pairs']==41295 and
          seal['admissions']==seal['pairs']*26, 'coverage')
    for mode,methods in v['results'].items():
        for name,value in methods.items():
            a,b = value['calls'],value['pairs']
            check(a['all'][0]==2*b['all'][0]==82590, name)
            for view in (a,b):
                for cuts in (['rotate0','rotate1'], ['same','different'], ['r04','r05','r06'],
                             [f'change{i}/rotate{j}' for i in range(2) for j in range(2)]):
                    check([sum(row) for row in zip(*(view[k] for k in cuts))]==view['all'],cuts)
                for k,row in view.items():
                    check(all(type(x) is int and 0<=x<=row[0] for x in row), k)
            check([sum(row) for row in zip(*(a[f'q{q}'] for q in range(6)))]==a['all'],'phase')
            for k,row in a.items():
                n,hit,exc,many,wrong,unknown,own,immediate,start,ready,both,strict,wrong_one = row
                check(hit+many+wrong_one==n and wrong_one<=exc<=n-hit,k)
                check(strict<=own<=hit and own+wrong+unknown<=n and
                      strict<=both<=min(immediate,start,ready),k)
                if name=='consumed':
                    check(hit==own and not wrong+unknown,k)
                if name=='common_error':
                    check(wrong==n,k)
                if name in ('absent','union'):
                    check(unknown==n and row[:7]==methods['union']['calls'][k][:7],k)
                if k in b:
                    count,content,linked,timely,exclusion = b[k]
                    check(2*count==n and timely<=linked<=content and content*2<=hit
                          and linked*2<=own and timely*2<=strict and exclusion<=exc<=2*exclusion,k)
        for key in ('rotate0','rotate1','change1/rotate0','change1/rotate1'):
            candidate = methods['consumed']
            passed = [m for m,x in methods.items() if m!='consumed' and
                      candidate['pairs'][key][3]>x['pairs'][key][3] and
                      candidate['calls'][key][2]<=x['calls'][key][2]]
            print(mode,key,passed)
        a = methods['consumed']['calls']
        for k in range(6):
            row = a['q'+str(k)]
            print(mode,k,row[0],row[1],row[2],row[11],
                  'pass' if row[11]*5>=row[0]*4 and row[2]*20<=row[0] else 'fail')


if __name__=='__main__':
    main()
