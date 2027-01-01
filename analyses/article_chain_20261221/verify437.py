"""Cross-check only released aggregates, not raw times or source labels."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/name).read_bytes())


def check(ok,why):
    if not ok:
        raise ValueError(why)


def main():
    report = read('results437.json')
    old = read('results436c.json')['results']
    seal = read('seal437.json')
    n = 41295
    audit = seal['audit']
    check(seal==report['seal'] and seal['pairs']==n and seal['blocks']==276,'seal')
    check(seal['commands']==(n*2+n//16)*10,'trial count')
    check(audit['cancelled']==seal['cancelled']==(n//16)*10 and
          audit['committed']==audit['pages']==20*n and audit['outputs']==16*n,'coverage')
    check(audit['cancelled_answer']==audit['cancelled_read']==audit['stale_released']==0,'veto')
    for mode,arms in report['results'].items():
        reference = old[mode]['prepared']
        for m,table in arms.items():
            pair,calls = table['pairs'],table['calls']
            check(pair['all'][0]==n and calls['all'][0]==n*2,'pairs')
            for label,view in table.items():
                partitions = [('r04','r05','r06'),('same','replace','return'),('different','same_phase')]
                if label=='calls':
                    partitions += [tuple('q'+str(q) for q in range(6))]
                for cut in partitions:
                    check([sum(t) for t in zip(*(view[g] for g in cut),strict=True)]==view['all'],cut)
                for case in ('same','replace','return'):
                    left,right = [view[f'{case}/transport{i}'] for i in range(2)]
                    check([a+b for a,b in zip(left,right,strict=True)]==view[case],case)
                for group,row in view.items():
                    check(len(row)==len(report[label]),group)
                    check(all(type(x) is int and 0<=x<=row[0] for x in row),group)
                    if group!='same' and (group=='same_phase' or group in reference[label]):
                        ref = reference[label]['same' if group=='same_phase' else group]
                        if label=='calls':
                            check(row[:4]==ref[:4],group)
                        else:
                            check(row[:3]==[ref[0],ref[1],ref[4]],group)
            check(audit['changed_transport']==10*sum(calls[x+'/transport1'][0]
                  for x in ('same','replace','return')),'rotations')
            for g,row in calls.items():
                a = dict(zip(report['calls'],row,strict=True))
                check(row[8]<=row[7]<=row[6]<=row[5]<=row[4]<=row[1],(g,'timely'))
                check(row[7]<=row[10]<=row[9] and row[5]<=row[9],g)
                check(row[5]<=a['timed']<=a['immediate'] and row[7]<=a['all_timed'],g)
                check(row[7]>=a['all_begin_exact'],g)
                if g in pair:
                    b = pair[g]
                    check(b[0]*2==row[0] and b[6]<=b[5]<=b[4]<=b[3]<=b[1],g)
                    for i,k in ((1,1),(3,5),(4,6),(5,7),(6,8),(7,10),(8,25)):
                        check(max(0,row[k]-b[0])<=b[i]<=row[k]//2,(g,i))
            if m in ('early','cold'):
                check(calls['all'][12]==calls['replace'][0]+calls['return'][0],'obsolete')
                check(calls['same'][13]==calls['return'][13]==0,'same forecast')
            else:
                check(not any(calls['all'][11:16]),'no conditional')
            quantiles = report['timing_ns'][mode+'/'+m]
            check(all(len(q)==4 and q==sorted(q) for q in quantiles.values()),'quantiles')
            passed = [i for i in range(6) if (lambda a: a[7]*5>=4*a[0] and a[2]*20<=a[0])
                      (calls['q'+str(i)])]
            print(mode,m,'all source',calls['all'][7], 'pairs',pair['all'][5], 'pass',passed)
        check(arms['early']['calls']['all'][11:14]==arms['cold']['calls']['all'][11:14],
              'initial response')
        for candidate in ('early','cold'):
            for ref in ('table436','direct'):
                delta = [arms[candidate]['pairs'][g][3]-arms[ref]['pairs'][g][3]
                         for g in ('all','replace','return')]
                print(mode,candidate,'vs',ref,'strict pair deltas',delta)


if __name__=='__main__':
    main()
