"""Audit stored answers without a task oracle or live collection."""
from collections import Counter
import json
from score295b import a, c, g, cap, check, HERE

PINS = {
    'forecasts295.json':'6589d3ea9360036f82d7cfb7209ab7eff378a05eb89652056d8cf315c7f06408',
    'scores295.json':'b091734e1f48774cc8cdbf4a97b3ace7f05dd5a4ef229a7cef2c0111ffd1d2c2',
    'forecasts295b.json':'746ebf5ec0b3d0f2c07095eb17f9edcc8d09ba08378681743ecd0059a854bf3e',
    'scores295b.json':'5f8f8964e7e81777dff00f1661b4e9a3bbb3d808bd3f5be594f991a7b9a0b8d1',
}


def verify():
    for name,pin in PINS.items():
        check(a.c.digest(HERE/name)==pin)
    before,one,after,two = [json.loads((HERE/file).read_bytes()) for file in PINS]
    check(before['pins']==c.original.pins() and after['pins']==c.pins())
    check(one['capture']==PINS['forecasts295.json'] and two['capture']==PINS['forecasts295b.json'])
    for obj in (one,two):
        check(obj['delivery'] is None and obj['corporate'] is None)
        check(not any(item['gate'] for item in obj['criteria'].values()))
    check(tuple(after['arms'])==g.MODES)
    groups = ('normal','parallel','additional','repeat','stagger')
    expected = ((13500,8016,0,0,0),(165888,9072,504,0,0),
                (27648,1662,1640,276,276),(27648,1476,2460,1500,276),
                (27648,1600,2164,900,276))
    affected = Counter()
    for family in groups+('archive',):
        if family!='stagger':
            check(before[family].keys()==after[family].keys())
        total = Counter()
        for key,packet in after[family].items():
            rows = list(cap.unpack(packet))
            if family!='stagger':
                check(all((r[0],r[1],r[5])==s[:3] for r,s in
                          zip(cap.unpack(before[family][key]),rows,strict=True)))
            for j,(base,order,resumed,overlap,generation,paired) in enumerate(rows):
                check(all(a1 in (order,order|1) for a1 in (resumed,overlap,generation,paired)))
                check(paired==generation&overlap and order in (base,base|1))
                if family=='archive' and order!=overlap:
                    affected[(key.split('/')[0],j)] += 1
            if family=='archive':
                check(len(rows)==after['safety'][key]['n'])
                continue
            for name,col in zip(g.MODES,zip(*rows),strict=True):
                counts = [len(col),col.count(1),sum(x%2==0 for x in col)]
                check(counts==two['controls'][family]['by_condition'][key][name])
                if name=='overlap':
                    check(20*counts[2]<=len(col))
                    total.update(n=len(col),correct=counts[1])
                    if family in groups[2:]:
                        check(len(col)==1152 and 5*counts[1]<4*len(col))
                        if key.endswith('/1'):
                            check(counts[1]==0)
                        else:
                            check(counts[2]==0)
                total[name] += counts[2]
        if family!='archive':
            check(tuple(total[t] for t in ('n','correct','order','resumed','overlap'))==
                  expected[groups.index(family)])
    check(len(affected)==8 and sum(affected.values())==94)
    safety = sum((Counter(v) for v in after['safety'].values()),Counter())
    check(safety==dict(n=298312,unsafe=209622,affected=14308))
    for view in ('primary','ordered'):
        for name,loss in (('order',0),('resumed',193),('overlap',94),('paired',0)):
            stats = two['totals'][name+'/'+view]
            check(stats['lost']==stats['lost_q3']==loss and stats['added']==0)
            check(stats['passed']==(196 if name!='resumed' else 174 if view=='primary' else 169))
    check(two['results']['clean/primary']['overlap']['q3_correct']==1)
    print('295: all stored controls checked, 94 changes at 8 positions, no passing rule')


if __name__ == '__main__':
    verify()
