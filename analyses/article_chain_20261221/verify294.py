"""Cross-check released mask buffers without an archive or any training input."""
import json
from collections import Counter
import score294c as scorer
from score294c import c, HERE, check, a, g, cap

HASHES = {
    'scores294.json':'7b43159a868a5aadfd45b3552b48ee9f585bce88e019916b7dfde55ae3ff99bf',
    'scores294b.json':'e0e14f94afb5f908e0a0facc79383bde7fcad39c94a79073f01c895815e6f12e',
    'scores294c.json':'51632c87f986c99d087f40c4765c15a0138ba9fba9bdba3416a6de2a17046080',
    'forecasts294.json':c.b.FIRST,
    'forecasts294b.json':c.FIRST,
    'forecasts294c.json':'be77584bf03bae68be7e4c31a2c0b097c112be582ebea3f2002d256c9ae336cf',
}


def verify():
    for name,pin in HASHES.items():
        check(a.c.digest(HERE/name)==pin)
    def documents(stem):
        return [json.loads((HERE/(stem+'294'+k+'.json')).read_bytes()) for k in ('','b','c')]
    early,common,full = documents('forecasts')
    first,second,third = documents('scores')
    check(early['pins']==cap.pins() and common['pins']==c.b.pins() and full['pins']==c.pins())
    check(a.c.digest(HERE/'score294.py')==first['archive']['scoring'])
    check(early['matched']==12176 and all(first['comparison287'].values()))
    counts = {}
    symptoms = {}
    for family,n in (('archive',298312),('normal',13500),('parallel',165888),('additional',27648)):
        masks = Counter()
        for key,data in full[family].items():
            rows = cap.unpack(data)
            if family!='additional':
                v,w = cap.unpack(early[family][key]), tuple(c.b.unpack(common[family][key]))
                for l,m,r in zip(v,w,rows,strict=True):
                    check(l[0]==m[0]==r[0] and m[2]==r[1])
                    check(all(z==l[0] or z.bit_count()==1 and z&l[0]==z for z in l))
                    check(all(u==v or v==l[0] for u,v in zip(l[1:],l[2:])))
            for r in rows:
                check(all(z in (r[0],r[0]|1) for z in r))
                masks.update([r[2]])
                if family=='archive':
                    check(r[0]==r[2])
            if family!='archive':
                for col,name in enumerate(g.MODES):
                    expected = [len(rows),sum(r[col]==1 for r in rows),sum(r[col]%2==0 for r in rows)]
                    check(third['controls'][family]['by_condition'][key][name]==expected)
        counts[family] = sum(masks.values())
        check(counts[family]==n)
        symptoms[family] = {k:v for k,v in sorted(masks.items()) if k%2==0}
    check(len(first['by_mode'])==98)
    for key,rows in first['by_mode'].items():
        t = dict(zip(first['fields'],rows['base'],strict=True))
        for name in ('base','order'):
            z = third['results'][key][name]
            for field in ('n','excluded','correct','passed','first_correct','full','q3_correct'):
                check(t[field]==z[field])
            check(t['pairs_correct']==z['correct_pairs'])
        check(second['results'][key]['common']==third['results'][key]['common'])
    check(not any(r['gate'] for r in third['criteria'].values()))
    print(counts)
    print('Excluded reference q0 on routine controls, by response mask',
          {k:v for k,v in symptoms.items() if k!='archive'})


if __name__ == '__main__':
    verify()
