import json,sys
L=json.load(open(sys.argv[1])); G=json.load(open(sys.argv[2]))
P=('nominal','higher_legit','slower_agent')
for m in ('ordered','background','pace'):
    for mode in ('cut','delivery'):
        for p in P:
            loc=L[m][mode]['per_profile'][p]
            if 'best' in loc:
                n=loc['best']['n']
                assert sum(n)==8640,(m,mode,p)
                need=[(4*x+4)//5 for x in n]
                # best correct must be >= needed; failed consistent
                assert all(c>=k for c,k in zip(loc['best']['correct'],need))
                assert loc['best']['failed']==[q for q in range(6) if 20*loc['best']['excluded'][q]>n[q]]
                assert [sum(r) for r in loc['best']['wrong_by_prediction']]==loc['best']['excluded']
                assert all(loc['best']['wrong_by_prediction'][q][q]==0 for q in range(6))
            # lag totals per class (model independent)
            lag=[sum(G['ages'][m][p][q][b]['total'] for b in ('early','middle','late')) for q in range(6)]
            if 'best' in loc: assert lag==loc['best']['n'],(m,p,lag,loc['best']['n'])
        s=L[m][mode]
        if 'caps' in s and s['caps']:
            caps=[min(L[m][mode]['per_profile'][p]['caps'][q] for p in P) for q in range(6)]
            assert caps==s['caps']
            for key in ('shared','uniform'):
                for p,b in s[key].items():
                    assert b['failed']==[q for q in range(6) if 20*b['excluded'][q]>b['n'][q]]
                    assert all(5*c>=4*x for c,x in zip(b['correct'],b['n']))
            assert s['feasible']==all(not v['failed'] for v in s['shared'].values())
        # delivered caps <= cut caps per profile (candidate subset)
    for p in P:
        a=L[m]['cut']['per_profile'][p]['caps']; b=L[m]['delivery']['per_profile'][p]['caps']
        assert all((y is None) or (x is not None and y<=x) for x,y in zip(a,b)),(m,p)
print('json internal checks ok')
# allowed errors
for p in P:
    n=L['pace']['cut']['per_profile'][p]['best']['n']; print(p,'n',n,'needed',[(4*x+4)//5 for x in n],'allowed',[x//20 for x in n])
# REPORT line 84: pace slower q3 late
c=G['ages']['pace']['slower_agent'][3]['late']; print('pace slower q3 late',c)
# per profile wrong/early for pace
for m in G['ages']:
    for p in P:
        rows=G['ages'][m][p]
        print(m,p,[(k,sum(r['early'][k] for r in rows),sum(r[b][k] for r in rows for b in ('early','middle','late'))) for k in ('wrong','previous_phase','wrong_no_arrival','no_arrival','total')])
# compare cut-mode confusion via lag: correct+wrong+unknown per class vs n
for m in G['ages']:
    tot=[0,0,0]
    for p in P:
        for q in range(6):
            for b in ('early','middle','late'):
                c=G['ages'][m][p][q][b]; assert c['correct']+c['wrong']+c['unknown']==c['total']
                assert c['previous_phase']<=c['wrong'] and c['wrong_no_arrival']<=min(c['wrong'],c['no_arrival']) and c['just_changed']<=c['total']
                tot[0]+=c['correct'];tot[1]+=c['wrong'];tot[2]+=c['unknown']
    print(m,'correct/wrong/unknown',tot,sum(tot))
