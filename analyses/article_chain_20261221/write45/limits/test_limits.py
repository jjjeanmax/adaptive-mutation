from collections import Counter
from fractions import Fraction
from itertools import product
import unittest

from limits import HERE, ceiling, evaluate, groups, signature


class Bound(unittest.TestCase):
    def test_brute_force_shared_allowance(self):
        for cells in [
            [(20,20),(1,25),(1,25),(18,0)],
            [(7,2),(4,18),(9,20),(20,1)],
            [(0,1),(3,1),(4,2),(1,0)],
            [(4,45),(4,1),(18,8),(80,1)],
        ]:
            table = {(1+i//2,str(i),'x'):Counter({0:a,1:b}) for i,(a,b) in enumerate(cells)}
            n = [sum(a for a,b in cells),sum(b for a,b in cells[:2]),sum(b for a,b in cells[2:])]
            best = Fraction(0)
            for rules in product((0,1,None),repeat=4):
                right,bad = [0]*3,[0]*3
                for i,(a,b) in enumerate(cells):
                    j = 1+i//2
                    if rules[i]==0:
                        right[0]+=a
                        bad[j]+=b
                    if rules[i]==1:
                        right[j]+=b
                        bad[0]+=a
                if all(t*20<=k for t,k in zip(bad,n)):
                    best = max(best,min(Fraction(t,k) for t,k in zip(right,n)))
            self.assertEqual(str(best),ceiling(table)['best_min_5pct'])

    def test_independent_limiting_role(self):
        for node in ('internal','mtd'):
            table = groups(HERE.parent/node)
            self.assertEqual(len(table),50)
            self.assertEqual(sum(sum(row.values()) for row in table.values()),400)
            # q0 can never claim a mixed cell. Each costs at least 5 errors
            # on a role with 40 examples and an allowance of 2.
            mixed = [v for v in table.values() if v[0] and v[1]]
            self.assertEqual((len(mixed),min(r[1] for r in mixed)),(20,5))
            self.assertEqual(sum(r[0] for r in table.values() if not r[1]),75)
            for j in range(1,6):
                pure = sum(r[1] for k,r in table.items() if k[0]==j and not r[0])
                self.assertEqual(pure,15)
            out = ceiling(table)
            self.assertEqual(out['best_min_5pct'],'3/8')
            self.assertEqual(out['best_correct_forced'],300)

    def test_randomized_expected_ceiling(self):
        for node in ('internal','mtd'):
            good = [Fraction(0)]*6
            bad = [Fraction(0)]*6
            for (j,_,_),v in groups(HERE.parent/node).items():
                a,b = v[0],v[1]
                if a and b:
                    self.assertLessEqual(max(a,b),2*min(a,b))
                    p = Fraction(2,5)
                    if a==2*b:
                        good[0]+=p*a
                        bad[j]+=p*b
                    elif b==2*a:
                        good[j]+=p*b
                        bad[0]+=p*a
                else:
                    good[0]+=a
                    good[j]+=b
            self.assertEqual(good,[95,19,19,19,19,19])
            self.assertEqual(bad,[10,2,2,2,2,2])

    def test_opaque_ids_cannot_identify_roles(self):
        def sample(a,b,c):
            return dict(obs=dict(work=dict(field='access'),key=[a],
                                 order=[dict(target=a),dict(target=a)],
                                 use=[dict(target=b),dict(target=b)]),
                        grant=dict(object=c,key=[a]),output=dict(object=c))
        self.assertEqual(signature(sample('1','2','3')),signature(sample('4','1','5')))

    def test_minimum_ideal_queries(self):
        # 0 = q0, j = qj, ? = keep both, Q = perfect on-time query.
        # Pure cells can be resolved without error or queries on this archive.
        for node in ('internal','mtd'):
            table = groups(HERE.parent/node)
            options = []
            for j in range(1,6):
                counts = [table[k] for k in sorted(table) if k[0]==j]
                mixed = [(v[0],v[1]) for v in counts if min(v[0],v[1])]
                self.assertEqual(mixed,[(5,10),(5,5),(5,5),(10,5)])
                feasible = {}
                for code in product('0j?Q',repeat=len(mixed)):
                    good0 = goodj = 15
                    bad0 = badj = cost = 0
                    for (a,b),symbol in zip(mixed,code):
                        if symbol in '0Q':
                            good0 += a
                        if symbol in 'jQ':
                            goodj += b
                        if symbol=='0':
                            badj += b
                        if symbol=='j':
                            bad0 += a
                        if symbol=='Q':
                            cost += a+b
                    if badj<=2 and goodj>=32 and bad0<=10:
                        self.assertEqual(badj,0)
                        feasible[''.join(code)] = (good0,bad0,cost)
                options.append(feasible)
            for cap,lower,codes in [(10,165,['j?QQ']*2+['Q?QQ']*2+['QQQ?']),
                                    (0,185,['Q?QQ']*2+['QQQ?']*3)]:
                # Combine five disjoint groups subject to one shared q0 budget.
                states = {(0,0):0}
                for rows in options:
                    new = {}
                    for (good,bad),cost in states.items():
                        for a,b,n in set(rows.values()):
                            key = (good+a,bad+b)
                            if key[1]<=cap:
                                new[key] = min(new.get(key,401),cost+n)
                    states = new
                self.assertEqual(min(c for (g,b),c in states.items() if g>=160),lower)
                self.assertEqual([sum(vals) for vals in zip(*(o[s] for o,s in zip(options,codes)))],
                                 [160,cap,lower])
                uniform = {}
                for code in set.intersection(*(set(o) for o in options)):
                    g,b,c = (sum(vals) for vals in zip(*(o[code] for o in options)))
                    if g>=160 and b<=cap:
                        uniform[code] = c
                self.assertEqual(min(uniform.values()),200)
                self.assertEqual(uniform['Q?QQ'],200)

    def test_stored(self):
        import json
        self.assertEqual(evaluate(),json.loads((HERE/'result.json').read_bytes()))
