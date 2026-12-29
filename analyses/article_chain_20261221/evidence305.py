"""Minimum distinguishing counts on the specific paired control, with abstention."""
from fractions import Fraction
from hashlib import sha256
from itertools import product
from math import ceil, floor
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUDGET = Fraction(1,20)
TARGET = Fraction(4,5)
SOURCE = 'scores301.json'


def bounds(n, m):
    # Outside the shared cell an oracle makes only correct singleton calls.
    assert 0 < m <= n
    want = max(0, ceil(TARGET*n) - (n-m))
    return want, floor(BUDGET*n)


def solve(n, m):
    normal, common = 900, 225
    need0, err0 = bounds(normal, common)
    need3, err3 = bounds(n, m)
    assert need0 > 0 and need3 > 0
    # In a two-way split the part assigned q3 contains i true q3 and j q0.
    # Enumerate both complementary outputs and also one of them abstaining.
    feasible = []
    for i, j in product(range(m+1), range(common+1)):
        for one, zero in product((0,3,6), repeat=2):
            h0 = j*(one==0) + (common-j)*(zero==0)
            h3 = i*(one==3) + (m-i)*(zero==3)
            e0 = j*(one==3) + (common-j)*(zero==3)
            e3 = i*(one==0) + (m-i)*(zero==0)
            allowed = h0 >= need0 and h3 >= need3 and e0 <= err0 and e3 <= err3
            if allowed and one == 3:
                feasible.append((i,j))
            if allowed:
                assert {one,zero} == {0,3}
    direct = set(product(range(max(need3,m-err3),m+1),
                         range(min(err0,common-need0)+1)))
    assert direct == set(feasible)
    # A three-valued source can instead separate two pure subsets.
    sure = []
    for i,j in product(range(m+1),range(common+1)):
        if (n-m+i)*5 >= 4*n and (normal-common+j)*5 >= 4*normal:
            sure.append((i,j))
    assert min(sure) == (need3,need0)
    # A lone positive certificate can leave all others in one cell. Returning
    # only q0 on that remainder requires nearly every q3 to have the certificate.
    return dict(n3=n,common3=m,common0=common,n0=normal,
                min_binary_true3=min(i for i,j in feasible),
                max_binary_false3=max(j for i,j in feasible),
                min_binary_true0=common-max(j for i,j in feasible),
                min_pure_true3=need3,min_pure_true0=need0,
                max_wrong3=err3,max_wrong0=err0,feasible_binary=len(feasible),
                assignments_checked=(m+1)*(common+1)*9)


def main():
    raw = (HERE/SOURCE).read_bytes()
    doc = json.loads(raw)
    result = {}
    for i in [4,5,10,11]:
        k = f'{i}/clean'
        cell = doc['limits'][k]['paired']['full']
        n = doc['archive'][k+'/primary'][0][3][0]
        m = cell['shared']
        assert cell['shared0'] == 225
        assert Fraction(cell['power']) == (n-m+BUDGET*900*m/225)/n
        result[i] = solve(n,m)
    out = dict(source=sha256(raw).hexdigest(), cells=result)
    s = json.dumps(out, indent=2, sort_keys=True)+'\n'
    path = HERE/'evidence305.json'
    if not path.exists():
        with path.open('x',newline='\n') as f:
            f.write(s)
    assert path.read_text() == s
    print(s)


if __name__ == '__main__':
    main()
