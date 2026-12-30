"""Aggregate constraints only. No account data, no synthetic event labels."""
from collections import Counter
from itertools import combinations
from math import comb


def audit():
    # PHIPA 335, paragraphs 19-21. The remaining five are a subtraction.
    reviewed, permitted = 11, 6
    disputed = reviewed-permitted
    switches = Counter()
    for assignment in combinations(range(reviewed),disputed):
        sequence = [i in assignment for i in range(reviewed)]
        switches[sum(a!=b for a,b in zip(sequence,sequence[1:]))] += 1
    if sum(switches.values())!=comb(11,5) or set(switches)!=set(range(1,11)):
        raise ValueError('composition bounds')
    # NMC 85004 pp. 5, 9. Date only, one endpoint for each observed date.
    access_per_date = (1,1,2)
    return dict(possible_orders=sum(switches.values()),changes_range=(min(switches),max(switches)),
                max_exact_constant=max(permitted,disputed),flagged=reviewed,
                access_events=sum(access_per_date),receipt_dates=len(access_per_date),
                unique_by_day=sum(n==1 for n in access_per_date))


if __name__=='__main__':
    print(audit())
