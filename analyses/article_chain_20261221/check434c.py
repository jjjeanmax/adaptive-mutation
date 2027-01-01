"""434C. Recheck all disclosed group totals, including unknown descriptions."""
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify434 import FIELDS, check


def validate(doc):
    from capture434c import DESIGN, ARMS, LINKS
    n = len(DESIGN)*len(ARMS)
    check(doc['seal']['blocks']==n and doc['equal_result_pairs']==n//4)
    check(tuple(doc['fields'])==FIELDS)
    groups = doc['groups']
    for link in LINKS:
        for arm in ARMS[1:]:
            base = link+'/'+arm+'/'
            total = groups[base+'all']
            check(total[0]==n)
            for tags in [('e'+str(i) for i in range(6)), ('move0','move1'), ('one','other'),
                         ('new0','new1'), ('worker0','worker1'),
                         ('work%dchange%d'%(i,j) for i in range(2) for j in range(2))]:
                check(total==list(map(sum,zip(*(groups[base+t] for t in tags)))))
            for tag,row in groups.items():
                if tag.startswith(base):
                    count,ok,ex,unc,local,read,use,deadline,strict,strict_use,all_,pair,early = row
                    check(ok+ex+unc==count and all(0<=x<=count for x in row))
                    check(strict<=strict_use<=min(ok,use,deadline))
                    check(strict<=early<=min(read,deadline) and read<=local and read<=use and all_<=unc)
                    check(ok==count if link=='catalogue' or arm in ('lookup','compute') else all_==count)
            print(link,arm,total[1],total[8],total[9])


if __name__=='__main__':
    check(sys.argv[1:]==['--verify'])
    doc = json.loads((HERE/'results434c.json').read_bytes())
    check(doc['seal']==json.loads((HERE/'seal434c.json').read_bytes()))
    validate(doc)
