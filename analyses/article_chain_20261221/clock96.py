"""Count original r05/r06 inputs that could change under canonical 50 ms cuts."""
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure96 as w
from live96 import aligned
from score96 import read,require


def inspect(archive,mode):
    counts = Counter(runs=0,records=0,translated=0,moved=0)
    for record,_,events in w.streams(archive,mode):
        counts.update(runs=1,records=len(events))
        counts['translated'] += sum(e!=v for e,v in zip(events,aligned(events),strict=True))
        packed = list(w.slices(events,[i/20 for i in range(4,481)]))
        for (_,a),(_,b) in zip(w.slices(events,w.DENSE),packed,strict=True):
            counts['moved'] += int(a!=b)
    require(counts['runs']==252 and counts['translated']==counts['moved']==0,'re-evaluation required')
    return counts


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    require(flags in ([],['--write']),'flags')
    archive = w.data(Path(root))
    result = {m:inspect(archive,m) for m in w.MODES}
    if flags:
        with (w.HERE/'clock96.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        require(read('clock96')==result,'check counts')
    print(sum(result.values(),Counter()))
