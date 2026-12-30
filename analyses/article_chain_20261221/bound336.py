"""Oracle ceiling for the four frozen features, on observed outcomes only."""
from collections import defaultdict
import json
from pathlib import Path


def ceiling(data,parts):
    counts = defaultdict(lambda:[0,0])
    for name in parts:
        for key,n in data[name]['features'].items():
            pattern,y = key.rsplit(':',1)
            counts[pattern][int(y)] += n
    return dict(records=sum(sum(v) for v in counts.values()),distinct=len(counts),
                mixed=sum(all(v) for v in counts.values()),
                max_correct=sum(max(v) for v in counts.values()))


if __name__=='__main__':
    data = json.loads(Path(__file__).with_name('audit336.json').read_bytes())
    parts = ('qwen36_27b','deepseek_v4_flash','gpt53')
    result = {k:ceiling(data,(k,)) for k in parts}
    total = ceiling(data,parts)
    print(result,total)
    if total['records']!=88 or total['max_correct']!=57 or sum(
            r['max_correct'] for r in result.values())!=63:
        raise ValueError('different observations')
