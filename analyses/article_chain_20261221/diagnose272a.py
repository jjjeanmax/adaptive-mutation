"""Post hoc check of host-only values in URL fields. No network access."""
from pathlib import Path
import json
import re
import sys
from unittest.mock import patch

import score272a as s
import phase_order_fields as fields
from score272a import c, p, f, ARMS, HERE, QWEN, HUMAN, BATCH, check, verify_or_write

DEST = HERE/'diagnose272a.json'
explicit = fields.web_reference


def hostname(x):
    return explicit(x) or re.fullmatch(
        r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?:[/?#][^\s]*)?',x
    ) is not None


def diagnose(root,folder):
    original=s.score(root,folder)
    check(original==json.loads(s.DEST.read_bytes()))
    with patch.object(fields,'web_reference',hostname):
        stamp,sets=p.capture(root,folder)
    items,predictions,rows=[],[],[]
    seen=set()
    with patch.object(c,'ARMS',ARMS):
        for name in QWEN:
            records=f.inputs(root,name)
            rows.extend(c.series(records,sets[name]))
            items.extend(records)
            predictions.extend(sets[name])
        seen.update(r[0] for r in rows)
        for key in (HUMAN,BATCH):
            seen.update(f.project(key,r)[0] for r in f.inputs(root,key))
        result=c.measure(rows)
        votes=c.readers(f.inputs(root,HUMAN),sets[HUMAN],votes=s.human_votes(root))
    for arm in ('changes','joint','fields','lost'):
        check(result[arm]==original['parts']['all'][arm])
    external=s.external(folder,sets,seen)['combined']
    counts=s.breakdown(items,predictions)
    return dict(post_hoc=True,method=f.a.c.digest(Path(__file__)),reference=f.a.c.digest(s.DEST),
                results=stamp['results'],all=result['main'],double=votes['main'],
                detail={k:counts[k]['main'] for k in ('clean','marked','benign','no_mark')},
                external={k:v['answers']['main'] for k,v in external.items()},
                delivery=None,phase=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,diagnose(*map(Path,sys.argv[1:3])),len(sys.argv)==4))
